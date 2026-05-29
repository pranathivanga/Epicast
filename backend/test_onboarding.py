"""
test_onboarding.py — Integration tests for EPICAST approval onboarding workflow.
Runs using Python's built-in unittest library.
"""

import unittest
import os
import secrets
from datetime import datetime, timedelta, timezone

# Ensure we use an in-memory or separate test database
os.environ["DATABASE_URL"] = "sqlite:///./epicast_test.db"

# Now import app components
from fastapi.testclient import TestClient
from main import app
from database import engine, SessionLocal
from models import Base, AccessRequest, User
from auth import verify_password, hash_password


class TestOnboardingWorkflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Create schema in test DB
        Base.metadata.create_all(bind=engine)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        # Drop test DB tables and remove file
        Base.metadata.drop_all(bind=engine)
        if os.path.exists("epicast_test.db"):
            try:
                os.remove("epicast_test.db")
            except Exception:
                pass

    def setUp(self):
        # Clear database rows before each test
        self.db = SessionLocal()
        self.db.query(User).filter(User.username != "admin").delete()
        self.db.query(AccessRequest).delete()
        self.db.commit()

        # Seed admin user if missing
        admin = self.db.query(User).filter(User.username == "admin").first()
        if not admin:
            self.db.add(User(
                username="admin",
                password=hash_password("admin123"),
                role="admin",
                status="active",
                email="admin@epicast.health"
            ))
            self.db.commit()

    def tearDown(self):
        self.db.close()

    def _get_admin_token(self):
        # Log in as admin to get access token
        resp = self.client.post("/login", json={
            "email": "admin",
            "password": "admin123"
        })
        self.assertEqual(resp.status_code, 200)
        return resp.json()["access_token"]

    def test_complete_onboarding_activation_flow(self):
        # 1. User submits request (demo registration)
        email = "doctor.test@hospital.org"
        req_payload = {
            "full_name": "Dr. Test User",
            "email": email,
            "organization": "Test General Hospital",
            "use_case": "Disease outbreak tracking in Gachibowli"
        }
        resp = self.client.post("/request-demo", json=req_payload)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("submitted successfully", resp.json()["message"])

        # Verify database record exists with 'pending_approval' status
        req_row = self.db.query(AccessRequest).filter(AccessRequest.email == email).first()
        self.assertIsNotNone(req_row)
        self.assertEqual(req_row.status, "pending_approval")
        self.assertIsNone(req_row.verification_token)

        # 2. Admin reviews and approves the request (assigning username, role, area, clinic)
        admin_token = self._get_admin_token()
        headers = {"Authorization": f"Bearer {admin_token}"}
        list_resp = self.client.get("/admin/access-requests", headers=headers)
        self.assertEqual(list_resp.status_code, 200)
        
        # Verify the request is returned in the list with pending_approval status
        items = list_resp.json()
        target_item = next((x for x in items if x["email"] == email), None)
        self.assertIsNotNone(target_item)
        self.assertEqual(target_item["status"], "pending_approval")

        approve_payload = {
            "username": "dr_test",
            "role": "clinic_staff",
            "assigned_area": "Gachibowli",
            "assigned_clinic": "Medicover Clinic"
        }
        approve_resp = self.client.post(
            f"/admin/access-requests/{req_row.id}/approve",
            json=approve_payload,
            headers=headers
        )
        self.assertEqual(approve_resp.status_code, 200)
        self.assertIn("verification email", approve_resp.json()["message"])

        # Confirm request status is 'pending_verification' and token is generated
        self.db.refresh(req_row)
        self.assertEqual(req_row.status, "pending_verification")
        self.assertIsNotNone(req_row.verification_token)
        self.assertIsNotNone(req_row.verification_expires)

        # 3. User verifies email address
        verify_resp = self.client.post("/auth/verify-email", json={
            "token": req_row.verification_token
        })
        self.assertEqual(verify_resp.status_code, 200)
        self.assertIn("verified successfully", verify_resp.json()["message"])
        self.assertIn("setup_token", verify_resp.json())
        setup_token = verify_resp.json()["setup_token"]

        # Confirm request status is 'active' and username is provisioned
        self.db.refresh(req_row)
        self.assertEqual(req_row.status, "active")
        self.assertEqual(req_row.provisioned_username, "dr_test")

        # Confirm User record is created with active status and password setup token
        user_row = self.db.query(User).filter(User.username == "dr_test").first()
        self.assertIsNotNone(user_row)
        self.assertEqual(user_row.status, "active")
        self.assertEqual(user_row.email, email)
        self.assertEqual(user_row.role, "clinic_staff")
        self.assertEqual(user_row.assigned_area, "Gachibowli")
        self.assertEqual(user_row.assigned_clinic, "Medicover Clinic")
        self.assertEqual(user_row.password_setup_token, setup_token)

        # 4. User sets password using the password setup token
        setup_resp = self.client.post("/auth/setup-password", json={
            "token": setup_token,
            "password": "securepassword123"
        })
        self.assertEqual(setup_resp.status_code, 200)
        self.assertIn("Password configured successfully", setup_resp.json()["message"])

        # Confirm setup token is invalidated (cleared)
        self.db.refresh(user_row)
        self.assertIsNone(user_row.password_setup_token)
        self.assertIsNone(user_row.password_setup_expires)

        # 5. User logs in with new credentials
        login_resp = self.client.post("/login", json={
            "email": "dr_test",
            "password": "securepassword123"
        })
        self.assertEqual(login_resp.status_code, 200)
        self.assertEqual(login_resp.json()["username"], "dr_test")
        self.assertEqual(login_resp.json()["role"], "clinic_staff")

    def test_cannot_approve_unverified_request(self):
        # Create request that is already awaiting verification
        req = AccessRequest(
            full_name="Dr. Unverified",
            email="unverified@test.org",
            organization="Clinic A",
            created_at=datetime.now(timezone.utc).isoformat(),
            status="pending_verification",
            verification_token="unverified-tok"
        )
        self.db.add(req)
        self.db.commit()

        admin_token = self._get_admin_token()
        headers = {"Authorization": f"Bearer {admin_token}"}
        
        # Approve request — should fail since status is not 'pending_approval'
        resp = self.client.post(
            f"/admin/access-requests/{req.id}/approve",
            json={
                "username": "dr_unverified",
                "role": "clinic_staff"
            },
            headers=headers
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("must be pending approval first", resp.json()["detail"])

    def test_admin_can_reject_request(self):
        # Create request
        req = AccessRequest(
            full_name="Dr. Spam",
            email="spam@spam.org",
            organization="Spam Inc",
            created_at=datetime.now(timezone.utc).isoformat(),
            status="pending_verification",
            verification_token="spam-tok"
        )
        self.db.add(req)
        self.db.commit()

        admin_token = self._get_admin_token()
        headers = {"Authorization": f"Bearer {admin_token}"}

        # Reject request
        resp = self.client.post(
            f"/admin/access-requests/{req.id}/reject",
            headers=headers
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["message"], "Access request rejected.")

        # Check DB status
        self.db.refresh(req)
        self.assertEqual(req.status, "rejected")

    def test_background_cleanup_task(self):
        import asyncio
        from tasks import cleanup_expired_records

        # Create expired verification request
        past_time = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
        expired_req = AccessRequest(
            full_name="Expired User",
            email="expired@test.org",
            organization="Clinic B",
            created_at=past_time,
            status="pending_verification",
            verification_token="expired-verify-token",
            verification_expires=past_time
        )
        self.db.add(expired_req)

        # Create expired user setup token
        expired_user = User(
            username="expired_user",
            password="somepassword",
            email="expired_user@test.org",
            role="clinic_staff",
            status="active",
            password_setup_token="expired-setup-token",
            password_setup_expires=past_time
        )
        self.db.add(expired_user)
        self.db.commit()

        # Run the cleanup logic manually
        asyncio.run(cleanup_expired_records())

        # Verify request status became 'expired' and token is cleared
        self.db.refresh(expired_req)
        self.assertEqual(expired_req.status, "expired")
        self.assertIsNone(expired_req.verification_token)
        self.assertIsNone(expired_req.verification_expires)

        # Verify user password setup token and expires are cleared
        self.db.refresh(expired_user)
        self.assertIsNone(expired_user.password_setup_token)
        self.assertIsNone(expired_user.password_setup_expires)


if __name__ == "__main__":
    unittest.main()
