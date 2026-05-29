"""
email_service.py — Unified email delivery module for EPICAST.
Supports Resend API, SMTP, or console logging fallbacks.
"""

import os
from dotenv import load_dotenv

load_dotenv()

import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import httpx

# ── Configuration variables ───────────────────────────────────────────────────
RESEND_API_KEY = os.getenv("RESEND_API_KEY", "")
RESEND_FROM    = os.getenv("RESEND_FROM", "onboarding@resend.dev")

SMTP_HOST      = os.getenv("SMTP_HOST", "")
SMTP_PORT      = int(os.getenv("SMTP_PORT", "587"))
SMTP_USERNAME  = os.getenv("SMTP_USERNAME", "")
SMTP_PASSWORD  = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM      = os.getenv("SMTP_FROM", "")
SMTP_TLS       = os.getenv("SMTP_TLS", "True").lower() in ("true", "1", "yes")
SMTP_SSL       = os.getenv("SMTP_SSL", "False").lower() in ("true", "1", "yes")


def send_html_email(to_email: str, subject: str, html_content: str, text_content: str = "") -> bool:
    """
    Unified dispatcher to send HTML email via Resend, SMTP, or console fallback.
    """
    # 1. Try Resend HTTP API
    if RESEND_API_KEY:
        try:
            url = "https://api.resend.com/emails"
            headers = {
                "Authorization": f"Bearer {RESEND_API_KEY}",
                "Content-Type": "application/json"
            }
            payload = {
                "from": RESEND_FROM,
                "to": [to_email],
                "subject": subject,
                "html": html_content
            }
            if text_content:
                payload["text"] = text_content
                
            response = httpx.post(url, headers=headers, json=payload, timeout=10.0)
            if response.status_code in (200, 201, 202):
                print(f"[Email Service] [Resend] Successfully sent email to {to_email}: {subject}")
                return True
            else:
                print(f"[Email Service] [Resend] Failed with status {response.status_code}: {response.text}")
        except Exception as e:
            print(f"[Email Service] [Resend] Error calling Resend API: {e}")

    # 2. Try SMTP
    if SMTP_HOST:
        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"] = SMTP_FROM or SMTP_USERNAME
            msg["To"] = to_email

            if text_content:
                msg.attach(MIMEText(text_content, "plain"))
            msg.attach(MIMEText(html_content, "html"))

            # Connect and send
            if SMTP_SSL:
                server = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=10.0)
            else:
                server = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10.0)
                if SMTP_TLS:
                    server.starttls()
            
            if SMTP_USERNAME and SMTP_PASSWORD:
                server.login(SMTP_USERNAME, SMTP_PASSWORD)
                
            server.sendmail(msg["From"], [to_email], msg.as_string())
            server.quit()
            print(f"[Email Service] [SMTP] Successfully sent email to {to_email}: {subject}")
            return True
        except Exception as e:
            print(f"[Email Service] [SMTP] Error sending SMTP email: {e}")

    # 3. Console Fallback (Dev & Testing)
    print("\n" + "="*80)
    print(" [DEVELOPMENT FALLBACK] EMAIL SIMULATOR (No Credentials Configured)")
    print(f" To:      {to_email}")
    print(f" Subject: {subject}")
    print(f" Text:    {text_content or 'See HTML content'}")
    print("-"*80)
    print(html_content)
    print("="*80 + "\n")
    return True


def send_verification_email(to_email: str, full_name: str, verification_url: str) -> bool:
    """
    Sends an email to the user requesting them to verify their email address.
    """
    subject = "Verify your email for EPICAST Access"
    
    html_content = f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Verify your email for EPICAST</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
      background-color: #f9fafb;
      margin: 0;
      padding: 0;
      color: #1f2937;
    }}
    .container {{
      max-width: 580px;
      margin: 40px auto;
      background-color: #ffffff;
      border: 1px solid #e5e7eb;
      border-radius: 16px;
      overflow: hidden;
      box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.05), 0 2px 4px -1px rgba(0, 0, 0, 0.03);
    }}
    .header {{
      background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
      padding: 32px;
      text-align: center;
    }}
    .header h1 {{
      color: #ffffff;
      font-size: 24px;
      margin: 0;
      font-weight: 700;
      letter-spacing: -0.025em;
    }}
    .content {{
      padding: 40px;
    }}
    .content p {{
      font-size: 16px;
      line-height: 1.6;
      color: #4b5563;
      margin-top: 0;
      margin-bottom: 24px;
    }}
    .button-container {{
      text-align: center;
      margin: 32px 0;
    }}
    .btn-primary {{
      background-color: #0f172a;
      color: #ffffff !important;
      text-decoration: none;
      padding: 14px 28px;
      font-size: 15px;
      font-weight: 600;
      border-radius: 8px;
      display: inline-block;
      box-shadow: 0 4px 6px -1px rgba(15, 23, 42, 0.15);
      transition: background-color 0.2s ease;
    }}
    .btn-primary:hover {{
      background-color: #1e293b;
    }}
    .footer {{
      padding: 32px 40px;
      background-color: #f9fafb;
      border-top: 1px solid #e5e7eb;
      font-size: 12px;
      color: #9ca3af;
      text-align: center;
      line-height: 1.5;
    }}
    .link-display {{
      word-break: break-all;
      font-size: 12px;
      color: #6b7280;
      margin-top: 16px;
    }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>EPICAST Outbreak Intelligence</h1>
    </div>
    <div class="content">
      <p>Hello {full_name},</p>
      <p>Thank you for submitting an access request to the EPICAST Disease Outbreak Intelligence platform for Hyderabad.</p>
      <p>Before our administrators can review your request, please verify your email address by clicking the button below:</p>
      <div class="button-container">
        <a href="{verification_url}" class="btn-primary">Verify Email Address</a>
      </div>
      <p>This verification link will expire in 24 hours. If you did not make this request, you can safely ignore this email.</p>
      <div class="link-display">
        If the button does not work, copy and paste this URL into your browser:<br>
        <a href="{verification_url}">{verification_url}</a>
      </div>
    </div>
    <div class="footer">
      This is an automated transmission from EPICAST Systems. Please do not reply directly.<br>
      Hyderabad Outbreak Surveillance Operations
    </div>
  </div>
</body>
</html>
"""
    text_content = (
        f"Hello {full_name},\n\n"
        f"Thank you for submitting an access request to EPICAST. Please verify your email by clicking the link below:\n"
        f"{verification_url}\n\n"
        f"This link will expire in 24 hours.\n\n"
        f"Hyderabad Outbreak Surveillance Operations"
    )
    return send_html_email(to_email, subject, html_content, text_content)


def send_approval_email(to_email: str, full_name: str, username: str, role_label: str, login_url: str, setup_url: str) -> bool:
    """
    Sends an email to the user informing them that their account is approved, active, and contains password setup details.
    """
    subject = "Your EPICAST Account is Active"
    
    html_content = f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Your EPICAST Account is Active</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
      background-color: #f9fafb;
      margin: 0;
      padding: 0;
      color: #1f2937;
    }}
    .container {{
      max-width: 580px;
      margin: 40px auto;
      background-color: #ffffff;
      border: 1px solid #e5e7eb;
      border-radius: 16px;
      overflow: hidden;
      box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.05), 0 2px 4px -1px rgba(0, 0, 0, 0.03);
    }}
    .header {{
      background: linear-gradient(135deg, #10b981 0%, #059669 100%);
      padding: 32px;
      text-align: center;
    }}
    .header h1 {{
      color: #ffffff;
      font-size: 24px;
      margin: 0;
      font-weight: 700;
      letter-spacing: -0.025em;
    }}
    .content {{
      padding: 40px;
    }}
    .content p {{
      font-size: 16px;
      line-height: 1.6;
      color: #4b5563;
      margin-top: 0;
      margin-bottom: 24px;
    }}
    .details-box {{
      background-color: #f3f4f6;
      border-radius: 8px;
      padding: 20px;
      margin-bottom: 24px;
    }}
    .details-row {{
      display: flex;
      justify-content: space-between;
      margin-bottom: 12px;
      font-size: 15px;
    }}
    .details-row:last-child {{
      margin-bottom: 0;
    }}
    .details-label {{
      color: #6b7280;
      font-weight: 500;
    }}
    .details-value {{
      color: #1f2937;
      font-weight: 600;
    }}
    .button-container {{
      text-align: center;
      margin: 32px 0;
    }}
    .btn-primary {{
      background-color: #10b981;
      color: #ffffff !important;
      text-decoration: none;
      padding: 14px 28px;
      font-size: 15px;
      font-weight: 600;
      border-radius: 8px;
      display: inline-block;
      box-shadow: 0 4px 6px -1px rgba(16, 185, 129, 0.15);
      transition: background-color 0.2s ease;
    }}
    .btn-primary:hover {{
      background-color: #059669;
    }}
    .footer {{
      padding: 32px 40px;
      background-color: #f9fafb;
      border-top: 1px solid #e5e7eb;
      font-size: 12px;
      color: #9ca3af;
      text-align: center;
      line-height: 1.5;
    }}
    .link-display {{
      word-break: break-all;
      font-size: 12px;
      color: #6b7280;
      margin-top: 16px;
    }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>Account Active</h1>
    </div>
    <div class="content">
      <p>Hello {full_name},</p>
      <p>Your access request for the EPICAST Outbreak Intelligence Platform has been approved by the administrator. Your account has been provisioned and activated successfully.</p>
      
      <div class="details-box">
        <div class="details-row">
          <span class="details-label">Username:</span>
          <span class="details-value">{username}</span>
        </div>
        <div class="details-row">
          <span class="details-label">Assigned Role:</span>
          <span class="details-value">{role_label}</span>
        </div>
      </div>

      <p>Please use the secure link below to create your password and log into EPICAST:</p>
      
      <div class="button-container">
        <a href="{setup_url}" class="btn-primary">Set Up Your Password</a>
      </div>
      
      <p>This password setup link is valid for 3 days. Once your password is set up, you can log in at any time at <a href="{login_url}">{login_url}</a>.</p>
      
      <div class="link-display">
        If the button does not work, copy and paste this URL into your browser:<br>
        <a href="{setup_url}">{setup_url}</a>
      </div>
    </div>
    <div class="footer">
      This is an automated transmission from EPICAST Systems. Please do not reply directly.<br>
      Hyderabad Outbreak Surveillance Operations
    </div>
  </div>
</body>
</html>
"""
    text_content = (
        f"Hello {full_name},\n\n"
        f"Your EPICAST account is now active!\n\n"
        f"Username: {username}\n"
        f"Assigned Role: {role_label}\n\n"
        f"Please click the link below to set up your password and log in:\n"
        f"{setup_url}\n\n"
        f"This link will expire in 3 days. Once set up, you can log in at: {login_url}\n\n"
        f"Hyderabad Outbreak Surveillance Operations"
    )
    return send_html_email(to_email, subject, html_content, text_content)
