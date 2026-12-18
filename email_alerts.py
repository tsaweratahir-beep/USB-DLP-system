# email_alerts.py
import smtplib
from datetime import datetime
from email.mime.text import MIMEText
from config import (
    SMTP_SERVER,
    SMTP_PORT,
    SMTP_EMAIL,
    SMTP_PASSWORD,
    ALERT_ADMIN_EMAIL,
)


class EmailAlert:
    def __init__(self):
        self.sender_email = SMTP_EMAIL
        self.sender_password = SMTP_PASSWORD
        self.smtp_server = SMTP_SERVER
        self.smtp_port = SMTP_PORT
        self.admin_email = ALERT_ADMIN_EMAIL

    def is_configured(self):
        placeholders = {"", "your_email@gmail.com", "your_app_password", "admin@company.com"}
        return (
            self.sender_email not in placeholders
            and self.sender_password not in placeholders
            and self.admin_email not in placeholders
        )

    def _send_email(self, to_email, subject, body):
        msg = MIMEText(body)
        msg["From"] = self.sender_email
        msg["To"] = to_email
        msg["Subject"] = subject

        with smtplib.SMTP(self.smtp_server, self.smtp_port, timeout=10) as server:
            server.starttls()
            server.login(self.sender_email, self.sender_password)
            server.send_message(msg)

    def send_alert(self, device_name, action, vid_pid="", serial=""):
        if not self.is_configured():
            return False
        try:
            subject = f"USB DLP Alert: {action} - {device_name}"
            body = (
                "USB DLP System Alert\n"
                "====================\n"
                f"Event:   {action}\n"
                f"Device:  {device_name}\n"
                f"VID:PID: {vid_pid}\n"
                f"Serial:  {serial}\n"
                f"Time:    {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            )
            self._send_email(self.admin_email, subject, body)
            print(f"📧 Email sent: {action} - {device_name}")
            return True
        except Exception as e:
            print(f"❌ Email error: {e}")
            return False

    def send_password_reset(self, to_email, reset_url):
        if not (self.sender_email and self.sender_password):
            return False
        try:
            subject = "USB DLP System - Password Reset Request"
            body = (
                "A password reset was requested for your USB DLP System account.\n\n"
                f"Reset Link (valid for 1 hour):\n{reset_url}\n\n"
                "If you did not request this, you can safely ignore this message.\n"
            )
            self._send_email(to_email, subject, body)
            return True
        except Exception as e:
            print(f"❌ Password reset email error: {e}")
            return False
