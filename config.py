# config.py
"""Shared configuration and path resolution for the USB DLP System."""

import os
import secrets


BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _load_dotenv(env_path=None):
    """Load simple KEY=VALUE pairs from a .env file into os.environ if unset."""
    path = env_path or os.path.join(BASE_DIR, ".env")
    if not os.path.exists(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                if key and key not in os.environ:
                    os.environ[key] = value
    except OSError:
        pass


_load_dotenv()

# Unified storage paths (always anchored to project root, regardless of CWD)
POLICY_FILE = os.environ.get("DLP_POLICY_FILE", os.path.join(BASE_DIR, "policy_db.json"))
AUDIT_LOG_FILE = os.environ.get("DLP_AUDIT_LOG", os.path.join(BASE_DIR, "audit.log"))
DB_FILE = os.environ.get("DLP_DB_FILE", os.path.join(BASE_DIR, "dlp.db"))
SECRET_KEY_FILE = os.path.join(BASE_DIR, ".flask_secret")


def get_secret_key():
    """Return a persistent Flask secret key from env or local secret file."""
    env_key = os.environ.get("FLASK_SECRET_KEY")
    if env_key:
        return env_key

    if os.path.exists(SECRET_KEY_FILE):
        try:
            with open(SECRET_KEY_FILE, "r", encoding="utf-8") as f:
                key = f.read().strip()
                if key:
                    return key
        except OSError:
            pass

    key = secrets.token_hex(32)
    try:
        with open(SECRET_KEY_FILE, "w", encoding="utf-8") as f:
            f.write(key)
    except OSError:
        pass
    return key


# Google OAuth settings
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")
GOOGLE_REDIRECT_URI = os.environ.get(
    "GOOGLE_REDIRECT_URI", "http://localhost:5000/google/callback"
)

# SMTP / Email Alert settings
SMTP_SERVER = os.environ.get("SMTP_SERVER", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_EMAIL = os.environ.get("SMTP_EMAIL", "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
ALERT_ADMIN_EMAIL = os.environ.get("ALERT_ADMIN_EMAIL", "")

# Flask runtime settings
FLASK_HOST = os.environ.get("FLASK_HOST", "127.0.0.1")
FLASK_PORT = int(os.environ.get("FLASK_PORT", "5000"))
FLASK_DEBUG = os.environ.get("FLASK_DEBUG", "0").lower() in ("1", "true", "yes")
