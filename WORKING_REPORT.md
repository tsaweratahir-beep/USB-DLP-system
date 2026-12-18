# USB DLP System — Architecture & Working Report

## 1. System Overview

The **USB Data Leak Prevention (USB DLP) System** monitors removable USB mass storage devices on Windows, evaluates each device against a centralized policy (`Allow`, `Read-Only`, or `Block`), enforces hardware/OS-level restrictions via the Windows Registry and drive ejection, logs every event to both JSON audit logs and SQLite, and provides an authenticated Flask web dashboard for real-time management.

```
+-------------------------------------------------------------------+
|                        Shared Configuration                       |
|  config.py  (.env, policy_db.json, audit.log, dlp.db, secret key) |
+----------------------------------+--------------------------------+
                                   |
         +-------------------------+-------------------------+
         v                                                   v
+-----------------------------+               +-----------------------------+
|   Background DLP Engine     |               |    Flask Web Dashboard      |
|   (main.py)                 |               |    (web_dashboard/app.py)   |
|                             |               |                             |
| 1. USBMonitor (2s WMI poll) |               | - Session + CSRF + RBAC     |
| 2. PolicyEngine (auto-sync) |<-- JSON/Log ->| - Live USB Device Table     |
| 3. WindowsEnforcer (Reg/PS) |               | - Whitelist/RO/Blacklist    |
| 4. Database (dlp.db)        |               | - Audit Log Viewer & Export |
| 5. EmailAlert (SMTP async)  |               | - Google OAuth (optional)   |
+-----------------------------+               +-----------------------------+
```

---

## 2. How Each Component Works

### 2.1 Configuration & Path Anchoring (`config.py`, `.env.example`)
- **Problem solved:** Previously, `PolicyEngine` used relative paths (`policy_db.json`, `audit.log`), causing `main.py` (run from root) and `web_dashboard/app.py` (run from `web_dashboard/`) to read and write separate files.
- **How it works now:**
  - `config.py` computes `BASE_DIR` from its own root location and anchors `POLICY_FILE` (`policy_db.json`), `AUDIT_LOG_FILE` (`audit.log`), and `DB_FILE` (`dlp.db`) to `BASE_DIR` (overridable via `DLP_POLICY_FILE`, `DLP_AUDIT_LOG`, `DLP_DB_FILE` environment variables).
  - Loads `.env` automatically if present.
  - `get_secret_key()` reads `FLASK_SECRET_KEY` from the environment or generates and persists a 64-char hex secret into `.flask_secret` instead of hardcoding a static secret.
  - Holds optional Google OAuth, SMTP email alert, and Flask bind (`FLASK_HOST`, `FLASK_PORT`, `FLASK_DEBUG`) settings.

### 2.2 USB Device Detection (`usb_monitor.py`)
- **Class:** `USBMonitor`
- **Detection mechanism:**
  - Initializes COM safely per thread (`pythoncom.CoInitialize()` / `CoUninitialize()`).
  - Queries WMI `Win32_DiskDrive` where `InterfaceType == "USB"` to detect mass storage drives without triggering on mice, keyboards, or hubs.
  - **VID:PID resolution:** Because `Win32_DiskDrive.PNPDeviceID` uses `USBSTOR\DISK&VEN_...&PROD_...` rather than `USB\VID_XXXX&PID_YYYY`, `_build_usb_vid_pid_map()` scans `Win32_PnPEntity` entries starting with `USB\VID_` and correlates them by serial/instance fragment to resolve accurate uppercase `VID:PID` pairs.
  - **Drive letter mapping:** `_build_drive_letter_map()` walks `Win32_DiskDriveToDiskPartition` -> `Win32_LogicalDiskToPartition` so each physical USB drive includes its mounted drive letters (e.g., `["E:"]`).
  - **Safe querying:** Eliminated unescaped WQL string interpolation in `get_device_details()` by inspecting disk objects directly in Python.
- **Background loop:** `start_monitoring(callback)` runs a daemon thread polling every 2 seconds (`_monitor_loop`) and invokes `on_usb_inserted(device_details)` whenever a new `PNPDeviceID` appears.

### 2.3 Policy Evaluation & Audit Logging (`policy_engine.py`)
- **Class:** `PolicyEngine`, `AccessLevel` (`"allow"`, `"block"`, `"readonly"`)
- **Cross-process synchronization:**
  - Protected by a `threading.RLock()` and file modification timestamp tracking (`_last_mtime`).
  - Before evaluating or mutating policies, `_reload_if_changed()` checks if `policy_db.json` was modified by the other process (e.g., policy updated from the web dashboard while `main.py` is running) and reloads immediately.
- **Evaluation precedence (`evaluate_device`):**
  1. **Blacklist** (`blacklist`) -> `AccessLevel.BLOCK`
  2. **Read-Only list** (`readonly`) -> `AccessLevel.READ_ONLY`
  3. **Whitelist** (`whitelist`) -> `AccessLevel.ALLOW`
  4. **Default Action** (`default_action`: `block`, `readonly`, or `allow`)
- **Identifier matching (`_matches_list`):**
  - Primary device ID is `VID:PID:Serial` (or `Name:Serial` when `VID:PID` is `"Unknown"`).
  - Also checks `Name:Serial` (`alt_id`) and `VID:PID` vendor/product prefix rules (e.g., `0781:5567` allows/blocks any serial of that model).
- **Audit logging (`log_audit`, `get_audit_logs`):**
  - Appends one JSON record per line to `audit.log` (UTF-8) with timestamp, action, device metadata, and result.
  - `get_audit_logs()` skips blank or malformed lines safely so a single corrupt entry never breaks log loading.

### 2.4 Windows Registry & Drive Enforcement (`windows_enforcer.py`)
- **Class:** `WindowsEnforcer`
- **Requires Windows Administrator privileges** for `HKLM` registry and disk attribute writes (`is_admin()` checks `ctypes.windll.shell32.IsUserAnAdmin()`).
- **Non-ejecting, non-hiding enforcement model:**
  - Keeps `USBSTOR\Start = 3` and **never** automatically hides or ejects connected drives. Ejection happens **only** when the user explicitly clicks the **Eject (`⏏️`)** button.
  - `block_usb_read_write()`: Keeps `USBSTOR` enabled (`Start=3`), sets `RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}` `Deny_Read = 1`, `Deny_Write = 1`, `Deny_Execute = 1`, sets `StorageDevicePolicies\WriteProtect = 1`, sets `Set-Disk -IsReadOnly $true`, refreshes Group Policy (`RefreshPolicyEx`), and soft-restarts the `USBSTOR` PnP node (`pnputil /restart-device`) so Windows enforces Read+Write blocking immediately while keeping the drive connected and visible.
  - `set_usb_readonly(enabled=True)`: Keeps `USBSTOR` enabled (`Start=3`), sets `Deny_Read = 0`, `Deny_Write = 1`, `Deny_Execute = 0`, sets `WriteProtect = 1`, sets `Set-Disk -IsReadOnly $true`, and refreshes policy so reading is allowed while writing is blocked immediately.
  - `allow_usb_read_write()`: Clears `Deny_Read`, `Deny_Write`, `Deny_Execute`, `WriteProtect`, and `Set-Disk -IsReadOnly $false`.
  - `get_enforcement_status()`: Reads `RemovableStorageDevices`, `WriteProtect`, `USBSTOR`, and `is_admin` to report the active mode (`blocked`, `readonly`, `allowed`).
  - `get_usb_drives()`: Uses `pywin32` (`win32api.GetLogicalDriveStrings` + `win32file.GetDriveType == DRIVE_REMOVABLE`) with a `Get-CimInstance Win32_LogicalDisk` PowerShell fallback.
  - `eject_usb_device(drive_letter)`: Validates drive letters strictly against `^[A-Za-z]:?$` and invokes `Shell.Application` `Eject` via PowerShell (`shell=False`) only on explicit user request.

### 2.5 Background Orchestrator (`main.py`)
- **Class:** `USBDLPSystem`
- Ties together `Database`, `USBMonitor`, `PolicyEngine`, `WindowsEnforcer`, and `EmailAlert`.
- When `on_usb_inserted(device_details)` fires:
  - **`BLOCK`**: Calls `enforcer.block_usb_read_write(...)` (blocking Read & Write while keeping the device connected and visible), records `"BLOCKED"` in both `audit.log` and `dlp.db`, and dispatches an async email alert if SMTP is configured.
  - **`ALLOW`**: Calls `enforcer.allow_usb_read_write(...)` and records `"ALLOWED"` in `audit.log` and `dlp.db`.
  - **`READ_ONLY`**: Calls `enforcer.set_usb_readonly(True, ...)` (blocking Write while allowing Read), records `"READONLY"` in `audit.log` and `dlp.db`, and dispatches an async alert if configured.

### 2.6 SQLite Persistence (`database.py`)
- **Class:** `Database` (backed by `dlp.db`)
- Uses context-managed SQLite connections (`_connect()`) to prevent connection leaks.
- Tables:
  - `devices`: Historical USB connection events (`name`, `vid_pid`, `serial`, `status`, `timestamp`).
  - `logs`: Structured action audit trail (`action`, `device_name`, `vid_pid`, `serial`, `timestamp`).
  - `users`: User accounts (`username`, salted `password` hash, `email`, `role`, `created_at`). Seeds default `admin` only if missing.
  - `reset_tokens`: SHA-256 hashed password reset tokens with 1-hour expiry window.

### 2.7 Email Alerts (`email_alerts.py`)
- **Class:** `EmailAlert`
- Reads `SMTP_SERVER`, `SMTP_PORT`, `SMTP_EMAIL`, `SMTP_PASSWORD`, and `ALERT_ADMIN_EMAIL` from `config.py`.
- `is_configured()` returns `False` cleanly if credentials are unset or placeholders, avoiding failed SMTP calls.
- Supports both USB DLP event alerts (`send_alert`) and password reset emails (`send_password_reset`).

### 2.8 Authentication & Web Dashboard (`web_dashboard/auth.py`, `web_dashboard/app.py`)
- **Password security:** Uses `werkzeug.security.generate_password_hash` and `check_password_hash` (salted scrypt/pbkdf2). Legacy 64-char SHA-256 hashes in `dlp.db` are verified on login and automatically upgraded in-place to salted hashes.
- **Login identifier:** `verify_user()` accepts either `username` or `email`.
- **Role-Based Access Control (RBAC):**
  - `@login_required` protects read endpoints and `/dashboard` (returns `401` JSON for `/api/*`).
  - `@admin_required` protects `POST /api/policy/update` (returns `403` JSON for non-admin users).
- **CSRF & OAuth protection:**
  - All state-changing POST forms and `/api/policy/update` require a matching session `csrf_token` (`X-CSRF-Token` header or form field).
  - Google OAuth uses a cryptographic `state` parameter validated via `hmac.compare_digest` and only activates when `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` are configured.
  - `/forgot-password` no longer leaks reset links or user existence in the HTTP response; reset tokens are stored hashed (`sha256`) in `reset_tokens` and dispatched only via configured SMTP.
- **API Endpoints (`app.py`):**
  - `GET /api/devices` — Returns connected USB drives (single WMI pass) evaluated against live policy + host `enforcement` status.
  - `GET /api/policy` — Returns current `whitelist`, `readonly`, `blacklist`, and `default_action`.
  - `GET /api/stats` — Returns live device counts, policy rule counts, SQLite historical stats, and enforcement state.
  - `POST /api/policy/update` — Admin-only endpoint handling `whitelist`, `blacklist`, `readonly`, `add_rule`, `remove_rule`, `block_all`, `allow_all`, `enable_readonly`, `disable_readonly`, `eject`, and `set_default`.
  - `GET /api/logs` — Reads from the unified `audit.log` (with optional `action` filter and `limit`).

### 2.9 Enhanced Frontend UI (`web_dashboard/templates/`, `web_dashboard/static/`)
- **Shared Auth Styling (`auth.css`) & Templates (`login.html`, `register.html`, `forgot_password.html`, `reset_password.html`):**
  - Dark glassmorphic security theme, password visibility toggle, flash notifications, CSRF hidden inputs, and conditional Google OAuth button.
- **Security Console (`dashboard.html`, `style.css`, `script.js`):**
  - **Header telemetry:** Live `USBSTOR` state pill, `Write-Protect` pill, Host Admin privilege indicator, logged-in user/role badge, and Logout link.
  - **Connected USB table:** Search filter, device size, `VID:PID`, serial, drive letters, status badge, and per-device `Allow` / `Read-Only` / `Block` / `Eject` actions.
  - **Policy controls:** Global `Allow All` / `Block All` / `Toggle Read-Only`, default action selector, manual `VID:PID` / `VID:PID:Serial` rule form, and removable Whitelist / Read-Only / Blacklist badges.
  - **Audit log console:** Action-type filter, text search, color-coded badges for every action type, and client-side JSON export.
  - **Safety & UX:** All dynamic DOM values pass through `escapeHtml()` to prevent XSS; browser `alert()`/`confirm()` dialogs are replaced with non-blocking toast notifications and a custom confirmation modal; polling is deduplicated to one request per endpoint every 5 seconds.

---

## 3. Running & Configuring the System

1. **Optional environment configuration:** Copy `.env.example` to `.env` and fill in `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, or SMTP settings if needed.
2. **Launch Full Stack (recommended as Administrator for Windows Registry enforcement):**
   - Run `run_all.bat` (starts `main.py` engine + `web_dashboard/app.py` and opens `http://127.0.0.1:5000`), **or**
   - Run `start_dashboard.bat` for the web dashboard only.
3. **Run Automated Tests:**
   ```powershell
   .\venv\Scripts\python.exe -m unittest tests.test_dlp -v
   ```
   *(All 11 unit and integration tests in `tests/test_dlp.py` run against isolated temporary files so live `dlp.db`, `policy_db.json`, and `audit.log` are untouched.)*
