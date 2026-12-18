# main.py
import ctypes
import threading
import time
from database import Database
from email_alerts import EmailAlert
from policy_engine import AccessLevel, PolicyEngine
from usb_monitor import USBMonitor
from windows_enforcer import WindowsEnforcer


class USBDLPSystem:
    def __init__(self):
        print("🚀 Initializing USB DLP System...")
        self.db = Database()
        self.monitor = USBMonitor()
        self.policy = PolicyEngine()
        self.enforcer = WindowsEnforcer()
        self.alerts = EmailAlert()
        self.running = True

    def _send_alert_async(self, device_details, action):
        if not self.alerts.is_configured():
            return
        threading.Thread(
            target=self.alerts.send_alert,
            args=(
                device_details.get("name", "Unknown"),
                action,
                device_details.get("vid_pid", "Unknown"),
                device_details.get("serial", "Unknown"),
            ),
            daemon=True,
        ).start()

    def _record_event(self, log_action, status, device_details):
        self.policy.log_audit(log_action, device_details)
        self.db.log_action(
            log_action,
            device_details.get("name", "Unknown"),
            device_details.get("vid_pid", "Unknown"),
            device_details.get("serial", "Unknown"),
        )
        self.db.log_device(
            device_details.get("name", "Unknown"),
            device_details.get("vid_pid", "Unknown"),
            device_details.get("serial", "Unknown"),
            status,
        )

    def on_usb_inserted(self, device_details):
        """Called when a USB storage device is inserted."""
        print("\n📌 USB Device Connected:")
        print(f"   Name: {device_details['name']}")
        print(f"   VID/PID: {device_details['vid_pid']}")
        print(f"   Serial: {device_details['serial']}")
        if device_details.get("drive_letters"):
            print(f"   Drive(s): {', '.join(device_details['drive_letters'])}")

        action = self.policy.evaluate_device(device_details)

        if action == AccessLevel.BLOCK:
            print("❌ ACTION: BLOCKED (Read & Write disabled; device kept connected)")
            self.handle_blocked_device(device_details)
        elif action == AccessLevel.ALLOW:
            print("✅ ACTION: ALLOWED (Read & Write enabled)")
            self.handle_allowed_device(device_details)
        elif action == AccessLevel.READ_ONLY:
            print("📖 ACTION: READ-ONLY (Write disabled, Read allowed)")
            self.handle_readonly_device(device_details)

    def handle_blocked_device(self, device_details):
        """Block read and write access while keeping the USB connected and visible."""
        if self.enforcer.get_enforcement_status().get("mode") != "blocked":
            self.enforcer.block_usb_read_write(
                disk_index=device_details.get("disk_index"),
                pnp_device_id=device_details.get("device_id"),
                drive_letters=device_details.get("drive_letters"),
                cycle_device=True,
            )
        self._record_event("BLOCKED", AccessLevel.BLOCK, device_details)
        self._send_alert_async(device_details, "BLOCKED")
        print("🔒 Device Read & Write blocked (still connected)!")

    def handle_allowed_device(self, device_details):
        """Allow USB storage read and write access."""
        if self.enforcer.get_enforcement_status().get("mode") != "allowed":
            self.enforcer.allow_usb_read_write(
                disk_index=device_details.get("disk_index"),
                pnp_device_id=device_details.get("device_id"),
                drive_letters=device_details.get("drive_letters"),
                cycle_device=True,
            )
        self._record_event("ALLOWED", AccessLevel.ALLOW, device_details)
        print("✅ Device Read & Write allowed!")

    def handle_readonly_device(self, device_details):
        """Block write access while allowing read access (device kept connected)."""
        if self.enforcer.get_enforcement_status().get("mode") != "readonly":
            self.enforcer.set_usb_readonly(
                True,
                disk_index=device_details.get("disk_index"),
                pnp_device_id=device_details.get("device_id"),
                drive_letters=device_details.get("drive_letters"),
                cycle_device=True,
            )
        self._record_event("READONLY", AccessLevel.READ_ONLY, device_details)
        self._send_alert_async(device_details, "READONLY")
        print("📖 Device set to Read-Only mode!")

    def run(self):
        """Start the DLP system."""
        print("\n🛡️ USB DLP System is running...")
        print(f"📋 Policy file: {self.policy.db_file}")
        print(f"📁 Audit log: {self.policy.log_file}")
        print("Press Ctrl+C to stop\n")

        self.monitor.start_monitoring(self.on_usb_inserted)

        try:
            while self.running:
                time.sleep(1)
        except KeyboardInterrupt:
            self.stop()

    def stop(self):
        """Stop the system."""
        self.running = False
        self.monitor.stop()
        print("\n👋 DLP System stopped")


if __name__ == "__main__":
    try:
        is_admin = ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        is_admin = False
    if not is_admin:
        print("⚠️ WARNING: Run as Administrator for full functionality!")
        print("   Registry and disk read/write enforcement require admin rights.\n")

    dlp = USBDLPSystem()
    dlp.run()
