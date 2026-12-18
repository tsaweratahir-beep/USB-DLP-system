# windows_enforcer.py
import ctypes
import re
import subprocess
import time
import winreg

try:
    import win32api
    import win32file
except ImportError:
    win32api = None
    win32file = None


_DRIVE_RE = re.compile(r"^[A-Za-z]:?$")
_PNP_SAFE_RE = re.compile(r"^[A-Za-z0-9_\\&.\-]+$")


class WindowsEnforcer:
    USBSTOR_KEY = r"SYSTEM\CurrentControlSet\Services\USBSTOR"
    STORAGE_POLICY_KEY = r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies"
    REMOVABLE_ROOT_KEY = r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices"
    REMOVABLE_DISK_POLICY_KEY = (
        r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices"
        r"\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"
    )

    def __init__(self):
        self.admin = self.is_admin()

    def is_admin(self):
        """Check if running as administrator."""
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    def _refresh_group_policy(self):
        """Notify Windows to reload machine policy settings immediately."""
        try:
            userenv = ctypes.WinDLL("userenv")
            userenv.RefreshPolicyEx(True, 1)
        except Exception:
            pass
        try:
            subprocess.run(
                ["gpupdate", "/target:computer", "/force"],
                capture_output=True,
                text=True,
                timeout=15,
            )
        except Exception:
            pass

    def _ensure_usbstor_visible(self):
        """Keep USBSTOR enabled (Start=3) so USB devices stay connected and visible."""
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, self.USBSTOR_KEY, 0, winreg.KEY_SET_VALUE
        ) as key:
            winreg.SetValueEx(key, "Start", 0, winreg.REG_DWORD, 3)

    def _write_removable_storage_policy(self, deny_all, deny_read, deny_write, deny_execute):
        """Set Windows Removable Storage policy flags (keeps device visible/connected)."""
        with winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE,
            self.REMOVABLE_ROOT_KEY,
            0,
            winreg.KEY_SET_VALUE,
        ) as root_key:
            winreg.SetValueEx(root_key, "Deny_All", 0, winreg.REG_DWORD, 1 if deny_all else 0)

        with winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE,
            self.REMOVABLE_DISK_POLICY_KEY,
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.SetValueEx(key, "Deny_Read", 0, winreg.REG_DWORD, 1 if deny_read else 0)
            winreg.SetValueEx(key, "Deny_Write", 0, winreg.REG_DWORD, 1 if deny_write else 0)
            winreg.SetValueEx(
                key, "Deny_Execute", 0, winreg.REG_DWORD, 1 if deny_execute else 0
            )

    def _write_storage_write_protect(self, enabled):
        with winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE,
            self.STORAGE_POLICY_KEY,
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.SetValueEx(key, "WriteProtect", 0, winreg.REG_DWORD, 1 if enabled else 0)

    def _set_volume_readonly_diskpart(self, drive_letters, readonly=True):
        """
        Toggle Windows volume ReadOnly attribute via diskpart (works immediately
        on FAT32/exFAT/NTFS removable USB drives without ejecting or hiding).
        """
        if not drive_letters:
            drive_letters = self.get_usb_drives()
        verb = "set" if readonly else "clear"
        ok = True
        for raw_letter in drive_letters:
            if not raw_letter or not _DRIVE_RE.match(raw_letter.strip()):
                continue
            letter = raw_letter.strip()[0].upper()
            script = f"select volume {letter}\nattributes volume {verb} readonly\nexit\n"
            try:
                res = subprocess.run(
                    ["diskpart"],
                    input=script,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                if res.returncode != 0:
                    ok = False
            except Exception:
                ok = False
        return ok

    def _set_disk_readonly(self, disk_index=None, readonly=True):
        """Toggle Disk ReadOnly attribute via Storage PowerShell (best-effort)."""
        val = "$true" if readonly else "$false"
        if disk_index is not None:
            try:
                idx = int(disk_index)
            except (TypeError, ValueError):
                return False
            ps_cmd = f"Set-Disk -Number {idx} -IsReadOnly {val} -ErrorAction SilentlyContinue"
        else:
            ps_cmd = (
                f"Get-Disk | Where-Object {{ $_.BusType -eq 'USB' }} | "
                f"Set-Disk -IsReadOnly {val} -ErrorAction SilentlyContinue"
            )
        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return res.returncode == 0
        except Exception:
            return False

    def _cycle_pnp_device(self, pnp_device_id=None):
        """
        Disable and re-enable the parent USB Mass Storage (or disk) PnP node so
        USBSTOR.SYS and Windows Volume policy immediately re-read WriteProtect,
        Deny_Read, and Deny_Write while keeping the drive connected and visible.
        """
        if not pnp_device_id or not _PNP_SAFE_RE.match(pnp_device_id):
            return False
        safe_id = pnp_device_id.replace("'", "''")
        ps_cmd = (
            f"$target = '{safe_id}'; "
            f"$parent = (Get-PnpDeviceProperty -InstanceId $target -KeyName 'DEVPKEY_Device_Parent' -ErrorAction SilentlyContinue).Data; "
            f"if ($parent -and $parent -like 'USB\\VID_*') {{ $target = $parent }}; "
            f"Disable-PnpDevice -InstanceId $target -Confirm:$false -ErrorAction Stop; "
            f"Start-Sleep -Milliseconds 800; "
            f"Enable-PnpDevice -InstanceId $target -Confirm:$false -ErrorAction Stop; "
            f"Start-Sleep -Milliseconds 900"
        )
        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=20,
            )
            if res.returncode == 0:
                return True
        except Exception:
            pass

        try:
            subprocess.run(
                ["pnputil", "/disable-device", pnp_device_id],
                capture_output=True,
                text=True,
                timeout=10,
            )
            time.sleep(0.7)
            subprocess.run(
                ["pnputil", "/enable-device", pnp_device_id],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return True
        except Exception:
            return False

    def block_usb_read_write(
        self, disk_index=None, pnp_device_id=None, drive_letters=None, cycle_device=True
    ):
        """
        Block both READ and WRITE access while keeping the USB device connected
        and visible (not ejected, not hidden).
        """
        if not self.is_admin():
            print("⚠️ Need Administrator privileges to block USB read/write!")
            return False
        try:
            self._ensure_usbstor_visible()
            self._write_removable_storage_policy(
                deny_all=True, deny_read=True, deny_write=True, deny_execute=True
            )
            self._write_storage_write_protect(True)
            self._set_volume_readonly_diskpart(drive_letters, readonly=True)
            self._set_disk_readonly(disk_index=disk_index, readonly=True)
            self._refresh_group_policy()
            if cycle_device and pnp_device_id:
                self._cycle_pnp_device(pnp_device_id)
            print("🔒 USB Read & Write BLOCKED (device remains connected)")
            return True
        except Exception as e:
            print(f"Error blocking USB read/write: {e}")
            return False

    def set_usb_readonly(
        self,
        enabled=True,
        disk_index=None,
        pnp_device_id=None,
        drive_letters=None,
        cycle_device=True,
    ):
        """
        Enforce Read-Only (Write blocked, Read allowed) while keeping the USB
        connected and visible.
        """
        if not self.is_admin():
            print("⚠️ Need Administrator privileges for Read-Only enforcement!")
            return False
        if not enabled:
            return self.allow_usb_read_write(
                disk_index=disk_index,
                pnp_device_id=pnp_device_id,
                drive_letters=drive_letters,
                cycle_device=cycle_device,
            )
        try:
            self._ensure_usbstor_visible()
            self._write_removable_storage_policy(
                deny_all=False, deny_read=False, deny_write=True, deny_execute=False
            )
            self._write_storage_write_protect(True)
            self._refresh_group_policy()
            if cycle_device and pnp_device_id:
                self._cycle_pnp_device(pnp_device_id)
            self._set_volume_readonly_diskpart(drive_letters, readonly=True)
            self._set_disk_readonly(disk_index=disk_index, readonly=True)
            print("📖 USB set to READ-ONLY (Write blocked, Read allowed)")
            return True
        except Exception as e:
            print(f"Error setting USB read-only policy: {e}")
            return False

    def allow_usb_read_write(
        self, disk_index=None, pnp_device_id=None, drive_letters=None, cycle_device=True
    ):
        """Allow both READ and WRITE access on connected USB storage."""
        if not self.is_admin():
            print("⚠️ Need Administrator privileges to allow USB read/write!")
            return False
        try:
            self._ensure_usbstor_visible()
            self._write_removable_storage_policy(
                deny_all=False, deny_read=False, deny_write=False, deny_execute=False
            )
            self._write_storage_write_protect(False)
            self._refresh_group_policy()
            if cycle_device and pnp_device_id:
                self._cycle_pnp_device(pnp_device_id)
            self._set_volume_readonly_diskpart(drive_letters, readonly=False)
            self._set_disk_readonly(disk_index=disk_index, readonly=False)
            print("🔓 USB Read & Write ALLOWED")
            return True
        except Exception as e:
            print(f"Error allowing USB read/write: {e}")
            return False

    def block_all_usb_storage(self):
        return self.block_usb_read_write()

    def allow_all_usb_storage(self, clear_readonly=True):
        if clear_readonly:
            return self.allow_usb_read_write()
        return self.set_usb_readonly(True)

    def _read_dword(self, path, name, default=0):
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ
            ) as key:
                val, _ = winreg.QueryValueEx(key, name)
                return int(val)
        except Exception:
            return default

    def get_enforcement_status(self):
        """Read current Windows RemovableStorageDevices, WriteProtect, and USBSTOR state."""
        start_val = self._read_dword(self.USBSTOR_KEY, "Start", default=None)
        usbstor_blocked = (start_val == 4) if start_val is not None else None
        write_protect = self._read_dword(self.STORAGE_POLICY_KEY, "WriteProtect", 0) == 1
        deny_all = self._read_dword(self.REMOVABLE_ROOT_KEY, "Deny_All", 0) == 1
        deny_read = self._read_dword(self.REMOVABLE_DISK_POLICY_KEY, "Deny_Read", 0) == 1
        deny_write = self._read_dword(self.REMOVABLE_DISK_POLICY_KEY, "Deny_Write", 0) == 1

        if usbstor_blocked or deny_all or (deny_read and deny_write):
            mode = "blocked"
        elif deny_write or write_protect:
            mode = "readonly"
        else:
            mode = "allowed"

        return {
            "is_admin": self.is_admin(),
            "usbstor_blocked": usbstor_blocked,
            "write_protect": write_protect,
            "deny_all": deny_all,
            "deny_read": deny_read,
            "deny_write": deny_write,
            "mode": mode,
        }

    def eject_usb_device(self, drive_letter):
        """Safely eject a removable USB drive ONLY when explicitly requested by user."""
        if not drive_letter or not _DRIVE_RE.match(drive_letter.strip()):
            return False
        letter = drive_letter.strip()[0].upper()
        try:
            ps_script = (
                f"(New-Object -ComObject Shell.Application)"
                f".NameSpace(17).ParseName('{letter}:').InvokeVerb('Eject')"
            )
            subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_script],
                capture_output=True,
                text=True,
                timeout=10,
            )
            print(f"💾 Ejected: {letter}:")
            return True
        except Exception as e:
            print(f"Error ejecting {letter}: {e}")
            return False

    def get_usb_drives(self):
        """Return list of removable drive letters (e.g. ['E:', 'F:'])."""
        if win32api and win32file:
            drives = []
            try:
                raw = win32api.GetLogicalDriveStrings()
                for root in raw.split("\x00"):
                    if not root:
                        continue
                    if win32file.GetDriveType(root) == win32file.DRIVE_REMOVABLE:
                        drives.append(root[:2])
                return drives
            except Exception:
                pass

        try:
            result = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2' | Select-Object -ExpandProperty DeviceID",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return [line.strip() for line in result.stdout.splitlines() if ":" in line]
        except Exception:
            return []
