# usb_monitor.py
import gc
import re
import threading
import time
import pythoncom
import wmi


_VID_PID_RE = re.compile(r"VID_([0-9A-Fa-f]{4}).*?PID_([0-9A-Fa-f]{4})", re.IGNORECASE)


class USBMonitor:
    def __init__(self):
        self.running = False
        self.current_devices = set()
        self.callback = None
        self.thread = None

    @staticmethod
    def _build_usb_vid_pid_map(c):
        """Map USB device serial/instance fragments from Win32_PnPEntity to VID:PID."""
        vid_pid_map = {}
        try:
            for entity in c.Win32_PnPEntity():
                dev_id = getattr(entity, "PNPDeviceID", "") or ""
                if not dev_id.upper().startswith("USB\\VID_"):
                    continue
                match = _VID_PID_RE.search(dev_id)
                if not match:
                    continue
                vid_pid = f"{match.group(1).upper()}:{match.group(2).upper()}"
                parts = dev_id.split("\\")
                if len(parts) >= 3:
                    serial_key = parts[-1].split("&")[0].upper()
                    if serial_key:
                        vid_pid_map[serial_key] = vid_pid
        except Exception:
            pass
        return vid_pid_map

    @staticmethod
    def _build_drive_letter_map(c):
        """Map Win32_DiskDrive DeviceID -> list of logical drive letters (e.g. ['E:'])."""
        drive_map = {}
        try:
            part_to_disk = {}
            for assoc in c.Win32_DiskDriveToDiskPartition():
                ant = getattr(assoc, "Antecedent", None)
                dep = getattr(assoc, "Dependent", None)
                if ant and dep:
                    disk_id = getattr(ant, "DeviceID", None)
                    part_id = getattr(dep, "DeviceID", None)
                    if disk_id and part_id:
                        part_to_disk[part_id] = disk_id

            for assoc in c.Win32_LogicalDiskToPartition():
                ant = getattr(assoc, "Antecedent", None)
                dep = getattr(assoc, "Dependent", None)
                if ant and dep:
                    part_id = getattr(ant, "DeviceID", None)
                    logical_id = getattr(dep, "DeviceID", None)
                    disk_id = part_to_disk.get(part_id)
                    if disk_id and logical_id:
                        drive_map.setdefault(disk_id, []).append(logical_id)
        except Exception:
            pass
        return drive_map

    def _disk_to_details(self, disk, vid_pid_map=None, drive_map=None):
        pnp_id = disk.PNPDeviceID or ""
        serial = self.extract_serial(pnp_id)
        vid_pid = self.extract_vid_pid(pnp_id)
        if vid_pid == "Unknown" and vid_pid_map and serial != "Unknown":
            lookup_key = serial.split("&")[0].upper()
            vid_pid = vid_pid_map.get(lookup_key, "Unknown")

        drive_letters = []
        if drive_map and getattr(disk, "DeviceID", None):
            drive_letters = drive_map.get(disk.DeviceID, [])

        return {
            "name": (disk.Model or "USB Storage Device").strip(),
            "device_id": pnp_id,
            "disk_index": getattr(disk, "Index", None),
            "description": disk.Description or "USB Storage",
            "status": disk.Status or "OK",
            "vid_pid": vid_pid,
            "serial": serial,
            "size": self.format_size(disk.Size) if disk.Size else "Unknown",
            "drive_letters": drive_letters,
        }

    def get_connected_devices_details(self):
        """Return list of full detail dicts for all connected USB storage drives."""
        pythoncom.CoInitialize()
        try:
            return self._query_connected_devices_details()
        except Exception as e:
            print(f"Error getting USB device details: {e}")
            return []
        finally:
            gc.collect()
            pythoncom.CoUninitialize()

    def _query_connected_devices_details(self):
        c = wmi.WMI()
        vid_pid_map = self._build_usb_vid_pid_map(c)
        drive_map = self._build_drive_letter_map(c)
        devices = []
        for disk in c.Win32_DiskDrive():
            if disk.InterfaceType == "USB" and disk.PNPDeviceID:
                devices.append(self._disk_to_details(disk, vid_pid_map, drive_map))
        return devices

    def get_all_usb_devices(self):
        """Return set of connected USB storage PNPDeviceIDs."""
        pythoncom.CoInitialize()
        try:
            return self._query_usb_device_ids()
        except Exception as e:
            print(f"Error getting USB devices: {e}")
            return set()
        finally:
            gc.collect()
            pythoncom.CoUninitialize()

    def _query_usb_device_ids(self):
        c = wmi.WMI()
        devices = set()
        for disk in c.Win32_DiskDrive():
            if disk.InterfaceType == "USB" and disk.PNPDeviceID:
                devices.add(disk.PNPDeviceID)
        return devices

    def get_device_details(self, device_id):
        """Get full details of a specific USB storage device without unescaped WQL."""
        for details in self.get_connected_devices_details():
            if details.get("device_id") == device_id:
                return details
        return None

    def format_size(self, size_bytes):
        """Convert bytes to human readable format."""
        try:
            size = float(size_bytes)
            for unit in ["B", "KB", "MB", "GB", "TB"]:
                if size < 1024:
                    return f"{size:.2f} {unit}"
                size /= 1024
            return f"{size:.2f} PB"
        except (TypeError, ValueError):
            return "Unknown"

    def extract_vid_pid(self, pnp_id):
        """Extract VID and PID from PNPDeviceID if present."""
        if not pnp_id:
            return "Unknown"
        match = _VID_PID_RE.search(pnp_id)
        if match:
            return f"{match.group(1).upper()}:{match.group(2).upper()}"
        return "Unknown"

    def extract_serial(self, pnp_id):
        """Extract serial number from PNPDeviceID."""
        if not pnp_id or "\\" not in pnp_id:
            return "Unknown"
        serial = pnp_id.split("\\")[-1].strip()
        return serial or "Unknown"

    def start_monitoring(self, callback=None):
        """Start monitoring USB devices in background."""
        self.callback = callback
        self.running = True
        self.current_devices = self.get_all_usb_devices()

        self.thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.thread.start()
        print("🔍 USB Storage Monitoring started...")

    def _monitor_loop(self):
        """Background monitoring loop."""
        while self.running:
            try:
                connected = self.get_connected_devices_details()
                details_by_id = {d["device_id"]: d for d in connected}
                new_devices = set(details_by_id.keys())

                added = new_devices - self.current_devices
                for device_id in added:
                    details = details_by_id.get(device_id)
                    if details and self.callback:
                        print(f"🔌 USB Storage Inserted: {details['name']}")
                        self.callback(details)

                removed = self.current_devices - new_devices
                for device_id in removed:
                    print(f"🔌 USB Storage Removed: {device_id}")

                self.current_devices = new_devices
                time.sleep(2)
            except Exception as e:
                print(f"Monitor error: {e}")
                time.sleep(5)

    def stop(self):
        """Stop monitoring."""
        self.running = False
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=3)
        print("🛑 Monitoring stopped")
