# policy_engine.py
import json
import os
import threading
from datetime import datetime
from config import POLICY_FILE, AUDIT_LOG_FILE


class AccessLevel:
    ALLOW = "allow"
    BLOCK = "block"
    READ_ONLY = "readonly"


class PolicyEngine:
    VALID_LISTS = ("whitelist", "blacklist", "readonly")
    VALID_DEFAULT_ACTIONS = ("allow", "block", "readonly")

    def __init__(self, db_file=None, log_file=None):
        self.db_file = db_file or POLICY_FILE
        self.log_file = log_file or AUDIT_LOG_FILE
        self._lock = threading.RLock()
        self._last_mtime = None
        self.audit_log = []
        self.policy = self.load_policy()
        self._init_audit_log()

    def _default_policy(self):
        return {
            "whitelist": [],
            "blacklist": [],
            "readonly": [],
            "default_action": "block",
            "created": datetime.now().isoformat(),
        }

    def _normalize_policy(self, data):
        if not isinstance(data, dict):
            return self._default_policy()
        normalized = self._default_policy()
        for key in self.VALID_LISTS:
            val = data.get(key, [])
            normalized[key] = list(dict.fromkeys(str(x) for x in val if x)) if isinstance(val, list) else []
        default_action = data.get("default_action", "block")
        normalized["default_action"] = (
            default_action if default_action in self.VALID_DEFAULT_ACTIONS else "block"
        )
        if data.get("created"):
            normalized["created"] = data["created"]
        return normalized

    def _init_audit_log(self):
        with self._lock:
            if not os.path.exists(self.log_file):
                try:
                    parent = os.path.dirname(self.log_file)
                    if parent:
                        os.makedirs(parent, exist_ok=True)
                    with open(self.log_file, "w", encoding="utf-8") as f:
                        f.write("")
                except OSError as e:
                    print(f"❌ Error creating audit log: {e}")

    def load_policy(self):
        with self._lock:
            try:
                if os.path.exists(self.db_file) and os.path.getsize(self.db_file) > 0:
                    with open(self.db_file, "r", encoding="utf-8") as f:
                        loaded = self._normalize_policy(json.load(f))
                    self._last_mtime = os.path.getmtime(self.db_file)
                    return loaded
                default = self._default_policy()
                self.save_policy(default)
                return default
            except json.JSONDecodeError:
                print("⚠️ Policy file is corrupt. Creating new one...")
                default = self._default_policy()
                self.save_policy(default)
                return default
            except Exception as e:
                print(f"❌ Error loading policy: {e}")
                return self._default_policy()

    def _reload_if_changed(self):
        """Reload policy_db.json if another process (e.g. dashboard/engine) updated it."""
        with self._lock:
            try:
                if os.path.exists(self.db_file):
                    mtime = os.path.getmtime(self.db_file)
                    if self._last_mtime is None or mtime != self._last_mtime:
                        with open(self.db_file, "r", encoding="utf-8") as f:
                            self.policy = self._normalize_policy(json.load(f))
                        self._last_mtime = mtime
            except Exception:
                pass

    def save_policy(self, policy=None):
        with self._lock:
            if policy is None:
                policy = self.policy
            normalized = self._normalize_policy(policy)
            self.policy = normalized
            try:
                parent = os.path.dirname(self.db_file)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(self.db_file, "w", encoding="utf-8") as f:
                    json.dump(normalized, f, indent=2)
                self._last_mtime = os.path.getmtime(self.db_file)
            except Exception as e:
                print(f"❌ Error saving policy: {e}")

    def get_policy(self):
        self._reload_if_changed()
        with self._lock:
            return json.loads(json.dumps(self.policy))

    def get_device_id(self, device_details):
        """Generate a unique device identifier."""
        vid_pid = device_details.get("vid_pid", "Unknown")
        serial = device_details.get("serial", "Unknown")
        name = device_details.get("name", "Unknown")

        if vid_pid == "Unknown" or not vid_pid:
            return f"{name}:{serial}"
        return f"{vid_pid}:{serial}"

    def _matches_list(self, entries, device_id, alt_id, vid_pid):
        if device_id in entries or alt_id in entries:
            return True
        if vid_pid and vid_pid != "Unknown":
            for entry in entries:
                if entry == vid_pid or entry.startswith(f"{vid_pid}:"):
                    return True
        return False

    def evaluate_device(self, device_details):
        """Evaluate access level for a device (blacklist > readonly > whitelist > default)."""
        self._reload_if_changed()
        device_id = self.get_device_id(device_details)
        name = device_details.get("name", "")
        serial = device_details.get("serial", "")
        alt_id = f"{name}:{serial}"
        vid_pid = device_details.get("vid_pid", "")

        with self._lock:
            if self._matches_list(self.policy.get("blacklist", []), device_id, alt_id, vid_pid):
                return AccessLevel.BLOCK

            if self._matches_list(self.policy.get("readonly", []), device_id, alt_id, vid_pid):
                return AccessLevel.READ_ONLY

            if self._matches_list(self.policy.get("whitelist", []), device_id, alt_id, vid_pid):
                return AccessLevel.ALLOW

            default = self.policy.get("default_action", "block")
            if default == "allow":
                return AccessLevel.ALLOW
            if default == "readonly":
                return AccessLevel.READ_ONLY
            return AccessLevel.BLOCK

    def _move_device_to_list(self, target_list, device_details, audit_action):
        if not device_details:
            return False
        self._reload_if_changed()
        device_id = self.get_device_id(device_details)
        name = device_details.get("name", "")
        serial = device_details.get("serial", "")
        alt_id = f"{name}:{serial}"

        with self._lock:
            for list_name in self.VALID_LISTS:
                if list_name == target_list:
                    continue
                lst = self.policy.setdefault(list_name, [])
                for candidate in (device_id, alt_id):
                    if candidate in lst:
                        lst.remove(candidate)

            target = self.policy.setdefault(target_list, [])
            if device_id not in target:
                target.append(device_id)
                self.save_policy()
                self.log_audit(audit_action, device_details)
                return True
            self.save_policy()
            return False

    def add_to_whitelist(self, device_details):
        return self._move_device_to_list("whitelist", device_details, "WHITELIST_ADD")

    def add_to_blacklist(self, device_details):
        return self._move_device_to_list("blacklist", device_details, "BLACKLIST_ADD")

    def add_to_readonly(self, device_details):
        return self._move_device_to_list("readonly", device_details, "READONLY_ADD")

    def add_manual_rule(self, list_name, rule):
        if list_name not in self.VALID_LISTS or not rule or not str(rule).strip():
            return False
        rule = str(rule).strip()
        self._reload_if_changed()
        with self._lock:
            for other in self.VALID_LISTS:
                if other != list_name and rule in self.policy.get(other, []):
                    self.policy[other].remove(rule)
            lst = self.policy.setdefault(list_name, [])
            if rule not in lst:
                lst.append(rule)
                self.save_policy()
                self.log_audit(
                    f"{list_name.upper()}_ADD",
                    {"name": rule, "vid_pid": "Rule", "serial": rule, "device_id": rule},
                )
                return True
        return False

    def remove_from_list(self, list_name, entry):
        if list_name not in self.VALID_LISTS or not entry:
            return False
        self._reload_if_changed()
        with self._lock:
            lst = self.policy.get(list_name, [])
            if entry in lst:
                lst.remove(entry)
                self.save_policy()
                self.log_audit(
                    f"{list_name.upper()}_REMOVE",
                    {"name": entry, "vid_pid": "Rule", "serial": entry, "device_id": entry},
                )
                return True
        return False

    def set_default_action(self, value):
        if value not in self.VALID_DEFAULT_ACTIONS:
            return False
        self._reload_if_changed()
        with self._lock:
            self.policy["default_action"] = value
            self.save_policy()
            self.log_audit(
                "DEFAULT_POLICY",
                {"name": f"Default -> {value.upper()}", "vid_pid": "N/A", "serial": "N/A"},
            )
            return True

    def log_audit(self, action, device_details, result="SUCCESS"):
        if not device_details:
            return

        entry = {
            "timestamp": datetime.now().isoformat(),
            "action": action,
            "device": {
                "name": device_details.get("name", "Unknown"),
                "vid_pid": device_details.get("vid_pid", "Unknown"),
                "serial": device_details.get("serial", "Unknown"),
                "device_id": device_details.get("device_id", "Unknown"),
            },
            "result": result,
        }

        with self._lock:
            self.audit_log.append(entry)
            try:
                parent = os.path.dirname(self.log_file)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(self.log_file, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry) + "\n")
                print(f"📝 Logged: {action} - {device_details.get('name', 'Unknown')}")
            except Exception as e:
                print(f"❌ Error writing to audit log: {e}")

    def get_audit_logs(self, limit=100, action_filter=None):
        with self._lock:
            logs = []
            if os.path.exists(self.log_file):
                try:
                    with open(self.log_file, "r", encoding="utf-8") as f:
                        for line in f:
                            stripped = line.strip()
                            if not stripped or not stripped.startswith("{"):
                                continue
                            try:
                                item = json.loads(stripped)
                                if action_filter and item.get("action") != action_filter:
                                    continue
                                logs.append(item)
                            except json.JSONDecodeError:
                                continue
                except Exception as e:
                    print(f"❌ Error reading audit logs: {e}")
            return logs[-limit:]
