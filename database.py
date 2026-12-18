# database.py
import sqlite3
from contextlib import contextmanager
from werkzeug.security import generate_password_hash
from config import DB_FILE


class Database:
    def __init__(self, db_file=None):
        self.db_file = db_file or DB_FILE
        self.create_tables()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.db_file, timeout=30.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=30000")
            yield conn
            conn.commit()
        finally:
            conn.close()

    def create_tables(self):
        """Create all tables if they don't exist."""
        with self._connect() as conn:
            cursor = conn.cursor()

            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT,
                    vid_pid TEXT,
                    serial TEXT,
                    status TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
                """
            )

            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    action TEXT,
                    device_name TEXT,
                    vid_pid TEXT,
                    serial TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
                """
            )

            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE,
                    password TEXT,
                    email TEXT UNIQUE,
                    role TEXT DEFAULT 'user',
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
                """
            )

            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS reset_tokens (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT,
                    token TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
                """
            )

            cursor.execute("SELECT id FROM users WHERE username='admin'")
            if not cursor.fetchone():
                hashed = generate_password_hash("admin123")
                cursor.execute(
                    "INSERT INTO users (username, password, email, role) VALUES (?, ?, ?, ?)",
                    ("admin", hashed, "admin@gmail.com", "admin"),
                )
                print("✅ Default admin user created (username: admin)")

    def log_action(self, action, device_name, vid_pid="", serial=""):
        """Log an action to the database."""
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO logs (action, device_name, vid_pid, serial) VALUES (?, ?, ?, ?)",
                (action, device_name, vid_pid, serial),
            )

    def get_logs(self, limit=50):
        """Get recent logs."""
        with self._connect() as conn:
            return conn.execute(
                "SELECT * FROM logs ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()

    def log_device(self, name, vid_pid, serial, status):
        """Log a device event to the database."""
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO devices (name, vid_pid, serial, status) VALUES (?, ?, ?, ?)",
                (name, vid_pid, serial, status),
            )

    def get_devices(self, limit=100):
        """Get recent device events."""
        with self._connect() as conn:
            return conn.execute(
                "SELECT * FROM devices ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()

    def get_stats(self):
        """Get statistics from database."""
        with self._connect() as conn:
            total_devices = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
            whitelisted = conn.execute(
                "SELECT COUNT(*) FROM devices WHERE status='allow'"
            ).fetchone()[0]
            blocked = conn.execute(
                "SELECT COUNT(*) FROM devices WHERE status='block'"
            ).fetchone()[0]
            readonly = conn.execute(
                "SELECT COUNT(*) FROM devices WHERE status='readonly'"
            ).fetchone()[0]
            total_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            total_logs = conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0]

        return {
            "total_devices": total_devices,
            "whitelisted": whitelisted,
            "blocked": blocked,
            "readonly": readonly,
            "total_users": total_users,
            "total_logs": total_logs,
        }


if __name__ == "__main__":
    db = Database()
    print("✅ Database ready:", db.get_stats())
