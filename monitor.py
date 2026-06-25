"""
monitor.py — Watchdog Honey File Monitor for DeceptionIDS (Module 1).
Monitors the /honeypot_vault/ folder 24/7 for any file access events.
On detection, logs to SQLite and triggers email alerts.

Run separately from the Flask server:
    python monitor.py
"""

import os
import sys
import time
import getpass
import platform
from datetime import datetime, timezone, timedelta
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from database import init_db, log_honey_file_event
from alerts import alert_honey_file_access

# Indian Standard Time
IST = timezone(timedelta(hours=5, minutes=30))

# Path to the honeypot vault
VAULT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "honeypot_vault")

# Decoy files we expect in the vault
DECOY_FILES = {
    "passwords.txt",
    "admin_credentials.xlsx",
    "db_backup.sql",
    "secret_keys.env",
}


class HoneyFileHandler(FileSystemEventHandler):
    """
    Custom watchdog event handler for the honeypot vault.
    Captures file creation, modification, deletion, and movement events.
    Logs each event to the database and sends email alerts.
    """

    def __init__(self):
        super().__init__()
        self.current_user = getpass.getuser()
        self._last_event = {}  # Debounce duplicate events

    def _get_process_name(self):
        """Attempt to get the current process name."""
        try:
            if platform.system() == "Windows":
                import subprocess
                result = subprocess.run(
                    ["tasklist", "/FO", "CSV", "/NH"],
                    capture_output=True, text=True, timeout=5
                )
                if result.stdout:
                    lines = result.stdout.strip().split("\n")
                    if lines:
                        return lines[0].split(",")[0].strip('"')
            else:
                import subprocess
                result = subprocess.run(
                    ["ps", "-p", str(os.getpid()), "-o", "comm="],
                    capture_output=True, text=True, timeout=5
                )
                return result.stdout.strip() or "python"
        except Exception:
            pass
        return "python/watchdog"

    def _should_process(self, event_key):
        """
        Debounce rapid-fire duplicate events.
        Returns True if this event should be processed.
        """
        now = time.time()
        if event_key in self._last_event:
            if now - self._last_event[event_key] < 2.0:  # 2-second debounce
                return False
        self._last_event[event_key] = now
        return True

    def _handle_event(self, event, event_type):
        """Common handler for all file system events."""
        if event.is_directory:
            return

        filename = os.path.basename(event.src_path)

        # Only alert on our known decoy files
        if filename not in DECOY_FILES:
            return

        # Debounce check
        event_key = f"{filename}:{event_type}"
        if not self._should_process(event_key):
            return

        process_name = self._get_process_name()
        user_account = self.current_user

        # Log to database
        log_honey_file_event(
            filename=filename,
            event_type=event_type,
            process_name=process_name,
            user_account=user_account
        )

        # Print alert to console
        timestamp = datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")
        print(f"\n{'='*60}")
        print(f"  🍯 HONEY FILE BREACH DETECTED!")
        print(f"  Time    : {timestamp} IST")
        print(f"  File    : {filename}")
        print(f"  Event   : {event_type}")
        print(f"  Process : {process_name}")
        print(f"  User    : {user_account}")
        print(f"{'='*60}\n")

        # Send email alert
        alert_honey_file_access(filename, event_type, process_name, user_account)

    def on_created(self, event):
        """Triggered when a file is created in the vault."""
        self._handle_event(event, "created")

    def on_modified(self, event):
        """Triggered when a file is modified (includes read on some OS)."""
        self._handle_event(event, "modified")

    def on_deleted(self, event):
        """Triggered when a file is deleted from the vault."""
        self._handle_event(event, "deleted")

    def on_moved(self, event):
        """Triggered when a file is moved/renamed."""
        self._handle_event(event, "moved")


def start_monitoring():
    """
    Start the watchdog observer to monitor the honeypot vault folder.
    Runs indefinitely until interrupted with Ctrl+C.
    """
    # Ensure database is initialized
    init_db()

    # Verify vault exists
    if not os.path.exists(VAULT_PATH):
        os.makedirs(VAULT_PATH, exist_ok=True)
        print(f"[+] Created honeypot vault at: {VAULT_PATH}")

    # List monitored files
    existing_files = [f for f in os.listdir(VAULT_PATH) if f in DECOY_FILES]

    print("=" * 60)
    print("  🍯 DeceptionIDS — Honey File Monitor")
    print("=" * 60)
    print(f"  Monitoring : {VAULT_PATH}")
    print(f"  Decoy Files: {len(existing_files)} detected")
    for f in existing_files:
        print(f"    ├── {f}")
    print(f"  User       : {getpass.getuser()}")
    print(f"  Platform   : {platform.system()} {platform.release()}")
    print("=" * 60)
    print("  Watching for file access events... (Ctrl+C to stop)")
    print("=" * 60)

    # Create and start the observer
    event_handler = HoneyFileHandler()
    observer = Observer()
    observer.schedule(event_handler, VAULT_PATH, recursive=False)
    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Stopping honey file monitor...")
        observer.stop()

    observer.join()
    print("[*] Monitor stopped gracefully.")


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    start_monitoring()
