"""
database.py — SQLite setup and all DB helper functions for DeceptionIDS.
Initializes the database schema and provides CRUD operations for all 3 event tables.
All timestamps are stored in IST (Indian Standard Time, UTC+5:30).
"""

import sqlite3
import os
from datetime import datetime, timezone, timedelta

# Database path — shared by all modules
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "deception_ids.db")

# Indian Standard Time offset
IST = timezone(timedelta(hours=5, minutes=30))


def get_connection():
    """Get a thread-safe connection to the SQLite database."""
    conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")  # Better concurrent access
    conn.execute("PRAGMA busy_timeout=5000")  # Wait up to 5s if DB locked
    return conn


def init_db():
    """Initialize the database with all required tables."""
    conn = get_connection()
    try:
        cursor = conn.cursor()

        # Table 1: Honey File Events
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS honey_file_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                filename TEXT NOT NULL,
                event_type TEXT NOT NULL,
                process_name TEXT DEFAULT 'unknown',
                user_account TEXT DEFAULT 'unknown'
            )
        """)

        # Table 2: Canary Token Events
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS canary_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                token_id TEXT NOT NULL,
                ip_address TEXT,
                user_agent TEXT,
                city TEXT DEFAULT 'Unknown',
                country TEXT DEFAULT 'Unknown',
                isp TEXT DEFAULT 'Unknown',
                latitude REAL,
                longitude REAL
            )
        """)

        # Table 3: Login Attempts
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                username TEXT,
                password TEXT,
                ip_address TEXT,
                user_agent TEXT,
                city TEXT DEFAULT 'Unknown',
                country TEXT DEFAULT 'Unknown',
                is_brute_force INTEGER DEFAULT 0,
                latitude REAL,
                longitude REAL
            )
        """)

        conn.commit()
        print(f"[+] Database initialized successfully at: {DB_PATH}")
    finally:
        conn.close()


def get_ist_timestamp():
    """Get current timestamp in IST format."""
    return datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------------------
# INSERT OPERATIONS
# ---------------------------------------------------------------------------

def log_honey_file_event(filename, event_type, process_name="unknown", user_account="unknown"):
    """Log a honey file access event to the database."""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """INSERT INTO honey_file_events 
               (timestamp, filename, event_type, process_name, user_account) 
               VALUES (?, ?, ?, ?, ?)""",
            (get_ist_timestamp(), filename, event_type, process_name, user_account)
        )
        conn.commit()
        return True
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def log_canary_event(token_id, ip_address, user_agent,
                     city="Unknown", country="Unknown", isp="Unknown",
                     latitude=None, longitude=None):
    """Log a canary token ping event to the database."""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """INSERT INTO canary_events 
               (timestamp, token_id, ip_address, user_agent, city, country, isp, latitude, longitude) 
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (get_ist_timestamp(), token_id, ip_address, user_agent,
             city, country, isp, latitude, longitude)
        )
        conn.commit()
        return True
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def log_login_attempt(username, password, ip_address, user_agent,
                      city="Unknown", country="Unknown",
                      latitude=None, longitude=None):
    """
    Log a fake login attempt and perform brute force detection.
    Flags IP if 5+ attempts within any 10-minute window.
    Returns True if this attempt is flagged as brute force.
    """
    conn = get_connection()
    try:
        cursor = conn.cursor()

        # Check for brute force: count recent attempts from same IP
        ten_min_ago = (datetime.now(IST) - timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute(
            "SELECT COUNT(*) FROM login_attempts WHERE ip_address = ? AND timestamp >= ?",
            (ip_address, ten_min_ago)
        )
        recent_count = cursor.fetchone()[0]

        # Flag as brute force if this would be the 5th or more attempt
        is_brute_force = 1 if recent_count >= 4 else 0

        cursor.execute(
            """INSERT INTO login_attempts 
               (timestamp, username, password, ip_address, user_agent, 
                city, country, is_brute_force, latitude, longitude) 
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (get_ist_timestamp(), username, password, ip_address, user_agent,
             city, country, is_brute_force, latitude, longitude)
        )

        # Retroactively flag all recent entries from this IP as brute force
        if is_brute_force:
            cursor.execute(
                "UPDATE login_attempts SET is_brute_force = 1 WHERE ip_address = ? AND timestamp >= ?",
                (ip_address, ten_min_ago)
            )

        conn.commit()
        return bool(is_brute_force)
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# QUERY OPERATIONS
# ---------------------------------------------------------------------------

def get_all_events(limit=200):
    """
    Get all events from all tables combined, ordered by timestamp descending.
    Returns a unified list with source type for dashboard display.
    """
    conn = get_connection()
    try:
        cursor = conn.cursor()
        events = []

        # Honey file events
        cursor.execute(
            """SELECT id, timestamp, filename AS detail, event_type, 
                      'honey_file' AS source, process_name, user_account,
                      NULL as ip_address, NULL as city, NULL as country
               FROM honey_file_events 
               ORDER BY timestamp DESC LIMIT ?""", (limit,)
        )
        for row in cursor.fetchall():
            events.append(dict(row))

        # Canary events
        cursor.execute(
            """SELECT id, timestamp, token_id AS detail, 'canary_ping' AS event_type, 
                      'canary' AS source, NULL as process_name, NULL as user_account,
                      ip_address, city, country
               FROM canary_events 
               ORDER BY timestamp DESC LIMIT ?""", (limit,)
        )
        for row in cursor.fetchall():
            events.append(dict(row))

        # Login attempts
        cursor.execute(
            """SELECT id, timestamp, username AS detail, 
                      CASE WHEN is_brute_force = 1 THEN 'brute_force_login' 
                           ELSE 'login_attempt' END AS event_type, 
                      'login' AS source, NULL as process_name, NULL as user_account,
                      ip_address, city, country
               FROM login_attempts 
               ORDER BY timestamp DESC LIMIT ?""", (limit,)
        )
        for row in cursor.fetchall():
            events.append(dict(row))

        # Sort combined events by timestamp descending
        events.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
        return events[:limit]
    finally:
        conn.close()


def get_honey_file_events(limit=100):
    """Get honey file events ordered by most recent."""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM honey_file_events ORDER BY timestamp DESC LIMIT ?", (limit,)
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def get_canary_events(limit=100):
    """Get canary token events ordered by most recent."""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM canary_events ORDER BY timestamp DESC LIMIT ?", (limit,)
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def get_login_attempts(limit=100):
    """Get login attempts ordered by most recent."""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM login_attempts ORDER BY timestamp DESC LIMIT ?", (limit,)
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def get_brute_force_ips():
    """
    Get all IPs flagged for brute force attacks with aggregated details.
    Returns attempt count, first/last seen, and all usernames tried.
    """
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT ip_address, 
                   COUNT(*) AS attempt_count,
                   MIN(timestamp) AS first_seen,
                   MAX(timestamp) AS last_seen,
                   GROUP_CONCAT(DISTINCT username) AS usernames_tried,
                   city,
                   country
            FROM login_attempts 
            WHERE is_brute_force = 1
            GROUP BY ip_address
            ORDER BY attempt_count DESC
        """)
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def get_attack_stats():
    """
    Compute comprehensive attack statistics for the dashboard.
    Returns counts (today, week, all-time), by-type breakdown,
    hourly frequency, and top attacker IPs.
    """
    conn = get_connection()
    try:
        cursor = conn.cursor()

        now = datetime.now(IST)
        today_str = now.strftime("%Y-%m-%d")
        week_ago_str = (now - timedelta(days=7)).strftime("%Y-%m-%d")

        stats = {}

        # --- Count by time range ---
        tables = ['honey_file_events', 'canary_events', 'login_attempts']

        # Today
        today_total = 0
        for table in tables:
            cursor.execute(f"SELECT COUNT(*) FROM {table} WHERE timestamp LIKE ?", (f"{today_str}%",))
            today_total += cursor.fetchone()[0]
        stats['today'] = today_total

        # This week
        week_total = 0
        for table in tables:
            cursor.execute(f"SELECT COUNT(*) FROM {table} WHERE timestamp >= ?", (week_ago_str,))
            week_total += cursor.fetchone()[0]
        stats['this_week'] = week_total

        # All time + by type
        type_counts = {}
        type_labels = {'honey_file_events': 'Honey File', 'canary_events': 'Canary Token', 'login_attempts': 'Login Attempt'}
        all_total = 0
        for table in tables:
            cursor.execute(f"SELECT COUNT(*) FROM {table}")
            count = cursor.fetchone()[0]
            type_counts[type_labels[table]] = count
            all_total += count
        stats['all_time'] = all_total
        stats['by_type'] = type_counts

        # --- Hourly frequency (last 24 hours) ---
        hourly = []
        for i in range(24):
            hour_dt = now - timedelta(hours=23 - i)
            hour_prefix = hour_dt.strftime("%Y-%m-%d %H")
            hour_count = 0
            for table in tables:
                cursor.execute(f"SELECT COUNT(*) FROM {table} WHERE timestamp LIKE ?", (f"{hour_prefix}%",))
                hour_count += cursor.fetchone()[0]
            hourly.append({
                'hour': hour_dt.strftime("%H:00"),
                'count': hour_count
            })
        stats['hourly'] = hourly

        # --- Top 5 attacker IPs ---
        cursor.execute("""
            SELECT ip_address, COUNT(*) AS count FROM (
                SELECT ip_address FROM canary_events WHERE ip_address IS NOT NULL
                UNION ALL
                SELECT ip_address FROM login_attempts WHERE ip_address IS NOT NULL
            ) GROUP BY ip_address ORDER BY count DESC LIMIT 5
        """)
        stats['top_ips'] = [dict(row) for row in cursor.fetchall()]

        return stats
    finally:
        conn.close()


def get_geo_data():
    """
    Get all geolocation data points for plotting on the attacker map.
    Returns list of dicts with lat, lon, ip, city, country, event_type.
    Only returns entries that have valid latitude/longitude.
    """
    conn = get_connection()
    try:
        cursor = conn.cursor()

        geo_points = []

        # Canary events with geo data
        cursor.execute("""
            SELECT ip_address, city, country, latitude, longitude, 'Canary Ping' AS event_type
            FROM canary_events 
            WHERE latitude IS NOT NULL AND longitude IS NOT NULL
        """)
        for row in cursor.fetchall():
            geo_points.append(dict(row))

        # Login attempts with geo data
        cursor.execute("""
            SELECT ip_address, city, country, latitude, longitude,
                   CASE WHEN is_brute_force = 1 THEN 'Brute Force' ELSE 'Login Attempt' END AS event_type
            FROM login_attempts 
            WHERE latitude IS NOT NULL AND longitude IS NOT NULL
        """)
        for row in cursor.fetchall():
            geo_points.append(dict(row))

        return geo_points
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# ENTRY POINT — Run this file to initialize the database
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    init_db()
    print("[+] Database schema created. Ready to use.")
    print(f"[+] DB file: {DB_PATH}")
