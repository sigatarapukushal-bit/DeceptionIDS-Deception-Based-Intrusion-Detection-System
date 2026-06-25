"""
test_all_features.py — Comprehensive test suite for DeceptionIDS.
Tests every feature end-to-end and reports results.
"""

import os
import sys
import time
import sqlite3
import requests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

BASE_URL = "http://localhost:5000"
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "deception_ids.db")

PASS = "✅ PASS"
FAIL = "❌ FAIL"
results = []


def test(name, condition, detail=""):
    status = PASS if condition else FAIL
    results.append((name, status, detail))
    print(f"  {status}  {name}" + (f" — {detail}" if detail else ""))
    return condition


def count_rows(table):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(f"SELECT COUNT(*) FROM {table}")
    count = cur.fetchone()[0]
    conn.close()
    return count


def get_latest_row(table):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM {table} ORDER BY id DESC LIMIT 1")
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None


print("=" * 65)
print("  🧪 DeceptionIDS — Comprehensive Feature Test Suite")
print("=" * 65)
print()

# =========================================================================
# TEST 1: Database Initialization
# =========================================================================
print("── TEST 1: Database & Schema ─────────────────────────────────")

test("Database file exists", os.path.exists(DB_PATH))

conn = sqlite3.connect(DB_PATH)
cur = conn.cursor()
cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
tables = [row[0] for row in cur.fetchall()]
conn.close()

test("Table: honey_file_events exists", "honey_file_events" in tables)
test("Table: canary_events exists", "canary_events" in tables)
test("Table: login_attempts exists", "login_attempts" in tables)

# Verify columns
conn = sqlite3.connect(DB_PATH)
cur = conn.cursor()
cur.execute("PRAGMA table_info(canary_events)")
canary_cols = [row[1] for row in cur.fetchall()]
cur.execute("PRAGMA table_info(login_attempts)")
login_cols = [row[1] for row in cur.fetchall()]
cur.execute("PRAGMA table_info(honey_file_events)")
honey_cols = [row[1] for row in cur.fetchall()]
conn.close()

test("canary_events has all columns",
     all(c in canary_cols for c in ['id','timestamp','token_id','ip_address','user_agent','city','country','isp','latitude','longitude']),
     f"columns: {canary_cols}")
test("login_attempts has all columns",
     all(c in login_cols for c in ['id','timestamp','username','password','ip_address','user_agent','city','country','is_brute_force','latitude','longitude']),
     f"columns: {login_cols}")
test("honey_file_events has all columns",
     all(c in honey_cols for c in ['id','timestamp','filename','event_type','process_name','user_account']),
     f"columns: {honey_cols}")

print()

# =========================================================================
# TEST 2: Flask Server Health
# =========================================================================
print("── TEST 2: Flask Server Endpoints ────────────────────────────")

try:
    r = requests.get(f"{BASE_URL}/health", timeout=5)
    test("Health endpoint responds", r.status_code == 200, f"status={r.status_code}")
    test("Health returns JSON", r.json().get("status") == "ok", f"body={r.json()}")
except Exception as e:
    test("Health endpoint responds", False, str(e))

try:
    r = requests.get(f"{BASE_URL}/", timeout=5)
    test("Root endpoint responds", r.status_code == 200)
    test("Root page has content", "DeceptionIDS" in r.text)
except Exception as e:
    test("Root endpoint responds", False, str(e))

print()

# =========================================================================
# TEST 3: Canary Token Server
# =========================================================================
print("── TEST 3: Canary Token Server ───────────────────────────────")

canary_before = count_rows("canary_events")

# Test different canary tokens
canary_tokens = ["file_passwords", "file_dbbackup", "file_secretkeys", "file_admincreds"]

for token in canary_tokens:
    try:
        r = requests.get(
            f"{BASE_URL}/canary/{token}",
            headers={"User-Agent": f"TestBot/1.0 (testing {token})"},
            timeout=5
        )
        test(f"Canary /{token} returns 200", r.status_code == 200)
        test(f"Canary /{token} returns PNG", r.headers.get("Content-Type", "").startswith("image/png"),
             f"content-type={r.headers.get('Content-Type')}")
        test(f"Canary /{token} no-cache header",
             "no-cache" in r.headers.get("Cache-Control", ""))
    except Exception as e:
        test(f"Canary /{token}", False, str(e))

time.sleep(0.5)
canary_after = count_rows("canary_events")
test("Canary events logged to DB", canary_after == canary_before + 4,
     f"before={canary_before}, after={canary_after}")

# Check latest canary event data
latest_canary = get_latest_row("canary_events")
if latest_canary:
    test("Canary event has timestamp", bool(latest_canary.get("timestamp")))
    test("Canary event has token_id", bool(latest_canary.get("token_id")))
    test("Canary event has ip_address", bool(latest_canary.get("ip_address")))
    test("Canary event has user_agent", bool(latest_canary.get("user_agent")))
    test("Canary event has city", latest_canary.get("city") is not None)

print()

# =========================================================================
# TEST 4: Fake Login Portal — GET
# =========================================================================
print("── TEST 4: Fake Login Portal (GET) ───────────────────────────")

try:
    r = requests.get(f"{BASE_URL}/admin-login", timeout=5)
    test("Login page returns 200", r.status_code == 200)
    test("Login page has title", "System Admin Portal" in r.text)
    test("Login page has form", '<form method="POST"' in r.text)
    test("Login page has username field", 'name="username"' in r.text)
    test("Login page has password field", 'name="password"' in r.text)
    test("Login page has submit button", "Sign In" in r.text)
    test("Login page has shield icon", "shield-icon" in r.text or "padlock" in r.text.lower() or "svg" in r.text)
    test("Login page uses dark theme", "#0a0e1a" in r.text or "dark" in r.text.lower())
    test("Login page has Bootstrap or custom CSS", "bootstrap" in r.text.lower() or "glassmorphism" in r.text.lower() or "backdrop-filter" in r.text)
except Exception as e:
    test("Login page renders", False, str(e))

print()

# =========================================================================
# TEST 5: Fake Login Portal — POST (Credential Capture)
# =========================================================================
print("── TEST 5: Fake Login Portal (POST + Credential Capture) ─────")

login_before = count_rows("login_attempts")

try:
    r = requests.post(
        f"{BASE_URL}/admin-login",
        data={"username": "test_admin", "password": "P@ssw0rd123"},
        headers={"User-Agent": "TestBrowser/1.0"},
        timeout=5
    )
    test("Login POST returns 200", r.status_code == 200)
    test("Login always fails", "Invalid credentials" in r.text or "invalid" in r.text.lower())
    test("No success message", "welcome" not in r.text.lower() and "success" not in r.text.lower())
except Exception as e:
    test("Login POST works", False, str(e))

time.sleep(0.5)
login_after = count_rows("login_attempts")
test("Login attempt logged to DB", login_after == login_before + 1,
     f"before={login_before}, after={login_after}")

latest_login = get_latest_row("login_attempts")
if latest_login:
    test("Login captures username", latest_login.get("username") == "test_admin")
    test("Login captures password", latest_login.get("password") == "P@ssw0rd123")
    test("Login captures IP", bool(latest_login.get("ip_address")))
    test("Login captures User-Agent", bool(latest_login.get("user_agent")))
    test("Login has timestamp in IST format", 
         bool(latest_login.get("timestamp")) and len(latest_login["timestamp"]) == 19,
         f"ts={latest_login.get('timestamp')}")
    test("Login is_brute_force initially 0", latest_login.get("is_brute_force") == 0)

print()

# =========================================================================
# TEST 6: Brute Force Detection
# =========================================================================
print("── TEST 6: Brute Force Detection (5+ attempts in 10 min) ────")

bf_test_usernames = ["admin", "root", "administrator", "superuser", "sysadmin", "master"]

for i, uname in enumerate(bf_test_usernames):
    try:
        requests.post(
            f"{BASE_URL}/admin-login",
            data={"username": uname, "password": f"attempt_{i+1}"},
            headers={"User-Agent": "BruteForceBot/1.0"},
            timeout=5
        )
    except:
        pass
    time.sleep(0.2)

time.sleep(0.5)

# Check brute force flagging
conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row
cur = conn.cursor()
cur.execute("SELECT COUNT(*) FROM login_attempts WHERE is_brute_force = 1 AND ip_address = '127.0.0.1'")
bf_count = cur.fetchone()[0]
conn.close()

test("Brute force detection triggered", bf_count > 0, f"flagged_entries={bf_count}")

# Verify brute force query function
from database import get_brute_force_ips
bf_ips = get_brute_force_ips()
test("get_brute_force_ips() returns data", len(bf_ips) > 0, f"flagged_ips={len(bf_ips)}")

if bf_ips:
    bf_entry = bf_ips[0]
    test("BF entry has attempt_count", bf_entry.get("attempt_count", 0) >= 5,
         f"count={bf_entry.get('attempt_count')}")
    test("BF entry has first_seen", bool(bf_entry.get("first_seen")))
    test("BF entry has last_seen", bool(bf_entry.get("last_seen")))
    test("BF entry has usernames_tried", bool(bf_entry.get("usernames_tried")),
         f"usernames={bf_entry.get('usernames_tried')}")

print()

# =========================================================================
# TEST 7: Database Helper Functions
# =========================================================================
print("── TEST 7: Database Helper Functions ─────────────────────────")

from database import (
    get_all_events, get_honey_file_events, get_canary_events,
    get_login_attempts, get_attack_stats, get_geo_data,
    log_honey_file_event
)

# Test get_all_events
all_events = get_all_events(limit=50)
test("get_all_events() works", isinstance(all_events, list))
test("Events have required fields",
     all(all(k in e for k in ['timestamp', 'source', 'event_type']) for e in all_events) if all_events else True)
test("Events sorted by timestamp desc",
     all(all_events[i]['timestamp'] >= all_events[i+1]['timestamp'] for i in range(len(all_events)-1)) if len(all_events) > 1 else True)

# Test get_attack_stats
stats = get_attack_stats()
test("get_attack_stats() returns dict", isinstance(stats, dict))
test("Stats has 'today'", 'today' in stats)
test("Stats has 'this_week'", 'this_week' in stats)
test("Stats has 'all_time'", 'all_time' in stats)
test("Stats has 'by_type'", 'by_type' in stats and isinstance(stats['by_type'], dict))
test("Stats has 'hourly'", 'hourly' in stats and isinstance(stats['hourly'], list))
test("Stats has 'top_ips'", 'top_ips' in stats and isinstance(stats['top_ips'], list))
test("Stats hourly has 24 entries", len(stats.get('hourly', [])) == 24)

# Test honey file event logging
hf_before = count_rows("honey_file_events")
log_honey_file_event("test_file.txt", "modified", "python.exe", "test_user")
hf_after = count_rows("honey_file_events")
test("log_honey_file_event() works", hf_after == hf_before + 1)

hf_events = get_honey_file_events(limit=1)
test("get_honey_file_events() returns data", len(hf_events) > 0)
if hf_events:
    test("Honey event has correct filename", hf_events[0].get("filename") == "test_file.txt")

# Test get_geo_data
geo = get_geo_data()
test("get_geo_data() returns list", isinstance(geo, list))

print()

# =========================================================================
# TEST 8: Honeypot Vault Files
# =========================================================================
print("── TEST 8: Honeypot Vault Decoy Files ────────────────────────")

vault_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "honeypot_vault")
test("honeypot_vault/ directory exists", os.path.isdir(vault_path))

decoy_files = {
    "passwords.txt": ["canary/file_passwords", "credentials", "admin"],
    "db_backup.sql": ["canary/file_dbbackup", "CREATE TABLE", "INSERT INTO"],
    "secret_keys.env": ["canary/file_secretkeys", "API", "SECRET"],
    "admin_credentials.xlsx": None,  # Binary file, just check existence
}

for filename, search_terms in decoy_files.items():
    filepath = os.path.join(vault_path, filename)
    test(f"{filename} exists", os.path.exists(filepath))
    
    if search_terms and os.path.exists(filepath):
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        for term in search_terms:
            test(f"{filename} contains '{term}'", term in content)

# Check xlsx file size (should be substantial)
xlsx_path = os.path.join(vault_path, "admin_credentials.xlsx")
if os.path.exists(xlsx_path):
    size = os.path.getsize(xlsx_path)
    test("admin_credentials.xlsx has content", size > 1000, f"size={size} bytes")

print()

# =========================================================================
# TEST 9: Static Assets
# =========================================================================
print("── TEST 9: Static Assets ─────────────────────────────────────")

pixel_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "pixel.png")
test("static/pixel.png exists", os.path.exists(pixel_path))
if os.path.exists(pixel_path):
    with open(pixel_path, "rb") as f:
        pixel_data = f.read()
    test("pixel.png is valid PNG", pixel_data[:4] == b'\x89PNG')
    test("pixel.png is small (1x1)", len(pixel_data) < 200, f"size={len(pixel_data)} bytes")

print()

# =========================================================================
# TEST 10: Alerts Module
# =========================================================================
print("── TEST 10: Alerts Module ────────────────────────────────────")

from alerts import _is_configured, send_alert, alert_honey_file_access, alert_canary_ping, alert_login_attempt

test("Email config check works", not _is_configured(),
     "Not configured (expected — no Gmail creds in .env)")
test("send_alert() skips silently when unconfigured", send_alert("test", "test") == False)
test("alert_honey_file_access() skips silently", alert_honey_file_access("test.txt", "modified", "python", "user") == False)
test("alert_canary_ping() skips silently", alert_canary_ping("token", "1.2.3.4", "agent", "City", "Country", "ISP") == False)
test("alert_login_attempt() skips silently", alert_login_attempt("user", "1.2.3.4", "City", "Country", False) == False)

print()

# =========================================================================
# TEST 11: Monitor Module (Import Check)
# =========================================================================
print("── TEST 11: Monitor Module ───────────────────────────────────")

try:
    from monitor import HoneyFileHandler, VAULT_PATH, DECOY_FILES
    test("monitor.py imports successfully", True)
    test("VAULT_PATH is set correctly", os.path.isdir(VAULT_PATH))
    test("DECOY_FILES has 4 entries", len(DECOY_FILES) == 4, f"files={DECOY_FILES}")
    
    handler = HoneyFileHandler()
    test("HoneyFileHandler instantiates", handler is not None)
    test("Handler has debounce mechanism", hasattr(handler, '_last_event'))
    test("Handler has all event methods",
         all(hasattr(handler, m) for m in ['on_created', 'on_modified', 'on_deleted', 'on_moved']))
except Exception as e:
    test("monitor.py imports", False, str(e))

print()

# =========================================================================
# TEST 12: Dashboard Module (Import Check)  
# =========================================================================
print("── TEST 12: Dashboard Module (Syntax Check) ──────────────────")

try:
    import py_compile
    py_compile.compile(
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.py"),
        doraise=True
    )
    test("dashboard.py compiles without errors", True)
except py_compile.PyCompileError as e:
    test("dashboard.py compiles", False, str(e))

print()

# =========================================================================
# SUMMARY
# =========================================================================
print("=" * 65)
passed = sum(1 for _, s, _ in results if s == PASS)
failed = sum(1 for _, s, _ in results if s == FAIL)
total = len(results)

print(f"  RESULTS: {passed}/{total} passed, {failed} failed")
print()

if failed > 0:
    print("  ❌ FAILED TESTS:")
    for name, status, detail in results:
        if status == FAIL:
            print(f"     • {name}" + (f" — {detail}" if detail else ""))
    print()

if failed == 0:
    print("  🎉 ALL TESTS PASSED — DeceptionIDS is fully operational!")
else:
    print(f"  ⚠️  {failed} test(s) need attention.")

print("=" * 65)
