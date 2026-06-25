"""
app.py — Main Flask application for DeceptionIDS.
Combines the Canary Token Server (Module 2) and Fake Login Portal (Module 3).

Routes:
  GET  /canary/<token_id>  — Canary token endpoint (returns 1x1 transparent pixel)
  GET  /admin-login        — Fake admin login page
  POST /admin-login        — Captures login credentials
"""

import os
import requests
from flask import Flask, request, render_template, send_file, make_response
from database import init_db, log_canary_event, log_login_attempt
from alerts import alert_canary_ping, alert_login_attempt

# ---------------------------------------------------------------------------
# Flask App Configuration
# ---------------------------------------------------------------------------

app = Flask(__name__)
app.secret_key = os.urandom(32)

# Path to the 1x1 transparent pixel
PIXEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "pixel.png")


# ---------------------------------------------------------------------------
# Geolocation Helper — Uses ip-api.com (free, no key required)
# ---------------------------------------------------------------------------

def get_geolocation(ip_address):
    """
    Fetch geolocation data for an IP address using ip-api.com.
    Returns dict with city, country, isp, lat, lon.
    Falls back to defaults on failure or for localhost IPs.
    """
    defaults = {
        "city": "Unknown",
        "country": "Unknown",
        "isp": "Unknown",
        "lat": None,
        "lon": None
    }

    # Skip lookup for localhost/private IPs
    if ip_address in ("127.0.0.1", "::1", "localhost", None, ""):
        defaults.update({"city": "Localhost", "country": "Local", "isp": "Loopback"})
        return defaults

    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip_address}",
            params={"fields": "status,city,country,isp,lat,lon,query"},
            timeout=5
        )
        data = resp.json()

        if data.get("status") == "success":
            return {
                "city": data.get("city", "Unknown"),
                "country": data.get("country", "Unknown"),
                "isp": data.get("isp", "Unknown"),
                "lat": data.get("lat"),
                "lon": data.get("lon")
            }
    except Exception as e:
        print(f"[!] Geolocation lookup failed for {ip_address}: {e}")

    return defaults


# ---------------------------------------------------------------------------
# MODULE 2 — CANARY TOKEN SERVER
# ---------------------------------------------------------------------------

@app.route("/canary/<token_id>", methods=["GET"])
def canary_token(token_id):
    """
    Canary token endpoint. When a decoy file is opened and this URL is fetched,
    it logs the attacker's details and returns a transparent 1x1 pixel PNG.
    """
    # Extract requester information
    ip_address = request.headers.get("X-Forwarded-For", request.remote_addr)
    if ip_address and "," in ip_address:
        ip_address = ip_address.split(",")[0].strip()
    user_agent = request.headers.get("User-Agent", "Unknown")

    # Fetch geolocation
    geo = get_geolocation(ip_address)

    # Log to database
    log_canary_event(
        token_id=token_id,
        ip_address=ip_address,
        user_agent=user_agent,
        city=geo["city"],
        country=geo["country"],
        isp=geo["isp"],
        latitude=geo["lat"],
        longitude=geo["lon"]
    )

    # Send email alert
    alert_canary_ping(token_id, ip_address, user_agent, geo["city"], geo["country"], geo["isp"])

    print(f"[!] CANARY TRIGGERED: token={token_id} | IP={ip_address} | Location={geo['city']}, {geo['country']}")

    # Return transparent 1x1 pixel — attacker sees nothing
    if os.path.exists(PIXEL_PATH):
        response = make_response(send_file(PIXEL_PATH, mimetype="image/png"))
    else:
        # Fallback: generate 1x1 transparent PNG in memory
        import base64
        pixel_data = base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4"
            "nGNgYPgPAAEDAQAIicLsAAAABJRU5ErkJggg=="
        )
        response = make_response(pixel_data)
        response.headers["Content-Type"] = "image/png"

    # Prevent caching so subsequent opens also trigger
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"

    return response


# ---------------------------------------------------------------------------
# MODULE 3 — FAKE LOGIN PORTAL
# ---------------------------------------------------------------------------

@app.route("/admin-login", methods=["GET", "POST"])
def fake_login():
    """
    Fake admin login portal. Renders a convincing login page.
    On POST, captures credentials and logs the attempt. NEVER succeeds.
    """
    error = None

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        # Extract requester information
        ip_address = request.headers.get("X-Forwarded-For", request.remote_addr)
        if ip_address and "," in ip_address:
            ip_address = ip_address.split(",")[0].strip()
        user_agent = request.headers.get("User-Agent", "Unknown")

        # Fetch geolocation
        geo = get_geolocation(ip_address)

        # Log to database (returns True if brute force detected)
        is_brute = log_login_attempt(
            username=username,
            password=password,
            ip_address=ip_address,
            user_agent=user_agent,
            city=geo["city"],
            country=geo["country"],
            latitude=geo["lat"],
            longitude=geo["lon"]
        )

        # Send email alert
        alert_login_attempt(username, ip_address, geo["city"], geo["country"], is_brute)

        severity = "BRUTE FORCE" if is_brute else "LOGIN ATTEMPT"
        print(f"[!] {severity}: user={username} | IP={ip_address} | Location={geo['city']}, {geo['country']}")

        # Always show error — login NEVER succeeds
        error = "Invalid credentials. Please verify your username and password and try again."

    return render_template("login.html", error=error)


# ---------------------------------------------------------------------------
# Health Check Endpoint
# ---------------------------------------------------------------------------

@app.route("/", methods=["GET"])
def index():
    """Root endpoint — redirects curious visitors."""
    return """
    <!DOCTYPE html>
    <html>
    <head><title>Internal Server</title></head>
    <body style="background:#0a0e1a;color:#3a4a6a;font-family:monospace;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;">
        <div style="text-align:center;">
            <p style="font-size:48px;margin:0;">⚡</p>
            <p>System operational.</p>
            <p style="font-size:11px;color:#2a3a5a;">DeceptionIDS v1.0</p>
        </div>
    </body>
    </html>
    """, 200


@app.route("/health", methods=["GET"])
def health():
    """Health check for monitoring."""
    return {"status": "ok", "service": "DeceptionIDS"}, 200


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    # Initialize database on startup
    init_db()

    print("=" * 60)
    print("  DeceptionIDS — Flask Server Starting")
    print("=" * 60)
    print(f"  Canary Endpoint : http://localhost:5000/canary/<token_id>")
    print(f"  Fake Login      : http://localhost:5000/admin-login")
    print(f"  Health Check    : http://localhost:5000/health")
    print("=" * 60)

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False,
        threaded=True
    )
