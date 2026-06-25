"""
alerts.py — Email alert logic via smtplib for DeceptionIDS.
Sends email notifications when intrusion events are detected.
If Gmail credentials are not configured in .env, alerts are skipped silently.
"""

import smtplib
import os
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, timezone, timedelta
from dotenv import load_dotenv

# Load environment variables
load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

GMAIL_USER = os.getenv("GMAIL_USER", "").strip()
GMAIL_PASSWORD = os.getenv("GMAIL_PASSWORD", "").strip()
ALERT_RECIPIENT = os.getenv("ALERT_RECIPIENT", "").strip()

IST = timezone(timedelta(hours=5, minutes=30))


def _is_configured():
    """Check if email alerting is properly configured."""
    return bool(GMAIL_USER and GMAIL_PASSWORD and ALERT_RECIPIENT)


def _get_ist_time():
    """Get formatted IST timestamp for email body."""
    return datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S IST")


def send_alert(subject, body_html):
    """
    Send an HTML email alert via Gmail SMTP.
    Silently returns False if credentials are not configured.
    """
    if not _is_configured():
        return False

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"🚨 DeceptionIDS Alert — {subject}"
        msg["From"] = GMAIL_USER
        msg["To"] = ALERT_RECIPIENT

        # Plain text fallback
        plain_text = f"DeceptionIDS Alert: {subject}\nTime: {_get_ist_time()}\n\n{body_html}"
        msg.attach(MIMEText(plain_text, "plain"))

        # HTML body
        html_content = f"""
        <html>
        <body style="font-family: 'Segoe UI', Arial, sans-serif; background: #1a1a2e; color: #e0e0e0; padding: 30px;">
            <div style="max-width: 600px; margin: auto; background: #16213e; border-radius: 12px; padding: 30px; border-left: 4px solid #e94560;">
                <h2 style="color: #e94560; margin-top: 0;">🚨 Intrusion Alert</h2>
                <p style="color: #a0a0b0; font-size: 13px;">Detected at {_get_ist_time()}</p>
                <hr style="border-color: #2a2a4a;">
                <div style="font-size: 15px; line-height: 1.8;">
                    {body_html}
                </div>
                <hr style="border-color: #2a2a4a;">
                <p style="color: #666; font-size: 12px; margin-bottom: 0;">
                    DeceptionIDS — Deception-Based Intrusion Detection System
                </p>
            </div>
        </body>
        </html>
        """
        msg.attach(MIMEText(html_content, "html"))

        # Connect to Gmail SMTP and send
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(GMAIL_USER, GMAIL_PASSWORD)
            server.sendmail(GMAIL_USER, ALERT_RECIPIENT, msg.as_string())

        print(f"[+] Email alert sent: {subject}")
        return True

    except Exception as e:
        print(f"[!] Email alert failed (skipping): {e}")
        return False


# ---------------------------------------------------------------------------
# PRE-BUILT ALERT FUNCTIONS FOR EACH EVENT TYPE
# ---------------------------------------------------------------------------

def alert_honey_file_access(filename, event_type, process_name, user_account):
    """Send alert for honey file access event."""
    subject = f"Honey File Accessed — {filename}"
    body = f"""
        <p><strong>🍯 Honey File Breach Detected</strong></p>
        <table style="width:100%; border-collapse: collapse;">
            <tr><td style="padding:8px; color:#a0a0b0;">File:</td>
                <td style="padding:8px; color:#e94560; font-weight:bold;">{filename}</td></tr>
            <tr><td style="padding:8px; color:#a0a0b0;">Event:</td>
                <td style="padding:8px;">{event_type}</td></tr>
            <tr><td style="padding:8px; color:#a0a0b0;">Process:</td>
                <td style="padding:8px;">{process_name}</td></tr>
            <tr><td style="padding:8px; color:#a0a0b0;">User:</td>
                <td style="padding:8px;">{user_account}</td></tr>
        </table>
        <p style="color:#e94560; font-weight:bold;">⚠️ Immediate investigation recommended.</p>
    """
    return send_alert(subject, body)


def alert_canary_ping(token_id, ip_address, user_agent, city, country, isp):
    """Send alert for canary token ping."""
    subject = f"Canary Token Triggered — {token_id}"
    body = f"""
        <p><strong>🐦 Canary Token Activated</strong></p>
        <table style="width:100%; border-collapse: collapse;">
            <tr><td style="padding:8px; color:#a0a0b0;">Token:</td>
                <td style="padding:8px; color:#ff6b35; font-weight:bold;">{token_id}</td></tr>
            <tr><td style="padding:8px; color:#a0a0b0;">Attacker IP:</td>
                <td style="padding:8px;">{ip_address}</td></tr>
            <tr><td style="padding:8px; color:#a0a0b0;">User-Agent:</td>
                <td style="padding:8px; font-size:12px;">{user_agent}</td></tr>
            <tr><td style="padding:8px; color:#a0a0b0;">Location:</td>
                <td style="padding:8px;">{city}, {country}</td></tr>
            <tr><td style="padding:8px; color:#a0a0b0;">ISP:</td>
                <td style="padding:8px;">{isp}</td></tr>
        </table>
        <p style="color:#ff6b35; font-weight:bold;">⚠️ A decoy file has been opened by an unauthorized party.</p>
    """
    return send_alert(subject, body)


def alert_login_attempt(username, ip_address, city, country, is_brute_force):
    """Send alert for fake login attempt."""
    severity = "🔴 BRUTE FORCE DETECTED" if is_brute_force else "🟡 Unauthorized Login Attempt"
    subject = f"{'BRUTE FORCE — ' if is_brute_force else ''}Fake Login Attempt from {ip_address}"
    body = f"""
        <p><strong>🔐 {severity}</strong></p>
        <table style="width:100%; border-collapse: collapse;">
            <tr><td style="padding:8px; color:#a0a0b0;">Username Tried:</td>
                <td style="padding:8px; color:#e94560; font-weight:bold;">{username}</td></tr>
            <tr><td style="padding:8px; color:#a0a0b0;">Attacker IP:</td>
                <td style="padding:8px;">{ip_address}</td></tr>
            <tr><td style="padding:8px; color:#a0a0b0;">Location:</td>
                <td style="padding:8px;">{city}, {country}</td></tr>
        </table>
        {"<p style='color:#e94560; font-weight:bold; font-size:16px;'>🚨 BRUTE FORCE ATTACK — Multiple rapid login attempts detected from this IP!</p>" if is_brute_force else "<p style='color:#ffa500;'>⚠️ Someone attempted to log into the fake admin portal.</p>"}
    """
    return send_alert(subject, body)
