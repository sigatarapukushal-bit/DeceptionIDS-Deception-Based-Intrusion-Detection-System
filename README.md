<div align="center">

# 🛡️ DeceptionIDS

### Deception-Based Intrusion Detection System

A cybersecurity tool that detects unauthorized access using **honeypots**, **canary tokens**, **fake login portals**, and **real-time attacker telemetry**.

[![Python](https://img.shields.io/badge/Python-3.9+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.x-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.x-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)](https://streamlit.io)
[![SQLite](https://img.shields.io/badge/SQLite-3-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://sqlite.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)](LICENSE)

---

**[Features](#-features) · [Architecture](#-architecture) · [Quick Start](#-quick-start) · [Screenshots](#-dashboard-preview) · [Configuration](#%EF%B8%8F-configuration) · [License](#-license)**

</div>

---

## 📋 About

DeceptionIDS is a deception-based intrusion detection system built in Python. It deploys decoy assets across your environment — fake credential files, canary token URLs, and a convincing admin login portal — then monitors and logs every interaction to detect unauthorized access in real time.

Instead of relying solely on signature-based detection, this system uses **deception** as its primary defense: any interaction with the decoy assets is inherently suspicious, providing high-fidelity alerts with minimal false positives.

---

## ✨ Features

### 🍯 Honey File Monitor
- Watches a vault of realistic decoy files (fake passwords, database dumps, API keys, admin credentials)
- Detects file open, modify, delete, and move events using the `watchdog` library
- Logs process name, user account, and timestamp for forensic analysis

### 🐦 Canary Token Server
- Each decoy file contains embedded tracking URLs
- When opened by an attacker, the URL is fetched, logging their IP, User-Agent, and geolocation
- Returns an invisible 1×1 transparent pixel — completely undetectable

### 🔐 Fake Login Portal
- A realistic dark-themed admin login page with glassmorphism design
- Captures all credentials entered — login **never succeeds**
- Built-in **brute force detection**: flags IPs with 5+ attempts within 10 minutes
- Geolocation lookup on every attempt via [ip-api.com](http://ip-api.com)

### 📊 Real-Time Telemetry Dashboard
- **Live Alert Feed** — Color-coded event stream with severity levels
- **Attacker Map** — Interactive PyDeck world map plotting attacker geolocations
- **Attack Statistics** — Bar charts, line charts, top attacker IPs
- **Brute Force Detector** — Flagged IPs with attempt counts and usernames tried
- Auto-refresh every 10 seconds

### 📧 Email Alerts (Optional)
- Instant Gmail SMTP notifications for every intrusion event
- Styled HTML email templates with severity-coded alerts
- Silently skips if not configured — zero errors

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      DeceptionIDS Architecture                   │
├──────────────┬──────────────┬───────────────┬───────────────────┤
│  🍯 Module 1  │  🐦 Module 2  │  🔐 Module 3   │   📊 Module 4    │
│  Honey File  │   Canary     │  Fake Login   │   Streamlit      │
│  Monitor     │   Token      │  Portal       │   Dashboard      │
│  (watchdog)  │   Server     │  (Flask)      │   (Real-time)    │
│              │   (Flask)    │               │                   │
├──────────────┴──────────────┴───────────────┴───────────────────┤
│                    SQLite Database (deception_ids.db)             │
│   ┌─────────────────┬─────────────────┬──────────────────┐      │
│   │ honey_file_events│  canary_events  │  login_attempts  │      │
│   └─────────────────┴─────────────────┴──────────────────┘      │
├─────────────────────────────────────────────────────────────────┤
│                 📧 Email Alerts (Gmail SMTP)                     │
│                 🌍 Geolocation (ip-api.com)                      │
└─────────────────────────────────────────────────────────────────┘
```

---

## 📁 Project Structure

```
deception_ids/
├── app.py                  # Flask server — canary tokens + fake login portal
├── monitor.py              # Watchdog-based honey file monitor
├── dashboard.py            # Streamlit real-time telemetry dashboard
├── database.py             # SQLite schema, migrations, and query helpers
├── alerts.py               # Email alerting via Gmail SMTP
├── setup_assets.py         # Generates binary assets (pixel.png, .xlsx)
├── test_all_features.py    # Comprehensive 99-test verification suite
├── requirements.txt        # Python dependencies
├── .env.example            # Environment variable template
├── honeypot_vault/         # Decoy files monitored for access
│   ├── passwords.txt       # Fake system credentials
│   ├── admin_credentials.xlsx  # Fake admin login spreadsheet (generated)
│   ├── db_backup.sql       # Fake database dump
│   └── secret_keys.env     # Fake API keys and tokens
├── templates/
│   └── login.html          # Fake admin login page (dark glassmorphism)
├── static/
│   └── pixel.png           # 1×1 transparent tracking pixel (generated)
├── LICENSE
└── README.md
```

---

## 🚀 Quick Start

### Prerequisites

- Python 3.9 or higher
- pip (Python package manager)
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/sigatarapukushal-bit/DeceptionIDS-Deception-Based-Intrusion-Detection-System.git
cd DeceptionIDS-Deception-Based-Intrusion-Detection-System
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure Environment

```bash
cp .env.example .env
# Edit .env with your settings (optional — works without it)
```

### 4. Initialize Database & Generate Assets

```bash
python setup_assets.py     # Creates pixel.png and admin_credentials.xlsx
python database.py         # Initializes SQLite database
```

### 5. Start the System

Open **three separate terminals** in the project directory:

```bash
# Terminal 1 — Flask Server (Canary + Fake Login)
python app.py

# Terminal 2 — Honey File Monitor
python monitor.py

# Terminal 3 — Streamlit Dashboard
streamlit run dashboard.py
```

### 6. Access the System

| Service | URL |
|---------|-----|
| 🔐 Fake Login Portal | http://localhost:5000/admin-login |
| 🐦 Canary Endpoint | http://localhost:5000/canary/file_passwords |
| ❤️ Health Check | http://localhost:5000/health |
| 📊 Dashboard | http://localhost:8501 |

---

## 🧪 Running Tests

The project includes a comprehensive 99-test verification suite:

```bash
python test_all_features.py
```

This tests all modules: database schema, Flask endpoints, canary tokens, credential capture, brute force detection, decoy files, email alerts, and dashboard compilation.

---

## 🗄️ Database Schema

### `honey_file_events`
| Column | Type | Description |
|--------|------|-------------|
| `id` | INTEGER | Auto-increment primary key |
| `timestamp` | TEXT | Event time in IST |
| `filename` | TEXT | Name of the accessed decoy file |
| `event_type` | TEXT | created / modified / deleted / moved |
| `process_name` | TEXT | Process that triggered the event |
| `user_account` | TEXT | OS user account |

### `canary_events`
| Column | Type | Description |
|--------|------|-------------|
| `id` | INTEGER | Auto-increment primary key |
| `timestamp` | TEXT | Ping time in IST |
| `token_id` | TEXT | Identifier of the triggered canary |
| `ip_address` | TEXT | Requester IP address |
| `user_agent` | TEXT | Browser / OS fingerprint |
| `city` / `country` / `isp` | TEXT | Geolocation data |
| `latitude` / `longitude` | REAL | Map coordinates |

### `login_attempts`
| Column | Type | Description |
|--------|------|-------------|
| `id` | INTEGER | Auto-increment primary key |
| `timestamp` | TEXT | Attempt time in IST |
| `username` / `password` | TEXT | Captured credentials |
| `ip_address` | TEXT | Attacker IP |
| `user_agent` | TEXT | Browser fingerprint |
| `city` / `country` | TEXT | Geolocation |
| `is_brute_force` | INTEGER | 1 if flagged (5+ attempts / 10 min) |
| `latitude` / `longitude` | REAL | Map coordinates |

---

## ⚙️ Configuration

### Environment Variables (`.env`)

| Variable | Required | Description |
|----------|----------|-------------|
| `GMAIL_USER` | No | Gmail address for sending alerts |
| `GMAIL_PASSWORD` | No | Gmail App Password ([create one here](https://support.google.com/accounts/answer/185833)) |
| `ALERT_RECIPIENT` | No | Email to receive alerts |
| `FLASK_HOST` | No | Flask bind address (default: `0.0.0.0`) |
| `FLASK_PORT` | No | Flask port (default: `5000`) |
| `CANARY_BASE_URL` | No | Base URL for canary tokens (default: `http://localhost:5000`) |

> **Note**: If email credentials are not configured, alerts are silently skipped — the system works perfectly without them.

---

## 🔑 Key Design Decisions

- **All timestamps in IST** (Indian Standard Time, UTC+5:30) for consistency
- **All modules share a single SQLite file** (`deception_ids.db`) for unified querying
- **Canary URLs embedded as plain text** in decoy files — triggers on human or script access
- **Brute force threshold**: 5+ login attempts from the same IP within 10 minutes
- **No-cache headers** on canary responses to ensure repeat triggers
- **Dashboard handles empty databases** gracefully — no crashes on fresh installs

---

## 🛠️ Tech Stack

| Component | Technology |
|-----------|------------|
| Backend | Python, Flask |
| Database | SQLite (via `sqlite3`) |
| Dashboard | Streamlit, PyDeck, Pandas |
| File Monitoring | Watchdog |
| Geolocation | ip-api.com (free, no key) |
| Email Alerts | Python `smtplib` + Gmail SMTP |
| Styling | Bootstrap 4, Custom CSS |

---

## ⚠️ Security Disclaimer

> **This project is for educational and authorized security testing purposes only.**
>
> Deploy only on systems you own or have explicit permission to test. The fake credentials and decoy files are intentionally realistic but completely fabricated. Unauthorized use of deception techniques may violate applicable laws and regulations.
>
> **Never deploy in production environments without proper authorization.**

---

## 🤝 Contributing

Contributions are welcome! Here's how you can help:

1. **Fork** the repository
2. **Create** a feature branch (`git checkout -b feature/amazing-feature`)
3. **Commit** your changes (`git commit -m 'Add amazing feature'`)
4. **Push** to the branch (`git push origin feature/amazing-feature`)
5. **Open** a Pull Request

---

## 📜 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

<div align="center">

**Built with 🛡️ for cybersecurity education and research**

*If this project helped you, consider giving it a ⭐*

</div>
