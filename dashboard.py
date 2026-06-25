"""
dashboard.py — Streamlit Telemetry Dashboard for DeceptionIDS (Module 4).
Real-time monitoring dashboard showing attack events, geolocation map,
statistics, and brute force detection.

Run with:
    streamlit run dashboard.py
"""

import os
import sys
import time
import pandas as pd
import pydeck as pdk
import streamlit as st
from datetime import datetime, timezone, timedelta

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from database import (
    init_db,
    get_all_events,
    get_honey_file_events,
    get_canary_events,
    get_login_attempts,
    get_brute_force_ips,
    get_attack_stats,
    get_geo_data,
)

# Indian Standard Time
IST = timezone(timedelta(hours=5, minutes=30))

# ---------------------------------------------------------------------------
# Page Configuration
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="DeceptionIDS — Threat Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Custom CSS — Dark cybersecurity theme
# ---------------------------------------------------------------------------

st.markdown("""
<style>
    /* Import Google Font */
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap');

    /* Root variables */
    :root {
        --bg-primary: #0a0e1a;
        --bg-secondary: #0f1629;
        --bg-card: #131a2e;
        --border-color: rgba(30, 144, 255, 0.12);
        --text-primary: #e0e8f5;
        --text-secondary: #6a7a9a;
        --accent-blue: #1e90ff;
        --accent-red: #e94560;
        --accent-orange: #ff6b35;
        --accent-green: #00d4aa;
        --accent-purple: #a855f7;
    }

    /* Main app background */
    .stApp {
        background: var(--bg-primary) !important;
    }

    /* Sidebar */
    section[data-testid="stSidebar"] {
        background: var(--bg-secondary) !important;
        border-right: 1px solid var(--border-color) !important;
    }

    section[data-testid="stSidebar"] .stMarkdown p,
    section[data-testid="stSidebar"] .stMarkdown li,
    section[data-testid="stSidebar"] .stMarkdown h1,
    section[data-testid="stSidebar"] .stMarkdown h2,
    section[data-testid="stSidebar"] .stMarkdown h3 {
        color: var(--text-primary) !important;
    }

    /* Header styling */
    .main-header {
        background: linear-gradient(135deg, rgba(30, 144, 255, 0.08), rgba(233, 69, 96, 0.05));
        border: 1px solid var(--border-color);
        border-radius: 16px;
        padding: 28px 32px;
        margin-bottom: 24px;
        position: relative;
        overflow: hidden;
    }

    .main-header::before {
        content: '';
        position: absolute;
        top: 0;
        left: 0;
        right: 0;
        height: 3px;
        background: linear-gradient(90deg, var(--accent-blue), var(--accent-red), var(--accent-purple));
    }

    .main-header h1 {
        color: #ffffff !important;
        font-family: 'Inter', sans-serif !important;
        font-weight: 800 !important;
        font-size: 28px !important;
        margin: 0 0 6px 0 !important;
        letter-spacing: -0.5px;
    }

    .main-header p {
        color: var(--text-secondary) !important;
        font-size: 14px !important;
        margin: 0 !important;
    }

    /* Metric cards */
    .metric-card {
        background: var(--bg-card);
        border: 1px solid var(--border-color);
        border-radius: 14px;
        padding: 22px 24px;
        text-align: center;
        transition: all 0.3s ease;
        position: relative;
        overflow: hidden;
    }

    .metric-card:hover {
        border-color: rgba(30, 144, 255, 0.3);
        transform: translateY(-2px);
        box-shadow: 0 8px 25px rgba(0, 0, 0, 0.3);
    }

    .metric-card .metric-value {
        font-family: 'JetBrains Mono', monospace;
        font-size: 36px;
        font-weight: 700;
        margin: 8px 0 4px 0;
        background: linear-gradient(135deg, #ffffff, #a0b8d8);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
    }

    .metric-card .metric-label {
        color: var(--text-secondary);
        font-size: 12px;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 1.5px;
    }

    .metric-card .metric-icon {
        font-size: 24px;
    }

    /* Section headers */
    .section-header {
        color: #ffffff !important;
        font-family: 'Inter', sans-serif !important;
        font-weight: 700 !important;
        font-size: 20px !important;
        margin: 32px 0 16px 0 !important;
        padding-bottom: 12px;
        border-bottom: 1px solid var(--border-color);
        display: flex;
        align-items: center;
        gap: 10px;
    }

    /* Alert feed table */
    .event-row {
        background: var(--bg-card);
        border: 1px solid var(--border-color);
        border-radius: 10px;
        padding: 14px 18px;
        margin-bottom: 8px;
        display: flex;
        align-items: center;
        gap: 14px;
        transition: all 0.2s ease;
    }

    .event-row:hover {
        border-color: rgba(30, 144, 255, 0.25);
        background: rgba(19, 26, 46, 0.8);
    }

    .severity-high {
        border-left: 3px solid var(--accent-red) !important;
    }

    .severity-medium {
        border-left: 3px solid var(--accent-orange) !important;
    }

    .severity-low {
        border-left: 3px solid var(--accent-blue) !important;
    }

    .event-badge {
        display: inline-block;
        padding: 3px 10px;
        border-radius: 6px;
        font-size: 11px;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }

    .badge-red { background: rgba(233, 69, 96, 0.15); color: var(--accent-red); }
    .badge-orange { background: rgba(255, 107, 53, 0.15); color: var(--accent-orange); }
    .badge-blue { background: rgba(30, 144, 255, 0.15); color: var(--accent-blue); }
    .badge-green { background: rgba(0, 212, 170, 0.15); color: var(--accent-green); }

    /* Status indicator */
    .status-live {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        background: rgba(0, 212, 170, 0.1);
        border: 1px solid rgba(0, 212, 170, 0.2);
        border-radius: 20px;
        padding: 4px 14px;
        font-size: 12px;
        font-weight: 600;
        color: var(--accent-green);
    }

    .status-live::before {
        content: '';
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background: var(--accent-green);
        animation: pulse 2s ease-in-out infinite;
    }

    @keyframes pulse {
        0%, 100% { opacity: 1; box-shadow: 0 0 0 0 rgba(0, 212, 170, 0.4); }
        50% { opacity: 0.7; box-shadow: 0 0 0 6px rgba(0, 212, 170, 0); }
    }

    /* Dataframe styling */
    .stDataFrame {
        border-radius: 12px !important;
        overflow: hidden !important;
    }

    /* Map container */
    .map-container {
        border-radius: 14px;
        overflow: hidden;
        border: 1px solid var(--border-color);
    }

    /* Empty state */
    .empty-state {
        text-align: center;
        padding: 48px 24px;
        color: var(--text-secondary);
        background: var(--bg-card);
        border: 1px dashed rgba(30, 144, 255, 0.15);
        border-radius: 14px;
    }

    .empty-state .empty-icon {
        font-size: 48px;
        margin-bottom: 12px;
    }

    /* Hide Streamlit branding */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
    header[data-testid="stHeader"] {background: transparent !important;}
</style>
""", unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Initialize Database
# ---------------------------------------------------------------------------

init_db()


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------

with st.sidebar:
    st.markdown("""
    <div style="text-align:center; padding: 16px 0 24px 0;">
        <div style="font-size: 42px; margin-bottom: 8px;">🛡️</div>
        <h2 style="margin:0; font-size:20px; font-weight:800; letter-spacing:-0.5px;">DeceptionIDS</h2>
        <p style="margin:4px 0 0 0; font-size:12px; color:#5a6a8a;">Deception-Based Intrusion Detection</p>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("---")

    # Auto-refresh control
    auto_refresh = st.toggle("🔄 Auto-Refresh (10s)", value=True)
    refresh_rate = st.slider("Refresh Rate (seconds)", 5, 60, 10, disabled=not auto_refresh)

    st.markdown("---")

    # Navigation
    st.markdown("### 📋 Navigation")
    section = st.radio(
        "Go to section:",
        ["🔴 Live Alert Feed", "🗺️ Attacker Map", "📊 Attack Statistics", "🔓 Brute Force Detector"],
        label_visibility="collapsed"
    )

    st.markdown("---")

    # System status
    current_time = datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")
    st.markdown(f"""
    <div style="padding:12px; background:rgba(10,14,26,0.5); border-radius:10px; border:1px solid rgba(30,144,255,0.1);">
        <p style="margin:0 0 8px 0; font-size:11px; color:#5a6a8a; text-transform:uppercase; letter-spacing:1px;">System Status</p>
        <div style="display:flex; align-items:center; gap:8px; margin-bottom:6px;">
            <div style="width:8px;height:8px;border-radius:50%;background:#00d4aa;"></div>
            <span style="font-size:13px; color:#00d4aa; font-weight:600;">Operational</span>
        </div>
        <p style="margin:0; font-size:11px; color:#3a4a6a;">🕐 {current_time} IST</p>
    </div>
    """, unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Header
# ---------------------------------------------------------------------------

st.markdown("""
<div class="main-header">
    <h1>🛡️ Threat Intelligence Dashboard</h1>
    <p>Real-time monitoring of honeypot triggers, canary tokens, and unauthorized access attempts</p>
    <div style="position:absolute; top:28px; right:32px;">
        <span class="status-live">LIVE MONITORING</span>
    </div>
</div>
""", unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Top Metrics Row
# ---------------------------------------------------------------------------

stats = get_attack_stats()

col1, col2, col3, col4, col5 = st.columns(5)

with col1:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-icon">📅</div>
        <div class="metric-value">{stats['today']}</div>
        <div class="metric-label">Events Today</div>
    </div>
    """, unsafe_allow_html=True)

with col2:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-icon">📆</div>
        <div class="metric-value">{stats['this_week']}</div>
        <div class="metric-label">This Week</div>
    </div>
    """, unsafe_allow_html=True)

with col3:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-icon">📈</div>
        <div class="metric-value">{stats['all_time']}</div>
        <div class="metric-label">All Time</div>
    </div>
    """, unsafe_allow_html=True)

with col4:
    brute_force_count = len(get_brute_force_ips())
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-icon">🔴</div>
        <div class="metric-value">{brute_force_count}</div>
        <div class="metric-label">Brute Force IPs</div>
    </div>
    """, unsafe_allow_html=True)

with col5:
    by_type = stats.get('by_type', {})
    canary_count = by_type.get('Canary Token', 0)
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-icon">🐦</div>
        <div class="metric-value">{canary_count}</div>
        <div class="metric-label">Canary Triggers</div>
    </div>
    """, unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# SECTION 1 — LIVE ALERT FEED
# ---------------------------------------------------------------------------

if section == "🔴 Live Alert Feed":
    st.markdown('<div class="section-header">🔴 Live Alert Feed</div>', unsafe_allow_html=True)

    events = get_all_events(limit=100)

    if not events:
        st.markdown("""
        <div class="empty-state">
            <div class="empty-icon">🔍</div>
            <h3 style="color:#8892a8; margin:0 0 8px 0;">No Events Detected</h3>
            <p style="margin:0; font-size:13px;">The system is monitoring. Events will appear here when detected.</p>
        </div>
        """, unsafe_allow_html=True)
    else:
        for event in events:
            source = event.get('source', 'unknown')
            event_type = event.get('event_type', 'unknown')
            timestamp = event.get('timestamp', 'N/A')
            detail = event.get('detail', 'N/A')
            ip = event.get('ip_address', '')
            location = ""
            if event.get('city') and event.get('country'):
                location = f"{event['city']}, {event['country']}"

            # Determine severity and styling
            if event_type in ('brute_force_login', 'deleted'):
                severity_class = "severity-high"
                badge_class = "badge-red"
                icon = "🔴"
            elif source in ('canary', 'honey_file'):
                severity_class = "severity-medium"
                badge_class = "badge-orange"
                icon = "🟡"
            else:
                severity_class = "severity-low"
                badge_class = "badge-blue"
                icon = "🔵"

            # Source label
            source_labels = {
                'honey_file': 'HONEY FILE',
                'canary': 'CANARY TOKEN',
                'login': 'LOGIN ATTEMPT'
            }
            source_label = source_labels.get(source, source.upper())

            ip_display = f" | 🌐 {ip}" if ip else ""
            loc_display = f" | 📍 {location}" if location else ""

            st.markdown(f"""
            <div class="event-row {severity_class}">
                <span style="font-size:20px;">{icon}</span>
                <div style="flex:1;">
                    <div style="display:flex; align-items:center; gap:10px; margin-bottom:4px;">
                        <span class="event-badge {badge_class}">{source_label}</span>
                        <span style="color:#3a4a6a; font-size:12px; font-family:'JetBrains Mono',monospace;">{timestamp}</span>
                    </div>
                    <div style="color:#c0c8d8; font-size:14px;">
                        <strong>{event_type}</strong> — {detail}{ip_display}{loc_display}
                    </div>
                </div>
            </div>
            """, unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# SECTION 2 — ATTACKER MAP
# ---------------------------------------------------------------------------

elif section == "🗺️ Attacker Map":
    st.markdown('<div class="section-header">🗺️ Attacker Geolocation Map</div>', unsafe_allow_html=True)

    geo_data = get_geo_data()

    if not geo_data:
        st.markdown("""
        <div class="empty-state">
            <div class="empty-icon">🗺️</div>
            <h3 style="color:#8892a8; margin:0 0 8px 0;">No Geolocation Data</h3>
            <p style="margin:0; font-size:13px;">Attacker locations will be plotted here when canary tokens or login attempts are triggered from external IPs.</p>
        </div>
        """, unsafe_allow_html=True)
    else:
        df_geo = pd.DataFrame(geo_data)

        # Filter valid lat/lon
        df_geo = df_geo.dropna(subset=["latitude", "longitude"])
        df_geo = df_geo.rename(columns={"latitude": "lat", "longitude": "lon"})

        if df_geo.empty:
            st.markdown("""
            <div class="empty-state">
                <div class="empty-icon">📍</div>
                <h3 style="color:#8892a8; margin:0 0 8px 0;">No Valid Coordinates</h3>
                <p style="margin:0; font-size:13px;">Events have been detected but geolocation coordinates are not available (localhost connections).</p>
            </div>
            """, unsafe_allow_html=True)
        else:
            # Color coding by event type
            color_map = {
                "Canary Ping": [255, 107, 53, 180],
                "Login Attempt": [30, 144, 255, 180],
                "Brute Force": [233, 69, 96, 220],
            }
            df_geo["color"] = df_geo["event_type"].map(
                lambda x: color_map.get(x, [100, 100, 100, 150])
            )

            # PyDeck map
            layer = pdk.Layer(
                "ScatterplotLayer",
                data=df_geo,
                get_position=["lon", "lat"],
                get_color="color",
                get_radius=80000,
                pickable=True,
                auto_highlight=True,
                opacity=0.8,
            )

            view_state = pdk.ViewState(
                latitude=df_geo["lat"].mean(),
                longitude=df_geo["lon"].mean(),
                zoom=2,
                pitch=30,
            )

            tooltip = {
                "html": """
                <div style="background:#131a2e;padding:12px 16px;border-radius:10px;border:1px solid rgba(30,144,255,0.2);font-family:Inter,sans-serif;">
                    <div style="font-size:14px;font-weight:700;color:#fff;margin-bottom:6px;">🌐 {ip_address}</div>
                    <div style="font-size:12px;color:#8892a8;">📍 {city}, {country}</div>
                    <div style="font-size:12px;color:#8892a8;">⚡ {event_type}</div>
                </div>
                """,
                "style": {"background": "transparent", "border": "none"},
            }

            deck = pdk.Deck(
                layers=[layer],
                initial_view_state=view_state,
                tooltip=tooltip,
                map_style="mapbox://styles/mapbox/dark-v11",
            )

            st.pydeck_chart(deck)

            # Legend
            col_l1, col_l2, col_l3, col_l4 = st.columns(4)
            with col_l1:
                st.markdown(f"<p style='color:#ff6b35;font-size:13px;'>🟠 Canary Ping ({len(df_geo[df_geo['event_type']=='Canary Ping'])})</p>", unsafe_allow_html=True)
            with col_l2:
                st.markdown(f"<p style='color:#1e90ff;font-size:13px;'>🔵 Login Attempt ({len(df_geo[df_geo['event_type']=='Login Attempt'])})</p>", unsafe_allow_html=True)
            with col_l3:
                st.markdown(f"<p style='color:#e94560;font-size:13px;'>🔴 Brute Force ({len(df_geo[df_geo['event_type']=='Brute Force'])})</p>", unsafe_allow_html=True)
            with col_l4:
                st.markdown(f"<p style='color:#8892a8;font-size:13px;'>📊 Total Points: {len(df_geo)}</p>", unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# SECTION 3 — ATTACK STATISTICS
# ---------------------------------------------------------------------------

elif section == "📊 Attack Statistics":
    st.markdown('<div class="section-header">📊 Attack Statistics</div>', unsafe_allow_html=True)

    # Summary metrics in columns
    col_s1, col_s2, col_s3 = st.columns(3)
    with col_s1:
        st.metric("Events Today", stats['today'])
    with col_s2:
        st.metric("Events This Week", stats['this_week'])
    with col_s3:
        st.metric("All-Time Events", stats['all_time'])

    st.markdown("<br>", unsafe_allow_html=True)

    # Charts side by side
    chart_col1, chart_col2 = st.columns(2)

    with chart_col1:
        st.markdown("#### 📊 Attacks by Type")
        by_type = stats.get('by_type', {})
        if any(v > 0 for v in by_type.values()):
            df_type = pd.DataFrame({
                'Attack Type': list(by_type.keys()),
                'Count': list(by_type.values())
            })
            st.bar_chart(df_type.set_index('Attack Type'), color="#1e90ff")
        else:
            st.info("No attack data available yet.")

    with chart_col2:
        st.markdown("#### 📈 Attack Frequency (Last 24h)")
        hourly = stats.get('hourly', [])
        if hourly and any(h['count'] > 0 for h in hourly):
            df_hourly = pd.DataFrame(hourly)
            st.line_chart(df_hourly.set_index('hour'), color="#e94560")
        else:
            st.info("No attack data in the last 24 hours.")

    st.markdown("<br>", unsafe_allow_html=True)

    # Top attacker IPs
    st.markdown("#### 🏴‍☠️ Top 5 Attacker IPs")
    top_ips = stats.get('top_ips', [])
    if top_ips:
        df_ips = pd.DataFrame(top_ips)
        df_ips.columns = ['IP Address', 'Event Count']
        df_ips.index = range(1, len(df_ips) + 1)
        st.dataframe(df_ips, use_container_width=True)
    else:
        st.info("No attacker IPs recorded yet.")


# ---------------------------------------------------------------------------
# SECTION 4 — BRUTE FORCE DETECTOR
# ---------------------------------------------------------------------------

elif section == "🔓 Brute Force Detector":
    st.markdown('<div class="section-header">🔓 Brute Force Detector</div>', unsafe_allow_html=True)

    st.markdown("""
    <p style="color:#6a7a9a; font-size:14px; margin-bottom:20px;">
        IPs flagged for making <strong style="color:#e94560;">5 or more login attempts</strong> 
        within a <strong style="color:#e94560;">10-minute window</strong> are listed below.
    </p>
    """, unsafe_allow_html=True)

    brute_data = get_brute_force_ips()

    if not brute_data:
        st.markdown("""
        <div class="empty-state">
            <div class="empty-icon">✅</div>
            <h3 style="color:#00d4aa; margin:0 0 8px 0;">No Brute Force Attacks Detected</h3>
            <p style="margin:0; font-size:13px;">No IPs have exceeded the login attempt threshold.</p>
        </div>
        """, unsafe_allow_html=True)
    else:
        for entry in brute_data:
            ip = entry.get('ip_address', 'Unknown')
            count = entry.get('attempt_count', 0)
            first = entry.get('first_seen', 'N/A')
            last = entry.get('last_seen', 'N/A')
            usernames = entry.get('usernames_tried', 'N/A')
            location = ""
            if entry.get('city') and entry.get('country'):
                location = f"{entry['city']}, {entry['country']}"

            threat_level = "🔴 CRITICAL" if count >= 20 else ("🟠 HIGH" if count >= 10 else "🟡 ELEVATED")

            st.markdown(f"""
            <div class="event-row severity-high" style="flex-direction:column; align-items:stretch;">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
                    <div style="display:flex; align-items:center; gap:10px;">
                        <span style="font-size:20px;">🔓</span>
                        <span style="color:#fff; font-size:16px; font-weight:700; font-family:'JetBrains Mono',monospace;">{ip}</span>
                        {f'<span style="color:#5a6a8a; font-size:12px;">📍 {location}</span>' if location else ''}
                    </div>
                    <span class="event-badge badge-red">{threat_level} — {count} attempts</span>
                </div>
                <div style="display:grid; grid-template-columns:1fr 1fr 1fr; gap:12px;">
                    <div>
                        <div style="color:#5a6a8a; font-size:11px; text-transform:uppercase; letter-spacing:1px;">First Seen</div>
                        <div style="color:#c0c8d8; font-size:13px; font-family:'JetBrains Mono',monospace;">{first}</div>
                    </div>
                    <div>
                        <div style="color:#5a6a8a; font-size:11px; text-transform:uppercase; letter-spacing:1px;">Last Seen</div>
                        <div style="color:#c0c8d8; font-size:13px; font-family:'JetBrains Mono',monospace;">{last}</div>
                    </div>
                    <div>
                        <div style="color:#5a6a8a; font-size:11px; text-transform:uppercase; letter-spacing:1px;">Usernames Tried</div>
                        <div style="color:#e94560; font-size:13px;">{usernames}</div>
                    </div>
                </div>
            </div>
            """, unsafe_allow_html=True)

        # Summary table
        st.markdown("<br>", unsafe_allow_html=True)
        st.markdown("#### 📋 Summary Table")
        df_brute = pd.DataFrame(brute_data)
        display_cols = ['ip_address', 'attempt_count', 'first_seen', 'last_seen', 'usernames_tried']
        available_cols = [c for c in display_cols if c in df_brute.columns]
        if available_cols:
            df_display = df_brute[available_cols].copy()
            df_display.columns = ['IP Address', 'Attempts', 'First Seen', 'Last Seen', 'Usernames'][:len(available_cols)]
            st.dataframe(df_display, use_container_width=True)


# ---------------------------------------------------------------------------
# Auto-Refresh
# ---------------------------------------------------------------------------

if auto_refresh:
    time.sleep(refresh_rate)
    st.rerun()
