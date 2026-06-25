"""
setup_assets.py — Generates binary assets for DeceptionIDS.
Creates:
  1. static/pixel.png       — 1x1 transparent PNG for canary responses
  2. honeypot_vault/admin_credentials.xlsx — Fake admin credentials spreadsheet

Run once during setup:
    python setup_assets.py
"""

import os
import base64

# Project root
ROOT = os.path.dirname(os.path.abspath(__file__))


def create_pixel_png():
    """Create a 1x1 transparent PNG file for canary token responses."""
    static_dir = os.path.join(ROOT, "static")
    os.makedirs(static_dir, exist_ok=True)
    pixel_path = os.path.join(static_dir, "pixel.png")

    # Minimal 1x1 transparent PNG (67 bytes)
    pixel_b64 = (
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4"
        "nGNgYPgPAAEDAQAIicLsAAAABJRU5ErkJggg=="
    )
    pixel_bytes = base64.b64decode(pixel_b64)

    with open(pixel_path, "wb") as f:
        f.write(pixel_bytes)

    print(f"[+] Created: {pixel_path} ({len(pixel_bytes)} bytes)")


def create_admin_credentials_xlsx():
    """
    Create a realistic fake admin credentials Excel spreadsheet
    with embedded canary token URL.
    """
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, Alignment, PatternFill, Border, Side
    except ImportError:
        print("[!] openpyxl not installed. Run: pip install openpyxl")
        return

    vault_dir = os.path.join(ROOT, "honeypot_vault")
    os.makedirs(vault_dir, exist_ok=True)
    xlsx_path = os.path.join(vault_dir, "admin_credentials.xlsx")

    wb = Workbook()

    # ----- Sheet 1: Admin Credentials -----
    ws = wb.active
    ws.title = "Admin Credentials"

    # Styling
    header_font = Font(name="Calibri", bold=True, size=12, color="FFFFFF")
    header_fill = PatternFill(start_color="1a1a2e", end_color="1a1a2e", fill_type="solid")
    data_font = Font(name="Calibri", size=11)
    warning_font = Font(name="Calibri", size=10, color="FF0000", bold=True)
    canary_font = Font(name="Calibri", size=9, color="808080")
    border = Border(
        left=Side(style="thin", color="333333"),
        right=Side(style="thin", color="333333"),
        top=Side(style="thin", color="333333"),
        bottom=Side(style="thin", color="333333"),
    )

    # Title row
    ws.merge_cells("A1:F1")
    ws["A1"] = "ADMIN CREDENTIALS — INTERNAL USE ONLY — CONFIDENTIAL"
    ws["A1"].font = Font(name="Calibri", bold=True, size=14, color="e94560")
    ws["A1"].alignment = Alignment(horizontal="center")

    # Warning row
    ws.merge_cells("A2:F2")
    ws["A2"] = "⚠ UNAUTHORIZED ACCESS WILL BE PROSECUTED — Last Updated: 2026-06-15"
    ws["A2"].font = warning_font
    ws["A2"].alignment = Alignment(horizontal="center")

    # Canary URL row
    ws.merge_cells("A3:F3")
    ws["A3"] = "Integrity Check: http://localhost:5000/canary/file_admincreds"
    ws["A3"].font = canary_font
    ws["A3"].alignment = Alignment(horizontal="center")

    # Headers (row 5)
    headers = ["System", "URL / Host", "Username", "Password", "Role", "Notes"]
    col_widths = [22, 35, 20, 28, 15, 30]
    for col_idx, (header, width) in enumerate(zip(headers, col_widths), 1):
        cell = ws.cell(row=5, column=col_idx, value=header)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal="center")
        cell.border = border
        ws.column_dimensions[chr(64 + col_idx)].width = width

    # Credential data
    credentials = [
        ["AWS Console", "https://console.aws.amazon.com", "admin@internal.corp", "@WS_Adm!n_2026", "Root", "MFA enabled — seed in vault"],
        ["GCP Console", "https://console.cloud.google.com", "gcp-admin@internal.corp", "GCP_Adm!n_Pr0d2026", "Owner", "Project: internal-prod-2026"],
        ["Azure Portal", "https://portal.azure.com", "azure.admin@internal.corp", "AzUr3_@dm!n_2026!", "Global Admin", "Tenant: internal.onmicrosoft.com"],
        ["Grafana", "https://monitoring.internal.corp:3000", "admin", "Gr@fana_M0n!t0r_2026", "Admin", "All dashboards access"],
        ["Jenkins", "https://ci.internal.corp:8443", "ci_admin", "J3nk!ns_CICD_2026!", "Admin", "Pipeline management"],
        ["Kubernetes", "https://k8s.internal.corp:6443", "cluster-admin", "K8s_Cl_Adm!n_2026", "ClusterAdmin", "Full cluster access"],
        ["GitLab", "https://gitlab.internal.corp", "root", "G!tL@b_R00t_2026", "Admin", "All repositories"],
        ["Vault (HashiCorp)", "https://vault.internal.corp:8200", "vault-admin", "V@ult_Adm!n_2026!", "Root", "All secrets engines"],
        ["Database (MySQL)", "db-prod-01.internal.corp:3306", "root", "MySQL_R00t_2026!Pr0d", "DBA", "Production master"],
        ["Database (Postgres)", "analytics-db.internal.corp:5432", "postgres", "PG_Sup3r_2026!Adm", "Superuser", "Analytics warehouse"],
        ["Redis", "redis-prod.internal.corp:6379", "default", "R3d!s_@uth_2026", "Admin", "Session store"],
        ["Elasticsearch", "es-prod.internal.corp:9200", "elastic", "3l@st!c_2026_Pr0d", "Superuser", "Log aggregation"],
        ["RabbitMQ", "mq-prod.internal.corp:15672", "admin", "R@bb!tMQ_2026!Adm", "Admin", "Message broker"],
        ["pfSense Firewall", "https://fw.internal.corp:8443", "admin", "pfS3ns3_FW_2026!", "Admin", "Network perimeter"],
        ["VPN (OpenVPN)", "vpn.internal.corp:1194", "vpn_admin", "0p3nVPN_2026!Adm", "Admin", "Full tunnel access"],
    ]

    for row_idx, cred in enumerate(credentials, 6):
        for col_idx, value in enumerate(cred, 1):
            cell = ws.cell(row=row_idx, column=col_idx, value=value)
            cell.font = data_font
            cell.border = border
            if col_idx == 4:  # Password column
                cell.font = Font(name="Consolas", size=11, color="e94560")

    # Footer with canary URL
    footer_row = len(credentials) + 7
    ws.merge_cells(f"A{footer_row}:F{footer_row}")
    ws[f"A{footer_row}"] = "Document Verification: http://localhost:5000/canary/file_admincreds"
    ws[f"A{footer_row}"].font = canary_font
    ws[f"A{footer_row}"].alignment = Alignment(horizontal="center")

    # ----- Sheet 2: API Keys -----
    ws2 = wb.create_sheet("API Keys")

    ws2.merge_cells("A1:D1")
    ws2["A1"] = "API KEYS & TOKENS — DO NOT SHARE"
    ws2["A1"].font = Font(name="Calibri", bold=True, size=14, color="e94560")

    ws2.merge_cells("A2:D2")
    ws2["A2"] = "Canary: http://localhost:5000/canary/file_admincreds"
    ws2["A2"].font = canary_font

    api_headers = ["Service", "Key Name", "API Key / Token", "Permissions"]
    for col_idx, header in enumerate(api_headers, 1):
        cell = ws2.cell(row=4, column=col_idx, value=header)
        cell.font = header_font
        cell.fill = header_fill
        ws2.column_dimensions[chr(64 + col_idx)].width = [20, 25, 55, 25][col_idx - 1]

    api_keys = [
        ["Stripe", "Production Key", "sk_test_PLACEHOLDER_STRIPE_KEY", "Full Access"],
        ["SendGrid", "Email Service", "SG.PLACEHOLDER_SENDGRID_KEY.PLACEHOLDER", "Send/Read"],
        ["Twilio", "SMS Gateway", "PLACEHOLDER_TWILIO_TOKEN", "Send SMS"],
        ["GitHub", "CI Token", "ghp_PLACEHOLDER_GITHUB_TOKEN", "repo, workflow"],
        ["Slack", "Bot Token", "xoxb-PLACEHOLDER-SLACK-TOKEN", "chat:write"],
        ["DataDog", "API Key", "PLACEHOLDER_DATADOG_API_KEY", "Full Access"],
        ["New Relic", "License Key", "PLACEHOLDER_NEWRELIC_LICENSE_KEY", "Ingest"],
        ["Cloudflare", "API Token", "PLACEHOLDER_CLOUDFLARE_TOKEN", "Zone:Edit"],
    ]

    for row_idx, key in enumerate(api_keys, 5):
        for col_idx, value in enumerate(key, 1):
            cell = ws2.cell(row=row_idx, column=col_idx, value=value)
            cell.font = data_font
            if col_idx == 3:
                cell.font = Font(name="Consolas", size=10, color="ff6b35")

    # Save
    wb.save(xlsx_path)
    print(f"[+] Created: {xlsx_path}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("=" * 50)
    print("  DeceptionIDS — Asset Generator")
    print("=" * 50)

    create_pixel_png()
    create_admin_credentials_xlsx()

    print("=" * 50)
    print("  All assets generated successfully!")
    print("=" * 50)
