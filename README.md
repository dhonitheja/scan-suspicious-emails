# Scan Suspicious Emails — Agent Skills

A pair of modular Antigravity / Claude-compatible agent skills for scanning emails from IMAP mailboxes or local `.eml`/`.mbox` exports and auditing them for phishing, spoofing, suspicious links, and risky attachments.

## Included Skills

- **`email-scanner`** (`email-scanner/SKILL.md`, `email-scanner/scripts/scan_emails.py`)  
  Fetches, searches, and triages emails from IMAP (`Gmail`, `Outlook`, `iCloud`, `Fastmail`, custom IMAP) or local `.eml`/`.mbox` files using only the Python standard library.
- **`email-security-scan`** (`email-security-scan/SKILL.md`, `email-security-scan/scripts/security_audit.py`)  
  Audits `.eml` files or `scan_emails.py` JSON output for SPF/DKIM/DMARC failures, `Reply-To` / `Return-Path` / display-name spoofing, IP-literal or punycode URLs, URL shorteners, risky/double-extension attachments, and urgency cues.

## Installation

Copy both skill folders into your global skills directory (`~/.gemini/config/skills/` or `~/.agents/skills/`):

```powershell
Copy-Item -Recurse email-scanner, email-security-scan "$env:USERPROFILE\.gemini\config\skills\"
```

## Quick Usage

### 1. One-Step Scan & Notify by Mail ID (Recommended)
Scan a mailbox (`--email`) and/or filter for a specific sender (`--target-sender`), then notify automatically when suspicious emails are found:
```powershell
$env:EMAIL_PASSWORD = "your-app-password"
python email-security-scan/scripts/scan_and_notify.py --email you@gmail.com --days 7 --notify-desktop --notify-self
```
Or filter for a specific sender mail ID on local `.eml` files:
```powershell
python email-security-scan/scripts/scan_and_notify.py --source eml --path ./emails --target-sender attacker@evil-domain.xyz --notify-desktop
```

### 2. Scan local `.eml` files (Two-Step)
```powershell
python email-scanner/scripts/scan_emails.py --source eml --path ./emails --format json > scan.json
python email-security-scan/scripts/security_audit.py --input scan.json --format markdown
```

### 2. Scan an IMAP mailbox and notify on suspicious emails
Set environment variables (use an App Password for Gmail/iCloud with 2FA):
```powershell
$env:EMAIL_ADDRESS = "you@gmail.com"
$env:EMAIL_PASSWORD = "your-app-password"
python email-scanner/scripts/scan_emails.py --source imap --days 7 --limit 50 --format json > scan.json
python email-security-scan/scripts/security_audit.py --input scan.json --format markdown --notify-desktop --notify-threshold HIGH
```

Post-scan notification flags on `security_audit.py`:
- `--notify-desktop`: Show a Windows desktop alert when suspicious emails are found.
- `--notify-webhook <url>` (or `ALERT_WEBHOOK_URL`): Post a JSON alert to Slack, Discord, or any webhook.
- `--notify-email <recipient>` (or `ALERT_EMAIL_TO`): Send an SMTP alert email using `EMAIL_ADDRESS` / `EMAIL_PASSWORD` (and optional `EMAIL_SMTP_HOST` / `EMAIL_SMTP_PORT`).
- `--notify-threshold MEDIUM|HIGH|CRITICAL` (default: `HIGH`).
