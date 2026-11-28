---
name: email-security-scan
description: >-
  Audit emails for phishing, spoofing, suspicious links, and dangerous
  attachments. Use when the user asks to check if an email is phishing or
  safe, audit email headers (SPF/DKIM/DMARC), or scan an inbox/export for
  security threats.
---

# Email Security Scan

Analyze email headers, URLs, and attachments for phishing, spoofing, and
malware indicators using [security_audit.py](./scripts/security_audit.py).

## Workflow

### Quick One-Step Scan & Notify (Recommended)
To scan a specific mailbox (or filter by a target mail ID), audit for threats,
and notify automatically in one command using
[scan_and_notify.py](./scripts/scan_and_notify.py):

```powershell
python ./scripts/scan_and_notify.py --email you@gmail.com --days 7 --notify-desktop --notify-self
```

Optional flags:
- `--target-sender suspicious@domain.com`: Filter for a specific sender/mail ID.
- `--prompt-password`: Securely prompt for `EMAIL_PASSWORD` if not set in the environment.
- `--source eml --path <file_or_dir>`: Scan local `.eml` files instead of IMAP.

### Two-Step Pipeline
1. **Obtain parsed email JSON or `.eml` files**:
   - Either point directly at an `.eml` file or directory (`--eml <path>`), or
   - Pipe/pass JSON output from `email-scanner` (`--input scan.json`).
2. **Run the security audit**:
   ```powershell
   python ./scripts/security_audit.py --eml <file_or_dir> --format markdown
   ```
   Or from `email-scanner` JSON output:
   ```powershell
   python ./scripts/security_audit.py --input scan.json --format json
   ```
3. **Review Findings**:
   The script scores each message (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) across:
   - **Authentication & Spoofing**: `Authentication-Results` (`spf=fail`, `dkim=fail`, `dmarc=fail`), `From` vs `Return-Path` / `Reply-To` domain mismatch, and display-name impersonation.
   - **Suspicious URLs**: IP-literal URLs, punycode (`xn--`), URL shorteners, non-HTTPS login/verify links, and excessive subdomains.
   - **Risky Attachments**: Executable/script extensions (`.exe`, `.scr`, `.js`, `.vbs`, `.hta`, `.bat`, `.ps1`, `.iso`), double extensions (e.g., `invoice.pdf.exe`), and macro-enabled Office files (`.docm`, `.xlsm`).
   - **Social Engineering Cues**: Urgent credential/payment pressure combined with external links.
4. **Post-Scan Notifications (Optional)**:
   Trigger alerts automatically whenever any email meets `--notify-threshold` (`MEDIUM`, `HIGH`, or `CRITICAL`; default `HIGH`):
   - **Desktop toast (Windows)**: `--notify-desktop`
   - **Webhook (Slack / Discord / Teams / custom)**: `--notify-webhook <url>` or `ALERT_WEBHOOK_URL`
   - **Email alert (SMTP)**: `--notify-email <recipient>` or `ALERT_EMAIL_TO` (uses `EMAIL_ADDRESS`, `EMAIL_PASSWORD`, and optional `EMAIL_SMTP_HOST` / `EMAIL_SMTP_PORT`)
5. **Report Clearly**:
   Present `CRITICAL` and `HIGH` risk emails first with concrete evidence (exact
   mismatched domains, flagged URLs, or attachment filenames) and recommend
   action (do not click links/open attachments, verify via official channel).
