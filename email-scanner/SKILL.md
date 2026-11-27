---
name: email-scanner
description: >-
  Scan, fetch, search, and triage emails from IMAP servers (Gmail, Outlook,
  custom IMAP) or local .eml/.mbox exports. Use when the user asks to scan
  their inbox, summarize unread or recent emails, search for messages, extract
  action items/invoices/receipts, or produce an inbox digest.
---

# Email Scanner

Scan and triage emails from IMAP mailboxes or local `.eml`/`.mbox` files using
the bundled standard-library Python script
[scan_emails.py](./scripts/scan_emails.py).

## Prerequisites & Credentials

For **local `.eml` or `.mbox` files**, no credentials are required.

For **IMAP** (Gmail, Outlook/Office 365, iCloud, Fastmail, custom IMAP), read
credentials from environment variables—never hardcode passwords or tokens:

- `EMAIL_ADDRESS`: Full email address (e.g., `you@gmail.com`)
- `EMAIL_PASSWORD`: App Password (recommended for Gmail/iCloud with 2FA) or account password
- `EMAIL_IMAP_HOST`: IMAP server hostname (auto-inferred for `gmail.com` -> `imap.gmail.com`, `outlook.com`/`hotmail.com`/`live.com` -> `outlook.office365.com`, `icloud.com` -> `imap.mail.me.com`, `yahoo.com` -> `imap.mail.yahoo.com`)
- `EMAIL_IMAP_PORT`: Optional, defaults to `993` (IMAP over SSL)

If credentials are missing when scanning a live mailbox, ask the user to set
those environment variables in their shell or `.env` file and re-run.

## Workflow

1. **Choose source & scope**:
   - Local files: `--source eml --path <file_or_dir>` or `--source mbox --path <file.mbox>`
   - Live IMAP: `--source imap --days 7 --limit 50` (add `--unread-only` for triage)
2. **Run the scanner**:
   - JSON output (for further filtering or passing to `email-security-scan`):
     `py ./scripts/scan_emails.py --source imap --days 7 --limit 50 --format json`
   - Markdown digest (for quick human review):
     `py ./scripts/scan_emails.py --source eml --path ./emails --format markdown`
3. **Triage & Summarize**:
   Group the extracted results for the user into:
   - **Urgent / Action Required** (deadlines, replies needed, failed payments)
   - **Security & Account Alerts** (logins, 2FA, password resets — hand off to `email-security-scan` if suspicious)
   - **Invoices, Receipts & Bills** (extract vendor, amount, due date)
   - **Newsletters & Automated Notifications** (summarize briefly or recommend archiving)
4. **Validation**:
   Confirm the script exits with code `0` and check the reported `total_scanned`
   count before presenting results. If IMAP connection fails in a sandboxed
   shell due to network restrictions, retry the command outside the sandbox.
