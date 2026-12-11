# CognitionX — AI Lead Response & Follow-Up MVP

A beginner-friendly local web app for AI-assisted lead capture, qualification, email drafting, and follow-up tracking. It is designed as a first demo for small web/marketing agencies.

## Features

- Add a lead with contact details, service, budget, timeline, and project description.
- Rule-based qualification works without a paid API key.
- Optional Groq API analysis with schema-constrained JSON output.
- Draft personalised first replies and follow-up emails.
- Save records in a local SQLite database.
- Edit a lead's status, draft, notes, do-not-contact flag, and follow-up date.
- See due and upcoming follow-ups when the app is open.
- Seed fictional demo leads and export leads to CSV.

## Important limits

- This is a local proof-of-concept, not a production-ready multi-user CRM.
- It does not send email automatically. Drafts must be reviewed and sent through a separate approved email process.
- Follow-up items appear when the app is opened/refreshed. No background scheduler or external reminder service is configured.
- Basic email syntax validation does not establish that a mailbox exists or that the recipient consented to contact.
- Before processing real client data or public deployment, add authentication, HTTPS, robust logging/monitoring, backup and retention procedures, appropriate access controls, and review applicable privacy and marketing requirements.
- The sample records use fictional names and `example.com` emails. Do not contact them.

## Run on Windows

1. Install Python 3.11 or 3.12 from https://www.python.org/downloads/ and select **Add Python to PATH** during setup.
2. Extract this project ZIP to a folder such as `C:\\Users\\YourName\\Documents\\cognitionx_ai`.
3. Open Command Prompt or PowerShell in that folder.
4. Create a virtual environment:

   ```powershell
   py -3.12 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

   If PowerShell blocks activation, use Command Prompt and run ` .venv\\Scripts\\activate.bat ` instead, or invoke `.venv\\Scripts\\python.exe` directly.

5. Install the dependencies:

   ```powershell
   python -m pip install --upgrade pip
   pip install -r requirements.txt
   ```

6. Start the application:

   ```powershell
   streamlit run app.py
   ```

7. Open the local URL printed by Streamlit, normally `http://localhost:8501`.
8. Open **Settings & demo** and click **Load demo leads** to inspect fictional records. Or use **Add lead** to create your own test enquiry.

## Enable optional Groq mode

1. Copy `.env.example` to `.env` in this folder.
2. Edit `.env` and set your key:

   ```text
   GROQ_API_KEY=your_real_key_here
   GROQ_MODEL=openai/gpt-oss-20b
   ```

3. Restart Streamlit. The Groq analysis option appears in **Add lead** when a key is detected.
4. Check current API limits and set sensible spending limits in your Groq account.
5. Never commit `.env`, expose it in a screenshot, or hard-code the key in source code.

The app uses Groq's OpenAI-compatible chat API with JSON-object output. If API analysis fails, it falls back to rule-based analysis and displays a warning.

## Run tests

From the project folder:

```powershell
python -m unittest discover -s tests -v
```

## Suggested demo flow

1. Click **Load demo leads**.
2. Open **Overview** to show key counts and statuses.
3. Open **Lead pipeline**, select a record, and show its score and email draft.
4. Edit a draft and change the status.
5. Open **Follow-ups** to show due/upcoming items.
6. Download the CSV export.
7. Explain that the first version is draft-only and requires human review.

## Next product milestones

1. Add explicit source/consent fields and duplicate detection.
2. Add test and production environments with error alerts and retries.
3. Add an authenticated, hosted deployment before any real customer uses it.
4. Add controlled email integration with opt-out enforcement, audit logs, and human approval.
5. Turn repeated customer requests into reusable onboarding and configuration.

## Multi-client login, data isolation, and backups (local MVP)

This version adds a login gate and separate storage for each client workspace.

### First run
1. Activate your existing virtual environment.
2. Install dependencies: `python -m pip install -r requirements.txt`.
3. Start the app: `python -m streamlit run app.py`.
4. On the first visit, create the administrator account. Use a unique password of at least 12 characters.
5. Sign in as the administrator and open **Client management** to create client logins.
6. Share each client's login email, temporary password, and the app URL privately. They must change the temporary password at first login.

### Where data is stored
- `data/auth.sqlite3`: account metadata and salted PBKDF2 password hashes (never plaintext passwords).
- `data/leadpilot.sqlite3` (or `LEADPILOT_DB_PATH`): the existing owner/admin workspace, preserved in place.
- `data/tenants/tenant_<tenant-id>.sqlite3`: a separate SQLite database for each client.
- `data/business_settings.json`: owner settings.
- `data/tenants/settings_<tenant-id>.json`: separate settings for each client.

The app chooses the database from the authenticated account on the server. A client cannot choose another tenant ID from the UI. The client management page is only shown to administrators. Do not manually share database files.

### Backups
Administrator → **Client management** → **Prepare full backup ZIP** → **Download backup ZIP**. The archive includes the authentication database, owner and tenant databases, and settings files. Keep backups in an encrypted location outside the app machine; the downloaded ZIP itself is not encrypted. Back up before upgrades and test restoration using a copy before relying on it.

### Important production limitation
This is an improved local MVP, not yet a hardened public SaaS. Streamlit session state is not a full identity/session-management system. Before serving real clients over the internet, deploy behind HTTPS, add login rate limiting and audit logging, use a managed production database with tenant-scoped access controls, store secrets in the host's secret manager, and automate encrypted off-site backups with restore tests. Never expose the local development server directly to the public internet.
