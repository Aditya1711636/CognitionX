from __future__ import annotations

import json
import os
import uuid
import secrets
from datetime import date, datetime, timedelta
from pathlib import Path
from io import BytesIO
from urllib.parse import quote
from typing import Any

import pandas as pd
import streamlit as st
from dotenv import load_dotenv

from database import (
    STATUSES,
    delete_all_leads,
    delete_lead,
    get_lead,
    get_leads,
    get_audit_logs,
    get_audit_logs_across_workspaces,
    log_audit,
    insert_lead,
    now_local_iso,
    update_lead,
)
from auth import authenticate, change_password, create_admin, create_client, create_team_member, is_user_active, list_users, reset_password, reset_user_password, set_active, set_user_active, get_user_permissions, set_user_permissions, get_auth_version, PERMISSION_KEYS, tenant_db_path, tenant_settings_path, user_count, totp_status, begin_totp_enrollment, confirm_totp_enrollment, verify_admin_totp, generate_admin_recovery_codes, verify_admin_recovery_code, get_mfa_audit_events
import lead_logic
from lead_logic import DEFAULT_CONFIG, follow_up_draft, rule_based_analysis, validate_email
from backup_restore import create_backup

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env")
load_dotenv(ROOT.parent / ".env")
DATA_DIR = ROOT / "data"
DATA_DIR.mkdir(exist_ok=True)
LEGACY_DB_PATH = Path(os.getenv("LEADPILOT_DB_PATH", str(DATA_DIR / "leadpilot.sqlite3")))
AUTH_DB_PATH = Path(os.getenv("COGNITIONX_AUTH_DB_PATH", str(DATA_DIR / "auth.sqlite3")))

st.set_page_config(page_title="CognitionX", page_icon="🧠", layout="wide")
st.markdown("""
<style>
    .block-container {padding-top: 1.6rem; padding-bottom: 2.5rem; max-width: 1400px;}
    .hero {padding: 1.2rem 1.35rem; border-radius: 1rem; border: 1px solid rgba(128,128,128,.25); margin-bottom: 1rem;}
    .muted {color: #7b8493; font-size: .92rem;}
    div[data-testid="stMetric"] {border: 1px solid rgba(128,128,128,.20); padding: .7rem .8rem; border-radius: .75rem;}
</style>
""", unsafe_allow_html=True)


# ---- Login gate: no tenant data is loaded before authentication. ----
if user_count(AUTH_DB_PATH) == 0:
    st.title("CognitionX · Initial setup")
    st.info("Create the first administrator account. This setup screen disappears after the account is created.")
    with st.form("initial_admin_setup"):
        admin_email = st.text_input("Administrator email")
        admin_password = st.text_input("Administrator password (12+ characters)", type="password")
        admin_password_confirm = st.text_input("Confirm password", type="password")
        setup_submit = st.form_submit_button("Create administrator", type="primary")
    if setup_submit:
        if not admin_email.strip() or "@" not in admin_email:
            st.error("Enter a valid email address.")
        elif admin_password != admin_password_confirm:
            st.error("The passwords do not match.")
        else:
            try:
                create_admin(AUTH_DB_PATH, admin_email, admin_password)
                st.success("Administrator created. Sign in with your new credentials.")
                st.rerun()
            except Exception as exc:
                st.error(str(exc))
    st.stop()

if "cx_user" not in st.session_state:
    st.title("CognitionX")
    pending = st.session_state.get("cx_mfa_pending")
    if pending:
        pending_user = pending.get("user", {})
        st.subheader("Administrator two-factor verification")
        status = totp_status(AUTH_DB_PATH, pending_user.get("id", ""))
        if status["role"] != "admin":
            st.session_state.pop("cx_mfa_pending", None)
            st.rerun()
        if not status["enabled"]:
            st.info("Set up an authenticator app before accessing the administrator workspace. In your authenticator app, add an account using the secret below, then enter its current six-digit code.")
            # Reuse the database's pending secret on every rerun. Do not create
            # a fresh secret just because Streamlit rerendered this screen.
            secret = status["pending_secret"]
            if not secret:
                secret = begin_totp_enrollment(AUTH_DB_PATH, pending_user["id"])

            issuer = "CognitionX"
            issuer_email = str(pending_user.get("email") or "admin")
            account_label = f"{issuer}:{issuer_email}"
            otp_uri = (
                f"otpauth://totp/{quote(account_label, safe='')}"
                f"?secret={quote(secret)}&issuer={quote(issuer)}"
                "&algorithm=SHA1&digits=6&period=30"
            )

            st.markdown("### 1. Scan this QR code")
            try:
                import qrcode
                qr_image = qrcode.make(otp_uri)
                qr_buffer = BytesIO()
                qr_image.save(qr_buffer, format="PNG")
                st.image(qr_buffer.getvalue(), caption="Scan with Google Authenticator, Microsoft Authenticator, or another TOTP app.", width=230)
            except ImportError:
                st.warning("QR-code support is not installed yet. Install it with: python -m pip install \"qrcode[pil]\"")
                st.caption("You can still set up MFA manually using the secret key below.")

            st.markdown("### 2. Or enter the setup key manually")
            st.code(secret, language=None)
            st.caption("Keep this secret private. Anyone who has it can generate your authenticator codes. Do not share it or include it in screenshots.")

            with st.expander("Show advanced authenticator setup URI"):
                st.code(otp_uri, language=None)

            st.markdown("### 3. Enter the six-digit code")
            with st.form("totp_enroll_form"):
                enroll_code = st.text_input("Authenticator code", max_chars=6)
                enroll_submit = st.form_submit_button("Verify and enable MFA", type="primary")
            if enroll_submit:
                if confirm_totp_enrollment(AUTH_DB_PATH, pending_user["id"], enroll_code):
                    recovery_codes = generate_admin_recovery_codes(AUTH_DB_PATH, pending_user["id"])
                    st.session_state["cx_mfa_recovery_codes_once"] = recovery_codes
                    pending_user["auth_version"] = get_auth_version(AUTH_DB_PATH, pending_user["id"])
                    st.session_state["cx_user"] = pending_user
                    st.session_state.pop("cx_mfa_pending", None)
                    st.success("Authenticator MFA enabled. Save these one-time recovery codes now.")
                    st.code("\n".join(recovery_codes), language=None)
                    st.warning("Each recovery code works once. Store them somewhere safe; they will not be shown again after this session.")
                    st.stop()
                else:
                    st.error("Invalid code. Check the authenticator app time and try again.")
        else:
            with st.form("totp_login_form"):
                login_code = st.text_input("Six-digit authenticator code", max_chars=6)
                verify_submit = st.form_submit_button("Verify and sign in", type="primary", use_container_width=True)
            if verify_submit:
                if verify_admin_totp(AUTH_DB_PATH, pending_user["id"], login_code):
                    st.session_state["cx_user"] = pending_user
                    st.session_state.pop("cx_mfa_pending", None)
                    st.rerun()
                else:
                    st.error("Invalid authenticator code. Try again, or use a recovery code below.")
            with st.form("totp_recovery_form"):
                recovery_code = st.text_input("One-time recovery code", max_chars=20)
                recovery_submit = st.form_submit_button("Use recovery code")
            if recovery_submit:
                if verify_admin_recovery_code(AUTH_DB_PATH, pending_user["id"], recovery_code):
                    st.session_state["cx_user"] = pending_user
                    st.session_state.pop("cx_mfa_pending", None)
                    st.success("Recovery code accepted. Sign-in successful.")
                    st.rerun()
                else:
                    st.error("Recovery code is invalid, already used, or temporarily locked.")
        if st.button("Cancel sign-in"):
            st.session_state.pop("cx_mfa_pending", None)
            st.rerun()
        st.stop()

    st.subheader("Secure client workspace login")
    with st.form("login_form"):
        login_email = st.text_input("Email")
        login_password = st.text_input("Password", type="password")
        login_submit = st.form_submit_button("Sign in", type="primary", use_container_width=True)
    if login_submit:
        user = authenticate(AUTH_DB_PATH, login_email, login_password)
        if user:
            if user.get("role") == "admin":
                st.session_state["cx_mfa_pending"] = {"user": user}
            else:
                st.session_state["cx_user"] = user
            st.rerun()
        else:
            st.error("Sign-in failed. Check your email/password or contact the administrator.")
    st.caption("Each client account has its own database file and business settings. Never share login credentials.")
    st.stop()

current_user = st.session_state["cx_user"]
# Revalidate the account on every Streamlit rerun so deactivated users lose access.
if (not is_user_active(AUTH_DB_PATH, current_user.get("id", "")) or
        get_auth_version(AUTH_DB_PATH, current_user.get("id", "")) != current_user.get("auth_version", 0)):
    st.session_state.pop("cx_user", None)
    st.warning("This account is inactive. Contact the administrator if you need access restored.")
    st.rerun()
    st.stop()
if current_user.get("must_change_password"):
    st.title("Set a new password")
    st.info("For security, change the temporary password before continuing.")
    with st.form("change_password_form"):
        new_pw = st.text_input("New password (12+ characters)", type="password")
        new_pw2 = st.text_input("Confirm new password", type="password")
        change_submit = st.form_submit_button("Update password", type="primary")
    if change_submit:
        if new_pw != new_pw2:
            st.error("The passwords do not match.")
        else:
            try:
                change_password(AUTH_DB_PATH, current_user["id"], new_pw)
                current_user["must_change_password"] = 0
                current_user["auth_version"] = get_auth_version(AUTH_DB_PATH, current_user["id"])
                st.session_state["cx_user"] = current_user
                st.success("Password updated.")
                st.rerun()
            except Exception as exc:
                st.error(str(exc))
    st.stop()

DB_PATH = tenant_db_path(DATA_DIR, current_user["tenant_id"], LEGACY_DB_PATH)
CONFIG_PATH = tenant_settings_path(DATA_DIR, current_user["tenant_id"])
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)


def audit(action: str, entity_type: str = "", entity_id: str = "", details: str = "", db_path=None) -> None:
    """Write a tenant-scoped activity record without sensitive values."""
    log_audit(db_path or DB_PATH, actor_id=str(current_user.get("id", "")),
              actor_email=str(current_user.get("email", "")), actor_role=str(current_user.get("role", "")),
              action=action, entity_type=entity_type, entity_id=str(entity_id), details=details)

permissions = get_user_permissions(AUTH_DB_PATH, str(current_user.get("id", "")))
def can(permission: str) -> bool:
    return current_user.get("role") == "admin" or bool(permissions.get(permission, False))

def load_settings() -> dict[str, str]:
    settings = DEFAULT_CONFIG.copy()
    if CONFIG_PATH.exists():
        try:
            saved = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(saved, dict):
                settings.update({k: str(v) for k, v in saved.items() if k in settings})
        except (OSError, json.JSONDecodeError):
            pass
    return settings


def save_settings(settings: dict[str, str]) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(settings, indent=2, ensure_ascii=False), encoding="utf-8")


def get_api_key() -> str:
    env_key = os.getenv("GROQ_API_KEY", "").strip()
    if env_key:
        return env_key
    try:
        return str(st.secrets.get("GROQ_API_KEY", "")).strip()
    except Exception:
        return ""


def safe_exception_message(exc: Exception, api_key: str = "") -> str:
    """Return useful diagnostics without accidentally displaying the secret key."""
    message = str(exc)
    if api_key:
        message = message.replace(api_key, "[REDACTED API KEY]")
    return f"{type(exc).__name__}: {message}"


def test_groq_connection(api_key: str, model: str) -> str:
    """Make a tiny, non-customer-data request to verify Groq API access."""
    if not api_key:
        raise ValueError("No Groq API key was detected in the project environment.")
    try:
        from openai import OpenAI
    except ImportError as exc:
        raise RuntimeError("The OpenAI-compatible SDK is missing. Run: python -m pip install -r requirements.txt") from exc
    client = OpenAI(api_key=api_key, base_url="https://api.groq.com/openai/v1")
    response = client.chat.completions.create(
        model=model,
        messages=[{"role": "user", "content": "Reply with exactly: CognitionX API connection successful."}],
        max_tokens=32,
    )
    output = response.choices[0].message.content if response.choices else ""
    if not output:
        raise RuntimeError("The API returned no text output. Check model access and try again.")
    return output.strip()


def parse_missing(raw: str) -> list[str]:
    try:
        value = json.loads(raw or "[]")
        return value if isinstance(value, list) else []
    except (json.JSONDecodeError, TypeError):
        return []


def normalise_for_table(leads: list[dict[str, Any]]) -> pd.DataFrame:
    if not leads:
        return pd.DataFrame(columns=["Lead ID", "Created", "Name", "Company", "Service", "Score", "Status", "Follow-up"])
    df = pd.DataFrame(leads)
    return pd.DataFrame({
        "Lead ID": df["id"],
        "Created": df["created_at"].astype(str).str.slice(0, 16).str.replace("T", " ", regex=False),
        "Name": df["full_name"],
        "Email": df["email"],
        "Company": df["company"],
        "Service": df["service_requested"],
        "Score": df["lead_score"].str.title(),
        "Status": df["status"],
        "Follow-up": df["next_follow_up_at"].replace("", "Not scheduled"),
    })


def seed_demo_data() -> int:
    existing = get_leads(DB_PATH)
    if existing:
        return 0
    demo = [
        {
            "full_name": "Jordan Lee", "email": "jordan@example.com", "company": "BrightPath Consulting",
            "website_url": "https://example.com", "service_requested": "New website",
            "project_description": "We need a five-page website for our consulting firm, including a service overview, team page, and contact form.",
            "budget_range": "$5,000–$10,000", "timeline": "Within 1 month", "lead_score": "high",
            "score_reason": "Relevant service, clear scope, and a plausible budget. Confirm availability and requirements.",
            "missing_information": ["desired content and integrations"], "intent": "New website enquiry",
            "next_action": "Review the draft and offer a discovery conversation.", "status": "Needs review",
            "next_follow_up_at": (date.today() + timedelta(days=2)).isoformat(),
        },
        {
            "full_name": "Morgan Patel", "email": "morgan@example.com", "company": "Cedar Lane Studio",
            "website_url": "", "service_requested": "Website redesign",
            "project_description": "Our current website is dated and difficult to update. We'd like to discuss improving the design and mobile experience.",
            "budget_range": "Not sure yet", "timeline": "1–3 months", "lead_score": "medium",
            "score_reason": "Potentially relevant request, but budget and current website details need to be confirmed.",
            "missing_information": ["budget range", "current website URL"], "intent": "Website redesign enquiry",
            "next_action": "Ask for the current website and a rough budget range.", "status": "Awaiting response",
            "next_follow_up_at": (date.today() - timedelta(days=1)).isoformat(),
        },
        {
            "full_name": "Taylor Brooks", "email": "taylor@example.com", "company": "North Harbor Events",
            "website_url": "https://example.com", "service_requested": "Landing page",
            "project_description": "We need a campaign landing page for an upcoming event and would like to capture registrations.",
            "budget_range": "$2,000–$5,000", "timeline": "As soon as possible", "lead_score": "high",
            "score_reason": "Relevant service and a clear goal; confirm integrations and deadline before making commitments.",
            "missing_information": ["registration tool or integration requirements"], "intent": "Landing page enquiry",
            "next_action": "Clarify event date and registration requirements.", "status": "Contacted",
            "next_follow_up_at": (date.today() + timedelta(days=1)).isoformat(),
        },
        {
            "full_name": "Alex Rivera", "email": "alex@example.com", "company": "Rivera & Co.",
            "website_url": "", "service_requested": "Other",
            "project_description": "I'm exploring options but haven't decided what kind of help we need yet.",
            "budget_range": "Not sure yet", "timeline": "Not decided", "lead_score": "low",
            "score_reason": "The requirements are still too broad to determine fit. Review manually.",
            "missing_information": ["service required", "budget range", "desired timeline", "project scope"],
            "intent": "General enquiry", "next_action": "Ask a clarifying question before qualifying further.",
            "status": "New", "next_follow_up_at": "",
        },
    ]
    settings = load_settings()
    for item in demo:
        analysis = rule_based_analysis(item, settings)
        item.update({k: analysis[k] for k in ("draft_subject", "draft_body")})
        item.update({
            "id": f"LP-{uuid.uuid4().hex[:8].upper()}",
            "created_at": now_local_iso(),
            "last_contacted_at": "",
            "do_not_contact": 0,
            "notes": "Demo record — fictional person and example.com email. Do not contact.",
            "analysis_mode": "Demo data",
        })
        insert_lead(DB_PATH, item)
    return len(demo)


settings = load_settings()
api_key = get_api_key()

with st.sidebar:
    st.title("🧠 CognitionX")
    st.caption("AI-assisted lead handling for small agencies")
    st.caption(f"Signed in: {current_user['email']}")
    pages = ["Overview"]
    if can("add_leads"):
        pages.append("Add lead")
    if can("view_leads"):
        pages.append("Lead pipeline")
    if can("manage_followups"):
        pages.append("Follow-ups")
    if can("view_activity"):
        pages.append("Activity log")
    if can("manage_settings") or current_user["role"] in {"admin", "client"}:
        pages.append("Settings & demo")
    if current_user["role"] == "admin":
        pages.extend(["Admin security", "Client management"])
    page = st.radio("Workspace", pages, label_visibility="collapsed")
    if st.button("Sign out", use_container_width=True):
        st.session_state.pop("cx_user", None)
        st.session_state.pop("cx_mfa_pending", None)
        st.rerun()
    st.divider()
    st.markdown("**Mode**")
    if api_key:
        st.success("Groq API key detected")
    else:
        st.info("Demo/rule-based mode available\n\nAdd a Groq API key later to enable AI analysis.")
    st.caption("Draft-only MVP: it does not automatically email prospects.")

leads = get_leads(DB_PATH)

if page == "Overview":
    if not can("view_leads"):
        st.error("Your role does not have permission to view lead analytics.")
        st.stop()
    st.markdown("<div class='hero'><h1>CognitionX</h1><p>Capture enquiries, prioritise leads, prepare replies, and keep follow-ups visible.</p><span class='muted'>Local MVP • SQLite storage • Human approval before sending</span></div>", unsafe_allow_html=True)
    today = date.today().isoformat()
    due_leads = [x for x in leads if x.get("next_follow_up_at") and x["next_follow_up_at"] <= today and x.get("status") not in {"Closed", "Do not contact", "Meeting booked"} and not x.get("do_not_contact")]
    open_leads = [x for x in leads if x.get("status") not in {"Closed", "Do not contact"}]
    high_leads = [x for x in open_leads if x.get("lead_score") == "high"]
    contacted = [x for x in leads if x.get("status") in {"Contacted", "Awaiting response", "Meeting booked", "Closed"}]
    converted_leads = [x for x in leads if x.get("status") == "Closed"]
    conversion_rate = (len(converted_leads) / len(leads) * 100) if leads else 0
    cols = st.columns(5)
    cols[0].metric("Total leads", len(leads))
    cols[1].metric("Open leads", len(open_leads))
    cols[2].metric("High priority", len(high_leads))
    cols[3].metric("Follow-ups due", len(due_leads))
    cols[4].metric("Conversion rate", f"{conversion_rate:.1f}%")
    st.subheader("Recent leads")
    if leads:
        st.dataframe(normalise_for_table(leads[:8]), use_container_width=True, hide_index=True)
    else:
        st.info("No leads yet. Add a sample lead or load the demo data from Settings & demo.")
    c1, c2 = st.columns(2)
    with c1:
        st.subheader("Workflow status")
        if leads:
            status_counts = pd.Series([x.get("status", "New") for x in leads]).value_counts().rename_axis("Status").reset_index(name="Leads")
            st.bar_chart(status_counts.set_index("Status"))
        else:
            st.caption("Your lead status chart will appear here after you add records.")
    with c2:
        st.subheader("What this MVP does")
        st.markdown("""
        - Captures leads using a manual form.
        - Scores leads with rules or optional AI analysis.
        - Drafts a reply for a human to review.
        - Tracks status and follow-up dates.
        - Exports records to CSV.

        It does **not** send mail automatically or run in the background while the app is closed.
        """)

    st.subheader("Lead creation trend")
    if leads:
        trend_df = pd.DataFrame(leads)
        trend_df["created_at"] = pd.to_datetime(trend_df["created_at"], errors="coerce")
        trend_df = trend_df.dropna(subset=["created_at"])
        if not trend_df.empty:
            trend_df["Month"] = trend_df["created_at"].dt.to_period("M").astype(str)
            monthly_counts = trend_df.groupby("Month").size().rename("New leads").to_frame()
            st.line_chart(monthly_counts)
        else:
            st.caption("Monthly trend will appear once leads have valid creation dates.")
    else:
        st.caption("Add leads to begin tracking monthly growth.")

elif page == "Add lead":
    if not can("add_leads"):
        st.error("Your role does not have permission to add leads.")
        st.stop()
    st.title("Add and qualify a lead")
    st.caption("Enter a test enquiry. The app analyses it, saves the record locally, and creates an email draft for review.")
    last_ai_error = st.session_state.get("last_ai_error")
    if last_ai_error:
        st.error(f"The previous Groq request failed; this lead used the rule-based fallback. Details: {last_ai_error}")
        st.caption("This diagnostic is saved for this browser session. Check Settings & demo → Test Groq connection for a focused test.")
    if api_key:
        analysis_mode = st.radio("Analysis mode", ["Rule-based (free)", "Groq API"], horizontal=True, help="Groq API usage may incur charges according to your account plan.")
    else:
        analysis_mode = "Rule-based (free)"
        st.info("Using rule-based mode for now. It works without an API key.")
    with st.form("lead_form", clear_on_submit=True):
        c1, c2 = st.columns(2)
        with c1:
            full_name = st.text_input("Full name *", placeholder="Jordan Lee")
            email = st.text_input("Business email *", placeholder="jordan@company.com")
            company = st.text_input("Company", placeholder="Example Studio")
            website_url = st.text_input("Website URL (optional)", placeholder="https://example.com")
        with c2:
            service_requested = st.selectbox("Service requested *", ["New website", "Website redesign", "Landing page", "Website maintenance", "Other"])
            budget_range = st.selectbox("Budget range", ["Not sure yet", "Under $2,000", "$2,000–$5,000", "$5,000–$10,000", "$10,000+"])
            timeline = st.selectbox("Desired timeline", ["Not decided", "As soon as possible", "Within 1 month", "1–3 months", "3+ months"])
            follow_up_date = st.date_input("Suggested follow-up date", value=date.today() + timedelta(days=3))
        project_description = st.text_area("Project description *", height=140, placeholder="Tell us what the prospect is trying to achieve, key requirements, and context.")
        submitted = st.form_submit_button("Analyse and save lead", type="primary", use_container_width=True)
    if submitted:
        errors = []
        if not full_name.strip(): errors.append("Full name is required.")
        if not validate_email(email): errors.append("Enter a valid-looking email address.")
        if len(project_description.strip()) < 10: errors.append("Project description should be at least 10 characters.")
        if errors:
            for error in errors: st.error(error)
        else:
            lead_input = {
                "full_name": full_name.strip(), "email": email.strip(), "company": company.strip(),
                "website_url": website_url.strip(), "service_requested": service_requested,
                "project_description": project_description.strip(), "budget_range": budget_range,
                "timeline": timeline,
            }
            mode_used = "Rule-based (free)"
            if analysis_mode == "Groq API" and api_key:
                try:
                    with st.spinner("Analysing lead with Groq…"):
                        analysis = lead_logic.analyze_with_groq(lead_input, settings, api_key, os.getenv("GROQ_MODEL", "openai/gpt-oss-20b"))
                    mode_used = "Groq API"
                except Exception as exc:
                    diagnostic = safe_exception_message(exc, api_key)
                    st.session_state["last_ai_error"] = diagnostic
                    print(f"[CognitionX] Groq analysis failed: {diagnostic}", flush=True)
                    analysis = rule_based_analysis(lead_input, settings)
                    mode_used = "Rule-based fallback"
                else:
                    st.session_state.pop("last_ai_error", None)
            else:
                analysis = rule_based_analysis(lead_input, settings)
            lead_id = f"LP-{uuid.uuid4().hex[:8].upper()}"
            record = {
                **lead_input,
                **analysis,
                "id": lead_id,
                "created_at": now_local_iso(),
                "status": "Needs review",
                "next_follow_up_at": follow_up_date.isoformat(),
                "last_contacted_at": "",
                "do_not_contact": 0,
                "notes": "",
                "analysis_mode": mode_used,
            }
            insert_lead(DB_PATH, record)
            audit("lead.created", "lead", lead_id, "Created a new lead")
            st.session_state["last_saved_lead"] = lead_id
            st.success(f"Lead saved successfully: {lead_id}")
            st.rerun()
    last_saved = st.session_state.get("last_saved_lead")
    if last_saved:
        saved = get_lead(DB_PATH, last_saved)
        if saved:
            st.divider()
            st.subheader("Latest saved lead")
            c1, c2 = st.columns([1, 2])
            with c1:
                st.metric("Priority", str(saved["lead_score"]).title())
                st.write("**Reason**")
                st.write(saved["score_reason"])
                st.write("**Next action**")
                st.write(saved["next_action"])
                missing = parse_missing(saved.get("missing_information", "[]"))
                st.write("**Missing information**")
                st.write(", ".join(missing) if missing else "None flagged")
            with c2:
                st.text_input("Draft subject", value=saved.get("draft_subject", ""), key="last_subject", disabled=True)
                st.text_area("Draft reply", value=saved.get("draft_body", ""), height=240, key="last_body", disabled=True)
                st.caption("This is a draft only. Review and edit it in Lead pipeline before sending anything.")

elif page == "Lead pipeline":
    if not can("view_leads"):
        st.error("Your role does not have permission to view leads.")
        st.stop()
    st.title("Lead pipeline")
    st.caption("Select a lead to review its details, edit its draft, update status, or mark it as do-not-contact.")
    if not leads:
        st.info("No leads found. Add a lead or load demo data from Settings & demo.")
    else:
        search_query = st.text_input(
            "Search leads",
            placeholder="Search by name, email, company, service, or lead ID",
            key="pipeline_search_query",
        )
        status_filter = st.selectbox(
            "Filter by status",
            ["All statuses", *STATUSES],
            key="pipeline_status_filter",
        )

        query = search_query.strip().casefold()
        filtered_leads = [
            item for item in leads
            if (
                not query
                or query in " ".join(
                    str(item.get(field, ""))
                    for field in (
                        "full_name",
                        "email",
                        "company",
                        "service_requested",
                        "id",
                    )
                ).casefold()
            )
            and (
                status_filter == "All statuses"
                or item.get("status") == status_filter
            )
        ]

        st.caption(f"Showing {len(filtered_leads)} of {len(leads)} leads")
        if not filtered_leads:
            st.info("No leads match your search and status filters. Try changing or clearing the filters.")
            st.stop()

        st.dataframe(
            normalise_for_table(filtered_leads),
            use_container_width=True,
            hide_index=True,
        )
        labels = {
            item["id"]: f"{item['full_name']} — {item['company'] or 'No company'} ({item['id']})"
            for item in filtered_leads
        }
        chosen_id = st.selectbox("Choose a lead", list(labels.keys()), format_func=lambda k: labels[k])
        lead = get_lead(DB_PATH, chosen_id)
        if lead:
            st.divider()
            left, right = st.columns([1, 1.35])
            with left:
                st.subheader(lead["full_name"])
                st.write(f"**Email:** {lead['email']}")
                st.write(f"**Company:** {lead['company'] or '—'}")
                st.write(f"**Service:** {lead['service_requested']}")
                st.write(f"**Budget / timeline:** {lead['budget_range']} · {lead['timeline']}")
                st.write(f"**Priority:** {lead['lead_score'].title()}")
                st.write(f"**Reason:** {lead['score_reason']}")
                st.write("**Project description**")
                st.write(lead["project_description"])
                st.caption(f"Analysis mode: {lead['analysis_mode']}")
            with right:
                st.subheader("Review and update")
                current_status = lead.get("status", "Needs review")
                if can("edit_leads"):
                    with st.form(f"edit_{chosen_id}"):
                        full_name = st.text_input("Lead name", value=lead.get("full_name", ""))
                        email = st.text_input("Lead email", value=lead.get("email", ""))
                        company = st.text_input("Company", value=lead.get("company", ""), placeholder="Prospect's company")
                        website_url = st.text_input("Website URL", value=lead.get("website_url", ""), placeholder="https://example.com")
                        status = st.selectbox("Status", STATUSES, index=STATUSES.index(current_status) if current_status in STATUSES else 1)
                        do_not_contact = st.checkbox("Do not contact this lead", value=bool(lead.get("do_not_contact")))
                        schedule_followup = st.checkbox("Schedule a follow-up reminder", value=bool(lead.get("next_follow_up_at")))
                        current_date = date.fromisoformat(lead["next_follow_up_at"][:10]) if lead.get("next_follow_up_at") else date.today() + timedelta(days=3)
                        next_follow_up = st.date_input("Follow-up date", value=current_date, disabled=not schedule_followup)
                        draft_subject = st.text_input("Email subject", value=lead.get("draft_subject", ""))
                        draft_body = st.text_area("Email draft", value=lead.get("draft_body", ""), height=220)
                        notes = st.text_area("Internal notes", value=lead.get("notes", ""), height=90)
                        save_edit = st.form_submit_button("Save lead updates", type="primary", use_container_width=True)
                    if save_edit:
                        effective_dnc = do_not_contact or status == "Do not contact"
                        effective_status = "Do not contact" if effective_dnc else status
                        if not full_name.strip():
                            st.error("Lead name cannot be blank.")
                            st.stop()
                        if not validate_email(email):
                            st.error("Enter a valid-looking email address.")
                            st.stop()
                        update_lead(DB_PATH, chosen_id, {
                            "full_name": full_name.strip(),
                            "email": email.strip(),
                            "company": company.strip(),
                            "website_url": website_url.strip(),
                            "status": effective_status,
                            "do_not_contact": effective_dnc,
                            "next_follow_up_at": next_follow_up.isoformat() if schedule_followup and not effective_dnc else "",
                            "draft_subject": draft_subject,
                            "draft_body": draft_body,
                            "notes": notes,
                        })
                        audit("lead.updated", "lead", chosen_id, "Updated lead details, status, notes, or follow-up")
                        st.success("Lead updated.")
                        st.rerun()
                if can("edit_leads") and not lead.get("do_not_contact") and lead.get("status") not in {"Closed", "Do not contact", "Meeting booked"}:
                    if st.button("Generate follow-up draft", key=f"follow_draft_{chosen_id}"):
                        subject, body = follow_up_draft(lead, settings)
                        update_lead(DB_PATH, chosen_id, {"draft_subject": subject, "draft_body": body, "status": "Needs review"})
                        st.success("Follow-up draft prepared. Review it above before sending.")
                        st.rerun()
                st.divider()
                if can("delete_leads"):
                    confirm_delete = st.checkbox(
                        f"I understand that lead {chosen_id} will be permanently deleted.",
                        key=f"confirm_delete_{chosen_id}",
                    )
                    if st.button(
                        "Delete this lead permanently",
                        key=f"delete_lead_{chosen_id}",
                        disabled=not confirm_delete,
                        type="secondary",
                    ):
                        deleted = delete_lead(DB_PATH, chosen_id)
                        if deleted:
                            audit("lead.deleted", "lead", chosen_id, "Permanently deleted a lead")
                            if st.session_state.get("last_saved_lead") == chosen_id:
                                st.session_state.pop("last_saved_lead", None)
                            st.success("Lead deleted successfully.")
                            st.rerun()
                        else:
                            st.error("The lead could not be found or was already deleted.")

                st.caption("CognitionX does not send emails from this screen. Copy a reviewed draft into your approved email workflow.")
        st.divider()
        export_df = pd.DataFrame(leads)
        if not export_df.empty:
            st.download_button("Download all leads as CSV", data=export_df.to_csv(index=False).encode("utf-8-sig"), file_name=f"cognitionx_leads_{date.today().isoformat()}.csv", mime="text/csv")

elif page == "Follow-ups":
    if not can("manage_followups"):
        st.error("Your role does not have permission to manage follow-ups.")
        st.stop()
    st.title("Follow-up queue")
    st.caption("Manage due dates, reschedule prospects, and mark contacts complete. The queue refreshes when this page is opened; it does not send background notifications.")
    today_date = date.today()
    today_s = today_date.isoformat()
    excluded_statuses = {"Closed", "Do not contact", "Meeting booked"}
    active_followups = [
        x for x in leads
        if x.get("next_follow_up_at")
        and x.get("status") not in excluded_statuses
        and not x.get("do_not_contact")
    ]
    overdue = [x for x in active_followups if x["next_follow_up_at"][:10] < today_s]
    due_today = [x for x in active_followups if x["next_follow_up_at"][:10] == today_s]
    upcoming = [x for x in active_followups if x["next_follow_up_at"][:10] > today_s]
    priority_order = {"high": 0, "medium": 1, "low": 2}
    sort_key = lambda x: (priority_order.get(str(x.get("lead_score", "medium")).lower(), 3), x.get("next_follow_up_at", "9999"), x.get("full_name", "").casefold())
    overdue.sort(key=sort_key)
    due_today.sort(key=sort_key)
    upcoming.sort(key=sort_key)

    metric_cols = st.columns(4)
    metric_cols[0].metric("Overdue", len(overdue))
    metric_cols[1].metric("Due today", len(due_today))
    metric_cols[2].metric("Upcoming", len(upcoming))
    metric_cols[3].metric("Scheduled total", len(active_followups))

    def show_followup_group(title: str, group: list[dict[str, Any]], empty_message: str) -> None:
        st.subheader(title)
        if group:
            display = normalise_for_table(group).copy()
            display.insert(1, "Follow-up state", [
                "Overdue" if item["next_follow_up_at"][:10] < today_s
                else "Due today" if item["next_follow_up_at"][:10] == today_s
                else "Upcoming"
                for item in group
            ])
            st.dataframe(display, use_container_width=True, hide_index=True)
        else:
            st.caption(empty_message)

    show_followup_group("Overdue follow-ups", overdue, "No overdue follow-ups. Great work!")
    show_followup_group("Due today", due_today, "No follow-ups are scheduled for today.")
    show_followup_group("Upcoming follow-ups", upcoming, "No upcoming follow-ups scheduled.")

    st.divider()
    st.subheader("Manage a follow-up")
    manageable = [x for x in leads if x.get("status") not in excluded_statuses and not x.get("do_not_contact")]
    if not manageable:
        st.info("There are no eligible leads to manage. Add a lead or update an existing lead's status.")
    else:
        labels = {
            x["id"]: f"{x.get('full_name', 'Unknown')} — {x.get('company') or 'No company'} · {x.get('next_follow_up_at') or 'No date scheduled'}"
            for x in sorted(manageable, key=lambda item: (item.get("next_follow_up_at") or "9999", item.get("full_name", "").casefold()))
        }
        selected_id = st.selectbox("Choose a lead", list(labels.keys()), format_func=lambda key: labels[key], key="followup_manage_lead")
        selected_lead = next((x for x in manageable if x["id"] == selected_id), None)
        if selected_lead:
            left, right = st.columns(2)
            with left:
                st.write(f"**Lead:** {selected_lead.get('full_name', '')}")
                st.write(f"**Email:** {selected_lead.get('email', '')}")
                st.write(f"**Priority:** {str(selected_lead.get('lead_score', 'medium')).title()}")
                st.write(f"**Current status:** {selected_lead.get('status', 'New')}")
            with right:
                current_followup = selected_lead.get("next_follow_up_at", "")
                try:
                    default_followup_date = date.fromisoformat(current_followup[:10]) if current_followup else today_date + timedelta(days=3)
                except ValueError:
                    default_followup_date = today_date + timedelta(days=3)
                with st.form(f"manage_followup_{selected_id}"):
                    new_followup_date = st.date_input("Next follow-up date", value=default_followup_date)
                    save_followup = st.form_submit_button("Save / reschedule follow-up", type="primary", use_container_width=True)
                if save_followup:
                    update_lead(DB_PATH, selected_id, {"next_follow_up_at": new_followup_date.isoformat()})
                    audit("followup.rescheduled", "lead", selected_id, f"Rescheduled follow-up to {new_followup_date.isoformat()}")
                    st.success("Follow-up date saved.")
                    st.rerun()
            if st.button("Mark follow-up complete", key=f"complete_followup_{selected_id}", use_container_width=True):
                changes = {"next_follow_up_at": "", "last_contacted_at": datetime.now().isoformat(timespec="seconds")}
                if selected_lead.get("status") in {"New", "Needs review"}:
                    changes["status"] = "Contacted"
                update_lead(DB_PATH, selected_id, changes)
                audit("followup.completed", "lead", selected_id, "Marked follow-up complete")
                st.success("Follow-up marked complete. The scheduled date was cleared and the contact date was recorded.")
                st.rerun()

    excluded = sum(1 for x in leads if x.get("do_not_contact") or x.get("status") == "Do not contact")
    if excluded:
        st.caption(f"{excluded} lead(s) marked do-not-contact are excluded from this queue.")

elif page == "Activity log":
    if not can("view_activity"):
        st.error("Your role does not have permission to view the activity log.")
        st.stop()
    st.title("Activity log")
    if current_user.get("role") == "admin":
        # Only platform admins get cross-workspace visibility. Other roles only query DB_PATH.
        users_for_audit = list_users(AUTH_DB_PATH)
        workspaces = {}
        for user in users_for_audit:
            if user.get("role") == "admin":
                workspaces[user["tenant_id"]] = ("Platform / Owner", tenant_db_path(DATA_DIR, user["tenant_id"], LEGACY_DB_PATH))
            elif user.get("role") == "client":
                workspaces[user["tenant_id"]] = (user.get("company_name") or user.get("email") or user["tenant_id"], tenant_db_path(DATA_DIR, user["tenant_id"], LEGACY_DB_PATH))
        audit_rows = get_audit_logs_across_workspaces([(path, name) for name, path in workspaces.values()], 2000)
        st.caption("Administrator view: activity across all registered workspaces. Logs do not store passwords or API keys.")
    else:
        audit_rows = get_audit_logs(DB_PATH, 500)
        st.caption("Recent actions in your client workspace. Logs are tenant-scoped and do not store passwords or API keys.")
    if current_user.get("role") == "admin":
        st.subheader("Administrator MFA security events")
        mfa_events = get_mfa_audit_events(AUTH_DB_PATH, 200)
        if mfa_events:
            st.dataframe(pd.DataFrame(mfa_events).rename(columns={"user_id":"User ID", "event":"Event", "detail":"Details", "created_at":"Time"}), use_container_width=True, hide_index=True)
        else:
            st.caption("No MFA security events recorded yet.")
    if audit_rows:
        audit_df = pd.DataFrame(audit_rows)
        audit_df = audit_df.rename(columns={"timestamp":"Time", "actor_email":"User", "actor_role":"Role", "action":"Action", "entity_type":"Item type", "entity_id":"Item ID", "details":"Details", "workspace":"Workspace"})
        display_columns = (["Time", "Workspace"] if "Workspace" in audit_df.columns else ["Time"]) + ["User", "Role", "Action", "Item type", "Item ID", "Details"]
        audit_display = audit_df[display_columns]
        action_options = ["All actions", *sorted(audit_display["Action"].dropna().astype(str).unique().tolist())]
        selected_action = st.selectbox("Filter by action", action_options)
        if selected_action != "All actions":
            audit_display = audit_display[audit_display["Action"] == selected_action]
        st.dataframe(audit_display, use_container_width=True, hide_index=True)
        st.download_button("Export activity log CSV", data=audit_display.to_csv(index=False).encode("utf-8-sig"), file_name=f"leadpilot_activity_{date.today().isoformat()}.csv", mime="text/csv")
        st.caption(f"Showing {len(audit_display)} events from the most recent {len(audit_rows)} records.")
    else:
        st.info("No activity has been recorded yet. New tracked actions will appear here.")

elif page == "Settings & demo":
    if not can("manage_settings") and current_user.get("role") not in {"admin", "client"}:
        st.error("Your role does not have permission to manage workspace settings.")
        st.stop()
    st.title("Business settings and demo data")
    st.caption("These settings customise the draft generation. They are stored locally on this computer.")
    with st.form("settings_form"):
        business_name = st.text_input("Business name", value=settings.get("business_name", ""))
        services = st.text_area("Approved services", value=settings.get("services", ""), height=90)
        budget_guidance = st.text_input("Budget guidance", value=settings.get("budget_guidance", ""))
        booking_link = st.text_input("Optional booking link", value=settings.get("booking_link", ""))
        reply_tone = st.selectbox("Preferred reply tone", ["Friendly and professional", "Concise and direct", "Warm and consultative"], index=["Friendly and professional", "Concise and direct", "Warm and consultative"].index(settings.get("reply_tone", "Friendly and professional")) if settings.get("reply_tone", "Friendly and professional") in ["Friendly and professional", "Concise and direct", "Warm and consultative"] else 0)
        extra_rules = st.text_area("Additional rules and boundaries", value=settings.get("extra_rules", ""), height=90)
        save_config = st.form_submit_button("Save business settings", type="primary")
    if save_config:
        new_settings = {
            "business_name": business_name.strip() or "Our team",
            "services": services.strip(),
            "budget_guidance": budget_guidance.strip(),
            "booking_link": booking_link.strip(),
            "reply_tone": reply_tone,
            "extra_rules": extra_rules.strip(),
        }
        save_settings(new_settings)
        audit("settings.updated", "settings", "business", "Updated business settings")
        st.success("Settings saved locally.")
        st.rerun()
    st.divider()
    st.subheader("Demo data")
    st.write("Use fictional example leads to explore the pipeline. All example addresses use example.com and are not real prospects.")
    c1, c2 = st.columns(2)
    with c1:
        if st.button("Load demo leads", use_container_width=True):
            count = seed_demo_data()
            if count:
                st.success(f"Added {count} fictional demo leads.")
            else:
                st.info("The database already contains records. Demo data is loaded only into an empty database to avoid duplicates.")
            st.rerun()
    with c2:
        if can("delete_leads"):
            clear_confirm = st.checkbox("I understand this permanently deletes all local lead records.")
            if st.button("Delete all local leads", disabled=not clear_confirm, use_container_width=True):
                removed = delete_all_leads(DB_PATH)
                audit("leads.bulk_deleted", "lead", "all", f"Permanently deleted {removed} lead records")
                st.success(f"Deleted {removed} lead records.")
                st.rerun()
        else:
            st.info("Your current permissions do not allow bulk lead deletion.")
    st.divider()
    st.subheader("Groq API (optional)")
    if api_key:
        configured_model = os.getenv("GROQ_MODEL", "openai/gpt-oss-20b")
        st.success(f"Groq API key detected. Model configured: {configured_model}")
        st.caption("The key being detected only confirms that a value was read. Use the test below to verify API access and model availability.")
        if st.button("Test Groq connection", type="primary"):
            try:
                with st.spinner("Testing Groq API access with a short request…"):
                    test_reply = test_groq_connection(api_key, configured_model)
                st.session_state["groq_test_result"] = {"ok": True, "message": test_reply}
                st.session_state.pop("last_ai_error", None)
            except Exception as exc:
                diagnostic = safe_exception_message(exc, api_key)
                st.session_state["groq_test_result"] = {"ok": False, "message": diagnostic}
                st.session_state["last_ai_error"] = diagnostic
                print(f"[CognitionX] Groq connection test failed: {diagnostic}", flush=True)
        test_result = st.session_state.get("groq_test_result")
        if test_result:
            if test_result.get("ok"):
                st.success(f"Groq connection test passed. Response: {test_result.get('message', '')}")
            else:
                st.error(f"Groq connection test failed: {test_result.get('message', 'Unknown error')}")
                st.caption("Common causes: invalid/revoked key, account quota, unavailable model, network/proxy issue, or SDK/API compatibility.")
    else:
        st.write("To enable optional AI mode, add your Groq API key to `.env`. Never put the key in source code or share it in screenshots.")
        st.code("GROQ_API_KEY=your_api_key_here\nGROQ_MODEL=openai/gpt-oss-20b", language="bash")
    st.warning("Local MVP security note: use fictional/demo data until deployment is protected with HTTPS, rate limiting, secure hosting, and tested off-device backups.")

elif page == "Admin security" and current_user["role"] == "admin":
    st.title("Administrator security")
    st.caption("These controls apply only to the platform administrator. Recovery codes are single-use and are stored as hashes.")
    mfa_state = totp_status(AUTH_DB_PATH, current_user["id"])
    if not mfa_state["enabled"]:
        st.warning("Enable authenticator MFA first. Recovery codes are available only after MFA enrollment.")
    else:
        st.subheader("Recovery codes")
        st.write("Generate a fresh set if you have lost your previous codes. Generating a new set invalidates every previously issued recovery code.")
        if st.button("Generate new recovery codes", type="primary"):
            fresh_codes = generate_admin_recovery_codes(AUTH_DB_PATH, current_user["id"])
            st.session_state["cx_recovery_codes_display"] = fresh_codes
        shown_codes = st.session_state.get("cx_recovery_codes_display")
        if shown_codes:
            st.code("\n".join(shown_codes), language=None)
            st.warning("Copy these codes now and store them securely. They will not be shown again after you leave this page or refresh the session.")
        st.divider()
        st.subheader("Recent MFA security events")
        security_events = get_mfa_audit_events(AUTH_DB_PATH, 200)
        if security_events:
            st.dataframe(pd.DataFrame(security_events).rename(columns={"user_id":"User ID", "event":"Event", "detail":"Details", "created_at":"Time"}), use_container_width=True, hide_index=True)
        else:
            st.info("No MFA events recorded yet.")

elif page == "Client management" and current_user["role"] == "admin":
    st.title("Client management")
    st.caption("Create client logins. Each client receives a separate SQLite database and separate business settings file. Do not send passwords through public channels.")
    with st.form("create_client_form"):
        new_company = st.text_input("Client / company name")
        new_email = st.text_input("Client login email")
        temp_password = st.text_input("Temporary password (12+ characters)", type="password")
        create_submit = st.form_submit_button("Create client workspace", type="primary")
    if create_submit:
        if not new_company.strip() or "@" not in new_email:
            st.error("Enter a company name and valid email.")
        else:
            try:
                tenant_id = create_client(AUTH_DB_PATH, new_email, new_company, temp_password)
                audit("client.created", "client", tenant_id, f"Created client workspace for {new_company.strip()}")
                st.success(f"Workspace created for {new_company}. Tenant ID: {tenant_id}. The client must change the temporary password on first login.")
                st.info("Share the app URL, login email, and temporary password privately. Never send client data or passwords in a public channel.")
                st.rerun()
            except Exception as exc:
                st.error(f"Could not create client: {exc}")
    st.divider()
    st.subheader("Accounts")
    users = list_users(AUTH_DB_PATH)
    if users:
        st.dataframe(pd.DataFrame([{ "Email":u["email"], "Company":u["company_name"], "Role":u["role"], "Status":"Active" if u["active"] else "Disabled", "Created":u["created_at"] } for u in users]), use_container_width=True, hide_index=True)
        clients = [u for u in users if u["role"] == "client"]
        if clients:
            options = {u["tenant_id"]: f"{u['company_name']} — {u['email']}" for u in clients}
            selected_tenant = st.selectbox("Manage client", list(options), format_func=lambda k: options[k])
            selected = next(u for u in clients if u["tenant_id"] == selected_tenant)
            c1, c2 = st.columns(2)
            with c1:
                if selected["active"] and st.button("Disable selected client", use_container_width=True):
                    set_active(AUTH_DB_PATH, selected_tenant, False)
                    audit("client.disabled", "client", selected_tenant, "Disabled client workspace", db_path=tenant_db_path(DATA_DIR, selected_tenant, LEGACY_DB_PATH))
                    st.session_state.pop("cx_user", None) if current_user["tenant_id"] == selected_tenant else None
                    st.success("Client login disabled.")
                    st.rerun()
                if not selected["active"] and st.button("Enable selected client", use_container_width=True):
                    set_active(AUTH_DB_PATH, selected_tenant, True)
                    audit("client.enabled", "client", selected_tenant, "Enabled client workspace", db_path=tenant_db_path(DATA_DIR, selected_tenant, LEGACY_DB_PATH))
                    st.success("Client login enabled.")
                    st.rerun()
            with c2:
                if st.button("Generate password reset", use_container_width=True):
                    generated = secrets.token_urlsafe(15) + "aA1!"
                    reset_password(AUTH_DB_PATH, selected_tenant, generated)
                    audit("client.password_reset", "client", selected_tenant, "Generated a temporary password reset; password value not recorded", db_path=tenant_db_path(DATA_DIR, selected_tenant, LEGACY_DB_PATH))
                    st.session_state["cx_reset_password"] = {"tenant": selected_tenant, "password": generated}
            reset = st.session_state.get("cx_reset_password")
            if reset and reset.get("tenant") == selected_tenant:
                st.warning("Copy this password now and share it privately. It will not be shown again after this session.")
                st.code(reset["password"])
    st.divider()
    st.subheader("Team members")
    st.caption("Team members share the selected client's workspace and lead database. They cannot access Client management.")
    active_clients = [u for u in list_users(AUTH_DB_PATH) if u["role"] == "client" and u["active"]]
    if not active_clients:
        st.info("Create and activate a client workspace before adding team members.")
    else:
        client_options = {u["tenant_id"]: f"{u['company_name']} — {u['email']}" for u in active_clients}
        with st.form("create_team_member_form"):
            team_tenant = st.selectbox("Client workspace", list(client_options), format_func=lambda key: client_options[key])
            team_email = st.text_input("Team member email")
            team_role = st.selectbox("Role", ["manager", "sales_agent"], format_func=lambda value: "Manager" if value == "manager" else "Sales Agent")
            team_password = st.text_input("Temporary password (12+ characters)", type="password")
            team_submit = st.form_submit_button("Create team member", type="primary")
        if team_submit:
            try:
                create_team_member(AUTH_DB_PATH, team_email, team_tenant, team_password, role=team_role)
                team_db = tenant_db_path(DATA_DIR, team_tenant, LEGACY_DB_PATH)
                audit("team_member.created", team_role, team_email.strip().lower(), f"Created a {team_role} account", db_path=team_db)
                st.success("Team member created. They must change the temporary password at first sign-in.")
                st.rerun()
            except Exception as exc:
                st.error(f"Could not create team member: {exc}")

    all_team = [u for u in list_users(AUTH_DB_PATH) if u["role"] in {"team_member", "manager", "sales_agent"}]
    if all_team:
        st.dataframe(pd.DataFrame([{"Email": u["email"], "Role": u["role"].replace("_", " ").title(), "Workspace": u["company_name"], "Status": "Active" if u["active"] else "Disabled", "Created": u["created_at"]} for u in all_team]), use_container_width=True, hide_index=True)
        team_options = {u["id"]: f"{u['email']} — {u['company_name']} ({'Active' if u['active'] else 'Disabled'})" for u in all_team}
        chosen_team_id = st.selectbox("Manage team member", list(team_options), format_func=lambda key: team_options[key], key="manage_team_member")
        chosen_team = next(u for u in all_team if u["id"] == chosen_team_id)
        st.markdown("**Configure permissions**")
        current_perms = get_user_permissions(AUTH_DB_PATH, chosen_team_id)
        with st.form(f"permissions_{chosen_team_id}"):
            permission_values = {}
            pcols = st.columns(2)
            for index, (perm_key, perm_label) in enumerate(PERMISSION_KEYS.items()):
                with pcols[index % 2]:
                    permission_values[perm_key] = st.checkbox(perm_label, value=bool(current_perms.get(perm_key, False)), key=f"perm_{chosen_team_id}_{perm_key}")
            save_permissions = st.form_submit_button("Save permissions")
        if save_permissions:
            try:
                set_user_permissions(AUTH_DB_PATH, chosen_team_id, permission_values)
                audit("team_member.permissions_updated", chosen_team["role"], chosen_team_id, "Updated team account permissions", db_path=tenant_db_path(DATA_DIR, chosen_team["tenant_id"], LEGACY_DB_PATH))
                st.success("Permissions saved. They take effect on the next rerun/session refresh.")
                st.rerun()
            except Exception as exc:
                st.error(f"Could not save permissions: {exc}")
        team_c1, team_c2 = st.columns(2)
        with team_c1:
            if chosen_team["active"] and st.button("Disable team member", key="disable_team_member", use_container_width=True):
                set_user_active(AUTH_DB_PATH, chosen_team_id, False)
                audit("team_member.disabled", "team_member", chosen_team_id, "Disabled a team member account", db_path=tenant_db_path(DATA_DIR, chosen_team["tenant_id"], LEGACY_DB_PATH))
                st.success("Team member disabled.")
                st.rerun()
            if not chosen_team["active"] and st.button("Enable team member", key="enable_team_member", use_container_width=True):
                set_user_active(AUTH_DB_PATH, chosen_team_id, True)
                audit("team_member.enabled", "team_member", chosen_team_id, "Enabled a team member account", db_path=tenant_db_path(DATA_DIR, chosen_team["tenant_id"], LEGACY_DB_PATH))
                st.success("Team member enabled.")
                st.rerun()
        with team_c2:
            if st.button("Generate team password reset", key="reset_team_password", use_container_width=True):
                generated_team_password = secrets.token_urlsafe(15) + "aA1!"
                reset_user_password(AUTH_DB_PATH, chosen_team_id, generated_team_password)
                audit("team_member.password_reset", "team_member", chosen_team_id, "Generated a temporary password reset; password value not recorded", db_path=tenant_db_path(DATA_DIR, chosen_team["tenant_id"], LEGACY_DB_PATH))
                st.session_state["cx_team_reset_password"] = {"user_id": chosen_team_id, "password": generated_team_password}
        team_reset = st.session_state.get("cx_team_reset_password")
        if team_reset and team_reset.get("user_id") == chosen_team_id:
            st.warning("Copy this temporary password now and share it privately. It will not be shown again after this session.")
            st.code(team_reset["password"])

    st.divider()
    st.subheader("Backup and recovery")
    st.write("Create a downloadable backup of the authentication database and all tenant databases. This backup contains sensitive customer data; store it encrypted and outside the web app in production.")
    if st.button("Prepare full backup ZIP", type="primary"):
        backup_root = DATA_DIR / "backups"
        backup_root.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = backup_root / f"leadpilot_backup_{stamp}.zip"
        # Refuse to produce a misleading partial backup if a configured DB is outside data/.
        data_root = DATA_DIR.resolve()
        required_paths = [AUTH_DB_PATH.resolve(), LEGACY_DB_PATH.resolve()]
        outside = [path for path in required_paths if path != data_root and data_root not in path.parents]
        if outside:
            st.error("Backup stopped: configured database path(s) are outside the data directory. Move them under data/ or use the offline backup utility with a documented storage layout.")
        else:
            try:
                create_backup(DATA_DIR, backup_path)
                st.session_state["cx_backup_path"] = str(backup_path)
                st.success(f"Backup prepared: {backup_path.name}")
            except Exception as exc:
                st.error(f"Backup failed: {exc}")
    backup_path_str = st.session_state.get("cx_backup_path")
    if backup_path_str and Path(backup_path_str).exists():
        with open(backup_path_str, "rb") as backup_file:
            st.download_button("Download backup ZIP", data=backup_file.read(), file_name=Path(backup_path_str).name, mime="application/zip")
    st.caption("Restore procedure: stop the app, copy the current data folder somewhere safe, extract the ZIP, then restore the database files and settings to their matching paths. Test restoration with a separate copy before using it for real customer records.")
