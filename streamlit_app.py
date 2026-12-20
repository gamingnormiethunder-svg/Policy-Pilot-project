"""PolicyPilot — Streamlit Edition.

A standalone Python/Streamlit deployment target for PolicyPilot so it can be
hosted directly on Streamlit Community Cloud while keeping the React/Vite/Express
app intact for AI Studio and Node.js hosting.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import io
import json
import os
import re
import secrets
from datetime import datetime, timezone
from typing import Any

import streamlit as st

try:
    from google import genai
    from google.genai import types
except Exception:  # pragma: no cover - optional at import time
    genai = None
    types = None

try:
    from pypdf import PdfReader
except Exception:  # pragma: no cover
    PdfReader = None

try:
    from docx import Document as DocxDocument
except Exception:  # pragma: no cover
    DocxDocument = None


# ---------------------------------------------------------------------------
# Configuration & Secret Helpers (never hardcode keys or passwords)
# ---------------------------------------------------------------------------
def _get_secret(name: str, default: str = "") -> str:
    env_val = os.environ.get(name, "").strip()
    if env_val:
        return env_val
    try:
        secret_val = st.secrets.get(name, default)
        return str(secret_val).strip()
    except Exception:
        return default


def _hash_password(password: str, salt: str) -> str:
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt.encode("utf-8"),
        n=16384,
        r=8,
        p=1,
        dklen=32,
    ).hex()


def _verify_password(password: str, salt: str, expected_hex: str) -> bool:
    candidate = _hash_password(password, salt)
    return hmac.compare_digest(candidate, expected_hex)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


DEFAULT_REGULATIONS: list[dict[str, Any]] = [
    {
        "id": "reg-gdpr",
        "code": "GDPR (EU) 2016/679",
        "title": "General Data Protection Regulation",
        "category": "Employee & Customer Privacy",
        "status": "Active",
        "lastUpdated": "2026-11-18",
        "passages": [
            {
                "article": "GDPR Art. 6(1)(a) & Art. 13",
                "title": "Lawfulness of Workplace Recording & Transparency Notice",
                "text": (
                    "Continuous or automated recording and transcription of employee video calls "
                    "and workplace messaging requires an explicit lawful basis, prior transparent "
                    "notice under Article 13, an accessible opt-out control, and strict storage "
                    "limitation (maximum 30 days unless legally required)."
                ),
                "keywords": [
                    "recording",
                    "without consent",
                    "without prior individual consent",
                    "opt-out",
                    "video calls",
                    "slack",
                    "transcribe",
                ],
                "severity": "violation",
                "scoreImpact": 18,
                "compliantTemplate": (
                    "Automated meeting recording or transcription shall display an explicit "
                    "participant consent banner prior to capture, provide an accessible opt-out "
                    "control, and purge raw recordings within 30 calendar days."
                ),
                "rationale": (
                    "Recording workplace calls without explicit prior notice or an opt-out violates "
                    "GDPR transparency and consent requirements."
                ),
            },
            {
                "article": "GDPR Art. 28(3)(g)",
                "title": "Processor Deletion & Return Obligations",
                "text": (
                    "At the choice of the controller, the processor shall delete or return all "
                    "personal data after the end of services and delete existing copies within "
                    "30 calendar days unless law requires storage."
                ),
                "keywords": [
                    "indefinitely",
                    "retain permanently",
                    "forever",
                    "unlimited retention",
                    "model training",
                ],
                "severity": "violation",
                "scoreImpact": 16,
                "compliantTemplate": (
                    "Upon termination or expiration of services, all personal data and existing "
                    "copies shall be securely returned or purged within thirty (30) calendar days."
                ),
                "rationale": (
                    "Indefinite data retention violates storage limitation and processor deletion "
                    "mandates under GDPR Article 28."
                ),
            },
        ],
    },
    {
        "id": "reg-soc2",
        "code": "SOC 2 Type II (TSC)",
        "title": "AICPA Trust Services Criteria — Confidentiality & Security",
        "category": "Information Security",
        "status": "Active",
        "lastUpdated": "2026-12-01",
        "passages": [
            {
                "article": "SOC 2 CC6.1 & CC6.7",
                "title": "Protection of Confidential Data & AI Endpoint Controls",
                "text": (
                    "Confidential corporate records, customer PII, source code, and HR compensation "
                    "data must never be transmitted to unvetted public consumer AI tools that retain "
                    "prompts for model training. Only enterprise Zero-Data-Retention (ZDR) endpoints "
                    "with AES-256 encryption are permitted."
                ),
                "keywords": [
                    "public ai",
                    "free-tier public",
                    "plaintext",
                    "unencrypted",
                    "salary spreadsheets",
                    "without encryption",
                ],
                "severity": "violation",
                "scoreImpact": 16,
                "compliantTemplate": (
                    "Confidential records, customer PII, source code, and compensation data shall "
                    "be encrypted with AES-256 and processed exclusively through Enterprise "
                    "Zero-Data-Retention (ZDR) endpoints."
                ),
                "rationale": (
                    "Unencrypted storage or submitting internal records to public consumer AI tools "
                    "exposes confidential IP and PII."
                ),
            }
        ],
    },
    {
        "id": "reg-hipaa",
        "code": "HIPAA 45 CFR §164",
        "title": "Health Insurance Portability & Accountability Act",
        "category": "Healthcare Compliance",
        "status": "Active",
        "lastUpdated": "2026-10-29",
        "passages": [
            {
                "article": "HIPAA §164.308(b)(1) & §164.314(a)",
                "title": "Business Associate Contracts & Subcontractor Flow-Down",
                "text": (
                    "Permitting a business associate or subcontractor to handle regulated health "
                    "information requires satisfactory written assurances (BAA) and timely incident "
                    "notification."
                ),
                "keywords": [
                    "without prior notice",
                    "sole discretion",
                    "without baa",
                    "subcontractor",
                ],
                "severity": "warning",
                "scoreImpact": 10,
                "compliantTemplate": (
                    "Any subcontractor or sub-processor handling regulated data requires prior "
                    "written authorization, executed BAA flow-down terms, and 72-hour breach "
                    "notification."
                ),
                "rationale": (
                    "Delegating regulated workloads without written BAA assurances and timely "
                    "incident notice breaches HIPAA safeguard rules."
                ),
            }
        ],
    },
    {
        "id": "reg-euai",
        "code": "EU AI Act (Reg. 2024/1689)",
        "title": "European Artificial Intelligence Act",
        "category": "AI Governance & Workplace Fairness",
        "status": "Active",
        "lastUpdated": "2026-12-05",
        "passages": [
            {
                "article": "EU AI Act Art. 14 & Art. 50 (Annex III)",
                "title": "High-Risk Workplace AI & Human-in-the-Loop Mandate",
                "text": (
                    "AI systems used in employment, worker management, or performance and promotion "
                    "evaluation require meaningful human-in-the-loop oversight. Automated metadata "
                    "scoring alone shall not determine compensation or promotion outcomes."
                ),
                "keywords": [
                    "without manager review",
                    "automated scoring",
                    "promotion decisions",
                    "responsiveness scores",
                    "bonus",
                ],
                "severity": "violation",
                "scoreImpact": 15,
                "compliantTemplate": (
                    "Automated workplace metrics may only inform aggregate wellness insights; all "
                    "compensation, bonus, and promotion decisions require documented human manager "
                    "review."
                ),
                "rationale": (
                    "Using automated AI metadata scoring directly for pay or promotion decisions "
                    "without human review triggers high-risk EU AI Act restrictions."
                ),
            }
        ],
    },
    {
        "id": "reg-internal",
        "code": "ACME-HR-POL-04",
        "title": "Internal People & Workplace Technology Standard v4.2",
        "category": "Internal Corporate Policy",
        "status": "Active",
        "lastUpdated": "2026-12-10",
        "passages": [
            {
                "article": "Internal HR Policy §4.2 (Fair Evaluation)",
                "title": "Managed Endpoints & Aggregate Wellness Telemetry",
                "text": (
                    "Remote work must use managed endpoints over enterprise VPN, and digital "
                    "collaboration metrics may only be analyzed in anonymized, aggregate form."
                ),
                "keywords": [
                    "public wi-fi",
                    "without vpn",
                    "personal laptop",
                    "disclaims all liability",
                ],
                "severity": "warning",
                "scoreImpact": 9,
                "compliantTemplate": (
                    "Remote work must use managed endpoints over enterprise VPN, and collaboration "
                    "telemetry shall remain anonymized in aggregate form."
                ),
                "rationale": (
                    "Unsecured public Wi-Fi, personal device PII storage, or unreviewed telemetry "
                    "violates internal corporate security and HR standards."
                ),
            }
        ],
    },
]

SAMPLE_PROPOSAL_TEXT = """1.1 Remote Work Equipment & Home Office Stipend
All full-time remote and hybrid employees across US and EU entities receive an annual $1,200 ergonomic workstation and high-speed fiber internet stipend, reimbursed within 14 days via Expensify upon receipt submission.

2.1 Auto-Recording All Calls & Slack Huddles
The company's AI meeting bot will automatically record, transcribe, and store all employee internal video calls and Slack huddles without prior individual consent or opt-out controls.

2.2 Public AI Tool Usage & Compensation Data
Employees may paste internal customer records, source code, and salary spreadsheets into free-tier public AI chatbots to speed up drafting, and raw data may be retained indefinitely.

3.1 Automated Productivity Scoring
AI-generated email and chat responsiveness scores will directly determine annual bonus and promotion decisions without manager review.

3.2 Remote Network Security
Staff may access internal dashboards from public Wi-Fi without VPN on a personal laptop when traveling."""


# ---------------------------------------------------------------------------
# Session State Initialization
# ---------------------------------------------------------------------------
def _init_state() -> None:
    if "regulations" not in st.session_state:
        st.session_state.regulations = copy.deepcopy(DEFAULT_REGULATIONS)
    if "audit_logs" not in st.session_state:
        st.session_state.audit_logs = [
            {
                "timestamp": _now_iso(),
                "actor": "System",
                "role": "system",
                "action": "APP_STARTED",
                "detail": "PolicyPilot Streamlit edition initialized with 5 active rulebooks.",
            }
        ]
    if "user_role" not in st.session_state:
        st.session_state.user_role = None  # None | "reviewer" | "admin"
    if "user_name" not in st.session_state:
        st.session_state.user_name = ""
    if "claimed_admin_salt" not in st.session_state:
        st.session_state.claimed_admin_salt = None
    if "claimed_admin_hash" not in st.session_state:
        st.session_state.claimed_admin_hash = None
    if "eval_result" not in st.session_state:
        st.session_state.eval_result = None
    if "doc_title" not in st.session_state:
        st.session_state.doc_title = "Employee Remote Work & AI Productivity Tool Policy (2026)"
    if "proposal_text" not in st.session_state:
        st.session_state.proposal_text = SAMPLE_PROPOSAL_TEXT


def _log(action: str, detail: str) -> None:
    st.session_state.audit_logs.insert(
        0,
        {
            "timestamp": _now_iso(),
            "actor": st.session_state.user_name or "Guest",
            "role": st.session_state.user_role or "guest",
            "action": action,
            "detail": detail,
        },
    )
    del st.session_state.audit_logs[200:]


# ---------------------------------------------------------------------------
# File Parsing & Evaluation Logic
# ---------------------------------------------------------------------------
def _extract_uploaded_text(uploaded_file: Any) -> str:
    name = uploaded_file.name.lower()
    raw = uploaded_file.getvalue()
    if name.endswith((".txt", ".md", ".csv")):
        return raw.decode("utf-8", errors="replace")
    if name.endswith(".pdf"):
        if PdfReader is None:
            raise RuntimeError("PDF support requires 'pypdf'. Add it to requirements.txt.")
        reader = PdfReader(io.BytesIO(raw))
        return "\n\n".join((page.extract_text() or "").strip() for page in reader.pages).strip()
    if name.endswith(".docx"):
        if DocxDocument is None:
            raise RuntimeError("DOCX support requires 'python-docx'. Add it to requirements.txt.")
        doc = DocxDocument(io.BytesIO(raw))
        return "\n\n".join(p.text.strip() for p in doc.paragraphs if p.text.strip())
    return raw.decode("utf-8", errors="replace")


def _split_clauses(raw_text: str) -> list[dict[str, str]]:
    blocks = [b.strip() for b in re.split(r"\n\s*\n", raw_text.strip()) if b.strip()]
    clauses: list[dict[str, str]] = []
    for idx, block in enumerate(blocks, start=1):
        lines = [ln.strip() for ln in block.splitlines() if ln.strip()]
        if len(lines) >= 2 and len(lines[0]) <= 90:
            section = lines[0]
            body = " ".join(lines[1:])
        else:
            section = f"Clause {idx}"
            body = " ".join(lines)
        clauses.append({"id": f"cl-{idx}", "section": section, "text": body})
    return clauses


def _active_regulations() -> list[dict[str, Any]]:
    return [r for r in st.session_state.regulations if r.get("status") == "Active"]


def _evaluate_deterministic(title: str, raw_text: str) -> dict[str, Any]:
    active_regs = _active_regulations()
    clauses = _split_clauses(raw_text)
    results: list[dict[str, Any]] = []

    for clause in clauses:
        lowered = clause["text"].lower()
        matched_passage = None
        matched_reg = None
        for reg in active_regs:
            for passage in reg.get("passages", []):
                if any(kw.lower() in lowered for kw in passage.get("keywords", [])):
                    matched_passage = passage
                    matched_reg = reg
                    break
            if matched_passage:
                break

        if matched_passage and matched_reg:
            results.append(
                {
                    "id": clause["id"],
                    "section": clause["section"],
                    "originalText": clause["text"],
                    "status": matched_passage.get("severity", "violation"),
                    "title": matched_passage.get("title", "Policy Risk"),
                    "regulation": matched_passage.get("article", matched_reg["code"]),
                    "sourceSnippet": matched_passage.get("text", ""),
                    "explanation": matched_passage.get("rationale", "Matches a flagged rule."),
                    "suggestedFix": matched_passage.get("compliantTemplate", clause["text"]),
                    "scoreImpact": int(matched_passage.get("scoreImpact", 12)),
                    "decision": "open",  # open | accepted | edited | rejected
                    "finalText": clause["text"],
                }
            )
        else:
            results.append(
                {
                    "id": clause["id"],
                    "section": clause["section"],
                    "originalText": clause["text"],
                    "status": "compliant",
                    "title": "Compliant",
                    "regulation": "Active Rulebooks",
                    "sourceSnippet": "No conflict detected against active rule keywords.",
                    "explanation": "Satisfies all active rulebook checks.",
                    "suggestedFix": clause["text"],
                    "scoreImpact": 0,
                    "decision": "compliant",
                    "finalText": clause["text"],
                }
            )

    flagged = sum(1 for r in results if r["status"] in ("violation", "warning"))
    return {
        "documentTitle": title,
        "engine": "Built-in Rule Engine",
        "summary": (
            f"Evaluated {len(results)} clause(s) against {len(active_regs)} active rulebook(s) "
            f"and flagged {flagged} issue(s)."
        ),
        "clauses": results,
    }


def _evaluate_with_gemini(title: str, raw_text: str, api_key: str, model_name: str) -> dict[str, Any]:
    if genai is None or types is None:
        raise RuntimeError("Install 'google-genai' to enable live Gemini auditing.")

    active_regs = _active_regulations()
    rules_context = "\n\n".join(
        f"[{reg['code']}] {reg['title']}\n"
        + "\n".join(
            f"- {p['article']} ({p['title']}): {p['text']} | Preferred template: {p.get('compliantTemplate', '')}"
            for p in reg.get("passages", [])
        )
        for reg in active_regs
    )

    prompt = (
        "You are PolicyPilot's Audit Agent, an expert regulatory compliance verifier.\n"
        "Analyze the proposal clause by clause against the ACTIVE RULES below.\n"
        "Return ONLY valid JSON with this exact shape:\n"
        '{"documentTitle": string, "summary": string, "clauses": ['
        '{"section": string, "originalText": string, "status": "compliant"|"violation"|"warning", '
        '"title": string, "regulation": string, "sourceSnippet": string, '
        '"explanation": string, "suggestedFix": string, "scoreImpact": integer}]}\n'
        "Rules: preserve originalText verbatim; set scoreImpact to 12-22 for violation, "
        "6-12 for warning, 0 for compliant.\n\n"
        f"ACTIVE RULES:\n{rules_context}\n\n"
        f"DOCUMENT TITLE: {title}\nPROPOSAL TEXT:\n{raw_text[:30000]}"
    )

    client = genai.Client(api_key=api_key)
    response = client.models.generate_content(
        model=model_name,
        contents=prompt,
        config=types.GenerateContentConfig(
            response_mime_type="application/json",
            temperature=0.2,
        ),
    )
    text = (response.text or "").strip()
    if not text:
        raise RuntimeError("Empty response received from Gemini.")
    parsed = json.loads(text)

    normalized: list[dict[str, Any]] = []
    for idx, c in enumerate(parsed.get("clauses", []), start=1):
        status = c.get("status", "compliant")
        if status not in ("compliant", "violation", "warning"):
            status = "compliant"
        original_text = str(c.get("originalText", "")).strip()
        normalized.append(
            {
                "id": f"cl-ai-{idx}",
                "section": str(c.get("section", f"Clause {idx}")).strip(),
                "originalText": original_text,
                "status": status,
                "title": str(c.get("title", "Compliance Review")).strip(),
                "regulation": str(c.get("regulation", "Active Policy")).strip(),
                "sourceSnippet": str(c.get("sourceSnippet", "")).strip(),
                "explanation": str(c.get("explanation", "")).strip(),
                "suggestedFix": str(c.get("suggestedFix", original_text)).strip() or original_text,
                "scoreImpact": int(c.get("scoreImpact", 15 if status == "violation" else (9 if status == "warning" else 0))),
                "decision": "compliant" if status == "compliant" else "open",
                "finalText": original_text,
            }
        )

    return {
        "documentTitle": str(parsed.get("documentTitle", title)).strip() or title,
        "engine": f"Gemini ({model_name})",
        "summary": str(parsed.get("summary", "Compliance evaluation complete.")).strip(),
        "clauses": normalized,
    }


def _compute_score(eval_result: dict[str, Any] | None) -> int:
    if not eval_result:
        return 100
    clauses = eval_result.get("clauses", [])
    flagged = [c for c in clauses if c["status"] in ("violation", "warning")]
    if not flagged:
        return 100
    total_impact = sum(int(c.get("scoreImpact", 0)) for c in flagged)
    base = max(35, 97 - total_impact)
    gained = sum(
        int(c.get("scoreImpact", 0))
        for c in flagged
        if c.get("decision") in ("accepted", "edited")
    )
    return min(97, base + gained)


# ---------------------------------------------------------------------------
# Sidebar Authentication & Role Enforcement
# ---------------------------------------------------------------------------
def _render_sidebar(gemini_configured: bool, model_name: str) -> None:
    with st.sidebar:
        st.title("PolicyPilot")
        st.caption("AI Compliance & Document Remediation")
        st.divider()

        configured_admin_pass = _get_secret("ADMIN_PASSWORD")
        configured_reviewer_pass = _get_secret("REVIEWER_PASSWORD")

        if st.session_state.user_role is None:
            st.subheader("Sign In")
            auth_mode = st.radio(
                "Select role",
                ["Reviewer", "Admin"],
                horizontal=True,
                label_visibility="collapsed",
            )
            display_name = st.text_input(
                "Display name",
                value="Alex Rivera" if auth_mode == "Reviewer" else "Compliance Admin",
            )

            if auth_mode == "Reviewer":
                if configured_reviewer_pass:
                    pw = st.text_input("Reviewer password", type="password", key="rev_pw")
                    if st.button("Sign in as Reviewer", use_container_width=True, type="primary"):
                        if hmac.compare_digest(pw, configured_reviewer_pass):
                            st.session_state.user_role = "reviewer"
                            st.session_state.user_name = display_name.strip() or "Reviewer"
                            _log("LOGIN", "Signed in as Reviewer.")
                            st.rerun()
                        else:
                            st.error("Invalid Reviewer password.")
                else:
                    st.info("No `REVIEWER_PASSWORD` set — Reviewer preview sign-in is enabled.")
                    if st.button("Enter as Reviewer", use_container_width=True, type="primary"):
                        st.session_state.user_role = "reviewer"
                        st.session_state.user_name = display_name.strip() or "Reviewer"
                        _log("LOGIN", "Entered Reviewer workspace.")
                        st.rerun()
            else:
                if configured_admin_pass:
                    pw = st.text_input("Admin password", type="password", key="adm_pw")
                    if st.button("Sign in as Admin", use_container_width=True, type="primary"):
                        if hmac.compare_digest(pw, configured_admin_pass):
                            st.session_state.user_role = "admin"
                            st.session_state.user_name = display_name.strip() or "Admin"
                            _log("LOGIN", "Signed in as Admin.")
                            st.rerun()
                        else:
                            st.error("Invalid Admin password.")
                elif st.session_state.claimed_admin_hash is None:
                    st.warning(
                        "First-run setup: create a session Admin password below, or set "
                        "`ADMIN_PASSWORD` in Streamlit Secrets before deploying publicly."
                    )
                    new_pw = st.text_input("Set Admin password (min 8 chars)", type="password", key="new_adm_pw")
                    if st.button("Claim Admin & Sign In", use_container_width=True, type="primary"):
                        if len(new_pw) < 8:
                            st.error("Password must be at least 8 characters.")
                        else:
                            salt = secrets.token_hex(16)
                            st.session_state.claimed_admin_salt = salt
                            st.session_state.claimed_admin_hash = _hash_password(new_pw, salt)
                            st.session_state.user_role = "admin"
                            st.session_state.user_name = display_name.strip() or "Admin"
                            _log("ADMIN_SETUP", "Claimed session Admin account.")
                            st.rerun()
                else:
                    pw = st.text_input("Admin password", type="password", key="claimed_adm_pw")
                    if st.button("Sign in as Admin", use_container_width=True, type="primary"):
                        if _verify_password(
                            pw,
                            st.session_state.claimed_admin_salt,
                            st.session_state.claimed_admin_hash,
                        ):
                            st.session_state.user_role = "admin"
                            st.session_state.user_name = display_name.strip() or "Admin"
                            _log("LOGIN", "Signed in as Admin.")
                            st.rerun()
                        else:
                            st.error("Invalid Admin password.")
        else:
            role_label = "Admin" if st.session_state.user_role == "admin" else "Reviewer"
            st.success(f"Signed in: **{st.session_state.user_name}** ({role_label})")
            if st.button("Sign Out", use_container_width=True):
                _log("LOGOUT", "Signed out.")
                st.session_state.user_role = None
                st.session_state.user_name = ""
                st.rerun()

        st.divider()
        active_count = len(_active_regulations())
        st.metric("Active Rulebooks", active_count)
        st.caption(
            f"AI Engine: Gemini ready (`{model_name}`)"
            if gemini_configured
            else "AI Engine: Built-in rule engine (add `GEMINI_API_KEY` in Secrets for Gemini)"
        )


# ---------------------------------------------------------------------------
# Main App Views
# ---------------------------------------------------------------------------
def main() -> None:
    st.set_page_config(
        page_title="PolicyPilot — AI Compliance & Document Remediation",
        page_icon="🛡️",
        layout="wide",
    )
    _init_state()

    api_key = _get_secret("GEMINI_API_KEY") or _get_secret("GOOGLE_API_KEY")
    model_name = _get_secret("GEMINI_MODEL", "gemini-2.5-flash")
    _render_sidebar(bool(api_key), model_name)

    if st.session_state.user_role is None:
        st.title("PolicyPilot")
        st.subheader("Multi-Agent Compliance Verification & Document Remediation")
        st.write(
            "Sign in from the left sidebar as **Reviewer** or **Admin** to check proposals, "
            "review flagged violations, accept or edit AI-suggested corrections, or manage policies."
        )
        col1, col2 = st.columns(2)
        with col1:
            st.info(
                "**Reviewer**\n"
                "- Search active Knowledge Base policies (read-only)\n"
                "- Upload or paste proposals for compliance review\n"
                "- Inspect violations, citations, and accept/edit AI fixes\n"
                "- Export remediated documents and audit reports"
            )
        with col2:
            st.info(
                "**Admin**\n"
                "- Add new policies and toggle rulebooks Active / Paused\n"
                "- Manage compliance rules and system settings\n"
                "- Full access to all Reviewer actions"
            )
        return

    is_admin = st.session_state.user_role == "admin"

    tab_review, tab_kb, tab_audit, tab_settings = st.tabs(
        ["Proposal Review & Remediation", "Knowledge Base", "Audit Log", "System Settings"]
    )

    # ---------------- TAB 1: PROPOSAL REVIEW ----------------
    with tab_review:
        st.header("Proposal Review & Remediation")
        uploaded = st.file_uploader(
            "Upload a proposal (TXT, MD, PDF, or DOCX) or edit the text below",
            type=["txt", "md", "pdf", "docx"],
        )
        if uploaded is not None and st.button("Load Uploaded File"):
            try:
                extracted = _extract_uploaded_text(uploaded)
                st.session_state.doc_title = uploaded.name
                st.session_state.proposal_text = extracted
                st.success(f"Loaded '{uploaded.name}' ({len(extracted):,} characters).")
            except Exception as exc:
                st.error(f"Could not read file: {exc}")

        title = st.text_input("Proposal Title", value=st.session_state.doc_title)
        raw_text = st.text_area(
            "Proposal Clauses (separate sections with a blank line)",
            value=st.session_state.proposal_text,
            height=220,
        )
        st.session_state.doc_title = title
        st.session_state.proposal_text = raw_text

        btn_col1, btn_col2, btn_col3 = st.columns([1.2, 1.4, 2])
        with btn_col1:
            if st.button("Run Rule Check", use_container_width=True):
                if not raw_text.strip():
                    st.warning("Paste or upload proposal text first.")
                else:
                    st.session_state.eval_result = _evaluate_deterministic(title, raw_text)
                    score = _compute_score(st.session_state.eval_result)
                    _log("RULE_EVALUATE", f"Checked '{title}' via rule engine (Score {score}/100).")
        with btn_col2:
            if st.button(
                "Run Live Gemini Audit",
                use_container_width=True,
                type="primary",
                disabled=not api_key,
            ):
                if not raw_text.strip():
                    st.warning("Paste or upload proposal text first.")
                else:
                    with st.spinner(f"Auditing with {model_name}..."):
                        try:
                            st.session_state.eval_result = _evaluate_with_gemini(
                                title, raw_text, api_key, model_name
                            )
                            score = _compute_score(st.session_state.eval_result)
                            _log("AI_EVALUATE", f"Checked '{title}' via Gemini (Score {score}/100).")
                        except Exception as exc:
                            st.error(f"Gemini audit failed: {exc}")
        with btn_col3:
            if not api_key:
                st.caption("Add `GEMINI_API_KEY` in Streamlit Secrets to enable live Gemini auditing.")

        eval_result = st.session_state.eval_result
        if eval_result:
            st.divider()
            score = _compute_score(eval_result)
            clauses = eval_result["clauses"]
            open_issues = sum(
                1 for c in clauses if c["status"] in ("violation", "warning") and c["decision"] == "open"
            )
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Compliance Score", f"{score} / 100")
            m2.metric("Clauses Reviewed", len(clauses))
            m3.metric("Open Issues", open_issues)
            m4.metric("Engine", eval_result.get("engine", "Rule Engine"))
            st.write(eval_result.get("summary", ""))

            for idx, clause in enumerate(clauses):
                status = clause["status"]
                badge = "COMPLIANT" if status == "compliant" else status.upper()
                decision = clause.get("decision", "open")
                label = f"{badge} | {clause['section']}"
                if decision in ("accepted", "edited", "rejected"):
                    label += f" ({decision.upper()})"

                with st.expander(label, expanded=(status != "compliant" and decision == "open")):
                    st.markdown("**Original Clause**")
                    st.write(clause["originalText"])
                    if status != "compliant":
                        st.markdown(f"**Rule Cited:** `{clause['regulation']}` — {clause['title']}")
                        st.caption(clause["explanation"])
                        edited_val = st.text_area(
                            "AI-Suggested Correction (editable before accepting)",
                            value=clause.get("finalText") if decision == "edited" else clause["suggestedFix"],
                            key=f"fix_{idx}",
                            height=100,
                        )
                        a1, a2, a3, a4 = st.columns(4)
                        if a1.button("Accept AI Fix", key=f"acc_{idx}", use_container_width=True):
                            clause["decision"] = "accepted"
                            clause["finalText"] = clause["suggestedFix"]
                            _log("FIX_ACCEPTED", f"Accepted fix for '{clause['section']}'.")
                            st.rerun()
                        if a2.button("Save Custom Edit", key=f"edt_{idx}", use_container_width=True):
                            clause["decision"] = "edited"
                            clause["finalText"] = edited_val.strip() or clause["originalText"]
                            _log("FIX_EDITED", f"Edited fix for '{clause['section']}'.")
                            st.rerun()
                        if a3.button("Reject Fix", key=f"rej_{idx}", use_container_width=True):
                            clause["decision"] = "rejected"
                            clause["finalText"] = clause["originalText"]
                            _log("FIX_REJECTED", f"Rejected fix for '{clause['section']}'.")
                            st.rerun()
                        if a4.button("Revert to Open", key=f"rev_{idx}", use_container_width=True):
                            clause["decision"] = "open"
                            clause["finalText"] = clause["originalText"]
                            _log("FIX_REVERTED", f"Reverted '{clause['section']}' to open.")
                            st.rerun()

            remediated_doc = "\n\n".join(
                f"{c['section']}\n{c.get('finalText', c['originalText'])}" for c in clauses
            )
            dl1, dl2 = st.columns(2)
            dl1.download_button(
                "Download Remediated Proposal (.txt)",
                data=remediated_doc.encode("utf-8"),
                file_name="remediated_proposal.txt",
                mime="text/plain",
                use_container_width=True,
            )
            report_payload = json.dumps(
                {
                    "title": eval_result["documentTitle"],
                    "score": score,
                    "engine": eval_result["engine"],
                    "reviewedAt": _now_iso(),
                    "clauses": clauses,
                },
                indent=2,
            )
            dl2.download_button(
                "Download Audit Report (.json)",
                data=report_payload.encode("utf-8"),
                file_name="policypilot_audit_report.json",
                mime="application/json",
                use_container_width=True,
            )

    # ---------------- TAB 2: KNOWLEDGE BASE ----------------
    with tab_kb:
        st.header("Compliance Knowledge Base")
        if is_admin:
            st.success("Admin access — you can add new policies and toggle rulebooks Active / Paused.")
        else:
            st.info("Reviewer access (read-only) — you can search active policies. Only Admins can add or toggle rules.")

        query = st.text_input("Search active policies & articles", placeholder="e.g., recording, encryption, retention")
        q = query.strip().lower()

        for reg in st.session_state.regulations:
            passages_text = " ".join(
                f"{p['article']} {p['title']} {p['text']} {' '.join(p.get('keywords', []))}"
                for p in reg.get("passages", [])
            ).lower()
            if q and q not in reg["code"].lower() and q not in reg["title"].lower() and q not in passages_text:
                continue

            with st.container(border=True):
                h1, h2 = st.columns([4, 1])
                h1.markdown(f"**{reg['code']}** — {reg['title']} ({reg['category']})")
                status = reg["status"]
                if is_admin:
                    btn_label = "Pause" if status == "Active" else "Activate"
                    if h2.button(f"{status} · {btn_label}", key=f"tog_{reg['id']}", use_container_width=True):
                        reg["status"] = "Paused" if status == "Active" else "Active"
                        reg["lastUpdated"] = datetime.now(timezone.utc).strftime("%Y-%m-%d")
                        _log("RULE_TOGGLED", f"Set '{reg['code']}' to {reg['status']}.")
                        st.rerun()
                else:
                    h2.caption(f"Status: **{status}**")

                for p in reg.get("passages", []):
                    st.markdown(f"- **{p['article']} ({p['title']})**: {p['text']}")

        if is_admin:
            st.divider()
            st.subheader("Add New Policy Rule (Admin Only)")
            with st.form("add_policy_form", clear_on_submit=True):
                c1, c2 = st.columns(2)
                code = c1.text_input("Rule Code", placeholder="ISO-42001")
                cat = c2.text_input("Category", value="Internal Corporate Policy")
                ptitle = st.text_input("Rule Title", placeholder="Mandatory Encryption & Incident Notice")
                ptext = st.text_area("Requirement Text", placeholder="Describe the policy requirement...")
                keywords_raw = st.text_input("Trigger Keywords (comma-separated)", placeholder="plaintext, unencrypted, 30 days")
                template = st.text_area("Suggested Compliant Rewrite")
                severity = st.selectbox("Severity", ["violation", "warning"])
                submitted = st.form_submit_button("Add & Activate Rule", type="primary")
                if submitted:
                    if not ptitle.strip() or not ptext.strip():
                        st.error("Rule title and requirement text are required.")
                    else:
                        new_code = code.strip().upper() or f"CUSTOM-POL-{len(st.session_state.regulations) + 1}"
                        kws = [k.strip().lower() for k in keywords_raw.split(",") if k.strip()] or ["unencrypted"]
                        st.session_state.regulations.insert(
                            0,
                            {
                                "id": f"reg-{secrets.token_hex(4)}",
                                "code": new_code,
                                "title": ptitle.strip(),
                                "category": cat.strip() or "Internal Corporate Policy",
                                "status": "Active",
                                "lastUpdated": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
                                "passages": [
                                    {
                                        "article": f"{new_code} §1.1",
                                        "title": ptitle.strip(),
                                        "text": ptext.strip(),
                                        "keywords": kws,
                                        "severity": severity,
                                        "scoreImpact": 15 if severity == "violation" else 9,
                                        "compliantTemplate": template.strip() or ptext.strip(),
                                        "rationale": f"Violates {ptitle.strip()} compliance requirement.",
                                    }
                                ],
                            },
                        )
                        _log("RULE_ADDED", f"Added policy '{new_code}' ({ptitle.strip()}).")
                        st.success(f"Added policy '{new_code}'.")
                        st.rerun()

    # ---------------- TAB 3: AUDIT LOG ----------------
    with tab_audit:
        st.header("Audit Log")
        st.dataframe(st.session_state.audit_logs, use_container_width=True, hide_index=True)
        st.download_button(
            "Export Audit Log (.json)",
            data=json.dumps(st.session_state.audit_logs, indent=2).encode("utf-8"),
            file_name="policypilot_audit_log.json",
            mime="application/json",
        )

    # ---------------- TAB 4: SYSTEM SETTINGS ----------------
    with tab_settings:
        st.header("System Settings")
        if not is_admin:
            st.warning("Admin access required to view or manage system configuration.")
        else:
            st.success("Admin access verified.")
            s1, s2, s3 = st.columns(3)
            s1.metric("Gemini API Key", "Configured" if api_key else "Missing")
            s2.metric("Model", model_name)
            s3.metric("Total Rulebooks", len(st.session_state.regulations))

            st.subheader("Streamlit Cloud Secrets Template")
            st.code(
                'GEMINI_API_KEY = "your-gemini-api-key"\n'
                'GEMINI_MODEL = "gemini-2.5-flash"\n'
                'ADMIN_PASSWORD = "your-strong-admin-password"\n'
                'REVIEWER_PASSWORD = "your-reviewer-password"\n',
                language="toml",
            )


if __name__ == "__main__":
    main()
