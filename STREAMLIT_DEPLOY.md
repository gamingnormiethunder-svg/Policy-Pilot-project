# Deploying PolicyPilot on Streamlit Community Cloud

This repository now includes a standalone Streamlit edition (`streamlit_app.py`) alongside the original React + Vite + Express web app.

## Files Added for Streamlit
- `streamlit_app.py` — Streamlit UI, proposal evaluator (rule engine + live Gemini API), Knowledge Base manager, Admin/Reviewer role enforcement, and audit log
- `requirements.txt` — Python dependencies (`streamlit`, `google-genai`, `pypdf`, `python-docx`)
- `.streamlit/config.toml` — Theme and server settings

## Run Locally
```bash
pip install -r requirements.txt
streamlit run streamlit_app.py
```

## Deploy to Streamlit Community Cloud
1. Push this repository to GitHub.
2. Go to [share.streamlit.io](https://share.streamlit.io) and click **New app**.
3. Select your repository and branch, and set **Main file path** to `streamlit_app.py`.
4. Click **Advanced settings → Secrets** and add:
   ```toml
   GEMINI_API_KEY = "your-gemini-api-key"
   GEMINI_MODEL = "gemini-2.5-flash"
   ADMIN_PASSWORD = "your-strong-admin-password"
   REVIEWER_PASSWORD = "your-reviewer-password"
   ```
5. Click **Deploy**.
