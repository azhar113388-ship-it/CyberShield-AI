"""CyberShield AI - Smart Cybersecurity Assistant.

Run locally:  streamlit run app.py
"""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

# Make "modules" and "utils" importable no matter where Streamlit is started from.
sys.path.insert(0, str(Path(__file__).resolve().parent))

# set_page_config must be the first Streamlit command.
st.set_page_config(
    page_title="CyberShield AI - Smart Cybersecurity Assistant",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="auto",
)

# --- Auto-organise: if the .py files were uploaded flat (no folders), build modules/ and utils/ ---
_ROOT = Path(__file__).resolve().parent
_LAYOUT = {
    "modules": ["ai_assistant", "dashboard", "email_analyzer", "learning_center",
                "phishing_detector", "quiz", "url_analyzer"],
    "utils": ["auth", "groq_client", "helpers", "security_utils"],
}
try:
    import importlib
    import shutil

    for _folder, _names in _LAYOUT.items():
        for _name in _names:
            _src, _dst = _ROOT / f"{_name}.py", _ROOT / _folder / f"{_name}.py"
            if _src.is_file() and not _dst.is_file():
                _dst.parent.mkdir(exist_ok=True)
                shutil.copyfile(_src, _dst)
        _init = _ROOT / _folder / "__init__.py"
        if (_ROOT / _folder).is_dir() and not _init.is_file():
            _init.write_text(f'"""CyberShield AI {_folder} package."""\n', encoding="utf-8")
    importlib.invalidate_caches()
except OSError:
    pass  # the check below will report anything that is still missing

# --- Deployment self-check: tells you exactly which files are missing from GitHub ---
_ROOT = Path(__file__).resolve().parent
_REQUIRED = [
    "modules/__init__.py", "modules/ai_assistant.py", "modules/dashboard.py",
    "modules/email_analyzer.py", "modules/learning_center.py",
    "modules/phishing_detector.py", "modules/quiz.py", "modules/url_analyzer.py",
    "utils/__init__.py", "utils/auth.py", "utils/groq_client.py",
    "utils/helpers.py", "utils/security_utils.py",
]
_missing = [f for f in _REQUIRED if not (_ROOT / f).is_file()]
if _missing:
    st.error("Deployment problem: some project files are missing from your GitHub repository.")
    st.markdown("**Missing files (upload them to the same folder as `app.py`, keeping the folder names exactly "
                "lowercase):**")
    st.code("\n".join(_missing), language=None)
    st.markdown("**Files/folders that Streamlit can currently see next to `app.py`:**")
    st.code("\n".join(sorted(p.name + ("/" if p.is_dir() else "") for p in _ROOT.iterdir())), language=None)
    st.stop()

from modules import (ai_assistant, dashboard, email_analyzer, learning_center,  # noqa: E402
                     phishing_detector, quiz, url_analyzer)
from utils import auth  # noqa: E402
from utils.groq_client import get_model_name, has_api_key  # noqa: E402
from utils.helpers import brand_header, inject_css, init_state, page_header  # noqa: E402

PAGES = {
    "🏠 Home Dashboard": dashboard.render_home,
    "🤖 AI Cybersecurity Assistant": ai_assistant.render,
    "🎣 Phishing Detector": phishing_detector.render,
    "🔗 URL Analyzer": url_analyzer.render,
    "📧 Email Security Analyzer": email_analyzer.render,
    "🎓 Learning Center": learning_center.render,
    "🧠 Cybersecurity Quiz": quiz.render,
    "🕒 Analysis History": dashboard.render_history,
    "ℹ️ About CyberShield AI": None,  # rendered by render_about below
}


# ------------------------------------------------------------------ images
# Image support lives in image_helper.py (next to app.py). If that file is missing,
# the app simply runs without pictures instead of crashing.
try:
    from image_helper import show_gallery, show_image
except Exception:  # noqa: BLE001
    def show_image(stem: str, width=None) -> bool:  # type: ignore[misc]
        return False

    def show_gallery() -> None:  # type: ignore[misc]
        return None


# ------------------------------------------------------------------ account pages

def render_auth_page() -> None:
    """Login / Create account / Guest access."""
    _, centre, _ = st.columns([1, 2, 1])
    with centre:
        if not show_image("banner"):
            show_image("logo", width=110)
        brand_header()
        st.markdown("## Welcome to CyberShield AI")
        st.caption("Create a free account, log in, or try the app as a guest.")

        tab_login, tab_signup, tab_guest = st.tabs(["🔑 Login", "📝 Create account", "👤 Guest"])

        with tab_login:
            with st.form("login_form"):
                username = st.text_input("Username", key="login_username", max_chars=24)
                password = st.text_input("Password", type="password", key="login_password", max_chars=128)
                submitted = st.form_submit_button("Log in", type="primary", width="stretch")
            if submitted:
                ok, message = auth.attempt_login(username, password)
                if ok:
                    st.rerun()
                else:
                    st.error(message)

        with tab_signup:
            st.caption("Only a username, an optional e-mail and a salted password hash are stored. "
                       "Your analyses are never saved to the account.")
            with st.form("signup_form"):
                new_user = st.text_input("Choose a username", key="signup_username", max_chars=24,
                                         help="3-24 characters: letters, numbers, . _ -")
                new_email = st.text_input("E-mail (optional)", key="signup_email", max_chars=120)
                new_pass = st.text_input("Password", type="password", key="signup_password", max_chars=128,
                                         help="At least 8 characters. A long passphrase is best.")
                confirm = st.text_input("Confirm password", type="password", key="signup_confirm", max_chars=128)
                st.caption("🔐 Use a password you do not use anywhere else.")
                agree = st.checkbox("I have read the privacy notice in *About CyberShield AI* and agree to store "
                                    "this account locally.", key="signup_agree")
                created = st.form_submit_button("Create account", type="primary", width="stretch")
            if created:
                if not agree:
                    st.warning("Please accept the privacy notice to create an account.")
                else:
                    ok, message = auth.create_user(new_user, new_email, new_pass, confirm)
                    if ok:
                        auth.login_session(new_user.strip())
                        st.rerun()
                    else:
                        st.error(message)
            if new_pass:
                score, label = auth.password_strength(new_pass)
                st.caption(f"Password strength: **{label}**")

        with tab_guest:
            st.write("Use all tools without an account. Your session data disappears when you close the tab.")
            if st.button("Continue as guest", width="stretch", key="guest_btn"):
                auth.guest_session()
                st.rerun()
        st.caption("⚠️ Never reuse a bank, e-mail or social-media password here.")


def render_about() -> None:
    page_header("About CyberShield AI", "A defensive, educational cybersecurity assistant built with Python, Streamlit and Groq.")
    st.markdown("""
**CyberShield AI** helps everyday users recognise phishing, suspicious links and risky e-mails, and learn safe
online habits. It uses transparent Python rules plus Groq-hosted AI models for contextual explanations.

**Built with:** Python · Streamlit · Groq API · Pandas · Plotly - all free to use.

**Ethical use:** the app is strictly defensive. It never scans networks, visits submitted links, runs submitted
code, harvests credentials or helps with attacks.
""")

    st.markdown("### 🔒 Privacy notice")
    st.markdown("""
- **Accounts:** if you create one, only your username, optional e-mail, creation time and a salted PBKDF2 password
  hash are stored in a local SQLite file. Passwords are never stored or logged in plain text.
- **Analyses:** messages, e-mails and URLs are processed in memory. Only a short summary (type, score, level) is kept
  in your *browser session* for the dashboard and is cleared on logout.
- **AI features:** if you tick the AI option (or use the chatbot), the text you submit is sent to **Groq**, a third-party
  service. Card-like numbers are masked first. URLs are sent only with your explicit consent.
- **No tracking:** no analytics, no hidden data collection, and the API key is never shown or logged.
- Never type real passwords, OTPs, card numbers or other secrets into any analysis box.
""")

    st.markdown("### ⚠️ Limitations")
    st.markdown("""
- Results are **guidance, not guaranteed security verdicts**. AI can be wrong or overconfident.
- URL checks inspect only the **text** of the link; they cannot tell whether a site hosts malware, and HTTPS does not
  prove a site is safe.
- A low score does not mean something is safe, and a high score can be a false alarm. When in doubt, verify with
  the real organisation using its official contact details.
""")

    st.markdown("### ⚙️ Status")
    c1, c2 = st.columns(2)
    c1.metric("Groq API key", "Configured ✅" if has_api_key() else "Not set ❌")
    c2.metric("AI model", get_model_name())

    user = auth.current_user()
    if user:
        st.markdown("### 👤 Your account")
        st.write(f"Signed in as **{user}**.")
        with st.expander("Delete my account"):
            st.warning("This permanently removes your account. It cannot be undone.")
            with st.form("delete_form"):
                pwd = st.text_input("Confirm your password", type="password", key="delete_pwd")
                confirm = st.form_submit_button("Delete my account permanently")
            if confirm:
                ok, message = auth.delete_user(user, pwd)
                if ok:
                    auth.logout()
                    st.rerun()
                else:
                    st.error(message)


# ------------------------------------------------------------------ main

def render_sidebar() -> str:
    with st.sidebar:
        if not show_image("logo", width=90):
            pass
        brand_header()
        st.divider()
        if "nav_page" not in st.session_state:
            st.session_state["nav_page"] = next(iter(PAGES))
        page = st.radio("Navigation", list(PAGES.keys()), key="nav_page", label_visibility="collapsed")
        st.divider()
        if auth.current_user():
            st.markdown(f"👤 **{auth.current_user()}**")
        else:
            st.markdown("👤 **Guest session**")
            st.caption("Create an account from the login page after logging out.")
        st.caption("🟢 AI online" if has_api_key() else "🟠 AI offline (no API key) - local tools still work")
        if st.button("🚪 Log out" if auth.current_user() else "🚪 Exit guest mode", width="stretch", key="logout_btn"):
            auth.logout()
            st.rerun()
        st.caption("Educational guidance only - not a guaranteed security verdict.")
    return page


def main() -> None:
    inject_css()
    init_state()
    if not auth.is_authenticated():
        render_auth_page()
        return
    page = render_sidebar()
    try:
        if page.startswith("ℹ️"):
            render_about()
        elif page.startswith("🏠"):
            show_image("banner")
            PAGES[page]()
            show_gallery()
        else:
            PAGES[page]()
    except Exception:
        st.error("Something unexpected went wrong on this page. Please reload the page or choose another section.")


main()
