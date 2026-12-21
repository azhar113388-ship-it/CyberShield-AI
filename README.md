# 🛡️ CyberShield AI – Smart Cybersecurity Assistant

An AI-powered, **defensive** cybersecurity web app that helps everyday users spot phishing, check suspicious links and e-mails, and learn safe online habits. Built with **Python, Streamlit, the Groq API, Pandas and Plotly** – everything runs on free tools.

> ⚠️ CyberShield AI gives educational guidance, **not guaranteed security verdicts**.

---

## 1. Project introduction

CyberShield AI combines transparent Python rules with Groq-hosted large language models to explain *why* a message, e-mail or URL looks risky and what to do next. It includes a chatbot, three analyzers, a learning center, a quiz, a live dashboard and a **user account system** (Create account / Login / Guest).

## 2. Project objectives

- Raise cybersecurity awareness among non-technical users.
- Detect common phishing and scam patterns and explain them in simple English.
- Provide safe, step-by-step defensive guidance.
- Demonstrate responsible AI use: privacy-first, no offensive capabilities.

## 3. Main features

| Module | What it does |
|---|---|
| 🔑 **Accounts** | Create account, log in, log out, delete account, or continue as guest. Passwords stored only as salted PBKDF2 hashes; login lockout after 5 failures. |
| 🤖 **AI Cybersecurity Assistant** | Groq chatbot with session history, clear-chat button, defensive-only guardrails. |
| 🎣 **Phishing Detector** | Rules + AI → risk level (Low/Medium/High/Critical), score 0-100, warning signs, explanation, actions. |
| 🔗 **URL Analyzer** | Offline heuristics (IP hosts, shorteners, look-alike brands, punycode, `@` trick, parameters, encoding…). URLs are **never opened**; AI explanation is optional and consent-based. |
| 📧 **Email Security Analyzer** | Reply-To / Return-Path / display-name mismatches, SPF/DKIM/DMARC results, risky attachments, link-text mismatch, phishing wording. |
| 🎓 **Learning Center** | 10 lessons (definition, example, warning signs, prevention, key points). |
| 🧠 **Quiz** | 22 multiple-choice questions, explanations, score %, feedback, restart. |
| 📊 **Dashboard & History** | Plotly charts computed from *your real session data* (no fake stats), CSV export. |

## 4. Technology stack

- Python 3.10+
- [Streamlit](https://streamlit.io) – UI
- [Groq Python SDK](https://github.com/groq/groq-python) – AI (free tier available)
- Pandas – tables · Plotly – charts
- Python standard library – `sqlite3`, `hashlib`, `re`, `urllib`, `email`, `ipaddress`

(`requests` was intentionally left out: the app never makes HTTP requests to user-supplied URLs.)

## 5. Project folder structure

```
CyberShield-AI/
├── app.py                      # main app: login gate, sidebar navigation, About page
├── requirements.txt
├── README.md
├── .gitignore
├── modules/
│   ├── __init__.py
│   ├── ai_assistant.py         # Module 1
│   ├── phishing_detector.py    # Module 2
│   ├── url_analyzer.py         # Module 3
│   ├── email_analyzer.py       # Module 4
│   ├── learning_center.py      # Module 5
│   ├── quiz.py                 # Module 6
│   └── dashboard.py            # Module 7 (+ Analysis History)
├── utils/
│   ├── __init__.py
│   ├── groq_client.py          # Groq wrapper + error handling
│   ├── security_utils.py       # URL / phishing / e-mail heuristics
│   ├── auth.py                 # accounts (SQLite + PBKDF2)
│   └── helpers.py              # CSS theme, cards, session history
├── data/
│   └── .gitkeep                # users.db is created here (git-ignored)
├── .streamlit/
│   ├── config.toml             # dark theme
│   └── secrets.toml.example    # template - copy to secrets.toml
└── assets/
    └── logo.png
```

## 6. Installation

```bash
# 1. open a terminal in the project folder
cd CyberShield-AI

# 2. (recommended) create a virtual environment
python -m venv .venv
# Windows:  .venv\Scripts\activate
# Mac/Linux: source .venv/bin/activate

# 3. install dependencies
pip install -r requirements.txt
```

## 7. Run locally

```bash
streamlit run app.py
```

Open the URL shown (normally http://localhost:8501). The app works without an API key; only the AI features are disabled.

## 8. Groq API key setup

1. Go to **https://console.groq.com** and sign up (free).
2. Open **API Keys → Create API Key**, copy the key (starts with `gsk_`).
3. **Local use:** copy `.streamlit/secrets.toml.example` to `.streamlit/secrets.toml` and replace the placeholder:
   ```toml
   GROQ_API_KEY = "gsk_your_real_key"
   ```
4. Optional: set `GROQ_MODEL = "..."` if the default model (`llama-3.3-70b-versatile`) is ever retired. The app automatically falls back to `llama-3.1-8b-instant`.

The key is read with `st.secrets["GROQ_API_KEY"]`-style access, is never hard-coded, never displayed and never logged. `.streamlit/secrets.toml` is in `.gitignore`.

## 9. Upload to GitHub

1. Create a free account at https://github.com and click **New repository** → name it `CyberShield-AI` → **Create repository** (keep it empty).
2. On the new repo page click **uploading an existing file** and drag **all files and folders** from inside the extracted `CyberShield-AI` folder (including hidden `.streamlit/` and `.gitignore`). Commit.
   *Do not upload* `.streamlit/secrets.toml` (only `secrets.toml.example`).
   Or with Git:
   ```bash
   git init
   git add .
   git commit -m "CyberShield AI"
   git branch -M main
   git remote add origin https://github.com/<your-username>/CyberShield-AI.git
   git push -u origin main
   ```
3. Check that your repo does **not** contain `secrets.toml` or `users.db`.

## 10. Deploy on Streamlit Community Cloud

1. Go to https://share.streamlit.io and sign in with GitHub.
2. Click **Create app** → *Deploy a public app from GitHub*.
3. Choose your repository, branch `main`, main file path `app.py`.
4. Click **Advanced settings → Secrets** and paste the secrets (next section), then **Deploy**.

## 11. Streamlit Secrets configuration

In Streamlit Cloud: **App → ⋮ → Settings → Secrets**, paste:

```toml
GROQ_API_KEY = "gsk_your_real_key"
# GROQ_MODEL = "llama-3.3-70b-versatile"
```

Click **Save**; the app restarts automatically.

## Accounts and persistence

- Accounts live in a local SQLite file (`data/users.db`). Only **username, optional e-mail, creation time and a salted hash** are stored.
- ⚠️ **Streamlit Community Cloud has an ephemeral disk**: accounts can disappear when the app restarts or redeploys. This is fine for a demo (users can simply sign up again or use Guest mode). For permanent accounts, replace `utils/auth.py`'s storage with a free hosted database (e.g. Supabase/Neon free tier) – the function names stay the same.
- Dashboard/history data is kept only in the browser session and cleared on logout.

## 12. Common deployment errors and solutions

| Problem | Solution |
|---|---|
| `ModuleNotFoundError: groq` | `requirements.txt` missing/outdated in the repo root. Re-upload it and reboot the app. |
| `ModuleNotFoundError: modules` / `utils` | The `modules/` and `utils/` folders (with `__init__.py`) must be uploaded and `app.py` must be in the repo root. |
| "AI offline / no API key" | Add `GROQ_API_KEY` in Settings → Secrets (exact name, in quotes). |
| "API key was rejected" | Key is wrong, revoked or has spaces. Create a new key on console.groq.com. |
| "Rate limit reached" | Free tier limit – wait a minute and retry. |
| "Model is unavailable / retired" | Set `GROQ_MODEL` in secrets to a currently supported model name from the Groq docs. |
| Hidden files (`.streamlit`, `.gitignore`) missing after upload | Enable "show hidden files" in your file manager and upload them, or use the Git commands above. |
| Accounts vanish after restart | Expected on Streamlit Cloud (ephemeral disk) – see *Accounts and persistence*. |
| Theme looks light | Make sure `.streamlit/config.toml` was uploaded. |

## 13. Privacy and security limitations

- **No hidden collection.** No analytics, no tracking. Submitted messages, e-mails and URLs are not stored in any database.
- **Third-party AI.** If you tick the AI option or use the chatbot, the text is sent to Groq. Card-like numbers are masked first. URLs are only sent with explicit consent (box is off by default).
- **Never** type real passwords, OTPs or card numbers into analysis boxes.
- The app **never** visits submitted URLs, opens attachments or executes any submitted content, and performs no network scanning.
- Results are heuristics + AI opinions: they can be wrong. A low score is not proof of safety; HTTPS does not guarantee a safe site; URL checks cannot detect malware.
- Passwords are hashed (PBKDF2-HMAC-SHA256, 240k iterations, per-user salt). Use a password that you do not use anywhere else.

---

## ✅ Testing checklist

Automated checks that were run on this project (Python 3.13, Streamlit 1.68, Groq SDK 1.7):

- [x] Python syntax compiles for every file
- [x] All imports and module names resolve
- [x] App starts on a real Streamlit server (health check OK)
- [x] Every page renders without exceptions (9 sidebar sections)
- [x] Sign-up validation, duplicate username, wrong password, 5-attempt lockout, login, logout, guest, delete account
- [x] Password is stored only as hash
- [x] Missing API key handled gracefully on all AI pages
- [x] Groq errors mapped (invalid key, rate limit, network, retired model + fallback, server error, empty reply) using mocked responses
- [x] URL is not sent to AI without consent
- [x] Empty and invalid input handling (phishing, URL, e-mail)
- [x] Quiz flow with 22 questions, scoring, restart
- [x] Dashboard charts and history use real session data only

Manual checks to do yourself before presenting (cannot be automated here):

- [ ] Run with a **real** Groq key: chatbot reply, phishing AI analysis
- [ ] Open the live app on a phone and a laptop: no horizontal scrolling, sidebar opens via the ☰ icon
- [ ] Confirm `secrets.toml` is NOT visible in your GitHub repo
- [ ] Confirm the Streamlit Cloud secret is saved and the green "AI online" label shows in the sidebar

## License / ethics

For education and awareness. Do not use this project for offensive purposes.
