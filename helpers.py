"""UI helpers: theme CSS, cards, badges, and session-state history."""

from __future__ import annotations

import html
from datetime import datetime
from typing import Iterable

import streamlit as st

PALETTE = {
    "bg": "#0B1120", "bg2": "#111827", "card": "#172033",
    "blue": "#2563EB", "cyan": "#06B6D4", "green": "#22C55E",
    "orange": "#F59E0B", "red": "#EF4444",
    "text": "#F8FAFC", "muted": "#94A3B8",
}
LEVEL_COLORS = {
    "Low": PALETTE["green"], "Medium": PALETTE["orange"],
    "High": "#F97316", "Critical": PALETTE["red"],
}
SEVERITY_ICONS = {"danger": "🔴", "warning": "🟠", "info": "🔵"}
ANALYSIS_TYPES = ("Phishing", "URL", "Email")

DISCLAIMER = (
    "⚠️ CyberShield AI gives educational guidance based on heuristics and AI. "
    "It is **not** a guaranteed security verdict. If something feels wrong, "
    "contact the real organisation through its official website or phone number."
)

CUSTOM_CSS = f"""
<style>
html, body, [data-testid="stAppViewContainer"] {{ overflow-x: hidden; }}
[data-testid="stAppViewContainer"] {{
    background: radial-gradient(1200px 600px at 85% -10%, rgba(37,99,235,.18), transparent 60%),
                radial-gradient(900px 500px at -10% 110%, rgba(6,182,212,.12), transparent 60%),
                {PALETTE['bg']};
}}
[data-testid="stHeader"] {{ background: transparent; }}
.block-container {{ padding-top: 2rem; padding-bottom: 3rem; max-width: 1200px; }}
[data-testid="stSidebar"] {{ background: {PALETTE['bg2']}; border-right: 1px solid rgba(148,163,184,.15); }}
h1, h2, h3, h4 {{ color: {PALETTE['text']}; letter-spacing: -0.01em; }}
p, li, label, span {{ word-wrap: break-word; overflow-wrap: anywhere; }}
.brand {{ display:flex; align-items:center; gap:.6rem; margin-bottom:.25rem; }}
.brand .logo {{ width:42px; height:42px; border-radius:12px; display:flex; align-items:center;
    justify-content:center; font-size:1.4rem;
    background: linear-gradient(135deg, {PALETTE['blue']}, {PALETTE['cyan']});
    box-shadow: 0 0 18px rgba(6,182,212,.45); }}
.brand .name {{ font-weight:800; font-size:1.25rem; color:{PALETTE['text']}; line-height:1.1; }}
.brand .name span {{ color:{PALETTE['cyan']}; }}
.brand .tag {{ font-size:.72rem; color:{PALETTE['muted']}; }}
.cs-card {{ background:{PALETTE['card']}; border:1px solid rgba(148,163,184,.16);
    border-radius:16px; padding:1.1rem 1.25rem; margin-bottom:1rem; }}
.cs-card h4 {{ margin:0 0 .4rem 0; }}
.metric-card {{ background: linear-gradient(160deg, {PALETTE['card']}, #1b2740);
    border:1px solid rgba(148,163,184,.16); border-radius:16px; padding:1rem 1.1rem;
    text-align:left; height:100%; }}
.metric-card .label {{ color:{PALETTE['muted']}; font-size:.78rem; text-transform:uppercase; letter-spacing:.06em; }}
.metric-card .value {{ color:{PALETTE['text']}; font-size:2rem; font-weight:800; line-height:1.2; }}
.metric-card .sub {{ color:{PALETTE['muted']}; font-size:.78rem; }}
.hero {{ background: linear-gradient(120deg, rgba(37,99,235,.35), rgba(6,182,212,.22));
    border:1px solid rgba(6,182,212,.3); border-radius:20px; padding:1.6rem 1.6rem; margin-bottom:1.2rem; }}
.hero h1 {{ margin:0 0 .3rem 0; font-size:2rem; }}
.hero p {{ margin:0; color:#cbd5e1; }}
.badge {{ display:inline-block; padding:.2rem .7rem; border-radius:999px; font-weight:700;
    font-size:.85rem; color:#0B1120; }}
.risk-box {{ border-radius:16px; padding:1.1rem 1.3rem; background:{PALETTE['card']};
    border:1px solid rgba(148,163,184,.16); margin:.5rem 0 1rem 0; }}
.risk-score {{ font-size:2.6rem; font-weight:800; line-height:1; }}
.bar-track {{ background:#0B1120; border-radius:999px; height:10px; width:100%; overflow:hidden; margin-top:.6rem; }}
.bar-fill {{ height:100%; border-radius:999px; }}
.signal {{ background:{PALETTE['bg2']}; border-left:4px solid {PALETTE['orange']};
    border-radius:10px; padding:.6rem .9rem; margin-bottom:.5rem; }}
.signal.danger {{ border-left-color:{PALETTE['red']}; }}
.signal.info {{ border-left-color:{PALETTE['cyan']}; }}
.signal b {{ color:{PALETTE['text']}; }}
.signal div {{ color:{PALETTE['muted']}; font-size:.9rem; }}
.small-muted {{ color:{PALETTE['muted']}; font-size:.82rem; }}
.stButton > button, .stDownloadButton > button, .stFormSubmitButton > button {{
    border-radius:10px; font-weight:600; }}
.stButton > button[kind="primary"], .stFormSubmitButton > button[kind="primary"] {{
    background: linear-gradient(135deg, {PALETTE['blue']}, {PALETTE['cyan']}); border:none; color:white; }}
.stTextInput input, .stTextArea textarea {{ background:{PALETTE['bg2']} !important; }}
div[data-testid="stDataFrame"] {{ max-width: 100%; }}
footer {{ visibility:hidden; }}
@media (max-width: 640px) {{
    .block-container {{ padding-left:.9rem; padding-right:.9rem; padding-top:1.2rem; }}
    .hero h1 {{ font-size:1.45rem; }}
    .risk-score {{ font-size:2rem; }}
    .metric-card .value {{ font-size:1.6rem; }}
}}
</style>
"""


def inject_css() -> None:
    st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


def esc(value: object) -> str:
    """HTML-escape anything that may contain user- or AI-supplied text."""
    return html.escape(str(value), quote=True)


def brand_header() -> None:
    st.markdown(
        '<div class="brand"><div class="logo">🛡️</div><div>'
        '<div class="name">CyberShield <span>AI</span></div>'
        '<div class="tag">Smart Cybersecurity Assistant</div></div></div>',
        unsafe_allow_html=True,
    )


def page_header(title: str, subtitle: str) -> None:
    st.markdown(f'<div class="hero"><h1>{esc(title)}</h1><p>{esc(subtitle)}</p></div>',
                unsafe_allow_html=True)


def metric_card(label: str, value: object, sub: str = "") -> None:
    st.markdown(
        f'<div class="metric-card"><div class="label">{esc(label)}</div>'
        f'<div class="value">{esc(value)}</div><div class="sub">{esc(sub)}</div></div>',
        unsafe_allow_html=True,
    )


def level_badge(level: str) -> str:
    color = LEVEL_COLORS.get(level, PALETTE["muted"])
    return f'<span class="badge" style="background:{color}">{esc(level)}</span>'


def render_risk_summary(score: int, level: str, caption: str = "") -> None:
    color = LEVEL_COLORS.get(level, PALETTE["muted"])
    st.markdown(
        f'<div class="risk-box"><div style="display:flex;justify-content:space-between;'
        f'align-items:center;flex-wrap:wrap;gap:.6rem">'
        f'<div><div class="small-muted">RISK SCORE</div>'
        f'<div class="risk-score" style="color:{color}">{int(score)}<span class="small-muted"> / 100</span></div></div>'
        f'<div>{level_badge(level)}<div class="small-muted" style="margin-top:.4rem">{esc(caption)}</div></div></div>'
        f'<div class="bar-track"><div class="bar-fill" style="width:{int(score)}%;background:{color}"></div></div></div>',
        unsafe_allow_html=True,
    )


def render_signals(signals: Iterable[tuple[str, str, str]]) -> None:
    signals = list(signals)
    if not signals:
        st.success("No warning signs were detected by the checks that ran.")
        return
    for severity, title, detail in signals:
        css = severity if severity in ("danger", "info") else ""
        st.markdown(
            f'<div class="signal {css}"><b>{SEVERITY_ICONS.get(severity, "🟠")} {esc(title)}</b>'
            f"<div>{esc(detail)}</div></div>",
            unsafe_allow_html=True,
        )


def render_list(items: Iterable[str]) -> None:
    for item in items:
        st.markdown(f"- {item}")


def privacy_note() -> None:
    st.caption("🔒 Privacy: never paste real passwords, OTPs or card numbers. "
               "Nothing you analyse is stored in a database; results live only in this browser session.")


# ---------------------------------------------------------------- session history

def init_state() -> None:
    st.session_state.setdefault("history", [])
    st.session_state.setdefault("chat_messages", [])


def add_history(kind: str, score: int, level: str, summary: str, ai_used: bool) -> None:
    """Record an analysis summary (never the full submitted content)."""
    init_state()
    st.session_state["history"].append({
        "Time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "Type": kind,
        "Risk level": level,
        "Risk score": int(score),
        "Summary": summary[:120],
        "AI used": "Yes" if ai_used else "No",
    })


def clean_str_list(value: object, limit: int = 8) -> list[str]:
    """Normalise a model-provided list of strings."""
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    return [str(v).strip()[:300] for v in value if str(v).strip()][:limit]


def clamp_score(value: object, default: int = 0) -> int:
    try:
        return max(0, min(100, int(float(value))))
    except (TypeError, ValueError):
        return default
