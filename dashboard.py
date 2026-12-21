"""Module 7 - Security Dashboard + Analysis History (computed from real session data only)."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from utils import auth
from utils.helpers import (ANALYSIS_TYPES, LEVEL_COLORS, PALETTE, init_state, metric_card,
                           page_header)

LEVEL_ORDER = ["Low", "Medium", "High", "Critical"]


def _style(fig: go.Figure, height: int = 330) -> go.Figure:
    fig.update_layout(
        height=height, margin=dict(l=10, r=10, t=40, b=10),
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color=PALETTE["text"]), legend=dict(font=dict(color=PALETTE["muted"])),
        title=dict(font=dict(size=15)),
    )
    fig.update_xaxes(gridcolor="rgba(148,163,184,.15)", zeroline=False)
    fig.update_yaxes(gridcolor="rgba(148,163,184,.15)", zeroline=False)
    return fig


def history_frame() -> pd.DataFrame:
    init_state()
    return pd.DataFrame(st.session_state["history"])


def render_home() -> None:
    init_state()
    name = auth.display_name()
    page_header(f"Welcome, {name} 👋", "Your live security dashboard. Every number below comes from analyses you ran in this session.")
    df = history_frame()

    cols = st.columns(4)
    counts = {t: int((df["Type"] == t).sum()) if not df.empty else 0 for t in ANALYSIS_TYPES}
    with cols[0]:
        metric_card("Total analyses", len(df), "this session")
    with cols[1]:
        metric_card("Phishing messages", counts["Phishing"], "analysed")
    with cols[2]:
        metric_card("URLs", counts["URL"], "analysed")
    with cols[3]:
        metric_card("Emails", counts["Email"], "analysed")
    st.write("")

    if df.empty:
        st.info("No analyses yet. Open **Phishing Detector**, **URL Analyzer** or **Email Security Analyzer** "
                "from the sidebar - your results will appear here as charts.")
    else:
        left, right = st.columns(2)
        with left:
            level_counts = df["Risk level"].value_counts().reindex(LEVEL_ORDER, fill_value=0).reset_index()
            level_counts.columns = ["Risk level", "Count"]
            fig = px.pie(level_counts[level_counts["Count"] > 0], names="Risk level", values="Count", hole=0.55,
                         color="Risk level", color_discrete_map=LEVEL_COLORS, title="Risk-level distribution")
            st.plotly_chart(_style(fig), width="stretch")
        with right:
            type_counts = pd.DataFrame({"Analysis type": list(ANALYSIS_TYPES),
                                        "Count": [counts[t] for t in ANALYSIS_TYPES]})
            fig = px.bar(type_counts, x="Analysis type", y="Count", title="Analyses by type",
                         color="Analysis type", color_discrete_sequence=[PALETTE["blue"], PALETTE["cyan"], PALETTE["green"]])
            fig.update_layout(showlegend=False)
            st.plotly_chart(_style(fig), width="stretch")

        trend = df.reset_index(names="Analysis #")
        trend["Analysis #"] += 1
        fig = px.line(trend, x="Analysis #", y="Risk score", markers=True, hover_data=["Type", "Risk level"],
                      title="Risk score of each analysis", color_discrete_sequence=[PALETTE["cyan"]])
        fig.update_yaxes(range=[0, 100])
        st.plotly_chart(_style(fig, 300), width="stretch")

        st.subheader("Recent analyses")
        st.dataframe(df.tail(5).iloc[::-1], hide_index=True, width="stretch")

    st.markdown("### 🚀 Quick start")
    c1, c2, c3 = st.columns(3)
    c1.markdown('<div class="cs-card"><h4>🎣 Check a message</h4><p class="small-muted">Paste an SMS or e-mail to find phishing signs.</p></div>', unsafe_allow_html=True)
    c2.markdown('<div class="cs-card"><h4>🔗 Check a link</h4><p class="small-muted">Inspect a URL without ever opening it.</p></div>', unsafe_allow_html=True)
    c3.markdown('<div class="cs-card"><h4>🎓 Learn & practise</h4><p class="small-muted">Short lessons and a security quiz.</p></div>', unsafe_allow_html=True)
    st.caption("Dashboard data lives only in this browser session and is cleared when you log out or close the tab.")


def render_history() -> None:
    init_state()
    page_header("Analysis History", "A summary of the analyses you ran in this session. Submitted content is never stored.")
    df = history_frame()
    if df.empty:
        st.info("Your history is empty. Run an analysis first.")
        return

    f1, f2 = st.columns(2)
    types = f1.multiselect("Filter by type", list(ANALYSIS_TYPES), default=list(ANALYSIS_TYPES), key="hist_types")
    levels = f2.multiselect("Filter by risk level", LEVEL_ORDER, default=LEVEL_ORDER, key="hist_levels")
    view = df[df["Type"].isin(types) & df["Risk level"].isin(levels)]
    st.dataframe(view.iloc[::-1], hide_index=True, width="stretch")
    st.caption(f"Showing {len(view)} of {len(df)} analyses.")

    c1, c2 = st.columns(2)
    c1.download_button("⬇️ Download CSV", df.to_csv(index=False).encode("utf-8"),
                       file_name="cybershield_history.csv", mime="text/csv", width="stretch")
    if c2.button("🗑️ Clear history", width="stretch", key="clear_history"):
        st.session_state["history"] = []
        for key in ("phish_result", "url_result", "email_result"):
            st.session_state.pop(key, None)
        st.rerun()
