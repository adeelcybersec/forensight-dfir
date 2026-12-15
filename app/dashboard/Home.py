"""ForenSight SOC dashboard (Streamlit). Talks to the API only; holds no data itself.

streamlit run app/dashboard/Home.py
"""

from __future__ import annotations

import os
from typing import Any

import httpx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

API = os.environ.get("FORENSIGHT_API_URL", "http://127.0.0.1:8000/api/v1")
SEV_ORDER = ["critical", "high", "medium", "low", "info"]
# Severity colours chosen for >= 4.5:1 contrast on the dark background; text labels always shown too.
SEV_COLOUR = {
    "critical": "#f87171",
    "high": "#fb923c",
    "medium": "#facc15",
    "low": "#60a5fa",
    "info": "#94a3b8",
}
SEV_ICON = {
    "critical": "■ CRITICAL",
    "high": "▲ HIGH",
    "medium": "● MEDIUM",
    "low": "○ LOW",
    "info": "· INFO",
}

st.set_page_config(page_title="ForenSight SOC", page_icon="🛡️", layout="wide")
st.markdown(
    """
<style>
.block-container {padding-top: 1.2rem;}
div[data-testid="stMetric"] {background:#111a2e;border:1px solid #1e293b;border-radius:10px;padding:12px 16px;}
div[data-testid="stMetricLabel"] p {color:#94a3b8;font-size:.8rem;text-transform:uppercase;letter-spacing:.05em;}
.fs-demo {background:#422006;color:#fde68a;border:1px solid #a16207;padding:6px 12px;border-radius:8px;
          font-weight:600;margin-bottom:8px;}
.fs-brand {font-size:1.35rem;font-weight:700;color:#e2e8f0;} .fs-brand span {color:#38bdf8;}
</style>""",
    unsafe_allow_html=True,  # static CSS only; no user data is ever rendered as HTML
)


# ── API helpers ─────────────────────────────────────────────────────────────
def _headers() -> dict[str, str]:
    tok = st.session_state.get("token")
    return {"Authorization": f"Bearer {tok}"} if tok else {}


def api(method: str, path: str, **kw: Any) -> Any:
    try:
        r = httpx.request(method, f"{API}{path}", headers=_headers(), timeout=120, **kw)
    except httpx.HTTPError:
        st.error(f"Cannot reach the API at {API}. Is it running?")
        st.stop()
    if r.status_code == 401:
        st.session_state.pop("token", None)
        st.warning("Session expired. Please sign in again.")
        st.stop()
    if r.status_code >= 400:
        try:
            detail = r.json().get("detail")
        except ValueError:
            detail = r.text[:200]
        st.error(f"{r.status_code}: {detail}")
        return None
    return r


def get(path: str, **params: Any) -> Any:
    r = api("GET", path, params=params)
    return r.json() if r is not None else None


def sev_label(s: str) -> str:
    return SEV_ICON.get(s, s)


# ── Login ───────────────────────────────────────────────────────────────────
def login_page() -> None:
    st.markdown('<div class="fs-brand">Foren<span>Sight</span> SOC</div>', unsafe_allow_html=True)
    st.caption("Network forensics and incident response")
    with st.form("login"):
        u = st.text_input("Username", autocomplete="username")
        p = st.text_input("Password", type="password", autocomplete="current-password")
        if st.form_submit_button("Sign in", type="primary"):
            try:
                r = httpx.post(f"{API}/auth/login", json={"username": u, "password": p}, timeout=15)
            except httpx.HTTPError:
                st.error(f"Cannot reach the API at {API}.")
                return
            if r.status_code == 200:
                st.session_state.update(
                    token=r.json()["access_token"], role=r.json()["role"], user=u
                )
                st.rerun()
            elif r.status_code == 429:
                st.error("Too many attempts. Wait a minute.")
            else:
                st.error("Invalid username or password.")


# ── Pages ───────────────────────────────────────────────────────────────────
def overview() -> None:
    hours = st.segmented_control(
        "Window", [6, 24, 72, 168], default=24, format_func=lambda h: f"{h}h"
    )
    with st.spinner("Loading…"):
        o = get("/stats/overview", hours=hours or 24)
        cov = get("/attack/coverage")
    if not o:
        return
    if o["demo_data_present"]:
        st.markdown(
            '<div class="fs-demo">DEMO DATA — synthetic lab traffic, not real events</div>',
            unsafe_allow_html=True,
        )
    k = o["kpis"]
    c = st.columns(5)
    c[0].metric("Alerts", k["alerts"])
    c[1].metric("Critical", k["critical"])
    c[2].metric("Open incidents", k["open_incidents"])
    c[3].metric("Evidence items", k["evidence_items"])
    c[4].metric("Packets analysed", f"{k['packets_analyzed']:,}")
    if not k["alerts"]:
        st.info(
            "No alerts in this window. Upload a PCAP on the **Ingest** page or enable demo mode."
        )
        return

    left, right = st.columns([3, 2])
    tl = pd.DataFrame(o["timeline"]).fillna(0)
    if not tl.empty:
        long = tl.melt(id_vars="hour", var_name="severity", value_name="alerts")
        fig = px.bar(
            long,
            x="hour",
            y="alerts",
            color="severity",
            color_discrete_map=SEV_COLOUR,
            category_orders={"severity": SEV_ORDER},
            title="Alerts over time",
        )
        left.plotly_chart(_style(fig), width="stretch")
    if o["top_sources"]:
        src = pd.DataFrame(o["top_sources"], columns=["source", "alerts"])
        fig = px.bar(src, x="alerts", y="source", orientation="h", title="Top source IPs")
        fig.update_yaxes(autorange="reversed")
        right.plotly_chart(_style(fig), width="stretch")

    left, right = st.columns([2, 3])
    if o["protocols"]:
        p = pd.DataFrame(list(o["protocols"].items()), columns=["protocol", "packets"])
        fig = px.pie(
            p, names="protocol", values="packets", hole=0.55, title="Protocol breakdown (packets)"
        )
        left.plotly_chart(_style(fig), width="stretch")
    if cov:
        right.plotly_chart(_attack_heatmap(cov), width="stretch")


def _style(fig: go.Figure) -> go.Figure:
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font_color="#e2e8f0",
        margin={"l": 10, "r": 10, "t": 40, "b": 10},
        legend_title_text="",
    )
    return fig


def _attack_heatmap(cov: dict) -> go.Figure:
    tactics = [t for t in cov["tactics"] if any(x["tactic"] == t for x in cov["techniques"])]
    cols: dict[str, list[dict]] = {
        t: [x for x in cov["techniques"] if x["tactic"] == t] for t in tactics
    }
    depth = max(len(v) for v in cols.values())
    z, text = [], []
    for row in range(depth):
        z.append([cols[t][row]["alerts"] if row < len(cols[t]) else None for t in tactics])
        text.append(
            [
                f"{cols[t][row]['id']}<br>{cols[t][row]['name'][:28]}" if row < len(cols[t]) else ""
                for t in tactics
            ]
        )
    fig = go.Figure(
        go.Heatmap(
            z=z,
            x=tactics,
            text=text,
            texttemplate="%{text}",
            colorscale="OrRd",
            showscale=True,
            hovertemplate="%{text}<br>alerts: %{z}<extra></extra>",
            xgap=3,
            ygap=3,
        )
    )
    fig.update_yaxes(visible=False, autorange="reversed")
    fig.update_layout(title="ATT&CK coverage (cell = technique, colour = alerts)")
    return _style(fig)


def alerts_page() -> None:
    c = st.columns(4)
    sev = c[0].selectbox("Severity", ["all", *SEV_ORDER])
    tech = c[1].text_input("ATT&CK technique", placeholder="e.g. T1046")
    src = c[2].text_input("Source IP")
    demo = c[3].toggle("Include demo data", value=True)
    params: dict[str, Any] = {"limit": 500, "include_demo": demo}
    if sev != "all":
        params["severity"] = sev
    if tech:
        params["technique"] = tech.strip()
    if src:
        params["src_ip"] = src.strip()
    data = get("/alerts", **params) or []
    if not data:
        st.info("No alerts match these filters.")
        return
    df = pd.DataFrame(data)
    df["severity"] = df["severity"].map(sev_label)
    df["techniques"] = df["techniques"].map(", ".join)
    st.dataframe(
        df[
            [
                "id",
                "first_seen",
                "severity",
                "title",
                "engine",
                "src_ip",
                "dst_ip",
                "dst_port",
                "techniques",
                "incident_id",
            ]
        ],
        width="stretch",
        hide_index=True,
    )
    pick = st.selectbox("Alert detail", df["id"])
    if pick:
        a = next(x for x in data if x["id"] == pick)
        st.write(f"**{a['title']}** — {sev_label(a['severity'])}")
        st.write(a["description"])
        st.json(a["details"], expanded=False)


def incidents_page() -> None:
    incs = get("/incidents") or []
    if not incs:
        st.info("No incidents yet. They are created automatically for high/critical alerts.")
    with st.expander("Open a new incident"), st.form("new_inc"):
        t = st.text_input("Title")
        s = st.selectbox("Severity", SEV_ORDER[::-1], index=2)
        if st.form_submit_button("Create") and t:
            api("POST", "/incidents", json={"title": t, "severity": s})
            st.rerun()
    if not incs:
        return
    df = pd.DataFrame(incs)
    df["severity"] = df["severity"].map(sev_label)
    st.dataframe(
        df[
            [
                "id",
                "title",
                "status",
                "severity",
                "assignee",
                "alert_count",
                "evidence_count",
                "created_at",
            ]
        ],
        width="stretch",
        hide_index=True,
    )
    iid = st.selectbox(
        "Incident",
        df["id"],
        format_func=lambda i: f"#{i} {next(x['title'] for x in incs if x['id'] == i)}",
    )
    inc = get(f"/incidents/{iid}")
    if not inc:
        return
    if inc["is_demo"]:
        st.markdown('<div class="fs-demo">DEMO incident</div>', unsafe_allow_html=True)
    c = st.columns(3)
    statuses = ["open", "investigating", "contained", "closed"]
    new_status = c[0].selectbox("Status", statuses, index=statuses.index(inc["status"]))
    new_assignee = c[1].text_input("Assignee", inc["assignee"] or "")
    if c[2].button("Save changes"):
        api(
            "PATCH",
            f"/incidents/{iid}",
            json={"status": new_status, "assignee": new_assignee or None},
        )
        st.rerun()
    tab1, tab2, tab3 = st.tabs(["Timeline", "Notes", "Evidence & report"])
    with tab1:
        if inc["alerts"]:
            t = pd.DataFrame(inc["alerts"])
            t["severity"] = t["severity"].map(sev_label)
            st.dataframe(
                t[["first_seen", "severity", "title", "src_ip", "dst_ip", "dst_port"]],
                hide_index=True,
                width="stretch",
            )
        else:
            st.caption("No alerts linked.")
    with tab2:
        for n in inc["notes"]:
            st.markdown(f"**{n['author']}** · {n['created_at'][:16]}")
            st.text(n["body"])
        with st.form("note", clear_on_submit=True):
            body = st.text_area("Add note")
            if st.form_submit_button("Add") and body:
                api("POST", f"/incidents/{iid}/notes", json={"body": body})
                st.rerun()
    with tab3:
        st.dataframe(pd.DataFrame(inc["evidence"]), hide_index=True, width="stretch")
        rc = st.columns(2)
        r = api("GET", f"/incidents/{iid}/report.pdf")
        if r is not None:
            rc[0].download_button(
                "Download PDF report", r.content, f"incident_{iid}.pdf", "application/pdf"
            )
        if inc["evidence"] and rc[1].button("Prepare evidence bundle (ZIP)"):
            z = api(
                "POST",
                "/evidence/export",
                json={"incident_id": iid, "reason": "case export from dashboard"},
            )
            if z is not None:
                rc[1].download_button(
                    "Download bundle", z.content, f"incident_{iid}_evidence.zip", "application/zip"
                )


def evidence_page() -> None:
    chain = get("/evidence/custody/verify")
    if chain:
        (st.success if chain["valid"] else st.error)(
            f"Custody hash chain {'VALID' if chain['valid'] else 'BROKEN'} — {chain['entries_checked']} entries checked"
        )
    with st.expander("Upload evidence"):
        f = st.file_uploader("File", key="ev_up")
        desc = st.text_input("Description")
        if f and st.button("Store as evidence"):
            api(
                "POST",
                "/evidence",
                files={"file": (f.name, f.getvalue())},
                data={"description": desc},
            )
            st.rerun()
    items = get("/evidence") or []
    if not items:
        st.info("No evidence stored yet.")
        return
    df = pd.DataFrame(items)
    st.dataframe(
        df[
            [
                "name",
                "kind",
                "size_bytes",
                "sha256",
                "md5",
                "collected_by",
                "collected_at",
                "incident_id",
            ]
        ],
        hide_index=True,
        width="stretch",
    )
    eid = st.selectbox(
        "Evidence item",
        df["id"],
        format_func=lambda i: next(x["name"] for x in items if x["id"] == i),
    )
    c = st.columns(3)
    if c[0].button("Verify hashes"):
        r = api("POST", f"/evidence/{eid}/verify")
        if r is not None:
            res = r.json()
            (st.success if res["status"] == "INTACT" else st.error)(
                f"{res['status']}: {res.get('actual_sha256', '')}"
            )
    if c[1].button("YARA scan"):
        r = api("POST", f"/evidence/{eid}/yara")
        if r is not None:
            m = r.json()["matches"]
            st.write(m or "No YARA matches.")
    st.subheader("Chain of custody")
    st.dataframe(
        pd.DataFrame(get(f"/evidence/{eid}/custody") or []), hide_index=True, width="stretch"
    )


def ingest_page() -> None:
    st.write("Analyse offline captures. Files are hashed and stored as evidence before analysis.")
    c = st.columns(2)
    with c[0]:
        f = st.file_uploader("PCAP / PCAPNG", type=["pcap", "pcapng", "cap"])
        if f and st.button("Analyse PCAP", type="primary"):
            with st.spinner("Parsing and running detections…"):
                r = api("POST", "/analysis/pcap", files={"file": (f.name, f.getvalue())})
            if r is not None:
                st.success("Done")
                st.json(r.json())
    with c[1]:
        e = st.file_uploader("Suricata eve.json", type=["json", "log"])
        if e and st.button("Import Suricata"):
            r = api("POST", "/analysis/suricata", files={"file": (e.name, e.getvalue())})
            if r is not None:
                st.json(r.json())
    st.divider()
    if st.button("Live capture (requires root / Npcap on the API host)"):
        with st.spinner("Capturing…"):
            r = api("POST", "/analysis/live")
        if r is not None:
            st.json(r.json())
    runs = get("/analysis/runs") or []
    if runs:
        st.subheader("Recent runs")
        st.dataframe(
            pd.DataFrame(runs).drop(columns=["protocol_counts"]), hide_index=True, width="stretch"
        )


def intel_page() -> None:
    status = get("/intel/status")
    if status:
        st.caption(
            f"Offline mode: {status['offline']} · AbuseIPDB: {status['providers']['abuseipdb']} · "
            f"OTX: {status['providers']['otx']}"
        )
        if status["feeds"]:
            st.dataframe(pd.DataFrame(status["feeds"]), hide_index=True, width="stretch")
        else:
            st.info("No feed data yet (offline mode, or first refresh pending).")
    ip = st.text_input("Look up an IP address")
    if ip:
        r = api("GET", f"/intel/lookup/{ip.strip()}")
        if r is not None:
            res = r.json()
            if res["feed_match"]:
                st.error(f"Listed by {res['feed_match']}")
            elif res["is_private"]:
                st.info("Private/reserved address — not looked up externally.")
            else:
                st.success("Not on any loaded feed")
            st.json(res["providers"])
    if st.session_state.get("role") == "admin" and st.button("Refresh feeds now"):
        st.json(api("POST", "/intel/refresh").json())


def settings_page() -> None:
    if st.session_state.get("role") != "admin":
        st.info("Settings are visible to administrators only.")
        return
    s = get("/settings")
    if s:
        ar = s["active_response"]
        mode = (
            "ENFORCING"
            if ar["enabled"] and not ar["dry_run"]
            else ("DRY-RUN" if ar["enabled"] else "OFF (recommend only)")
        )
        st.metric("Active response", mode)
        st.json(s)
    st.subheader("Users")
    st.dataframe(pd.DataFrame(get("/auth/users") or []), hide_index=True, width="stretch")
    with st.form("user"):
        c = st.columns(3)
        u = c[0].text_input("Username")
        p = c[1].text_input("Password (min 12)", type="password")
        role = c[2].selectbox("Role", ["viewer", "analyst", "admin"])
        if (
            st.form_submit_button("Create user")
            and u
            and p
            and (
                api("POST", "/auth/users", json={"username": u, "password": p, "role": role})
                is not None
            )
        ):
            st.success("User created")
    st.subheader("Response actions")
    st.dataframe(pd.DataFrame(get("/response/actions") or []), hide_index=True, width="stretch")


PAGES = {
    "Overview": overview,
    "Alerts": alerts_page,
    "Incidents": incidents_page,
    "Evidence": evidence_page,
    "Ingest": ingest_page,
    "Threat intel": intel_page,
    "Settings": settings_page,
}

if "token" not in st.session_state:
    login_page()
else:
    with st.sidebar:
        st.markdown('<div class="fs-brand">Foren<span>Sight</span></div>', unsafe_allow_html=True)
        page = st.radio("Navigate", list(PAGES), label_visibility="collapsed")
        st.caption(f"Signed in as **{st.session_state['user']}** ({st.session_state['role']})")
        if st.button("Sign out"):
            st.session_state.clear()
            st.rerun()
    st.title(page)
    PAGES[page]()
