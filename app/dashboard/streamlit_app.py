"""
dashboard/streamlit_app.py

ForenSight DFIR — Streamlit multi-page dashboard.
All data comes from the FastAPI backend at http://127.0.0.1:8000.
"""

import time
from collections import Counter

import httpx
import pandas as pd
import plotly.express as px
import streamlit as st

API_BASE = "http://127.0.0.1:8000"

PAGE_OPTIONS = [
    "Dashboard",
    "Alerts",
    "Evidence",
    "Chain of Custody",
    "ML Anomaly",
    "Actions",
    "Blocklist",
    "Threat Intelligence",
    "PDF Report",
]

SEVERITY_COLOR = {
    "critical": "#b42318",
    "high": "#ea580c",
    "medium": "#ca8a04",
    "low": "#15803d",
}

st.set_page_config(page_title="ForenSight DFIR", page_icon="🔍", layout="wide")


# ── Shared helpers ─────────────────────────────────────────────────────────────

def api_get(endpoint: str, timeout: float = 10.0):
    """GET from the backend. Returns parsed JSON or None on error."""
    try:
        r = httpx.get(f"{API_BASE}{endpoint}", timeout=timeout)
        r.raise_for_status()
        return r.json()
    except Exception as exc:
        st.warning(f"API error [{endpoint}]: {exc}")
        return None


def api_post(endpoint: str, timeout: float = 10.0, **kwargs):
    """POST to the backend. Returns parsed JSON or None on error."""
    try:
        r = httpx.post(f"{API_BASE}{endpoint}", timeout=timeout, **kwargs)
        r.raise_for_status()
        return r.json()
    except Exception as exc:
        st.error(f"API error [{endpoint}]: {exc}")
        return None


def to_df(items) -> pd.DataFrame:
    if not items or not isinstance(items, list):
        return pd.DataFrame()
    return pd.DataFrame(items)


def fmt_time(value) -> str:
    if not value:
        return "—"
    return str(value).replace("T", " ")[:19]


def severity_badge(level: str) -> str:
    return (level or "unknown").upper()


def show_integrity_badge(status: str):
    s = (status or "").upper()
    if s == "INTACT":
        st.success("INTACT — SHA-256 matches stored fingerprint.")
    elif s == "COMPROMISED":
        st.error("COMPROMISED — hash mismatch detected.")
    elif s == "MISSING":
        st.warning("File missing from disk.")
    else:
        st.info(f"Status: {s or 'UNKNOWN'}")


# ── Pages ──────────────────────────────────────────────────────────────────────

def render_dashboard():
    st.title("ForenSight DFIR Dashboard")

    alerts   = api_get("/alerts?limit=500") or []
    evidence = api_get("/evidence?limit=500") or []
    monitor  = api_get("/detect/monitor/status") or {}

    df  = to_df(alerts)
    edf = to_df(evidence)

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total Alerts",   len(df))
    c2.metric("Critical", int((df["severity"] == "critical").sum()) if "severity" in df else 0)
    c3.metric("High",     int((df["severity"] == "high").sum())     if "severity" in df else 0)
    c4.metric("Evidence Items",  len(edf))
    c5.metric("Monitor Running", "Yes" if monitor.get("running") else "No")

    left, right = st.columns([1.2, 1])

    with left:
        if not df.empty and "severity" in df:
            sev = (
                df["severity"].fillna("unknown")
                .value_counts()
                .rename_axis("severity")
                .reset_index(name="count")
            )
            fig = px.pie(
                sev, names="severity", values="count",
                title="Alerts by Severity", color="severity",
                color_discrete_map=SEVERITY_COLOR,
            )
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No alerts yet — run a detection cycle from the Actions page.")

    with right:
        if not df.empty and "type" in df:
            tc = df["type"].fillna("unknown").value_counts().rename_axis("type").reset_index(name="count")
            fig = px.bar(tc, x="type", y="count", title="Alerts by Type",
                         color="count", color_continuous_scale="Blues")
            fig.update_layout(coloraxis_showscale=False)
            st.plotly_chart(fig, use_container_width=True)

    st.subheader("Recent Alerts")
    if not df.empty:
        if "created_at" in df:
            df["created_at"] = pd.to_datetime(df["created_at"], errors="coerce")
            df = df.sort_values("created_at", ascending=False)
            df["created_at"] = df["created_at"].dt.strftime("%Y-%m-%d %H:%M:%S")
        if "severity" in df:
            df["severity"] = df["severity"].map(severity_badge)
        cols = [c for c in ["created_at", "severity", "type", "source", "target", "ml_score", "run_id"] if c in df.columns]
        st.dataframe(df[cols], use_container_width=True, hide_index=True)
    else:
        st.info("No recent alerts.")


def render_alerts():
    st.title("Alerts")

    sev = st.selectbox("Severity Filter", ["All", "critical", "high", "medium", "low"])
    url = "/alerts?limit=500" + (f"&severity={sev}" if sev != "All" else "")
    df  = to_df(api_get(url) or [])

    if df.empty:
        st.info("No alerts for this filter.")
        return

    if "severity" in df:
        df["severity"] = df["severity"].map(severity_badge)
    if "created_at" in df:
        df["created_at"] = df["created_at"].map(fmt_time)
    st.dataframe(df, use_container_width=True, hide_index=True)


def render_evidence():
    st.title("Evidence Inventory")
    st.caption("Every artifact is stored with a SHA-256 fingerprint for integrity verification.")

    evidence = api_get("/evidence?limit=300") or []
    df = to_df(evidence)

    if df.empty:
        st.info("No evidence collected yet — run a detection cycle first.")
        return

    counts = Counter(df["source_type"]) if "source_type" in df else Counter()
    c1, c2, c3 = st.columns(3)
    c1.metric("Total Evidence",   len(df))
    c2.metric("Alert Snapshots",  counts.get("alert_snapshot", 0))
    c3.metric("Packet Logs",      counts.get("packet_log", 0))

    chart_col, table_col = st.columns([1, 1.4])
    with chart_col:
        if "source_type" in df:
            fig = px.pie(df, names="source_type", title="Evidence by Type",
                         color_discrete_sequence=["#24577A", "#15803D", "#EA580C"])
            st.plotly_chart(fig, use_container_width=True)
    with table_col:
        cols = [c for c in ["id", "source_type", "sha256_hash", "collected_at", "description"] if c in df.columns]
        if "collected_at" in df:
            df["collected_at"] = df["collected_at"].map(fmt_time)
        st.dataframe(df[cols], use_container_width=True, hide_index=True)

    st.subheader("Integrity Verification")
    ids = [item["id"] for item in evidence if item.get("id")]
    sel = st.selectbox("Select Evidence Item", ids, format_func=lambda v: v[:36])
    if sel and st.button("Verify SHA-256 Integrity"):
        result = api_get(f"/evidence/{sel}/integrity")
        if isinstance(result, dict):
            show_integrity_badge(result.get("status"))
            h = result.get("sha256") or result.get("stored_hash") or "—"
            st.code(f"SHA-256: {h}")
            if result.get("status") == "COMPROMISED":
                st.json(result)


def render_chain_of_custody():
    st.title("Chain of Custody")
    st.caption("Append-only audit trail. Updates and deletes are blocked at the database level.")

    evidence = api_get("/evidence?limit=300") or []
    if not evidence:
        st.info("No evidence available yet.")
        return

    options = [item["id"] for item in evidence if item.get("id")]
    sel = st.selectbox(
        "Select Evidence Item", options,
        format_func=lambda v: next(
            (f"{i.get('source_type','evidence')} | {v[:24]}..." for i in evidence if i.get("id") == v), v
        ),
    )
    item = next((i for i in evidence if i.get("id") == sel), {})

    c1, c2, c3 = st.columns(3)
    c1.metric("Evidence Type", item.get("source_type", "—"))
    c2.metric("Collected At",  fmt_time(item.get("collected_at")))
    c3.metric("Collected By",  item.get("collected_by") or "system")

    integrity = api_get(f"/evidence/{sel}/integrity") or {}
    show_integrity_badge(integrity.get("status"))
    st.code(f"SHA-256: {item.get('sha256_hash', '—')}")

    payload  = api_get(f"/evidence/{sel}/custody")
    entries  = payload.get("entries", []) if isinstance(payload, dict) else []

    if entries:
        edf = to_df(entries)
        if "timestamp" in edf:
            edf["timestamp"] = edf["timestamp"].map(fmt_time)
        cols = [c for c in ["action", "performed_by", "reason", "timestamp"] if c in edf.columns]
        st.dataframe(edf[cols], use_container_width=True, hide_index=True)

        ac = Counter(e.get("action", "UNKNOWN") for e in entries)
        adf = pd.DataFrame({"action": list(ac.keys()), "count": list(ac.values())})
        fig = px.bar(adf, x="action", y="count", title="Custody Actions",
                     color="action", color_discrete_map={
                         "COLLECTED": "#15803D", "ACCESSED": "#64748B",
                         "EXPORTED": "#EA580C", "INTEGRITY_FAIL": "#B42318",
                     })
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.warning("No custody entries found for this item.")


def render_ml_page():
    st.title("ML Anomaly Detection")
    st.caption("Runs the IsolationForest model against a fresh packet capture.")

    if st.button("Run Live Prediction"):
        with st.spinner("Capturing packets and scoring anomalies…"):
            payload = api_get("/ml/predict", timeout=30.0) or []

        df = to_df(payload)
        if df.empty:
            st.info("No packets were available for prediction.")
            return

        anomalies = df[df["is_anomaly"] == True] if "is_anomaly" in df else pd.DataFrame()
        c1, c2 = st.columns(2)
        c1.metric("Anomalies Detected", len(anomalies))
        c2.metric("Average Score", f"{df['anomaly_score'].mean():.3f}" if "anomaly_score" in df else "—")

        if "anomaly_score" in df:
            fig = px.histogram(
                df, x="anomaly_score", color="is_anomaly", nbins=20,
                title="Anomaly Score Distribution",
                color_discrete_map={True: "#B42318", False: "#15803D"},
            )
            st.plotly_chart(fig, use_container_width=True)

        st.dataframe(df, use_container_width=True, hide_index=True)

    st.divider()
    st.caption(
        "**About the model:** ForenSight uses a pre-trained IsolationForest for anomaly detection. "
        
    )


def render_actions():
    st.title("Actions")

    st.subheader("Run Detection Pipeline")
    st.caption("Captures live traffic, runs all detection passes, saves alerts and evidence.")

    if st.button("Start Detection Pipeline"):
        resp = api_get("/detect")
        if not resp:
            return
        task_id = resp.get("task_id")
        st.success(f"Detection queued — task ID: {task_id}")

        with st.spinner("Waiting for results…"):
            for _ in range(30):
                time.sleep(2)
                status = api_get(f"/detect/status/{task_id}")
                if not isinstance(status, dict):
                    continue
                s = status.get("status")
                if s == "SUCCESS":
                    r = status.get("result", {})
                    st.success(f"Done. Alerts: {r.get('alerts_found', 0)} | Evidence: {r.get('evidence_collected', 0)}")
                    st.json(r)
                    break
                if s == "FAILURE":
                    st.error(f"Detection failed: {status.get('result')}")
                    break
            else:
                st.warning("Still running — check back shortly.")

    st.divider()
    st.subheader("Realtime Monitor")
    st.caption(f"Runs the detection pipeline every {st.session_state.get('interval', '15')} seconds in the background.")

    ca, cb, cc = st.columns(3)
    if ca.button("Start Monitor"):
        r = api_post("/detect/monitor/start")
        if r:
            st.json(r)
    if cb.button("Stop Monitor"):
        r = api_post("/detect/monitor/stop")
        if r:
            st.json(r)
    if cc.button("Refresh Status"):
        r = api_get("/detect/monitor/status")
        if r:
            st.json(r)

    st.divider()
    st.subheader("Manual IP Block")
    ip = st.text_input("IP Address to block", placeholder="192.168.1.25")
    if st.button("Block IP") and ip.strip():
        r = api_post(f"/response/block/{ip.strip()}")
        if r:
            st.json(r)


def render_blocklist():
    st.title("Blocked IPs")
    payload = api_get("/response/blocklist") or {}
    blocked = payload.get("blocked_ips", []) if isinstance(payload, dict) else []

    st.metric("Blocked IP Count", len(blocked))
    if blocked:
        st.dataframe(pd.DataFrame({"ip": blocked}), use_container_width=True, hide_index=True)
    else:
        st.info("No IPs are currently blocked.")


def render_threat_intel():
    st.title("Threat Intelligence")
    st.caption(
        "Live IP blocklists are pulled from Emerging Threats, Feodo Tracker (C2 botnet IPs), "
        "and AbuseIPDB. Feeds refresh automatically on startup and every few hours."
    )

    status = api_get("/threat-intel/status") or {}

    c1, c2, c3 = st.columns(3)
    c1.metric("Scheduler Running", "Yes" if status.get("running") else "No")
    c2.metric("Known Malicious IPs", status.get("ip_count", 0))
    last = status.get("last_refresh")
    c3.metric("Last Refresh", fmt_time(last) if last else "Never")

    st.divider()
    st.subheader("Force Feed Refresh")
    st.caption("Pulls latest IPs from all sources right now (takes a few seconds).")

    if st.button("Refresh Threat Feeds Now"):
        with st.spinner("Fetching threat intelligence feeds…"):
            result = api_post("/threat-intel/refresh", timeout=30.0)
        if result:
            ok     = result.get("sources_ok", [])
            failed = result.get("sources_failed", [])
            total  = result.get("total_ips", 0)
            st.success(f"Refresh complete — {total} IPs loaded. OK: {ok}")
            if failed:
                st.warning(f"Failed sources: {failed}")
            st.json(result)

    st.divider()
    st.subheader("Feed Sources")
    st.markdown(
        """
| Feed | Authentication | Coverage |
|---|---|---|
| Emerging Threats compromised-ips.txt | None required | Compromised & attacker IPs |
| Feodo Tracker ipblocklist.txt | None required | C2 botnet command & control IPs |
| AbuseIPDB blacklist (top 10 000) | Free API key | Most-reported abusive IPs |

Refresh interval: `THREAT_INTEL_REFRESH_HOURS` in `.env` (default: 6 hours).
        """
    )


def render_pdf_report():
    st.title("Forensic PDF Report")
    st.caption("Generates a downloadable PDF with incident summary, attack timeline, evidence manifest, custody log, and ML anomaly summary.")

    alerts   = api_get("/alerts?limit=500") or []
    evidence = api_get("/evidence?limit=500") or []
    c1, c2 = st.columns(2)
    c1.metric("Alerts in Scope",   len(alerts))
    c2.metric("Evidence in Scope", len(evidence))

    scope  = st.radio("Report Scope", ["All alerts and evidence", "Specific detection run"], horizontal=True)
    run_id = None
    if scope == "Specific detection run":
        run_id = st.text_input("Detection Run ID")

    if st.button("Generate and Download PDF"):
        url = "/evidence/report/generate"
        if run_id and run_id.strip():
            url += f"?alert_id={run_id.strip()}"

        with st.spinner("Building PDF…"):
            try:
                r = httpx.get(f"{API_BASE}{url}", timeout=45.0)
                r.raise_for_status()
                fname = "forensight_report.pdf"
                disp  = r.headers.get("content-disposition", "")
                if "filename=" in disp:
                    fname = disp.split("filename=", 1)[1].strip().strip('"')
                st.success("Report generated.")
                st.download_button("Download PDF", data=r.content, file_name=fname, mime="application/pdf")
            except Exception as exc:
                st.error(f"PDF generation failed: {exc}")

    with st.expander("Report Contents"):
        st.markdown(
            """
1. Incident summary — alert and evidence counts
2. Attack timeline — timestamps, types, severity, ML scores
3. Evidence manifest — SHA-256 fingerprints
4. Chain-of-custody log — append-only audit entries
5. ML anomaly summary — flagged traffic flows
            """
        )


# ── Sidebar + routing ──────────────────────────────────────────────────────────

with st.sidebar:
    st.title("ForenSight")
    st.caption("DFIR Platform")
    st.divider()
    page = st.radio("Navigate", PAGE_OPTIONS)
    st.divider()
    auto_refresh = st.toggle("Auto-refresh every 10s", value=False)

if   page == "Dashboard":          render_dashboard()
elif page == "Alerts":             render_alerts()
elif page == "Evidence":           render_evidence()
elif page == "Chain of Custody":   render_chain_of_custody()
elif page == "ML Anomaly":         render_ml_page()
elif page == "Actions":            render_actions()
elif page == "Blocklist":          render_blocklist()
elif page == "Threat Intelligence": render_threat_intel()
elif page == "PDF Report":         render_pdf_report()

if auto_refresh:
    time.sleep(10)
    st.rerun()
