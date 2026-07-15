"""Interactive Streamlit dashboard for security control drift intelligence."""

from __future__ import annotations

import sys
from pathlib import Path

import joblib
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st


ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from src.compliance_engine import compliance_score, count_framework_violations  # noqa: E402
from src.report_generator import generate_report  # noqa: E402
from src.risk_engine import calculate_risk  # noqa: E402


st.set_page_config(page_title="Control Drift Intelligence", page_icon="CD", layout="wide")
st.markdown(
    """
    <style>
    .stApp {background:linear-gradient(145deg,#07111f 0%,#0b1728 55%,#101d31 100%);color:#e8eef7}
    [data-testid="stSidebar"] {background:#081322;border-right:1px solid #20334d}
    [data-testid="stMetric"] {background:#101f34;border:1px solid #243b59;border-radius:14px;padding:14px}
    [data-testid="stExpander"] {background:#0d1b2d;border:1px solid #243b59;border-radius:12px}
    .hero {padding:1.2rem 0 .7rem}.hero h1{font-size:2.25rem;margin:0;color:#f3f7fd}
    .hero p,.muted{color:#9fb0c7}.hero p{margin-top:.4rem}
    .status{display:inline-block;padding:.25rem .65rem;border-radius:999px;background:#123c36;color:#65e6c4;font-size:.8rem}
    .alert-card{background:#101f34;border:1px solid #243b59;border-left:5px solid #ff4d6d;border-radius:12px;padding:1rem;margin:.5rem 0}
    .alert-card h3{margin:0 0 .35rem 0}
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_data(show_spinner=False)
def load_report() -> pd.DataFrame:
    """Load fresh predictions, falling back to the persisted audit report."""
    report_path = ROOT / "reports" / "audit_report.csv"
    try:
        frame = generate_report(output_path=report_path)
    except Exception:
        if not report_path.exists():
            raise
        frame = pd.read_csv(report_path)
    frame["timestamp"] = pd.to_datetime(frame["timestamp"], errors="coerce", utc=True)
    return frame


def health_score(frame: pd.DataFrame) -> float:
    """Calculate a weighted enterprise security health score."""
    if frame.empty:
        return 100.0
    average_risk = frame["risk_score"].mean()
    risky_rate = frame["anomaly_prediction"].eq("Risky Drift").mean() * 100
    return round(max(0.0, 100 - (0.55 * average_risk + 0.45 * risky_rate)), 1)


def gauge(value: float, title: str, color: str) -> go.Figure:
    """Build a compact score gauge."""
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=value,
            title={"text": title},
            gauge={
                "axis": {"range": [0, 100]},
                "bar": {"color": color},
                "bgcolor": "#14243a",
                "steps": [
                    {"range": [0, 50], "color": "#351c2a"},
                    {"range": [50, 80], "color": "#35301c"},
                    {"range": [80, 100], "color": "#14352e"},
                ],
            },
        )
    )
    fig.update_layout(
        height=250, margin=dict(l=25, r=25, t=50, b=15),
        paper_bgcolor="rgba(0,0,0,0)", font_color="#e8eef7"
    )
    return fig


def filter_report(
    frame: pd.DataFrame,
    date_range: tuple,
    categories: list[str],
    severities: list[str],
    predictions: list[str],
    minimum_risk: int,
) -> pd.DataFrame:
    """Apply dashboard-wide filters to the audit dataset."""
    start, end = date_range
    mask = (
        frame["timestamp"].dt.date.between(start, end)
        & frame["risk_category"].isin(categories)
        & frame["severity_assessment"].isin(severities)
        & frame["anomaly_prediction"].isin(predictions)
        & frame["risk_score"].ge(minimum_risk)
    )
    return frame.loc[mask].copy()


def render_alert(item: pd.Series) -> None:
    """Render a detailed investigation panel for one alert."""
    st.markdown(
        f'<div class="alert-card"><h3>{item["event_id"]} | {item["control_id"]}</h3>'
        f'<span class="muted">{item["drift_marker"].replace("_", " ").title()} | '
        f'{item["timestamp"].strftime("%d %b %Y %H:%M UTC")}</span></div>',
        unsafe_allow_html=True,
    )
    a, b, c, d = st.columns(4)
    a.metric("Risk Score", int(item["risk_score"]))
    b.metric("ML Probability", f'{item["risk_probability"]:.1f}%')
    c.metric("Category", item["risk_category"])
    d.metric("Severity", item["severity_assessment"])
    why, impact, action = st.tabs(["Why it matters", "Business impact", "Remediation"])
    why.info(item["explanation"])
    why.caption(f'Compliance impact: {item["compliance_violations"]}')
    impact.warning(item["business_impact"])
    action.success(item["remediation"])


full_report = load_report()

with st.sidebar:
    st.markdown("### Control Drift")
    st.caption("Security assurance command center")
    page = st.radio(
        "Navigation",
        ["Executive Summary", "Drift Analytics", "Compliance Dashboard", "Alert Explorer", "Audit Reports", "Explainable AI"],
        label_visibility="collapsed",
    )
    st.divider()
    st.markdown("#### Global Filters")
    min_date = full_report["timestamp"].min().date()
    max_date = full_report["timestamp"].max().date()
    date_range = st.date_input(
        "Event period", value=(min_date, max_date), min_value=min_date, max_value=max_date
    )
    if len(date_range) != 2:
        date_range = (min_date, max_date)
    categories = st.multiselect(
        "Risk category", ["Low", "Medium", "High", "Critical"],
        default=["Low", "Medium", "High", "Critical"],
    )
    severities = st.multiselect(
        "Severity", ["Low", "Medium", "High", "Critical"],
        default=["Low", "Medium", "High", "Critical"],
    )
    predictions = st.multiselect(
        "Prediction", ["Benign Change", "Risky Drift"],
        default=["Benign Change", "Risky Drift"],
    )
    minimum_risk = st.slider("Minimum risk score", 0, 100, 0, 5)
    st.divider()
    st.markdown('<span class="status">Pipeline operational</span>', unsafe_allow_html=True)
    st.caption(f"Last event: {max_date.strftime('%d %b %Y')}")

report = filter_report(full_report, date_range, categories, severities, predictions, minimum_risk)
risky = report[report["anomaly_prediction"].eq("Risky Drift")].copy()
framework_counts = count_framework_violations(report)

st.markdown(
    '<div class="hero"><h1>Security Control Drift Intelligence</h1>'
    '<p>Prioritize dangerous configuration changes before they become incidents.</p></div>',
    unsafe_allow_html=True,
)

if report.empty:
    st.warning("No events match the current filters. Broaden the filters in the sidebar.")
    st.stop()

st.caption(f"Showing {len(report):,} of {len(full_report):,} events. Every metric and chart responds to the global filters.")

chart_template = "plotly_dark"
color_map = {"Low": "#4dd4ac", "Medium": "#f4c95d", "High": "#ff8b5c", "Critical": "#ff4d6d"}

if page == "Executive Summary":
    cols = st.columns(4)
    cols[0].metric("Filtered Events", f"{len(report):,}", f"{len(report) - len(full_report):,} vs all")
    cols[1].metric("Risky Drifts", f"{len(risky):,}", f"{len(risky) / max(len(report), 1):.1%} of view", delta_color="inverse")
    cols[2].metric("Critical Drifts", f"{risky['risk_category'].eq('Critical').sum():,}")
    cols[3].metric("Average Risk", f"{report['risk_score'].mean():.1f}/100")

    left, right = st.columns(2)
    left.plotly_chart(gauge(health_score(report), "Security Health Score", "#49dcb1"), use_container_width=True)
    right.plotly_chart(gauge(compliance_score(report), "Compliance Score", "#66a3ff"), use_container_width=True)

    chart_col, detail_col = st.columns([1.35, 1])
    with chart_col:
        st.subheader("Top Risky Controls")
        ranking = st.selectbox("Rank controls by", ["Peak risk", "Alert count", "Average risk"], label_visibility="collapsed")
        top = risky.groupby("control_id", as_index=False).agg(
            peak_risk=("risk_score", "max"), alerts=("event_id", "count"), average_risk=("risk_score", "mean")
        )
        metric_map = {"Peak risk": "peak_risk", "Alert count": "alerts", "Average risk": "average_risk"}
        metric = metric_map[ranking]
        top = top.nlargest(10, metric)
        fig = px.bar(
            top, x=metric, y="control_id", color="peak_risk", orientation="h", template=chart_template,
            color_continuous_scale=["#31598a", "#ff4d6d"], labels={"control_id": "Control"},
            hover_data=["alerts", "average_risk"],
        )
        fig.update_layout(yaxis={"categoryorder": "total ascending"}, paper_bgcolor="rgba(0,0,0,0)")
        st.plotly_chart(fig, use_container_width=True)
    with detail_col:
        st.subheader("Priority Alert")
        if risky.empty:
            st.info("No risky drift is present in the current view.")
        else:
            priority_id = st.selectbox(
                "Choose an alert", risky.sort_values("risk_score", ascending=False)["event_id"].tolist()
            )
            render_alert(risky[risky["event_id"].eq(priority_id)].iloc[0])

elif page == "Drift Analytics":
    controls = sorted(report["control_id"].dropna().unique())
    selected_controls = st.multiselect("Focus on controls", controls, placeholder="All controls")
    analytics = report[report["control_id"].isin(selected_controls)] if selected_controls else report
    left, right = st.columns(2)
    with left:
        severity = analytics["severity_assessment"].value_counts().rename_axis("severity").reset_index(name="events")
        chart = px.pie(
            severity, names="severity", values="events", hole=.62, color="severity",
            color_discrete_map=color_map, template=chart_template, title="Severity Distribution"
        )
        chart.update_layout(paper_bgcolor="rgba(0,0,0,0)")
        st.plotly_chart(chart, use_container_width=True)
    with right:
        bins = st.slider("Risk distribution detail", 10, 50, 20, 5)
        fig = px.histogram(
            analytics, x="risk_score", color="risk_category", nbins=bins,
            color_discrete_map=color_map, template=chart_template, title="Risk Score Distribution",
            hover_data=["event_id", "control_id"],
        )
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)")
        st.plotly_chart(fig, use_container_width=True)

    c1, c2 = st.columns(2)
    granularity = c1.selectbox("Trend granularity", ["Daily", "Weekly", "Monthly"], index=1)
    trend_metric = c2.selectbox("Trend metric", ["Event count", "Average risk", "Risky drift count"])
    frequency = {"Daily": "D", "Weekly": "7D", "Monthly": "MS"}[granularity]
    trend = analytics.set_index("timestamp").resample(frequency).agg(
        event_count=("event_id", "count"), average_risk=("risk_score", "mean"),
        risky_drift_count=("anomaly_prediction", lambda values: values.eq("Risky Drift").sum()),
    ).reset_index()
    trend_column = {"Event count": "event_count", "Average risk": "average_risk", "Risky drift count": "risky_drift_count"}[trend_metric]
    fig = px.area(trend, x="timestamp", y=trend_column, markers=True, template=chart_template, title=f"{trend_metric} Over Time")
    fig.update_traces(line_color="#66a3ff", fillcolor="rgba(102,163,255,.22)")
    fig.update_layout(paper_bgcolor="rgba(0,0,0,0)")
    st.plotly_chart(fig, use_container_width=True)

    heat_metric = st.radio("Heatmap view", ["Average risk", "Event volume"], horizontal=True)
    heat_source = analytics.assign(weekday=analytics["timestamp"].dt.day_name(), hour=analytics["timestamp"].dt.hour)
    heat = heat_source.pivot_table(
        index="weekday", columns="hour", values="risk_score",
        aggfunc="mean" if heat_metric == "Average risk" else "count", fill_value=0,
    )
    weekdays = [d for d in ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"] if d in heat.index]
    fig = px.imshow(
        heat.reindex(weekdays), aspect="auto", color_continuous_scale="YlOrRd",
        title=f"{heat_metric} by Day and Hour", template=chart_template,
    )
    fig.update_layout(paper_bgcolor="rgba(0,0,0,0)")
    st.plotly_chart(fig, use_container_width=True)

elif page == "Compliance Dashboard":
    cols = st.columns(4)
    cols[0].metric("Compliance Score", f"{compliance_score(report):.1f}%")
    cols[1].metric("NIST Violations", framework_counts["NIST"])
    cols[2].metric("GDPR Violations", framework_counts["GDPR"])
    cols[3].metric("CIS Violations", framework_counts["CIS"])
    framework = st.segmented_control("Inspect framework", ["All", "NIST", "GDPR", "CIS"], default="All")
    compliance_view = risky
    if framework != "All":
        compliance_view = risky[risky["compliance_violations"].str.contains(framework, case=False, na=False)]
    counts = pd.DataFrame({"Framework": framework_counts.keys(), "Violations": framework_counts.values()})
    left, right = st.columns([1, 1.5])
    with left:
        fig = px.bar(
            counts, x="Framework", y="Violations", color="Framework", template=chart_template,
            color_discrete_sequence=["#66a3ff", "#ff8b5c", "#49dcb1"], title="Framework Exposure",
        )
        fig.update_layout(showlegend=False, paper_bgcolor="rgba(0,0,0,0)")
        st.plotly_chart(fig, use_container_width=True)
    with right:
        marker_counts = compliance_view["drift_marker"].value_counts().head(8).rename_axis("marker").reset_index(name="violations")
        fig = px.bar(
            marker_counts, x="violations", y="marker", orientation="h", template=chart_template,
            title=f"Top {framework} Violation Causes", color="violations", color_continuous_scale="Reds",
        )
        fig.update_layout(yaxis={"categoryorder": "total ascending"}, paper_bgcolor="rgba(0,0,0,0)")
        st.plotly_chart(fig, use_container_width=True)
    st.dataframe(
        compliance_view[["event_id", "control_id", "compliance_violations", "risk_score", "remediation"]],
        use_container_width=True, hide_index=True, on_select="rerun", selection_mode="single-row", key="compliance_table",
    )

elif page == "Alert Explorer":
    query = st.text_input("Search events, controls, markers, or explanations", placeholder="Example: logging, Control-42, NIST")
    c1, c2, c3 = st.columns(3)
    markers = c1.multiselect("Drift marker", sorted(risky["drift_marker"].dropna().unique()))
    frameworks = c2.multiselect("Compliance framework", ["NIST", "GDPR", "CIS"])
    sort_order = c3.selectbox("Sort alerts", ["Highest risk first", "Newest first", "Highest ML probability"])
    filtered = risky.copy()
    if markers:
        filtered = filtered[filtered["drift_marker"].isin(markers)]
    if frameworks:
        pattern = "|".join(frameworks)
        filtered = filtered[filtered["compliance_violations"].str.contains(pattern, case=False, na=False)]
    if query:
        searchable = filtered.astype(str).agg(" ".join, axis=1)
        filtered = filtered[searchable.str.contains(query, case=False, regex=False)]
    sort_map = {
        "Highest risk first": ("risk_score", False), "Newest first": ("timestamp", False),
        "Highest ML probability": ("risk_probability", False),
    }
    sort_column, ascending = sort_map[sort_order]
    filtered = filtered.sort_values(sort_column, ascending=ascending)
    st.caption(f"{len(filtered):,} matching alerts")
    if filtered.empty:
        st.info("No risky alerts match these filters.")
    else:
        table_col, detail_col = st.columns([1.55, 1])
        with table_col:
            event = st.dataframe(
                filtered[["event_id", "control_id", "risk_score", "risk_category", "drift_marker", "compliance_violations"]],
                use_container_width=True, hide_index=True, height=560, on_select="rerun",
                selection_mode="single-row", key="alert_table",
            )
        with detail_col:
            selected_rows = event.selection.rows
            selected_index = selected_rows[0] if selected_rows else 0
            render_alert(filtered.iloc[selected_index])
            st.download_button(
                "Download selected alert", filtered.iloc[[selected_index]].to_csv(index=False).encode("utf-8"),
                f'{filtered.iloc[selected_index]["event_id"]}.csv', "text/csv", use_container_width=True,
            )

elif page == "Audit Reports":
    st.subheader("Build an Audit Evidence Package")
    report_scope = st.radio("Report scope", ["Current filtered view", "Risky drifts only", "All events"], horizontal=True)
    export = report if report_scope == "Current filtered view" else risky if report_scope == "Risky drifts only" else full_report
    c1, c2, c3 = st.columns(3)
    c1.metric("Rows in export", f"{len(export):,}")
    c2.metric("Risky rows", f'{export["anomaly_prediction"].eq("Risky Drift").sum():,}')
    c3.metric("Critical rows", f'{export["risk_category"].eq("Critical").sum():,}')
    st.download_button(
        "Download custom audit report", export.to_csv(index=False).encode("utf-8"),
        "audit_report_filtered.csv", "text/csv", type="primary",
    )
    visible_columns = st.multiselect("Columns to preview", export.columns.tolist(), default=[
        "event_id", "control_id", "risk_score", "risk_category", "anomaly_prediction", "compliance_violations", "remediation"
    ])
    st.dataframe(export[visible_columns] if visible_columns else export, use_container_width=True, hide_index=True, height=500)

else:
    st.subheader("Explainable AI and What-if Simulator")
    model = joblib.load(ROOT / "models" / "drift_model.pkl")
    metrics = model.get("metrics", {})
    cols = st.columns(4)
    for col, key, label in zip(
        cols, ["accuracy", "precision", "recall", "f1_score"], ["Accuracy", "Precision", "Recall", "F1 Score"]
    ):
        col.metric(label, f"{metrics.get(key, 0):.1%}")

    inspect_tab, simulate_tab = st.tabs(["Inspect model decision", "Simulate a configuration change"])
    with inspect_tab:
        if risky.empty:
            st.info("No risky alerts are available under the current global filters.")
        else:
            selected = st.selectbox("Inspect a risky alert", risky.sort_values("risk_score", ascending=False)["event_id"].tolist())
            render_alert(risky[risky["event_id"].eq(selected)].iloc[0])
    with simulate_tab:
        st.write("Change the inputs to see the transparent rule score update instantly.")
        a, b, c = st.columns(3)
        approved = a.toggle("Change is approved", value=False)
        severity = b.selectbox("Assessed severity", ["Low", "Medium", "High", "Critical"], index=2)
        marker = c.selectbox(
            "Configuration change",
            ["CONFIG_CHANGED", "LOGGING_DISABLED", "MFA_DISABLED", "ENCRYPTION_WEAK", "PORT_ADDED_UNAPPROVED", "SECURITY_CONTROL_DISABLED"],
            format_func=lambda value: value.replace("_", " ").title(),
        )
        score, category, factors = calculate_risk({
            "approved": approved, "severity_assessment": severity, "drift_marker": marker
        })
        left, right = st.columns([1, 1.3])
        left.plotly_chart(gauge(score, "Simulated Risk Score", color_map[category]), use_container_width=True)
        with right:
            st.markdown(f"### Result: {category} risk")
            st.progress(score / 100, text=f"{score}/100")
            st.write("**Score breakdown**")
            for factor in factors:
                st.write(f"- {factor}")
            if score >= 80:
                st.error("Immediate investigation and remediation are recommended.")
            elif score >= 60:
                st.warning("Prioritize this change for security review.")
            else:
                st.info("Track through the normal change-management workflow.")
