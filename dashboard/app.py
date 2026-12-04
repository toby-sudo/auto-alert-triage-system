
import os
from datetime import datetime

import pandas as pd
import plotly.express as px
import requests
import streamlit as st

# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="AI-Powered SOC Alert Triage",
    page_icon="🛡️",
    layout="wide",
)

DEFAULT_API_URL = os.getenv(
    "SOC_API_URL",
    "http://127.0.0.1:8000",
)


# --------------------------------------------------
# API HELPERS
# --------------------------------------------------

def get_api_data(endpoint):
    """Fetch data from the FastAPI backend."""

    try:
        response = requests.get(
            f"{api_url}{endpoint}",
            timeout=10,
        )
        response.raise_for_status()
        return response.json()

    except requests.RequestException as error:
        return {"error": str(error)}


def post_api_data(endpoint):
    """Send a POST request to the FastAPI backend."""

    try:
        response = requests.post(
            f"{api_url}{endpoint}",
            timeout=120,
        )
        response.raise_for_status()
        return response.json()

    except requests.RequestException as error:
        return {"error": str(error)}


def extract_items(payload, possible_keys):
    """Extract a list from an API response."""

    if not isinstance(payload, dict):
        return []

    for key in possible_keys:
        value = payload.get(key)

        if isinstance(value, list):
            return value

    return []


def to_dataframe(items):
    """Convert API records into a DataFrame."""

    if not items:
        return pd.DataFrame()

    return pd.json_normalize(items)


def display_table(dataframe):
    """Display a dataframe or an empty-state message."""

    if dataframe.empty:
        st.info("No records available.")
    else:
        st.dataframe(
            dataframe,
            use_container_width=True,
            hide_index=True,
        )


# --------------------------------------------------
# SIDEBAR
# --------------------------------------------------

st.sidebar.title("🛡️ SOC Dashboard")

api_url = st.sidebar.text_input(
    "FastAPI Base URL",
    value=DEFAULT_API_URL,
).rstrip("/")

st.sidebar.caption(
    "Connected to the SOC Alert Triage API"
)

if st.sidebar.button("🔄 Refresh Dashboard", use_container_width=True):
    st.rerun()


# --------------------------------------------------
# FETCH BACKEND DATA
# --------------------------------------------------

health = get_api_data("/")

events_response = get_api_data("/api/v1/events")
alerts_response = get_api_data("/api/v1/alerts")
incidents_response = get_api_data("/api/v1/incidents")
ml_response = get_api_data("/api/v1/ml-findings")
investigations_response = get_api_data("/api/v1/investigations")


events = extract_items(
    events_response,
    ["events"],
)

alerts = extract_items(
    alerts_response,
    ["alerts"],
)

incidents = extract_items(
    incidents_response,
    ["incidents"],
)

ml_findings = extract_items(
    ml_response,
    ["ml_findings", "findings"],
)

investigations = extract_items(
    investigations_response,
    ["investigations"],
)


# --------------------------------------------------
# HEADER
# --------------------------------------------------

st.title("🛡️ AI-Powered SOC Alert Triage System")

st.caption(
    "Security Event Monitoring | Threat Detection | "
    "MITRE ATT&CK | ML Anomaly Detection | AI Investigation"
)

if "error" in health:
    st.error(
        "Backend connection failed. Start the FastAPI server "
        "and verify the API URL in the sidebar."
    )
    st.code(health["error"])
    st.stop()

st.success(
    f"Backend connected — {health.get('status', 'Running')}"
)


# --------------------------------------------------
# KEY METRICS
# --------------------------------------------------

st.subheader("Security Operations Overview")

metric1, metric2, metric3, metric4 = st.columns(4)

metric1.metric(
    "Total Events",
    len(events),
)

metric2.metric(
    "Total Alerts",
    len(alerts),
)

metric3.metric(
    "Total Incidents",
    len(incidents),
)

metric4.metric(
    "ML Findings",
    len(ml_findings),
)


# --------------------------------------------------
# CHART DATA
# --------------------------------------------------

alerts_df = to_dataframe(alerts)
events_df = to_dataframe(events)
incidents_df = to_dataframe(incidents)
ml_df = to_dataframe(ml_findings)


# --------------------------------------------------
# ALERT ANALYTICS
# --------------------------------------------------

st.divider()
st.subheader("Alert Analytics")

chart1, chart2 = st.columns(2)

with chart1:
    if not alerts_df.empty and "severity" in alerts_df.columns:
        severity_data = (
            alerts_df["severity"]
            .fillna("Unknown")
            .astype(str)
            .value_counts()
            .reset_index()
        )

        severity_data.columns = ["Severity", "Count"]

        figure = px.pie(
            severity_data,
            names="Severity",
            values="Count",
            title="Alerts by Severity",
            hole=0.45,
        )

        st.plotly_chart(
            figure,
            use_container_width=True,
        )
    else:
        st.info("Severity data is not available yet.")

with chart2:
    if not alerts_df.empty and "alert_type" in alerts_df.columns:
        type_data = (
            alerts_df["alert_type"]
            .fillna("Unknown")
            .astype(str)
            .value_counts()
            .reset_index()
        )

        type_data.columns = ["Alert Type", "Count"]

        figure = px.bar(
            type_data,
            x="Alert Type",
            y="Count",
            title="Alerts by Detection Type",
            color="Count",
        )

        st.plotly_chart(
            figure,
            use_container_width=True,
        )
    else:
        st.info("Alert type data is not available yet.")


# --------------------------------------------------
# ML ANALYSIS
# --------------------------------------------------

st.divider()
st.subheader("Machine Learning Anomaly Detection")

st.write(
    "Run the Isolation Forest analysis against the available "
    "security events."
)

if st.button(
    "Run ML Anomaly Analysis",
    type="primary",
):
    with st.spinner("Running ML anomaly analysis..."):
        result = post_api_data("/api/v1/ml-analysis")

    if "error" in result:
        st.error(result["error"])
    else:
        st.success(result.get("message", "ML analysis completed."))
        st.json(result)
        st.rerun()


# --------------------------------------------------
# SECURITY DATA TABS
# --------------------------------------------------

st.divider()

tab1, tab2, tab3, tab4, tab5 = st.tabs(
    [
        "Security Events",
        "Alerts",
        "Incidents",
        "ML Findings",
        "Investigations",
    ]
)


with tab1:
    st.subheader("Security Event Monitoring")

    st.write(f"Total events: {len(events)}")

    display_table(events_df)


with tab2:
    st.subheader("Detected Security Alerts")

    st.write(f"Total alerts: {len(alerts)}")

    display_table(alerts_df)

    st.divider()
    st.subheader("AI-Assisted Alert Investigation")

    if alerts:
        alert_options = {}

        for alert in alerts:
            alert_id = alert.get("alert_id")

            if alert_id:
                label = (
                    f"{alert_id} | "
                    f"{alert.get('alert_type', 'Unknown')} | "
                    f"{alert.get('severity', 'Unknown')}"
                )
                alert_options[label] = alert_id

        if alert_options:
            selected_alert = st.selectbox(
                "Select an alert to investigate",
                options=list(alert_options.keys()),
            )

            if st.button("Generate AI Investigation"):
                alert_id = alert_options[selected_alert]

                with st.spinner(
                    "Generating investigation using the configured AI engine..."
                ):
                    result = post_api_data(
                        f"/api/v1/investigations/{alert_id}/ai"
                    )

                if "error" in result:
                    st.error(result["error"])
                else:
                    st.success(
                        result.get(
                            "message",
                            "Investigation completed.",
                        )
                    )

                    investigation = result.get("investigation", result)

                    st.subheader("AI Investigation Results")

                    ai_analysis = investigation.get("ai_analysis") or {}

                    st.write("**Summary**")
                    st.write(ai_analysis.get("summary", investigation.get("summary", "Not available")))

                    st.write("**Assessment**")
                    st.write(ai_analysis.get("assessment", investigation.get("assessment", "Not available")))

                    st.write("**Key Observations**")
                    observations = ai_analysis.get("key_observations", [])
                    if observations:
                        for item in observations:
                            st.markdown(f"- {item}")
                    else:
                        st.info("No key observations provided.")

                    st.write("**Recommended Actions**")
                    actions = ai_analysis.get("recommended_actions", investigation.get("recommended_actions", []))
                    if actions:
                        for item in actions:
                            st.markdown(f"- {item}")
                    else:
                        st.info("No recommended actions provided.")

                    st.write("**Limitations**")
                    limitations = ai_analysis.get("limitations", investigation.get("limitations", []))
                    if limitations:
                        for item in limitations:
                            st.markdown(f"- {item}")
                    else:
                        st.info("No limitations provided.")

                    st.write("**Confidence:**", ai_analysis.get("confidence", "Not provided"))
                    st.write("**AI Status:**", investigation.get("ai_status", "Not provided"))
                    st.write("**AI Model:**", investigation.get("ai_model", "Not provided"))
                    st.write("**Generated by:**", investigation.get("generated_by", "Not provided"))

                    st.divider()
                    st.subheader("RAG Knowledge Retrieval")

                    rag_status = investigation.get("rag_status", "unavailable")
                    st.write("**Retrieval status:**", rag_status)

                    rag_context = investigation.get("rag_context", [])
                    st.write("**Reference documents retrieved:**", len(rag_context))

                    if rag_context:
                        with st.expander("View Retrieved Cybersecurity Knowledge"):
                            for index, item in enumerate(rag_context, start=1):
                                st.markdown(
                                    f"**Reference {index}: {item.get('category', 'Unknown')}**"
                                )
                                st.caption(f"Source: {item.get('source', 'Unknown')}")
                                st.write(item.get("content", ""))
                                st.divider()
                    else:
                        st.info("No reference documents were retrieved.")

                    st.warning(
                        "AI-generated findings are advisory. "
                        "Validate evidence before taking action."
                    )

        else:
            st.info("No alert IDs are available for investigation.")
    else:
        st.info("No alerts are available for investigation.")


with tab3:
    st.subheader("Security Incidents")

    st.write(f"Total incidents: {len(incidents)}")

    display_table(incidents_df)


with tab4:
    st.subheader("ML Anomaly Findings")

    st.write(f"Total findings: {len(ml_findings)}")

    display_table(ml_df)


with tab5:
    st.subheader("Investigation Records")

    st.write(
        f"Total investigations: {len(investigations)}"
    )

    investigations_df = to_dataframe(investigations)

    display_table(investigations_df)


# --------------------------------------------------
# FOOTER
# --------------------------------------------------

st.divider()

st.caption(
    "AI-generated investigation results are advisory. "
    "Security analysts should validate findings before taking action."
)

st.caption(
    f"Dashboard last refreshed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
)
