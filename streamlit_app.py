import os
import joblib
import numpy as np
import pandas as pd
import streamlit as st
from features import analyze_message_text, extract_url_features

st.set_page_config(page_title="PhishGuard", page_icon="🛡️", layout="centered")


@st.cache_resource
def load_model():
    model_path = os.path.join(os.path.dirname(__file__), "phishing_rf_model.pkl")
    return joblib.load(model_path)


model = load_model()

# Initialize session state for one-click sample buttons
if "url_input" not in st.session_state:
    st.session_state.url_input = ""
if "msg_input" not in st.session_state:
    st.session_state.msg_input = ""

st.title("🛡️ PhishGuard")
st.caption("Check suspicious URLs, SMS, or WhatsApp messages safely without clicking the link.")

# --- Feature 1: One-Click Sample Test Buttons ---
st.write("**Quick Demo Samples:**")
col1, col2, col3 = st.columns(3)
with col1:
    if st.button("✅ Safe Sample", use_container_width=True):
        st.session_state.url_input = "https://www.google.com"
        st.session_state.msg_input = "Here is the official search link."
with col2:
    if st.button("🚨 Phishing Sample", use_container_width=True):
        st.session_state.url_input = "http://sbi-kyc-update-alert.xyz/login?verify=now"
        st.session_state.msg_input = (
            "URGENT: Your bank KYC has expired! Your account will be suspended today. "
            "Verify OTP immediately to avoid block."
        )
with col3:
    if st.button("🧹 Clear", use_container_width=True):
        st.session_state.url_input = ""
        st.session_state.msg_input = ""

# Input fields bound to session state
url = st.text_input(
    "Suspicious URL",
    key="url_input",
    placeholder="e.g. http://sbi-kyc-update-alert.xyz/login",
)
message = st.text_area(
    "SMS / WhatsApp Message (Optional)",
    key="msg_input",
    placeholder="Paste the full message text here...",
)

if st.button("Analyze Risk", type="primary"):
    if not url.strip() and not message.strip():
        st.error("Please enter a URL or a suspicious message to analyze.")
    else:
        reasons = []
        url_score = 0
        features = None

        if url.strip():
            features, url_reasons = extract_url_features(url.strip())
            reasons.extend(url_reasons)
            phishing_prob = model.predict_proba(np.array([features]))[0][1]
            url_score = int(round(phishing_prob * 100))

        msg_bonus, msg_reasons = analyze_message_text(message.strip())
        reasons.extend(msg_reasons)

        risk_score = min(url_score + msg_bonus, 100)

        # Verdict Banner
        if risk_score >= 66:
            st.error(f"**High Risk** — Risk Score: {risk_score}/100")
        elif risk_score >= 31:
            st.warning(f"**Suspicious** — Risk Score: {risk_score}/100")
        else:
            st.success(f"**Safe** — Risk Score: {risk_score}/100")

        st.progress(risk_score / 100)

        # Reasons List
        st.subheader("Why this was flagged:")
        if reasons:
            for r in reasons:
                st.write(f"- {r}")
        else:
            st.write("- No common phishing patterns detected in the input.")

        # --- Feature 2: Visual Score Breakdown & Feature Table ---
        st.divider()
        st.subheader("📊 Analysis Breakdown")

        # Score comparison chart
        chart_df = pd.DataFrame(
            {
                "Score Component": ["URL ML Score", "Message Risk Bonus", "Final Risk Score"],
                "Points": [url_score, msg_bonus, risk_score],
            }
        ).set_index("Score Component")
        st.bar_chart(chart_df)

        # Extracted 9 URL Features Table
        if features is not None and len(features) == 9:
            st.write("**Extracted URL Features (fed into Random Forest):**")
            feature_labels = [
                ("url_length", features[0], "Total character length of URL"),
                ("domain_length", features[1], "Length of extracted domain/hostname"),
                ("no_https", "Yes (1)" if features[2] else "No (0)", "Missing HTTPS encryption"),
                ("has_ip", "Yes (1)" if features[3] else "No (0)", "Uses raw IPv4 address instead of domain"),
                ("has_at_symbol", "Yes (1)" if features[4] else "No (0)", "Contains '@' redirection symbol"),
                ("subdomain_count", features[5], "Number of subdomains / extra dots"),
                ("hyphen_count", features[6], "Number of '-' hyphens in domain"),
                ("suspicious_tld", "Yes (1)" if features[7] else "No (0)", "Uses high-risk TLD (.xyz, .top, .tk, etc.)"),
                ("keyword_count", features[8], "Count of phishing/urgency keywords"),
            ]
            feat_df = pd.DataFrame(feature_labels, columns=["Feature", "Value", "Meaning"])
            st.table(feat_df)
