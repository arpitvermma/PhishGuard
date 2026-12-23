import os
import joblib
import numpy as np
import streamlit as st
from features import analyze_message_text, extract_url_features

st.set_page_config(page_title="PhishGuard", page_icon="🛡️", layout="centered")


@st.cache_resource
def load_model():
    model_path = os.path.join(os.path.dirname(__file__), "phishing_rf_model.pkl")
    return joblib.load(model_path)


model = load_model()

st.title("🛡️ PhishGuard")
st.caption("Check suspicious URLs, SMS, or WhatsApp messages safely without clicking the link.")

url = st.text_input(
    "Suspicious URL",
    placeholder="e.g. http://sbi-kyc-update-alert.xyz/login",
)
message = st.text_area(
    "SMS / WhatsApp Message (Optional)",
    placeholder="Paste the full message text here...",
)

if st.button("Analyze Risk", type="primary"):
    if not url.strip() and not message.strip():
        st.error("Please enter a URL or a suspicious message to analyze.")
    else:
        reasons = []
        url_score = 0

        if url.strip():
            features, url_reasons = extract_url_features(url.strip())
            reasons.extend(url_reasons)
            phishing_prob = model.predict_proba(np.array([features]))[0][1]
            url_score = int(round(phishing_prob * 100))

        msg_bonus, msg_reasons = analyze_message_text(message.strip())
        reasons.extend(msg_reasons)

        risk_score = min(url_score + msg_bonus, 100)

        if risk_score >= 66:
            st.error(f"**High Risk** — Risk Score: {risk_score}/100")
        elif risk_score >= 31:
            st.warning(f"**Suspicious** — Risk Score: {risk_score}/100")
        else:
            st.success(f"**Safe** — Risk Score: {risk_score}/100")

        st.progress(risk_score / 100)

        st.subheader("Why this was flagged:")
        if reasons:
            for r in reasons:
                st.write(f"- {r}")
        else:
            st.write("- No common phishing patterns detected in the input.")