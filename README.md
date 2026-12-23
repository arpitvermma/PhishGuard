# 🛡️ PhishGuard — Phishing & Scam Link Analyzer

An AI-powered web application that analyzes suspicious URLs, SMS, and WhatsApp messages to detect phishing attempts without requiring the user to click the link. Built as a college capstone project using **Python**, **Scikit-learn**, and **Streamlit**.

---

## ✨ Features

- **ML-Based URL Detection:** Uses a trained **Random Forest Classifier** to evaluate structural URL features and return a phishing probability score (0–100).
- **Message Risk Analysis:** Scans accompanying SMS or WhatsApp text for common urgency, KYC, OTP, and account-suspension keywords.
- **Explainable Verdicts:** Classifies inputs as **Safe**, **Suspicious**, or **High Risk** and lists plain-English reasons explaining *why* a link was flagged.
- **Safe Offline Inspection:** Inspects URL strings statically—never visits or opens the suspicious website.

---

## 🛠️ Tech Stack

- **Frontend / Deployment:** Streamlit & Streamlit Community Cloud
- **Machine Learning:** Scikit-learn (Random Forest), NumPy, Joblib
- **Language:** Python 3

---

## 📁 Project Structure

```text
phish-guard/
├── streamlit_app.py        # Main Streamlit web interface
├── features.py             # URL feature extraction & message keyword analyzer
├── phishing_rf_model.pkl   # Pre-trained Random Forest model
├── train_model.py          # Script used to train and evaluate the baseline model
└── requirements.txt        # Python dependencies for local/cloud deployment
