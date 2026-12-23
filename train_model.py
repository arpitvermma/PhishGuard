import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from features import extract_url_features

# Sample starter dataset (0 = legitimate, 1 = phishing)
# Tip: For your final capstone evaluation, you can swap this with a larger Kaggle CSV dataset.
LEGIT_URLS = [
    "https://www.google.com",
    "https://github.com/login",
    "https://www.amazon.in/dp/B09G9FPHY6",
    "https://www.wikipedia.org/wiki/Python_(programming_language)",
    "https://stackoverflow.com/questions/tagged/javascript",
    "https://www.microsoft.com/en-in",
    "https://www.linkedin.com/feed/",
    "https://www.irctc.co.in/nget/train-search",
    "https://www.onlinesbi.sbi/",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://tailwindcss.com/docs/installation",
    "https://expressjs.com/en/starter/hello-world.html",
    "https://nodejs.org/en/download",
    "https://www.flipkart.com/account/orders",
    "https://paytm.com/",
    "https://www.apple.com/in/",
    "https://www.icicibank.com/",
    "https://www.hdfcbank.com/",
    "https://docs.python.org/3/",
    "https://developer.mozilla.org/en-US/docs/Web/JavaScript",
]

PHISHING_URLS = [
    "http://sbi-kyc-update-alert.xyz/login?verify=now",
    "http://192.168.1.45/bank-account-suspended/verify",
    "http://paytm-cashback-prize-claim.top/click-here",
    "http://www.hdfc-netbanking.verify-account.click/login",
    "http://account-blocked-urgent-update.gq/pan-card",
    "http://amazon-free-gift-won.buzz/verify?otp=123",
    "http://electricity-bill-pending-alert.tk/pay-now",
    "http://secure-login@evil-domain-verify.xyz/account",
    "http://www.paypal.com.secure-verify-user.ml/signin",
    "http://update-bank-kyc-24hours.work/submit",
    "http://irctc-refund-claim-urgent.cf/login",
    "http://103.24.56.78:8080/update-otp-verify",
    "http://flipkart-lucky-draw-won-prize.xyz/claim",
    "http://icici-pan-card-update-immediately.top/verify",
    "http://www.google-security-alert.account-locked.click/reset",
    "http://netflix-payment-failed-update-now.gq/billing",
    "http://whatsapp-verify-account-urgent.buzz/otp",
    "http://bank-reward-points-expire-24hours.tk/redeem",
    "http://microsoft-office-login-verify.ml/suspended",
    "http://income-tax-refund-claim-immediately.work/bank",
]


def train():
    X = []
    y = []

    for url in LEGIT_URLS:
        feats, _ = extract_url_features(url)
        X.append(feats)
        y.append(0)

    for url in PHISHING_URLS:
        feats, _ = extract_url_features(url)
        X.append(feats)
        y.append(1)

    X = np.array(X)
    y = np.array(y)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    print("Model Evaluation Report:")
    print(classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"]))

    joblib.dump(model, "phishing_rf_model.pkl")
    print("Saved trained model to phishing_rf_model.pkl")


if __name__ == "__main__":
    train()