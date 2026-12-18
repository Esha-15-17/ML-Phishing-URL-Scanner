
import re
import math
import ipaddress
from urllib.parse import urlparse
from collections import Counter

import joblib
import pandas as pd
import streamlit as st


st.set_page_config(
    page_title="ML Phishing URL Scanner",
    page_icon="🛡️",
    layout="centered"
)


# Load trained model
@st.cache_resource
def load_model():

    model = joblib.load("phishing_url_model.pkl")

    columns = joblib.load("feature_columns.pkl")

    return model, columns


model, feature_columns = load_model()


# Suspicious keywords
suspicious_words = [
    "login", "verify", "account", "secure",
    "update", "banking", "signin", "password",
    "confirm", "wallet", "payment", "free",
    "support", "recover", "authenticate"
]

shortening_services = [
    "bit.ly", "tinyurl.com", "t.co",
    "goo.gl", "is.gd", "buff.ly"
]


def calculate_entropy(text):

    if not text:
        return 0

    probabilities = [
        count / len(text)
        for count in Counter(text).values()
    ]

    return -sum(
        p * math.log2(p)
        for p in probabilities
    )


# Feature extraction
def extract_features(url):

    url = str(url).strip()

    if not re.match(r"^https?://", url, re.I):
        url = "http://" + url

    parsed = urlparse(url)

    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    try:
        ipaddress.ip_address(hostname)
        is_ip = 1
    except ValueError:
        is_ip = 0

    try:
        port_present = int(parsed.port is not None)
    except ValueError:
        port_present = 0

    features = {

        "url_length": len(url),

        "hostname_length": len(hostname),

        "path_length": len(path),

        "query_length": len(query),

        "dots": url.count("."),

        "hyphens": url.count("-"),

        "at_symbol": url.count("@"),

        "question_marks": url.count("?"),

        "equal_symbols": url.count("="),

        "underscores": url.count("_"),

        "percent_symbols": url.count("%"),

        "digits": sum(c.isdigit() for c in url),

        "digit_ratio": (
            sum(c.isdigit() for c in url) / len(url)
        ),

        "https": int(parsed.scheme == "https"),

        "ip_address": is_ip,

        "subdomains": max(
            0, len(hostname.split(".")) - 2
        ),

        "suspicious_words": sum(
            word in url.lower()
            for word in suspicious_words
        ),

        "shortening_service": int(
            any(
                service in hostname.lower()
                for service in shortening_services
            )
        ),

        "double_slash": int("//" in path),

        "punycode": int("xn--" in hostname.lower()),

        "entropy": calculate_entropy(url),

        "port_present": port_present
    }

    return features


# Main scanning function
def scan_url(url):

    url = url.strip()

    if not url:
        return None, "Please enter a URL."

    if any(c.isspace() for c in url):
        return None, "Spaces are not allowed in a URL."

    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url

    try:
        parsed = urlparse(url)

        if (
            parsed.scheme not in ["http", "https"]
            or not parsed.hostname
            or "." not in parsed.hostname
        ):
            return None, "Please enter a valid website URL."

        parsed.port

    except ValueError:
        return None, "Invalid URL format."

    # Extract features
    features = extract_features(url)

    input_data = pd.DataFrame(
        [[features[col] for col in feature_columns]],
        columns=feature_columns
    )

    # ML prediction
    prediction = int(model.predict(input_data)[0])

    probabilities = model.predict_proba(input_data)[0]

    phishing_probability = probabilities[1] * 100

    legitimate_probability = probabilities[0] * 100

    # Security indicators
    warnings_found = []

    if features["ip_address"]:
        warnings_found.append("IP address used as domain")

    if features["https"] == 0:
        warnings_found.append("HTTPS not used")

    if features["suspicious_words"]:
        warnings_found.append("Suspicious keywords found")

    if features["at_symbol"]:
        warnings_found.append("@ symbol found")

    if features["shortening_service"]:
        warnings_found.append("URL shortening service detected")

    if features["subdomains"] >= 3:
        warnings_found.append("Multiple subdomains detected")

    if features["url_length"] > 100:
        warnings_found.append("Unusually long URL")

    return {
        "prediction": prediction,
        "phishing_probability": phishing_probability,
        "legitimate_probability": legitimate_probability,
        "warnings": warnings_found,
        "url": url
    }, None


# Website design
st.title("🛡️ ML-Based Phishing URL Scanner")

st.write(
    "A machine learning cybersecurity tool "
    "for identifying potentially malicious URLs "
    "using a trained Random Forest classifier."
)

st.divider()

url_input = st.text_input(
    "Enter Website URL",
    placeholder="https://example.com"
)

if st.button("🔍 Scan URL", type="primary"):

    result, error = scan_url(url_input)

    if error:
        st.error(error)

    else:

        st.subheader("Security Scan Report")

        if result["prediction"] == 1:

            st.error("⚠️ Potential Phishing URL Detected")

        else:

            st.success(
                "Model Prediction: Legitimate URL"
            )

        col1, col2 = st.columns(2)

        col1.metric(
            "Phishing Probability",
            f"{result['phishing_probability']:.2f}%"
        )

        col2.metric(
            "Legitimate Probability",
            f"{result['legitimate_probability']:.2f}%"
        )

        st.progress(
            int(result["phishing_probability"])
        )

        st.write("**Scanned URL:**", result["url"])

        st.write("**Suspicious Indicators:**")

        if result["warnings"]:

            for warning in result["warnings"]:
                st.warning(warning)

        else:

            st.info(
                "No listed suspicious URL indicators found."
            )

        st.caption(
            "Results are ML predictions, not a guarantee "
            "that a website is safe. This application "
            "analyzes URL features; it does not visit "
            "the submitted website."
        )


st.divider()

st.caption(
    "Developed as a Machine Learning and Cybersecurity project."
)
