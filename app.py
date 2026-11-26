"""
app.py

Streamlit web application for the Phishing Message Identification
and Analysis System.

Feature 1: Single Email Analyzer
"""

import re
import streamlit as st

from src.email_classifier import analyze_email


# -------------------------------------------------------------------
# Page configuration
# -------------------------------------------------------------------

st.set_page_config(
    page_title="Phishing Message Analyzer",
    page_icon="🛡️",
    layout="centered",
)


# -------------------------------------------------------------------
# Display settings
# -------------------------------------------------------------------

RISK_LABELS = {
    "Phishing": "High Risk",
    "Needs Review": "Medium Risk",
    "Legitimate": "Low Risk",
}

DISCLAIMER = (
    "This is an educational, rule-based phishing detection tool. "
    "It does not guarantee that an email is safe or malicious."
)


# -------------------------------------------------------------------
# Helper functions
# -------------------------------------------------------------------

def escape_markdown(text):
    """Escape Markdown special characters in email-derived text."""
    return re.sub(
        r"([\\`*_{}\[\]()#+\-.!|<>~])",
        r"\\\1",
        str(text),
    )


def show_sidebar():
    """Display information about the project and scoring system."""

    st.sidebar.header("About")

    st.sidebar.write(
        "This tool checks an email for common phishing indicators. "
        "It uses explainable rules rather than machine learning."
    )

    st.sidebar.subheader("Risk Classification")

    st.sidebar.markdown(
        "- **0–29:** Legitimate (Low Risk)\n"
        "- **30–59:** Needs Review (Medium Risk)\n"
        "- **60–100:** Phishing (High Risk)"
    )

    st.sidebar.subheader("How scoring works")

    st.sidebar.write(
        "Each suspicious indicator category contributes points "
        "to the overall risk score. Each category is counted once."
    )

    st.sidebar.write(
        "Explicit requests for sensitive information trigger "
        "a minimum risk score of 60."
    )

    st.sidebar.subheader("Disclaimer")
    st.sidebar.caption(DISCLAIMER)


def show_findings(findings):
    """Display the suspicious indicators detected in the email."""

    st.subheader("Detected Indicators")

    if not findings:
        st.info("No suspicious indicators were detected.")
        return

    for finding in findings:
        category = escape_markdown(finding["category"])
        points = finding["points"]
        matched_text = escape_markdown(finding["matched_text"])
        reason = escape_markdown(finding["reason"])

        st.markdown(f"**{category} (+{points} points)**")
        st.markdown(f"- Matched text: {matched_text}")
        st.markdown(f"- Why it matters: {reason}")

        st.write("")


def show_result(result):
    """Display the classification and risk analysis."""

    classification = result["classification"]
    score = result["score"]

    st.divider()
    st.subheader("Analysis Result")

    col1, col2 = st.columns(2)

    col1.metric(
        label="Risk Score",
        value=f"{score} / 100",
    )

    col2.metric(
        label="Classification",
        value=classification,
        help=RISK_LABELS.get(classification, ""),
    )

    message = (
        f"**{classification}** — "
        f"{RISK_LABELS.get(classification, '')}"
    )

    if classification == "Phishing":
        st.error(message)

    elif classification == "Needs Review":
        st.warning(message)

    else:
        st.success(message)

    if result["sensitive_override"]:
        st.info(
            "An explicit request for sensitive information was detected. "
            "This causes the risk score to be at least 60."
        )

    show_findings(result["findings"])

    st.divider()
    st.caption(DISCLAIMER)


# -------------------------------------------------------------------
# Main application
# -------------------------------------------------------------------

def main():

    st.title("🛡️ Phishing Message Analyzer")

    st.caption(
        "Analyze an email using explainable, rule-based phishing detection."
    )

    show_sidebar()

    st.info(
        "This application provides an indicative analysis. "
        "Always verify suspicious emails independently."
    )

    # Email input form
    with st.form("email_form"):

        sender = st.text_input(
            "Sender Email Address",
            placeholder="e.g. security@example.com",
            help="The sender's domain is compared with links in the message.",
        )

        subject = st.text_input(
            "Email Subject",
            placeholder="Enter the email subject",
        )

        message = st.text_area(
            "Email Message / Body",
            height=220,
            placeholder="Paste the email message here...",
        )

        submitted = st.form_submit_button(
            "Analyze Email",
            type="primary",
        )

    # Analyze only when the button is clicked
    if submitted:

        if not message.strip():
            st.warning("Please enter the email message before analyzing.")
            return

        try:

            result = analyze_email(
                {
                    "sender": sender,
                    "subject": subject,
                    "message": message,
                }
            )

            show_result(result)

        except Exception:
            st.error(
                "Something went wrong during analysis. "
                "Please check the input and try again."
            )


if __name__ == "__main__":
    main()