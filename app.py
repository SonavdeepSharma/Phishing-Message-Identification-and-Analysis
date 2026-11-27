
"""
app.py

Streamlit web application for the Phishing Message Identification
and Analysis System.

Feature 1: Single Email Analyzer
Feature 2: Batch CSV Analysis
Feature 3: Dataset Evaluation Dashboard
Feature 4: Batch CSV Export
Feature 5: Evaluation Results Export
"""

import re
import pandas as pd
import streamlit as st

from src.email_classifier import analyze_email
from src.batch_analyzer import (
    BatchError,
    read_batch_csv,
    validate_batch,
    analyze_batch,
    summarize_batch,
)

from src.evaluation import (
    DEFAULT_DATASET_PATH,
    class_distribution,
    compute_metrics,
    confusion_matrix,
    count_by_status,
    evaluated_labels,
    load_evaluation_dataset,
    misclassified,
    predict_dataset,
)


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
# CSV Export Helpers (Phase 5.1.1)
# -------------------------------------------------------------------

FORMULA_PREFIXES = ("=", "+", "-", "@")

TEXT_EXPORT_COLUMNS = [
    "Sender",
    "Subject",
    "Classification",
    "Indicators",
    "Status",
]


def protect_formula_text(value):
    """Protect text cells against spreadsheet formula injection."""

    if not isinstance(value, str) or value == "":
        return value

    # Check after leading whitespace to catch disguised formula prefixes.
    stripped = value.lstrip()

    if stripped.startswith(FORMULA_PREFIXES) or value.startswith(
        ("\t", "\r", "\n")
    ):
        return "'" + value

    return value


def build_results_csv(results):
    """Convert batch results into Excel-compatible protected CSV bytes."""

    export = results.copy()

    for column in TEXT_EXPORT_COLUMNS:
        if column in export.columns:
            export[column] = export[column].map(protect_formula_text)

    return export.to_csv(index=False).encode("utf-8-sig")


# -------------------------------------------------------------------
# Evaluation CSV Export Helper (Phase 5.1.2)
# -------------------------------------------------------------------

EVALUATION_TEXT_EXPORT_COLUMNS = [
    "email_id",
    "actual",
    "predicted",
    "status",
    "categories",
]


def build_evaluation_csv(predictions):
    """Convert evaluation predictions into Excel-compatible CSV bytes."""

    export = predictions.copy()

    for column in EVALUATION_TEXT_EXPORT_COLUMNS:
        if column in export.columns:
            export[column] = export[column].map(protect_formula_text)

    return export.to_csv(index=False).encode("utf-8-sig")


# -------------------------------------------------------------------
# Tab 1: Single Email Analyzer (Feature 1)
# -------------------------------------------------------------------

def render_single_email():
    """Single email form, validation, analysis and result display."""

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


# -------------------------------------------------------------------
# Tab 2: Batch CSV Analysis (Feature 2)
# -------------------------------------------------------------------

def render_batch_analysis():
    """Upload a CSV, analyze every row, and show a summary and results table."""

    st.write(
        "Upload a CSV file with the columns **sender**, **subject** and **message**. "
        "Other columns are ignored by the detector."
    )

    uploaded = st.file_uploader(
        "CSV file",
        type=["csv"],
        key="batch_upload",
    )

    if uploaded is None:
        return

    try:
        df = read_batch_csv(uploaded.getvalue())
        validate_batch(df)

    except BatchError as error:
        # A problem the user can fix, such as a missing column.
        st.error(str(error))
        return

    except Exception:
        st.error("The file could not be processed. Please check it and try again.")
        return

    with st.spinner("Analyzing emails..."):
        results = analyze_batch(df)

    summary = summarize_batch(results)

    st.subheader("Summary")

    col_total, col_analyzed, col_skipped = st.columns(3)
    col_total.metric("Total rows", summary["total"])
    col_analyzed.metric("Analyzed", summary["analyzed"])
    col_skipped.metric("Not analyzed", summary["skipped"])

    col_phish, col_review, col_legit = st.columns(3)
    col_phish.metric("Phishing", summary["Phishing"])
    col_review.metric("Needs Review", summary["Needs Review"])
    col_legit.metric("Legitimate", summary["Legitimate"])

    st.subheader("Results")
    st.dataframe(results, hide_index=True)

    # Download analyzed results as CSV.
    st.download_button(
        label="Download Results CSV",
        data=build_results_csv(results),
        file_name="phishing_batch_results.csv",
        mime="text/csv",
    )


# -------------------------------------------------------------------
# Tab 3: Dataset Evaluation (Feature 3)
# -------------------------------------------------------------------

def format_metric(value):
    """Show a fraction as a percentage, or 'n/a' when it is undefined."""
    if value is None:
        return "n/a"
    return f"{value * 100:.1f}%"


def render_evaluation():
    """Evaluate the detector against the labelled dataset and show the results."""

    st.warning(
        "Results are preliminary. The dataset has 10 synthetic emails, and the "
        "detection rules were written after examining this same data. These "
        "figures are not real-world performance claims."
    )

    st.caption(
        "For accuracy, precision, recall and F1, Needs Review counts as NOT "
        "Phishing. The confusion matrix and misclassified table keep all three "
        "predicted outcomes. Skipped rows are excluded from every metric."
    )

    # Load the dataset. Show a friendly message if it cannot be used.
    try:
        df = load_evaluation_dataset(DEFAULT_DATASET_PATH)

    except FileNotFoundError:
        st.error(
            f"The evaluation dataset was not found at "
            f"{DEFAULT_DATASET_PATH}."
        )
        return

    except ValueError as error:
        st.error(f"The evaluation dataset is not valid: {error}")
        return

    except Exception:
        st.error("The evaluation dataset could not be loaded.")
        return

    # Run the detector. Only sender, subject and message are used.
    try:
        predictions = predict_dataset(df)
        counts = count_by_status(predictions)
        actual, predicted = evaluated_labels(predictions)
        metrics = compute_metrics(actual, predicted)
        matrix = confusion_matrix(actual, predicted)
        wrong = misclassified(predictions)

    except ValueError as error:
        st.error(f"The evaluation could not run: {error}")
        return

    except Exception:
        st.error(
            "The evaluation could not run. Please check the dataset."
        )
        return

    # Dataset summary
    st.subheader("Dataset summary")

    col_total, col_eval, col_skip, col_cov = st.columns(4)

    col_total.metric("Total rows", counts["total"])
    col_eval.metric("Evaluated", counts["evaluated"])

    col_skip.metric(
        "Skipped",
        counts["skipped"],
        help=(
            f"Empty message: {counts['skipped_empty']}. "
            f"Analysis error: {counts['skipped_error']}."
        ),
    )

    col_cov.metric("Coverage", format_metric(counts["coverage"]))

    # Binary metrics
    st.subheader("Binary metrics (Phishing is the positive class)")

    col_acc, col_prec, col_rec, col_f1 = st.columns(4)

    col_acc.metric("Accuracy", format_metric(metrics["accuracy"]))
    col_prec.metric("Precision", format_metric(metrics["precision"]))
    col_rec.metric("Recall", format_metric(metrics["recall"]))
    col_f1.metric("F1-score", format_metric(metrics["f1"]))

    st.caption(
        f"TP {metrics['TP']}  |  FP {metrics['FP']}  |  "
        f"TN {metrics['TN']}  |  FN {metrics['FN']}"
    )

    # Confusion matrix
    st.subheader("Confusion matrix")

    st.caption(
        "Rows are the actual labels. Columns are the predicted labels."
    )

    st.dataframe(matrix)

    # Class distributions
    st.subheader("Class distribution")

    st.caption(
        "Class distributions are calculated using evaluated rows only. "
        "Skipped rows are excluded."
    )

    col_actual, col_predicted = st.columns(2)

    with col_actual:
        st.write("Actual labels")
        st.bar_chart(pd.Series(class_distribution(actual)))

    with col_predicted:
        st.write("Predicted labels")
        st.bar_chart(pd.Series(class_distribution(predicted)))

    # Misclassified examples
    st.subheader("Misclassified examples")

    st.caption(
        "Exact-label comparison. An actual Legitimate email predicted as "
        "Needs Review is listed."
    )

    if len(wrong) == 0:
        st.success("No misclassifications among the evaluated rows.")

    else:
        st.dataframe(wrong, hide_index=True)

    # Download evaluation results as CSV.
    st.download_button(
        label="Download Evaluation Results CSV",
        data=build_evaluation_csv(predictions),
        file_name="phishing_evaluation_results.csv",
        mime="text/csv",
    )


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

    single_tab, batch_tab, eval_tab = st.tabs(
        ["Single Email", "Batch CSV", "Dataset Evaluation"]
    )

    with single_tab:
        render_single_email()

    with batch_tab:
        render_batch_analysis()

    with eval_tab:
        render_evaluation()


if __name__ == "__main__":
    main()
