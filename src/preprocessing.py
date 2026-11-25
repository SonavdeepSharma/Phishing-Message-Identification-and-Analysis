"""
preprocessing.py

Loads the phishing dataset, checks it, cleans the text for matching,
extracts sender domains, and separates the detection inputs from the labels.

This module contains NO detection logic. It only prepares data.
"""

import re
import pandas as pd


# The columns the rest of the project depends on.
REQUIRED_COLUMNS = [
    "email_id",
    "sender",
    "subject",
    "message",
    "actual_label",
    "suspicious_indicators",
]

# The only label values we accept.
VALID_LABELS = ["Phishing", "Legitimate"]

# Columns the detection system is allowed to see.
# suspicious_indicators is deliberately NOT in this list.
DETECTION_INPUT_COLUMNS = ["sender", "subject", "message"]


def load_dataset(path):
    """
    Read a CSV file into a DataFrame.

    We use encoding="utf-8-sig" to handle the invisible BOM
    that may be present at the start of the CSV file.
    """
    df = pd.read_csv(path, encoding="utf-8-sig")
    validate_columns(df, REQUIRED_COLUMNS)
    return df


def validate_columns(df, required_columns):
    """
    Check that every required column exists in the DataFrame.

    Raises ValueError if any columns are missing.
    """
    missing = [col for col in required_columns if col not in df.columns]

    if missing:
        raise ValueError(
            f"Dataset is missing required column(s): {', '.join(missing)}"
        )


def clean_text(value):
    """
    Clean text by handling missing values and extra whitespace.
    Punctuation and original capitalization are preserved.
    """
    if pd.isna(value):
        return ""

    text = str(value)
    text = re.sub(r"\s+", " ", text)

    return text.strip()


def normalize_for_matching(text):
    """
    Return a lowercase copy of cleaned text for keyword matching.
    """
    return clean_text(text).lower()


def extract_domain(sender):
    """
    Extract the domain part of an email address.

    This function only extracts text. It does not decide
    whether the sender is suspicious.
    """
    cleaned = clean_text(sender)

    if "@" not in cleaned:
        return ""

    domain = cleaned.rsplit("@", 1)[1]

    return domain.lower()


def normalize_label(label):
    """
    Validate the label and return it in standard form.
    Only Phishing and Legitimate are accepted.
    """
    cleaned = clean_text(label)

    if cleaned not in VALID_LABELS:
        raise ValueError(
            f"Invalid label '{cleaned}'. Expected one of: "
            f"{', '.join(VALID_LABELS)}"
        )

    return cleaned


def preprocess_dataframe(df):
    """
    Add cleaned columns to a copy of the DataFrame.

    Original columns remain unchanged.
    """
    validate_columns(df, REQUIRED_COLUMNS)

    result = df.copy()

    # Clean text for display.
    result["sender_clean"] = result["sender"].apply(clean_text)
    result["subject_clean"] = result["subject"].apply(clean_text)
    result["message_clean"] = result["message"].apply(clean_text)

    # Extract sender domain.
    result["sender_domain"] = result["sender"].apply(extract_domain)

    # Create lowercase copies for matching.
    result["subject_lower"] = result["subject_clean"].apply(
        normalize_for_matching
    )
    result["message_lower"] = result["message_clean"].apply(
        normalize_for_matching
    )

    # Validate dataset labels.
    result["actual_label_clean"] = result["actual_label"].apply(
        normalize_label
    )

    return result


def split_inputs_and_labels(df):
    """
    Separate detection inputs from actual labels.

    The detector only receives sender, subject, and message.
    The actual labels remain separate for evaluation.
    """
    inputs = df[DETECTION_INPUT_COLUMNS].copy()

    if "actual_label_clean" in df.columns:
        labels = df["actual_label_clean"].copy()
    else:
        labels = df["actual_label"].apply(normalize_label)

    return inputs, labels


def summarize_quality(df):
    """
    Return basic information about the dataset.
    """
    label_source = df["actual_label"].apply(clean_text)

    return {
        "rows": len(df),
        "label_counts": label_source.value_counts().to_dict(),
        "missing_values": df.isna().sum().to_dict(),
        "duplicate_rows": int(df.duplicated().sum()),
    }