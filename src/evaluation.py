
"""
evaluation.py

Compares the detector's predictions with the actual labels in the
dataset and calculates simple evaluation measures.

Predictions use ONLY sender, subject and message. The columns
actual_label and suspicious_indicators are never passed to the detector.

Binary metrics (accuracy, precision, recall, F1) treat the Phishing class
as positive. Needs Review counts as NOT Phishing for these metrics only.
The confusion matrix and misclassification table keep all three
predicted outcomes.

Results from this module are preliminary: the dataset is small and
synthetic, and the detection rules were written after reading it.
"""

import pandas as pd

from .preprocessing import load_dataset, validate_columns, normalize_label
from .email_classifier import analyze_email, LEGITIMATE, NEEDS_REVIEW, PHISHING


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

DEFAULT_DATASET_PATH = "dataset/phishing_dataset.csv"

EVALUATION_REQUIRED_COLUMNS = [
    "email_id", "sender", "subject", "message", "actual_label"
]

PREDICTION_COLUMNS = [
    "email_id", "actual", "predicted", "score", "status", "categories"
]

STATUS_EVALUATED = "Evaluated"
STATUS_SKIPPED_EMPTY = "Skipped: message is empty"
STATUS_SKIPPED_ERROR = "Skipped: analysis error"

SKIPPED_STATUSES = (STATUS_SKIPPED_EMPTY, STATUS_SKIPPED_ERROR)
KNOWN_STATUSES = (STATUS_EVALUATED,) + SKIPPED_STATUSES

ACTUAL_LABELS = (PHISHING, LEGITIMATE)
PREDICTED_LABELS = (PHISHING, NEEDS_REVIEW, LEGITIMATE)

POSITIVE_LABEL = PHISHING

MATRIX_ROWS = [PHISHING, LEGITIMATE]
MATRIX_COLUMNS = [PHISHING, NEEDS_REVIEW, LEGITIMATE]


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _text(value):
    """Return a cell as text. Missing values become an empty string."""
    if value is None or pd.isna(value):
        return ""
    return str(value)


def _divide(numerator, denominator):
    """Return the division result, or None when the denominator is zero."""
    if denominator == 0:
        return None
    return numerator / denominator


def _check_label(value, allowed, role):
    """Raise ValueError if a label is not one of the allowed values."""
    if value not in allowed:
        raise ValueError(
            f"Unsupported {role} label {value!r}. "
            f"Expected one of: {', '.join(allowed)}."
        )


def _paired_labels(actual, predicted):
    """
    Check that both lists have the same length, then pair them up and check
    every label.
    """
    if len(actual) != len(predicted):
        raise ValueError(
            f"The actual and predicted lists must have the same length "
            f"(got {len(actual)} and {len(predicted)})."
        )

    pairs = list(zip(actual, predicted))

    for true_label, guess in pairs:
        _check_label(true_label, ACTUAL_LABELS, "actual")
        _check_label(guess, PREDICTED_LABELS, "predicted")

    return pairs


def normalize_label_for_row(value, position):
    """Normalize one actual_label and report its row if invalid."""
    try:
        return normalize_label(_text(value))
    except ValueError as error:
        raise ValueError(f"Row {position}: {error}") from None


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def load_evaluation_dataset(path=DEFAULT_DATASET_PATH):
    """Load the labelled dataset and check the required evaluation columns."""
    df = load_dataset(path)
    validate_columns(df, EVALUATION_REQUIRED_COLUMNS)
    return df


# ---------------------------------------------------------------------------
# Predictions
# ---------------------------------------------------------------------------

def predict_dataset(df):
    """
    Run the detector on every row and record the prediction next to the label.

    Only sender, subject and message are passed to analyze_email.
    Required columns and all actual labels are checked before analysis.

    A detector exception or malformed result marks only that row as skipped.
    """
    validate_columns(df, EVALUATION_REQUIRED_COLUMNS)

    actual_labels = [
        normalize_label_for_row(value, position)
        for position, value in enumerate(df["actual_label"], start=1)
    ]

    rows = []

    for (_, record), actual in zip(df.iterrows(), actual_labels):
        email_id = _text(record["email_id"])
        message = _text(record["message"])

        base = {
            "email_id": email_id,
            "actual": actual
        }

        if not message.strip():
            rows.append({
                **base,
                "predicted": None,
                "score": None,
                "status": STATUS_SKIPPED_EMPTY,
                "categories": ""
            })
            continue

        email = {
            "sender": _text(record["sender"]),
            "subject": _text(record["subject"]),
            "message": message
        }

        try:
            result = analyze_email(email)

            _check_label(
                result["classification"],
                PREDICTED_LABELS,
                "predicted"
            )

            categories = list(dict.fromkeys(
                finding["category"]
                for finding in result["findings"]
            ))

            row = {
                **base,
                "predicted": result["classification"],
                "score": result["score"],
                "status": STATUS_EVALUATED,
                "categories": "; ".join(categories)
            }

        except Exception:
            row = {
                **base,
                "predicted": None,
                "score": None,
                "status": STATUS_SKIPPED_ERROR,
                "categories": ""
            }

        rows.append(row)

    return pd.DataFrame(rows, columns=PREDICTION_COLUMNS)


def evaluated_labels(predictions):
    """Return actual and predicted labels for evaluated rows only."""
    evaluated = predictions[
        predictions["status"] == STATUS_EVALUATED
    ]

    return (
        list(evaluated["actual"]),
        list(evaluated["predicted"])
    )


# ---------------------------------------------------------------------------
# Counting
# ---------------------------------------------------------------------------

def count_by_status(predictions):
    """Count evaluated and skipped rows and calculate coverage."""
    statuses = predictions["status"]

    unknown = sorted(set(statuses) - set(KNOWN_STATUSES))

    if unknown:
        raise ValueError(
            f"Unknown row status: {', '.join(map(str, unknown))}."
        )

    total = len(predictions)

    evaluated = int((statuses == STATUS_EVALUATED).sum())
    skipped_empty = int((statuses == STATUS_SKIPPED_EMPTY).sum())
    skipped_error = int((statuses == STATUS_SKIPPED_ERROR).sum())

    skipped = skipped_empty + skipped_error

    return {
        "total": total,
        "evaluated": evaluated,
        "skipped": skipped,
        "skipped_empty": skipped_empty,
        "skipped_error": skipped_error,
        "coverage": _divide(evaluated, total)
    }


def class_distribution(labels):
    """Count each label, including labels with zero rows."""
    counts = {
        PHISHING: 0,
        NEEDS_REVIEW: 0,
        LEGITIMATE: 0
    }

    for label in labels:
        if label in counts:
            counts[label] += 1

    return counts


# ---------------------------------------------------------------------------
# Binary metrics (Needs Review counts as NOT Phishing)
# ---------------------------------------------------------------------------

def binary_outcomes(actual, predicted):
    """Calculate TP, FP, TN and FN for the Phishing class."""
    tp = fp = tn = fn = 0

    for true_label, guess in _paired_labels(actual, predicted):
        is_phishing = true_label == POSITIVE_LABEL
        guessed_phishing = guess == POSITIVE_LABEL

        if is_phishing and guessed_phishing:
            tp += 1
        elif not is_phishing and guessed_phishing:
            fp += 1
        elif is_phishing and not guessed_phishing:
            fn += 1
        else:
            tn += 1

    return {
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn
    }


def compute_metrics(actual, predicted):
    """Calculate Accuracy, Precision, Recall and F1 for Phishing."""
    counts = binary_outcomes(actual, predicted)

    tp = counts["TP"]
    fp = counts["FP"]
    tn = counts["TN"]
    fn = counts["FN"]

    evaluated = tp + fp + tn + fn

    precision = _divide(tp, tp + fp)
    recall = _divide(tp, tp + fn)

    if precision is None or recall is None:
        f1 = None
    elif precision + recall == 0:
        f1 = 0.0
    else:
        f1 = 2 * precision * recall / (precision + recall)

    return {
        **counts,
        "evaluated": evaluated,
        "accuracy": _divide(tp + tn, evaluated),
        "precision": precision,
        "recall": recall,
        "f1": f1
    }


# ---------------------------------------------------------------------------
# Tables for the UI
# ---------------------------------------------------------------------------

def confusion_matrix(actual, predicted):
    """Build a 2x3 confusion matrix retaining all predicted outcomes."""
    table = pd.DataFrame(
        0,
        index=MATRIX_ROWS,
        columns=MATRIX_COLUMNS
    )

    for true_label, guess in _paired_labels(actual, predicted):
        table.loc[true_label, guess] += 1

    return table


def misclassified(predictions):
    """Return evaluated rows where predicted does not exactly equal actual."""
    evaluated = predictions[
        predictions["status"] == STATUS_EVALUATED
    ]

    wrong = evaluated[
        evaluated["actual"] != evaluated["predicted"]
    ]

    return wrong[
        ["email_id", "actual", "predicted", "score", "categories"]
    ].reset_index(drop=True)
