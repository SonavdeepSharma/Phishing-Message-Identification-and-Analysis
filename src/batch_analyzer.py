"""
batch_analyzer.py

Analyzes many emails from an uploaded CSV file.

It reads and checks the file, runs analyze_email() on every row,
and builds a results table and a summary. It contains no Streamlit
code, so it can be tested on its own.

Only the sender, subject and message columns are passed to the detector.
Other columns, such as actual_label and suspicious_indicators, are never
used as detection inputs.
"""

import csv
import io

import pandas as pd

from .email_classifier import analyze_email, LEGITIMATE, NEEDS_REVIEW, PHISHING


# Columns the detector needs. Any other column is ignored.
REQUIRED_COLUMNS = ["sender", "subject", "message"]

# Upper limit on rows per upload, to keep the app responsive.
MAX_ROWS = 1000

# Columns in the results table, in display order.
RESULT_COLUMNS = ["Row", "Sender", "Subject", "Score", "Classification", "Indicators", "Status"]

STATUS_ANALYZED = "Analyzed"
STATUS_EMPTY_MESSAGE = "Not analyzed: message is empty"
STATUS_ERROR = "Not analyzed: unexpected error"

MALFORMED_CSV_MESSAGE = (
    "The file could not be read as a CSV. Check for unmatched quotation "
    "marks or rows with the wrong number of columns."
)


class BatchError(Exception):
    """A problem with the uploaded file that the user can fix. Its text is shown in the app."""


def _as_text(value):
    """Turn a cell value into text. Missing values (NaN, None) become ""."""
    if value is None or pd.isna(value):
        return ""
    return str(value)


def _normalize_header(names):
    """Lowercase and trim column names, so 'Sender ' and 'sender' match."""
    return [str(name).strip().lower() for name in names]


def _check_duplicate_columns(header):
    """
    Raise BatchError if the same column name appears more than once.

    This runs AFTER normalization, so 'Sender' and 'sender ' count as duplicates.
    It runs on the raw header, before pandas, because pandas would silently
    rename a repeated column (for example to 'sender.1') and hide the problem.
    """
    seen = set()
    duplicates = []
    for name in header:
        if name in seen and name not in duplicates:
            duplicates.append(name)
        seen.add(name)

    if duplicates:
        raise BatchError(
            "The CSV contains duplicate columns: " + ", ".join(duplicates)
            + ". Each column name must appear only once. Names are compared "
            "ignoring capital letters and extra spaces."
        )


def read_batch_csv(file_bytes):
    """
    Read the raw bytes of an uploaded CSV into a DataFrame.

    Input:  file_bytes - the file contents as bytes (uploaded.getvalue() in the app)
    Output: DataFrame with lowercase, trimmed column names; every cell is text
    Raises: BatchError with a friendly message for any problem with the file
    """
    try:
        text = file_bytes.decode("utf-8-sig")  # utf-8-sig removes the BOM
    except UnicodeDecodeError:
        raise BatchError("The file is not UTF-8 text. In Excel, save it as 'CSV UTF-8'.")

    if not text.strip():
        raise BatchError("The file is empty.")

    # strict=True makes the reader raise csv.Error on malformed quoting,
    # such as an unmatched opening quotation mark.
    try:
        raw_header = next(csv.reader(io.StringIO(text), strict=True))
    except (csv.Error, StopIteration):
        raise BatchError(MALFORMED_CSV_MESSAGE)

    header = _normalize_header(raw_header)
    _check_duplicate_columns(header)

    try:
        # dtype=str keeps every cell as text. keep_default_na=False keeps
        # values such as "NA" exactly as written.
        df = pd.read_csv(io.StringIO(text), dtype=str, keep_default_na=False)
    except pd.errors.ParserError:
        raise BatchError(MALFORMED_CSV_MESSAGE)

    df.columns = header
    return df


def validate_batch(df):
    """
    Check that the DataFrame can be analyzed.

    Checks, in order: required columns present, at least one row,
    and no more than MAX_ROWS rows.

    Output: None. Raises BatchError if a check fails.
    """
    missing = [name for name in REQUIRED_COLUMNS if name not in df.columns]
    if missing:
        raise BatchError(
            "The CSV is missing required column(s): " + ", ".join(missing)
            + ". Required columns are: sender, subject, message."
        )
    if len(df) == 0:
        raise BatchError("The file has column headers but no email rows.")
    if len(df) > MAX_ROWS:
        raise BatchError(
            f"The file has {len(df)} rows. The limit is {MAX_ROWS} rows per upload."
        )


def analyze_batch(df):
    """
    Run analyze_email() on every row and build the results table.

    Input:  validated DataFrame
    Output: DataFrame with the columns in RESULT_COLUMNS, one row per email,
            in the same order as the file.

    Rows with an empty message are not scored. Rows where the detector
    raises an error are marked as errors. Neither stops the batch.
    """
    rows = []

    for position, (_, record) in enumerate(df.iterrows(), start=1):
        # Pass ONLY the three detector inputs. Other columns never reach the detector.
        email = {name: _as_text(record[name]) for name in REQUIRED_COLUMNS}
        base = {"Row": position, "Sender": email["sender"], "Subject": email["subject"]}

        if not email["message"].strip():
            rows.append({**base, "Score": None, "Classification": None,
                         "Indicators": "", "Status": STATUS_EMPTY_MESSAGE})
            continue

        try:
            result = analyze_email(email)
        except Exception:
            # Safety net: one bad row must not stop the whole batch.
            rows.append({**base, "Score": None, "Classification": None,
                         "Indicators": "", "Status": STATUS_ERROR})
            continue

        # Unique category names, in the order they were found.
        categories = list(dict.fromkeys(f["category"] for f in result["findings"]))
        rows.append({**base, "Score": result["score"],
                     "Classification": result["classification"],
                     "Indicators": "; ".join(categories),
                     "Status": STATUS_ANALYZED})

    results = pd.DataFrame(rows, columns=RESULT_COLUMNS)
    # Whole-number scores, so the table shows 60 rather than 60.0.
    results["Score"] = results["Score"].astype("Int64")
    return results


def summarize_batch(results):
    """
    Count the results. Only analyzed rows are counted in the classification totals.

    Output: dictionary with the keys total, analyzed, skipped, Phishing,
            Needs Review and Legitimate
    """
    analyzed = results[results["Status"] == STATUS_ANALYZED]
    counts = analyzed["Classification"].value_counts()

    return {
        "total": len(results),
        "analyzed": len(analyzed),
        "skipped": len(results) - len(analyzed),
        PHISHING: int(counts.get(PHISHING, 0)),
        NEEDS_REVIEW: int(counts.get(NEEDS_REVIEW, 0)),
        LEGITIMATE: int(counts.get(LEGITIMATE, 0)),
    }