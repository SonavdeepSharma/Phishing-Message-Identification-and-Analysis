"""
test_batch_analyzer.py

Tests for src/batch_analyzer.py: reading, validating, analyzing and
summarizing a CSV of emails.

All test data is built in memory. No external dataset is needed.

Run from the project root with:
    python -m unittest discover -s tests -p "test_batch_analyzer.py" -v
"""

import csv
import io
import os
import sys
import unittest
from unittest import mock

import pandas as pd

# Make the project root (for "src.") and src/ (for the engine's own
# top-level imports) importable, the same way the other test files do.
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC_PATH = os.path.join(PROJECT_ROOT, "src")
for path in (PROJECT_ROOT, SRC_PATH):
    if path not in sys.path:
        sys.path.insert(0, path)

import src.batch_analyzer as ba
from src.batch_analyzer import (
    BatchError,
    MAX_ROWS,
    RESULT_COLUMNS,
    STATUS_ANALYZED,
    STATUS_EMPTY_MESSAGE,
    STATUS_ERROR,
    analyze_batch,
    read_batch_csv,
    summarize_batch,
    validate_batch,
)
from src.email_classifier import LEGITIMATE, NEEDS_REVIEW, PHISHING
from src.keyword_analyzer import SENSITIVE, THREAT, URGENCY


HEADER = ["sender", "subject", "message"]

# Three example emails whose results are known from the detector tests.
LIBRARY_EMAIL = (
    "library@university.example",
    "Library reminder",
    "This is a reminder that the book is due next Monday.",
)  # no indicators -> Legitimate
PHISHING_EMAIL = (
    "security@university.example",
    "Identity check",
    "Please reply with your one-time code to verify.",
)  # sensitive request -> score 60, Phishing
REVIEW_EMAIL = (
    "library@university.example",
    "Account notice",
    "Act immediately. Your account will be disabled.",
)  # urgency 15 + threat 15 = 30 -> Needs Review


def make_csv_bytes(rows, header=HEADER):
    """Build CSV bytes in memory. csv.writer handles commas and quotes safely."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(header)
    writer.writerows(rows)
    return buffer.getvalue().encode("utf-8")


# ---------------------------------------------------------------------------
# 1. Reading a valid CSV
# ---------------------------------------------------------------------------

class TestReadValidCsv(unittest.TestCase):

    def test_valid_csv_is_read_into_rows(self):
        df = read_batch_csv(make_csv_bytes([LIBRARY_EMAIL, PHISHING_EMAIL]))
        self.assertEqual(len(df), 2)
        self.assertEqual(list(df.columns), HEADER)

    def test_cells_are_read_as_text(self):
        df = read_batch_csv(make_csv_bytes([LIBRARY_EMAIL]))
        self.assertIsInstance(df["sender"].iloc[0], str)
        self.assertEqual(df["sender"].iloc[0], LIBRARY_EMAIL[0])


# ---------------------------------------------------------------------------
# 2. UTF-8 BOM handling
# ---------------------------------------------------------------------------

class TestBomHandling(unittest.TestCase):

    def test_bom_is_removed_from_first_column_name(self):
        text = "\ufeffsender,subject,message\nlibrary@university.example,Hi,Hello\n"
        df = read_batch_csv(text.encode("utf-8"))
        self.assertEqual(df.columns[0], "sender")
        self.assertIn("sender", df.columns)

    def test_file_with_bom_is_read_like_one_without(self):
        plain = make_csv_bytes([LIBRARY_EMAIL])
        with_bom = b"\xef\xbb\xbf" + plain
        self.assertEqual(
            list(read_batch_csv(plain).columns),
            list(read_batch_csv(with_bom).columns),
        )


# ---------------------------------------------------------------------------
# 3. Header normalization (trim spaces, lowercase)
# ---------------------------------------------------------------------------

class TestHeaderNormalization(unittest.TestCase):

    def test_headers_with_spaces_and_capitals_are_normalized(self):
        text = " Sender ,SUBJECT,\tMessage \nlibrary@university.example,Hi,Hello\n"
        df = read_batch_csv(text.encode("utf-8"))
        self.assertEqual(list(df.columns), HEADER)

    def test_normalized_headers_pass_validation(self):
        text = " Sender ,SUBJECT,\tMessage \nlibrary@university.example,Hi,Hello\n"
        df = read_batch_csv(text.encode("utf-8"))
        validate_batch(df)  # must not raise


# ---------------------------------------------------------------------------
# 4. Duplicate normalized headers
# ---------------------------------------------------------------------------

class TestDuplicateColumns(unittest.TestCase):

    def test_exact_duplicate_header_raises(self):
        text = "sender,sender,subject,message\na,b,c,d\n"
        with self.assertRaises(BatchError) as context:
            read_batch_csv(text.encode("utf-8"))
        self.assertIn("duplicate columns", str(context.exception))
        self.assertIn("sender", str(context.exception))

    def test_duplicate_after_normalization_raises(self):
        # "Sender" and "sender " differ only in case and spaces.
        text = "Sender,sender ,subject,message\na,b,c,d\n"
        with self.assertRaises(BatchError) as context:
            read_batch_csv(text.encode("utf-8"))
        self.assertIn("duplicate columns", str(context.exception))

    def test_duplicate_is_reported_not_as_missing_column(self):
        text = "Sender,sender ,subject,message\na,b,c,d\n"
        with self.assertRaises(BatchError) as context:
            read_batch_csv(text.encode("utf-8"))
        self.assertNotIn("missing", str(context.exception))

    def test_extra_columns_without_duplicates_are_allowed(self):
        text = "subject,message,sender,extra\nHi,Hello,a@b.example,x\n"
        df = read_batch_csv(text.encode("utf-8"))
        validate_batch(df)  # must not raise


# ---------------------------------------------------------------------------
# 5. Malformed CSV quoting
# ---------------------------------------------------------------------------

class TestMalformedCsv(unittest.TestCase):

    def test_unmatched_quote_in_header_raises_batch_error(self):
        # The opening quote before "sender" is never closed.
        text = '"sender,subject,message\nlibrary@university.example,Hi,Hello\n'
        with self.assertRaises(BatchError) as context:
            read_batch_csv(text.encode("utf-8"))
        self.assertIn("could not be read as a CSV", str(context.exception))

    def test_unmatched_quote_in_body_raises_batch_error(self):
        # The quote in the data row is never closed.
        text = 'sender,subject,message\nlibrary@university.example,Hi,"Hello there\n'
        with self.assertRaises(BatchError) as context:
            read_batch_csv(text.encode("utf-8"))
        self.assertIn("could not be read as a CSV", str(context.exception))


# ---------------------------------------------------------------------------
# 6. Missing required columns
# ---------------------------------------------------------------------------

class TestMissingColumns(unittest.TestCase):

    def test_missing_message_column_is_named_in_error(self):
        text = "sender,subject\nlibrary@university.example,Hi\n"
        df = read_batch_csv(text.encode("utf-8"))
        with self.assertRaises(BatchError) as context:
            validate_batch(df)
        self.assertIn("missing required column", str(context.exception))
        self.assertIn("message", str(context.exception))

    def test_missing_sender_column_is_named_in_error(self):
        text = "subject,message\nHi,Hello\n"
        df = read_batch_csv(text.encode("utf-8"))
        with self.assertRaises(BatchError) as context:
            validate_batch(df)
        self.assertIn("sender", str(context.exception))


# ---------------------------------------------------------------------------
# 7. Empty CSV files
# ---------------------------------------------------------------------------

class TestEmptyFile(unittest.TestCase):

    def test_zero_byte_file_raises_empty_error(self):
        with self.assertRaises(BatchError) as context:
            read_batch_csv(b"")
        self.assertIn("empty", str(context.exception))

    def test_whitespace_only_file_raises_empty_error(self):
        with self.assertRaises(BatchError) as context:
            read_batch_csv(b"   \n  \n")
        self.assertIn("empty", str(context.exception))

    def test_header_only_file_has_no_email_rows(self):
        df = read_batch_csv(b"sender,subject,message\n")
        with self.assertRaises(BatchError) as context:
            validate_batch(df)
        self.assertIn("no email rows", str(context.exception))

    def test_non_utf8_file_raises_friendly_error(self):
        with self.assertRaises(BatchError) as context:
            read_batch_csv(b"\xff\xfe\x00bad bytes")
        self.assertIn("UTF-8", str(context.exception))


# ---------------------------------------------------------------------------
# 8. The 1000-row limit
# ---------------------------------------------------------------------------

class TestRowLimit(unittest.TestCase):

    def test_limit_constant_is_1000(self):
        self.assertEqual(MAX_ROWS, 1000)

    def test_exactly_1000_rows_is_accepted(self):
        df = read_batch_csv(make_csv_bytes([LIBRARY_EMAIL] * MAX_ROWS))
        self.assertEqual(len(df), MAX_ROWS)
        validate_batch(df)  # must not raise

    def test_1001_rows_is_rejected(self):
        df = read_batch_csv(make_csv_bytes([LIBRARY_EMAIL] * (MAX_ROWS + 1)))
        with self.assertRaises(BatchError) as context:
            validate_batch(df)
        self.assertIn(str(MAX_ROWS), str(context.exception))


# ---------------------------------------------------------------------------
# 9. Normal row analysis and output columns
# ---------------------------------------------------------------------------

class TestRowAnalysis(unittest.TestCase):

    def test_output_has_the_agreed_columns_in_order(self):
        results = analyze_batch(read_batch_csv(make_csv_bytes([LIBRARY_EMAIL])))
        self.assertEqual(list(results.columns), RESULT_COLUMNS)

    def test_one_result_row_per_input_row(self):
        results = analyze_batch(read_batch_csv(make_csv_bytes([LIBRARY_EMAIL, PHISHING_EMAIL])))
        self.assertEqual(len(results), 2)

    def test_phishing_row_has_score_classification_and_indicators(self):
        results = analyze_batch(read_batch_csv(make_csv_bytes([PHISHING_EMAIL])))
        row = results.iloc[0]
        self.assertEqual(row["Status"], STATUS_ANALYZED)
        self.assertGreaterEqual(int(row["Score"]), 60)
        self.assertEqual(row["Classification"], PHISHING)
        self.assertIn(SENSITIVE, row["Indicators"])

    def test_legitimate_row_is_classified_legitimate(self):
        results = analyze_batch(read_batch_csv(make_csv_bytes([LIBRARY_EMAIL])))
        self.assertEqual(results.iloc[0]["Classification"], LEGITIMATE)
        self.assertEqual(results.iloc[0]["Status"], STATUS_ANALYZED)

    def test_needs_review_row_is_classified_needs_review(self):
        results = analyze_batch(read_batch_csv(make_csv_bytes([REVIEW_EMAIL])))
        row = results.iloc[0]
        self.assertEqual(int(row["Score"]), 30)
        self.assertEqual(row["Classification"], NEEDS_REVIEW)
        self.assertIn(URGENCY, row["Indicators"])
        self.assertIn(THREAT, row["Indicators"])

    def test_row_numbers_follow_file_order(self):
        results = analyze_batch(read_batch_csv(
            make_csv_bytes([LIBRARY_EMAIL, PHISHING_EMAIL, REVIEW_EMAIL])))
        self.assertEqual(list(results["Row"]), [1, 2, 3])

    def test_score_column_holds_whole_numbers(self):
        results = analyze_batch(read_batch_csv(make_csv_bytes([PHISHING_EMAIL])))
        self.assertEqual(int(results.iloc[0]["Score"]), results.iloc[0]["Score"])


# ---------------------------------------------------------------------------
# 10. Empty message rows
# ---------------------------------------------------------------------------

class TestEmptyMessageRows(unittest.TestCase):

    def test_empty_message_is_skipped_and_marked(self):
        empty = ("library@university.example", "Hi", "")
        results = analyze_batch(read_batch_csv(make_csv_bytes([empty])))
        row = results.iloc[0]
        self.assertEqual(row["Status"], STATUS_EMPTY_MESSAGE)
        self.assertTrue(pd.isna(row["Score"]))
        self.assertTrue(pd.isna(row["Classification"]))

    def test_whitespace_only_message_is_skipped(self):
        blank = ("library@university.example", "Hi", "   ")
        results = analyze_batch(read_batch_csv(make_csv_bytes([blank])))
        self.assertEqual(results.iloc[0]["Status"], STATUS_EMPTY_MESSAGE)

    def test_skipped_row_is_not_scored_as_legitimate(self):
        empty = ("library@university.example", "Hi", "")
        results = analyze_batch(read_batch_csv(make_csv_bytes([empty])))
        self.assertTrue(pd.isna(results.iloc[0]["Classification"]))

    def test_empty_sender_and_subject_with_message_are_analyzed(self):
        row = ("", "", "Please reply with your one-time code to verify.")
        results = analyze_batch(read_batch_csv(make_csv_bytes([row])))
        self.assertEqual(results.iloc[0]["Status"], STATUS_ANALYZED)


# ---------------------------------------------------------------------------
# 11. Summary counts
# ---------------------------------------------------------------------------

class TestSummary(unittest.TestCase):

    def test_summary_counts_each_classification(self):
        rows = [PHISHING_EMAIL, REVIEW_EMAIL, LIBRARY_EMAIL]
        results = analyze_batch(read_batch_csv(make_csv_bytes(rows)))
        summary = summarize_batch(results)
        self.assertEqual(summary[PHISHING], 1)
        self.assertEqual(summary[NEEDS_REVIEW], 1)
        self.assertEqual(summary[LEGITIMATE], 1)

    def test_summary_totals_with_skipped_rows(self):
        empty = ("library@university.example", "Hi", "")
        rows = [PHISHING_EMAIL, REVIEW_EMAIL, LIBRARY_EMAIL, empty]
        summary = summarize_batch(analyze_batch(read_batch_csv(make_csv_bytes(rows))))
        self.assertEqual(summary["total"], 4)
        self.assertEqual(summary["analyzed"], 3)
        self.assertEqual(summary["skipped"], 1)

    def test_skipped_rows_are_not_counted_in_classifications(self):
        empty = ("library@university.example", "Hi", "")
        rows = [PHISHING_EMAIL, empty, empty]
        summary = summarize_batch(analyze_batch(read_batch_csv(make_csv_bytes(rows))))
        self.assertEqual(summary[PHISHING], 1)
        self.assertEqual(summary[NEEDS_REVIEW], 0)
        self.assertEqual(summary[LEGITIMATE], 0)
        self.assertEqual(summary["skipped"], 2)

    def test_analyzed_plus_skipped_equals_total(self):
        empty = ("library@university.example", "Hi", "")
        rows = [LIBRARY_EMAIL, empty, REVIEW_EMAIL]
        summary = summarize_batch(analyze_batch(read_batch_csv(make_csv_bytes(rows))))
        self.assertEqual(summary["analyzed"] + summary["skipped"], summary["total"])


# ---------------------------------------------------------------------------
# 12. Detector leakage prevention
# ---------------------------------------------------------------------------

class TestNoLeakage(unittest.TestCase):

    def test_extra_label_columns_do_not_change_results(self):
        plain_rows = [PHISHING_EMAIL]
        labelled_header = HEADER + ["actual_label", "suspicious_indicators"]
        labelled_rows = [PHISHING_EMAIL + ("Legitimate", "None obvious")]

        plain = analyze_batch(read_batch_csv(make_csv_bytes(plain_rows)))
        labelled = analyze_batch(read_batch_csv(
            make_csv_bytes(labelled_rows, header=labelled_header)))

        for column in ("Score", "Classification", "Indicators"):
            self.assertEqual(str(plain.iloc[0][column]), str(labelled.iloc[0][column]))

    def test_detector_receives_only_sender_subject_and_message(self):
        original = ba.analyze_email
        labelled_header = HEADER + ["actual_label", "suspicious_indicators"]
        rows = [PHISHING_EMAIL + ("Legitimate", "None obvious")]

        with mock.patch.object(ba, "analyze_email", wraps=original) as spy:
            analyze_batch(read_batch_csv(make_csv_bytes(rows, header=labelled_header)))

        self.assertEqual(spy.call_count, 1)
        passed = spy.call_args[0][0]
        self.assertEqual(set(passed.keys()), {"sender", "subject", "message"})

    def test_mislabelled_answer_key_does_not_change_classification(self):
        # The label says Legitimate, but the message is a clear phishing request.
        labelled_header = HEADER + ["actual_label"]
        rows = [PHISHING_EMAIL + ("Legitimate",)]
        results = analyze_batch(read_batch_csv(make_csv_bytes(rows, header=labelled_header)))
        self.assertEqual(results.iloc[0]["Classification"], PHISHING)


# ---------------------------------------------------------------------------
# Row-level failure handling (safety net)
# ---------------------------------------------------------------------------

class TestRowFailureHandling(unittest.TestCase):

    def test_failing_row_is_marked_and_batch_continues(self):
        original = ba.analyze_email

        def fail_for_boom(email):
            if "BOOM" in email["message"]:
                raise RuntimeError("simulated failure")
            return original(email)

        rows = [LIBRARY_EMAIL, ("a@university.example", "x", "BOOM"), PHISHING_EMAIL]
        with mock.patch.object(ba, "analyze_email", side_effect=fail_for_boom):
            results = analyze_batch(read_batch_csv(make_csv_bytes(rows)))

        self.assertEqual(len(results), 3)
        self.assertEqual(results.iloc[1]["Status"], STATUS_ERROR)
        self.assertEqual(results.iloc[0]["Status"], STATUS_ANALYZED)
        self.assertEqual(results.iloc[2]["Status"], STATUS_ANALYZED)


if __name__ == "__main__":
    unittest.main()