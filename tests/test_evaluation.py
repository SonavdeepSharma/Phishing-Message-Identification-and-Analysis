"""
test_evaluation.py

Tests for src/evaluation.py: loading the evaluation dataset, running the
detector on each row, counting skips, binary metrics, the confusion
matrix and misclassified examples.

Most tests use in-memory data and a mocked detector. Two tests use the
real detector to confirm end-to-end behaviour. No test reads the real
dataset file.

Run from the project root with:
    python -m unittest discover -s tests -p "test_evaluation.py" -v
"""

import csv
import os
import sys
import tempfile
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

import src.evaluation as ev
from src.evaluation import (
    DEFAULT_DATASET_PATH,
    EVALUATION_REQUIRED_COLUMNS,
    MATRIX_COLUMNS,
    MATRIX_ROWS,
    PREDICTION_COLUMNS,
    STATUS_EVALUATED,
    STATUS_SKIPPED_EMPTY,
    STATUS_SKIPPED_ERROR,
    binary_outcomes,
    class_distribution,
    compute_metrics,
    confusion_matrix,
    count_by_status,
    evaluated_labels,
    load_evaluation_dataset,
    misclassified,
    predict_dataset,
)
from src.email_classifier import LEGITIMATE, NEEDS_REVIEW, PHISHING
from src.keyword_analyzer import SENSITIVE


FULL_COLUMNS = EVALUATION_REQUIRED_COLUMNS + ["suspicious_indicators"]

PHISHING_MESSAGE = "Please reply with your one-time code to verify."
LEGITIMATE_MESSAGE = "This is a reminder that the book is due next Monday."


def make_dataset(rows):
    """
    Build an in-memory evaluation dataset. Each row is a dictionary; any
    field not given gets a neutral default.
    """
    records = []
    for row in rows:
        record = {
            "email_id": "E", "sender": "library@university.example",
            "subject": "Reminder", "message": LEGITIMATE_MESSAGE,
            "actual_label": LEGITIMATE, "suspicious_indicators": "None obvious",
        }
        record.update(row)
        records.append(record)
    return pd.DataFrame(records, columns=FULL_COLUMNS)


def fake_result(classification, score=0, categories=()):
    """Build a detector result in the shape analyze_email returns."""
    return {
        "score": score,
        "classification": classification,
        "sensitive_override": False,
        "findings": [
            {"category": c, "matched_text": "x", "points": 1, "reason": "r"}
            for c in categories
        ],
    }


def make_predictions(rows):
    """Build a predictions table. Each row is (email_id, actual, predicted, status)."""
    records = [
        {"email_id": e, "actual": a, "predicted": p, "score": None,
         "status": s, "categories": ""}
        for e, a, p, s in rows
    ]
    return pd.DataFrame(records, columns=PREDICTION_COLUMNS)


def write_csv(directory, header, rows):
    """Write a CSV file into a temporary folder and return its path."""
    path = os.path.join(directory, "data.csv")
    with open(path, "w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerows(rows)
    return path


# ---------------------------------------------------------------------------
# 1. Loading the dataset and checking columns
# ---------------------------------------------------------------------------

class TestLoadEvaluationDataset(unittest.TestCase):

    def test_valid_file_is_loaded(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_csv(directory, FULL_COLUMNS,
                             [["E1", "library@university.example", "Hi", "Hello",
                               "Legitimate", "None obvious"]])
            df = load_evaluation_dataset(path)
        self.assertEqual(len(df), 1)
        self.assertIn("actual_label", df.columns)

    def test_missing_message_column_raises_value_error(self):
        header = ["email_id", "sender", "subject", "actual_label", "suspicious_indicators"]
        with tempfile.TemporaryDirectory() as directory:
            path = write_csv(directory, header,
                             [["E1", "a@b.example", "Hi", "Legitimate", "None obvious"]])
            with self.assertRaises(ValueError) as context:
                load_evaluation_dataset(path)
        self.assertIn("message", str(context.exception))

    def test_missing_actual_label_column_raises_value_error(self):
        header = ["email_id", "sender", "subject", "message", "suspicious_indicators"]
        with tempfile.TemporaryDirectory() as directory:
            path = write_csv(directory, header,
                             [["E1", "a@b.example", "Hi", "Hello", "None obvious"]])
            with self.assertRaises(ValueError) as context:
                load_evaluation_dataset(path)
        self.assertIn("actual_label", str(context.exception))

    def test_missing_file_raises_file_not_found(self):
        with self.assertRaises(FileNotFoundError):
            load_evaluation_dataset(os.path.join(tempfile.gettempdir(), "no_such_file.csv"))

    def test_default_path_points_to_the_project_dataset(self):
        self.assertEqual(DEFAULT_DATASET_PATH, "dataset/phishing_dataset.csv")


# ---------------------------------------------------------------------------
# 2. Predictions: normal behaviour
# ---------------------------------------------------------------------------

class TestPredictNormalRows(unittest.TestCase):

    def test_output_has_the_agreed_columns_in_order(self):
        df = make_dataset([{"email_id": "E1"}])
        with mock.patch.object(ev, "analyze_email", return_value=fake_result(LEGITIMATE)):
            predictions = predict_dataset(df)
        self.assertEqual(list(predictions.columns), PREDICTION_COLUMNS)

    def test_mocked_phishing_result_is_recorded(self):
        df = make_dataset([{"email_id": "E1", "actual_label": PHISHING}])
        result = fake_result(PHISHING, score=60, categories=[SENSITIVE])
        with mock.patch.object(ev, "analyze_email", return_value=result):
            row = predict_dataset(df).iloc[0]
        self.assertEqual(row["email_id"], "E1")
        self.assertEqual(row["actual"], PHISHING)
        self.assertEqual(row["predicted"], PHISHING)
        self.assertEqual(row["score"], 60)
        self.assertEqual(row["status"], STATUS_EVALUATED)
        self.assertEqual(row["categories"], SENSITIVE)

    def test_categories_are_listed_once_each(self):
        df = make_dataset([{"email_id": "E1"}])
        result = fake_result(PHISHING, score=30,
                             categories=[SENSITIVE, SENSITIVE, "Urgency"])
        with mock.patch.object(ev, "analyze_email", return_value=result):
            row = predict_dataset(df).iloc[0]
        self.assertEqual(row["categories"], f"{SENSITIVE}; Urgency")

    def test_real_detector_flags_a_phishing_message(self):
        df = make_dataset([{"email_id": "E1", "sender": "security@university.example",
                            "subject": "Identity check", "message": PHISHING_MESSAGE,
                            "actual_label": PHISHING}])
        row = predict_dataset(df).iloc[0]
        self.assertEqual(row["predicted"], PHISHING)
        self.assertEqual(row["status"], STATUS_EVALUATED)

    def test_real_detector_accepts_a_legitimate_message(self):
        df = make_dataset([{"email_id": "E1"}])
        row = predict_dataset(df).iloc[0]
        self.assertEqual(row["predicted"], LEGITIMATE)
        self.assertEqual(row["status"], STATUS_EVALUATED)

    def test_row_order_is_preserved(self):
        df = make_dataset([{"email_id": "E1"}, {"email_id": "E2"}, {"email_id": "E3"}])
        with mock.patch.object(ev, "analyze_email", return_value=fake_result(LEGITIMATE)):
            predictions = predict_dataset(df)
        self.assertEqual(list(predictions["email_id"]), ["E1", "E2", "E3"])


# ---------------------------------------------------------------------------
# 3. Empty messages are skipped
# ---------------------------------------------------------------------------

class TestEmptyMessageSkips(unittest.TestCase):

    def test_empty_message_is_skipped_as_empty(self):
        df = make_dataset([{"message": ""}])
        with mock.patch.object(ev, "analyze_email") as detector:
            row = predict_dataset(df).iloc[0]
        self.assertEqual(row["status"], STATUS_SKIPPED_EMPTY)
        self.assertIsNone(row["predicted"])
        self.assertIsNone(row["score"])
        detector.assert_not_called()

    def test_whitespace_only_message_is_skipped(self):
        df = make_dataset([{"message": "   "}])
        with mock.patch.object(ev, "analyze_email") as detector:
            row = predict_dataset(df).iloc[0]
        self.assertEqual(row["status"], STATUS_SKIPPED_EMPTY)
        detector.assert_not_called()

    def test_detector_is_called_only_for_non_empty_messages(self):
        df = make_dataset([{"message": ""}, {"message": LEGITIMATE_MESSAGE},
                           {"message": "  "}])
        with mock.patch.object(ev, "analyze_email",
                               return_value=fake_result(LEGITIMATE)) as detector:
            predictions = predict_dataset(df)
        self.assertEqual(detector.call_count, 1)
        self.assertEqual(list(predictions["status"]),
                         [STATUS_SKIPPED_EMPTY, STATUS_EVALUATED, STATUS_SKIPPED_EMPTY])


class TestMissingValues(unittest.TestCase):

    def test_missing_message_is_treated_as_empty_and_skipped(self):
        # None and pd.NA both count as missing, through the same _text() rule.
        for missing in (None, pd.NA):
            with self.subTest(missing=repr(missing)):
                df = make_dataset([{"message": missing}])
                with mock.patch.object(ev, "analyze_email") as detector:
                    row = predict_dataset(df).iloc[0]
                self.assertEqual(row["status"], STATUS_SKIPPED_EMPTY)
                self.assertIsNone(row["predicted"])
                self.assertIsNone(row["score"])
                detector.assert_not_called()

    def test_missing_sender_and_subject_are_handled_safely(self):
        df = make_dataset([{"sender": None, "subject": pd.NA,
                            "message": LEGITIMATE_MESSAGE}])
        with mock.patch.object(ev, "analyze_email",
                               return_value=fake_result(LEGITIMATE)) as detector:
            row = predict_dataset(df).iloc[0]
        self.assertEqual(row["status"], STATUS_EVALUATED)
        passed = detector.call_args[0][0]
        self.assertEqual(passed["sender"], "")
        self.assertEqual(passed["subject"], "")


# ---------------------------------------------------------------------------
# 4. Detector errors and malformed output
# ---------------------------------------------------------------------------

class TestDetectorErrorIsolation(unittest.TestCase):

    def test_detector_exception_skips_only_that_row(self):
        df = make_dataset([{"email_id": "E1"}, {"email_id": "E2"}, {"email_id": "E3"}])
        side_effects = [fake_result(LEGITIMATE), RuntimeError("simulated"),
                        fake_result(LEGITIMATE)]
        with mock.patch.object(ev, "analyze_email", side_effect=side_effects):
            predictions = predict_dataset(df)
        self.assertEqual(list(predictions["status"]),
                         [STATUS_EVALUATED, STATUS_SKIPPED_ERROR, STATUS_EVALUATED])

    def test_failed_row_has_no_prediction_or_score(self):
        df = make_dataset([{"email_id": "E1"}])
        with mock.patch.object(ev, "analyze_email", side_effect=RuntimeError("boom")):
            row = predict_dataset(df).iloc[0]
        self.assertEqual(row["status"], STATUS_SKIPPED_ERROR)
        self.assertIsNone(row["predicted"])
        self.assertIsNone(row["score"])
        self.assertEqual(row["categories"], "")


class TestMalformedDetectorOutput(unittest.TestCase):

    def assert_row_is_skipped_as_error(self, detector_output):
        df = make_dataset([{"email_id": "E1"}])
        with mock.patch.object(ev, "analyze_email", return_value=detector_output):
            row = predict_dataset(df).iloc[0]
        self.assertEqual(row["status"], STATUS_SKIPPED_ERROR)
        self.assertIsNone(row["predicted"])
        self.assertIsNone(row["score"])

    def test_result_without_classification_is_skipped(self):
        self.assert_row_is_skipped_as_error({"score": 10, "findings": []})

    def test_result_without_findings_is_skipped(self):
        self.assert_row_is_skipped_as_error(
            {"score": 60, "classification": PHISHING, "sensitive_override": True})

    def test_finding_without_category_is_skipped(self):
        self.assert_row_is_skipped_as_error({
            "score": 10, "classification": LEGITIMATE, "sensitive_override": False,
            "findings": [{"points": 10, "reason": "no category key"}],
        })

    def test_result_without_score_is_skipped(self):
        self.assert_row_is_skipped_as_error({
            "classification": LEGITIMATE, "sensitive_override": False,
            "findings": [],
        })

    def test_invalid_predicted_classification_is_skipped(self):
        self.assert_row_is_skipped_as_error(fake_result("Spam", score=0))

    def test_needs_review_is_a_valid_predicted_classification(self):
        df = make_dataset([{"email_id": "E1"}])
        with mock.patch.object(ev, "analyze_email",
                               return_value=fake_result(NEEDS_REVIEW, score=30)):
            row = predict_dataset(df).iloc[0]
        self.assertEqual(row["status"], STATUS_EVALUATED)
        self.assertEqual(row["predicted"], NEEDS_REVIEW)

    def test_evaluation_continues_after_malformed_row(self):
        df = make_dataset([{"email_id": "E1"}, {"email_id": "E2"}])
        side_effects = [{"score": 1}, fake_result(LEGITIMATE)]
        with mock.patch.object(ev, "analyze_email", side_effect=side_effects):
            predictions = predict_dataset(df)
        self.assertEqual(list(predictions["status"]),
                         [STATUS_SKIPPED_ERROR, STATUS_EVALUATED])


# ---------------------------------------------------------------------------
# 5. Label and column validation before any detector call
# ---------------------------------------------------------------------------

class TestValidationBeforeDetection(unittest.TestCase):

    def test_invalid_actual_label_is_rejected_before_detector_runs(self):
        df = make_dataset([{"email_id": "E1"}, {"email_id": "E2", "actual_label": "Spam"}])
        with mock.patch.object(ev, "analyze_email",
                               return_value=fake_result(LEGITIMATE)) as detector:
            with self.assertRaises(ValueError):
                predict_dataset(df)
        detector.assert_not_called()

    def test_error_message_names_the_bad_row(self):
        df = make_dataset([{"email_id": "E1"}, {"email_id": "E2", "actual_label": "Spam"}])
        with self.assertRaises(ValueError) as context:
            predict_dataset(df)
        self.assertIn("Row 2", str(context.exception))

    def test_invalid_label_is_rejected_even_when_message_is_empty(self):
        # Approved behaviour: label errors are dataset problems, so they always stop the run.
        df = make_dataset([{"message": "", "actual_label": "Spam"}])
        with self.assertRaises(ValueError):
            predict_dataset(df)

    def test_missing_required_column_is_rejected_before_detector_runs(self):
        df = make_dataset([{}]).drop(columns=["message"])
        with mock.patch.object(ev, "analyze_email") as detector:
            with self.assertRaises(ValueError) as context:
                predict_dataset(df)
        self.assertIn("message", str(context.exception))
        detector.assert_not_called()


# ---------------------------------------------------------------------------
# 6. Leakage guard: only sender, subject and message reach the detector
# ---------------------------------------------------------------------------

class TestDetectorInputLeakage(unittest.TestCase):

    def test_detector_receives_exactly_sender_subject_and_message(self):
        df = make_dataset([{"email_id": "E1", "actual_label": PHISHING,
                            "suspicious_indicators": "Urgency; password request"}])
        with mock.patch.object(ev, "analyze_email",
                               return_value=fake_result(LEGITIMATE)) as detector:
            predict_dataset(df)
        passed = detector.call_args[0][0]
        self.assertEqual(set(passed.keys()), {"sender", "subject", "message"})

    def test_annotation_and_label_text_never_reach_the_detector(self):
        df = make_dataset([{"email_id": "E1", "sender": "x@y.example",
                            "subject": "Subject", "message": LEGITIMATE_MESSAGE,
                            "actual_label": PHISHING,
                            "suspicious_indicators": "ANNOTATION_MARKER"}])
        with mock.patch.object(ev, "analyze_email",
                               return_value=fake_result(LEGITIMATE)) as detector:
            predict_dataset(df)
        passed_text = " ".join(detector.call_args[0][0].values())
        self.assertNotIn("ANNOTATION_MARKER", passed_text)
        self.assertNotIn(PHISHING, passed_text)

    def test_changing_label_and_annotation_does_not_change_predictions(self):
        base = {"email_id": "E1", "sender": "security@university.example",
                "subject": "Identity check", "message": PHISHING_MESSAGE}
        as_phishing = predict_dataset(make_dataset([dict(base, actual_label=PHISHING,
                            suspicious_indicators="Urgency")])).iloc[0]
        as_legitimate = predict_dataset(make_dataset([dict(base, actual_label=LEGITIMATE,
                            suspicious_indicators="None obvious")])).iloc[0]
        self.assertEqual(as_phishing["predicted"], as_legitimate["predicted"])
        self.assertEqual(as_phishing["score"], as_legitimate["score"])


# ---------------------------------------------------------------------------
# 7. Evaluated labels and status counts
# ---------------------------------------------------------------------------

class TestEvaluatedLabels(unittest.TestCase):

    def test_only_evaluated_rows_are_returned(self):
        predictions = make_predictions([
            ("E1", PHISHING, PHISHING, STATUS_EVALUATED),
            ("E2", LEGITIMATE, None, STATUS_SKIPPED_EMPTY),
            ("E3", LEGITIMATE, LEGITIMATE, STATUS_EVALUATED),
        ])
        actual, predicted = evaluated_labels(predictions)
        self.assertEqual(actual, [PHISHING, LEGITIMATE])
        self.assertEqual(predicted, [PHISHING, LEGITIMATE])


class TestCountByStatus(unittest.TestCase):

    def test_counts_and_coverage_for_mixed_statuses(self):
        predictions = make_predictions([
            ("E1", PHISHING, PHISHING, STATUS_EVALUATED),
            ("E2", LEGITIMATE, LEGITIMATE, STATUS_EVALUATED),
            ("E3", PHISHING, None, STATUS_SKIPPED_EMPTY),
            ("E4", LEGITIMATE, None, STATUS_SKIPPED_ERROR),
        ])
        counts = count_by_status(predictions)
        self.assertEqual(counts["total"], 4)
        self.assertEqual(counts["evaluated"], 2)
        self.assertEqual(counts["skipped"], 2)
        self.assertEqual(counts["skipped_empty"], 1)
        self.assertEqual(counts["skipped_error"], 1)
        self.assertAlmostEqual(counts["coverage"], 0.5)

    def test_skipped_equals_empty_plus_error(self):
        predictions = make_predictions([
            ("E1", PHISHING, None, STATUS_SKIPPED_ERROR),
            ("E2", PHISHING, None, STATUS_SKIPPED_ERROR),
            ("E3", LEGITIMATE, None, STATUS_SKIPPED_EMPTY),
        ])
        counts = count_by_status(predictions)
        self.assertEqual(counts["skipped"],
                         counts["skipped_empty"] + counts["skipped_error"])
        self.assertEqual(counts["evaluated"] + counts["skipped"], counts["total"])

    def test_all_evaluated_gives_full_coverage_and_no_skips(self):
        predictions = make_predictions([("E1", PHISHING, PHISHING, STATUS_EVALUATED)])
        counts = count_by_status(predictions)
        self.assertEqual(counts["skipped"], 0)
        self.assertAlmostEqual(counts["coverage"], 1.0)

    def test_unknown_status_raises_value_error(self):
        predictions = make_predictions([("E1", PHISHING, PHISHING, "Mystery")])
        with self.assertRaises(ValueError):
            count_by_status(predictions)


# ---------------------------------------------------------------------------
# 8. Class distribution
# ---------------------------------------------------------------------------

class TestClassDistribution(unittest.TestCase):

    def test_counts_each_label(self):
        counts = class_distribution([PHISHING, PHISHING, LEGITIMATE])
        self.assertEqual(counts, {PHISHING: 2, NEEDS_REVIEW: 0, LEGITIMATE: 1})

    def test_none_values_are_ignored(self):
        counts = class_distribution([PHISHING, None, None])
        self.assertEqual(counts[PHISHING], 1)
        self.assertEqual(sum(counts.values()), 1)

    def test_empty_list_gives_zero_for_every_label(self):
        self.assertEqual(class_distribution([]),
                         {PHISHING: 0, NEEDS_REVIEW: 0, LEGITIMATE: 0})


# ---------------------------------------------------------------------------
# 9. Binary outcomes (Needs Review counts as NOT Phishing)
# ---------------------------------------------------------------------------

class TestBinaryOutcomes(unittest.TestCase):

    def test_all_four_outcomes_are_counted(self):
        actual = [PHISHING, PHISHING, LEGITIMATE, LEGITIMATE]
        predicted = [PHISHING, NEEDS_REVIEW, PHISHING, LEGITIMATE]
        self.assertEqual(binary_outcomes(actual, predicted),
                         {"TP": 1, "FP": 1, "TN": 1, "FN": 1})

    def test_needs_review_for_legitimate_is_a_true_negative(self):
        self.assertEqual(binary_outcomes([LEGITIMATE], [NEEDS_REVIEW]),
                         {"TP": 0, "FP": 0, "TN": 1, "FN": 0})

    def test_needs_review_for_phishing_is_a_false_negative(self):
        self.assertEqual(binary_outcomes([PHISHING], [NEEDS_REVIEW]),
                         {"TP": 0, "FP": 0, "TN": 0, "FN": 1})

    def test_empty_inputs_give_all_zeros(self):
        self.assertEqual(binary_outcomes([], []),
                         {"TP": 0, "FP": 0, "TN": 0, "FN": 0})


# ---------------------------------------------------------------------------
# 10. Accuracy, precision, recall and F1
# ---------------------------------------------------------------------------

class TestMetricsWithHandCalculatedValues(unittest.TestCase):
    """
    actual    = P, P, P, L, L, L, L
    predicted = P, P, NR, P, L, L, L

    TP = 2, FP = 1, TN = 3, FN = 1 (Needs Review counts as not Phishing)
    accuracy  = (2 + 3) / 7       = 0.7142857
    precision = 2 / (2 + 1)       = 0.6666667
    recall    = 2 / (2 + 1)       = 0.6666667
    F1        = 2 * P * R / (P+R) = 0.6666667
    """

    def setUp(self):
        self.actual = [PHISHING, PHISHING, PHISHING, LEGITIMATE,
                       LEGITIMATE, LEGITIMATE, LEGITIMATE]
        self.predicted = [PHISHING, PHISHING, NEEDS_REVIEW, PHISHING,
                          LEGITIMATE, LEGITIMATE, LEGITIMATE]
        self.metrics = compute_metrics(self.actual, self.predicted)

    def test_counts(self):
        self.assertEqual(self.metrics["TP"], 2)
        self.assertEqual(self.metrics["FP"], 1)
        self.assertEqual(self.metrics["TN"], 3)
        self.assertEqual(self.metrics["FN"], 1)
        self.assertEqual(self.metrics["evaluated"], 7)

    def test_accuracy(self):
        self.assertAlmostEqual(self.metrics["accuracy"], 5 / 7)

    def test_precision(self):
        self.assertAlmostEqual(self.metrics["precision"], 2 / 3)

    def test_recall(self):
        self.assertAlmostEqual(self.metrics["recall"], 2 / 3)

    def test_f1(self):
        self.assertAlmostEqual(self.metrics["f1"], 2 / 3)


class TestUndefinedAndZeroMetrics(unittest.TestCase):

    def test_zero_precision_and_recall_give_f1_of_zero(self):
        # One missed Phishing email and one false alarm: precision 0, recall 0.
        metrics = compute_metrics([PHISHING, LEGITIMATE], [LEGITIMATE, PHISHING])
        self.assertEqual(metrics["precision"], 0.0)
        self.assertEqual(metrics["recall"], 0.0)
        self.assertEqual(metrics["f1"], 0.0)

    def test_precision_is_none_when_nothing_predicted_phishing(self):
        metrics = compute_metrics([PHISHING, PHISHING], [LEGITIMATE, LEGITIMATE])
        self.assertIsNone(metrics["precision"])
        self.assertEqual(metrics["recall"], 0.0)
        self.assertIsNone(metrics["f1"])
        self.assertEqual(metrics["accuracy"], 0.0)

    def test_recall_is_none_when_no_actual_phishing(self):
        metrics = compute_metrics([LEGITIMATE, LEGITIMATE], [PHISHING, LEGITIMATE])
        self.assertIsNone(metrics["recall"])
        self.assertEqual(metrics["precision"], 0.0)
        self.assertIsNone(metrics["f1"])
        self.assertAlmostEqual(metrics["accuracy"], 0.5)


class TestSingleClassAndEmptyMetrics(unittest.TestCase):

    def test_single_phishing_class_all_correct(self):
        metrics = compute_metrics([PHISHING, PHISHING], [PHISHING, PHISHING])
        self.assertAlmostEqual(metrics["accuracy"], 1.0)
        self.assertAlmostEqual(metrics["precision"], 1.0)
        self.assertAlmostEqual(metrics["recall"], 1.0)
        self.assertAlmostEqual(metrics["f1"], 1.0)

    def test_single_legitimate_class_has_accuracy_but_undefined_precision_and_recall(self):
        metrics = compute_metrics([LEGITIMATE, LEGITIMATE], [LEGITIMATE, NEEDS_REVIEW])
        self.assertAlmostEqual(metrics["accuracy"], 1.0)
        self.assertIsNone(metrics["precision"])
        self.assertIsNone(metrics["recall"])
        self.assertIsNone(metrics["f1"])

    def test_no_rows_gives_none_for_every_metric(self):
        metrics = compute_metrics([], [])
        self.assertEqual(metrics["evaluated"], 0)
        self.assertIsNone(metrics["accuracy"])
        self.assertIsNone(metrics["precision"])
        self.assertIsNone(metrics["recall"])
        self.assertIsNone(metrics["f1"])


# ---------------------------------------------------------------------------
# 11. Confusion matrix
# ---------------------------------------------------------------------------

class TestConfusionMatrix(unittest.TestCase):

    def test_shape_and_labels(self):
        table = confusion_matrix([PHISHING], [PHISHING])
        self.assertEqual(list(table.index), MATRIX_ROWS)
        self.assertEqual(list(table.columns), MATRIX_COLUMNS)
        self.assertEqual(table.shape, (2, 3))

    def test_rows_are_actual_and_columns_are_predicted(self):
        actual = [PHISHING, PHISHING, LEGITIMATE, LEGITIMATE, LEGITIMATE]
        predicted = [PHISHING, NEEDS_REVIEW, LEGITIMATE, PHISHING, NEEDS_REVIEW]
        table = confusion_matrix(actual, predicted)
        self.assertEqual(table.loc[PHISHING, PHISHING], 1)
        self.assertEqual(table.loc[PHISHING, NEEDS_REVIEW], 1)
        self.assertEqual(table.loc[PHISHING, LEGITIMATE], 0)
        self.assertEqual(table.loc[LEGITIMATE, PHISHING], 1)
        self.assertEqual(table.loc[LEGITIMATE, NEEDS_REVIEW], 1)
        self.assertEqual(table.loc[LEGITIMATE, LEGITIMATE], 1)

    def test_every_evaluated_pair_is_counted_once(self):
        actual = [PHISHING, LEGITIMATE, LEGITIMATE]
        predicted = [NEEDS_REVIEW, LEGITIMATE, PHISHING]
        self.assertEqual(int(confusion_matrix(actual, predicted).values.sum()), 3)

    def test_empty_input_gives_zero_table(self):
        table = confusion_matrix([], [])
        self.assertEqual(int(table.values.sum()), 0)
        self.assertEqual(table.shape, (2, 3))

    def test_unequal_lengths_raise_value_error(self):
        with self.assertRaises(ValueError):
            confusion_matrix([PHISHING, LEGITIMATE], [PHISHING])

    def test_unsupported_actual_label_raises_value_error(self):
        with self.assertRaises(ValueError):
            confusion_matrix([NEEDS_REVIEW], [PHISHING])

    def test_unsupported_predicted_label_raises_value_error(self):
        with self.assertRaises(ValueError):
            confusion_matrix([PHISHING], ["Spam"])


# ---------------------------------------------------------------------------
# 12. Misclassified examples (exact-label comparison)
# ---------------------------------------------------------------------------

class TestMisclassified(unittest.TestCase):

    def setUp(self):
        self.predictions = make_predictions([
            ("E1", PHISHING, PHISHING, STATUS_EVALUATED),      # correct
            ("E2", LEGITIMATE, NEEDS_REVIEW, STATUS_EVALUATED),  # exact mismatch
            ("E3", PHISHING, LEGITIMATE, STATUS_EVALUATED),    # wrong
            ("E4", LEGITIMATE, LEGITIMATE, STATUS_EVALUATED),  # correct
            ("E5", PHISHING, None, STATUS_SKIPPED_EMPTY),      # skipped, never listed
        ])

    def test_exact_mismatches_are_listed_including_legitimate_to_needs_review(self):
        wrong = misclassified(self.predictions)
        self.assertEqual(list(wrong["email_id"]), ["E2", "E3"])

    def test_skipped_rows_are_never_listed(self):
        wrong = misclassified(self.predictions)
        self.assertNotIn("E5", list(wrong["email_id"]))

    def test_output_columns(self):
        wrong = misclassified(self.predictions)
        self.assertEqual(list(wrong.columns),
                         ["email_id", "actual", "predicted", "score", "categories"])

    def test_no_mismatches_gives_an_empty_table_with_columns(self):
        predictions = make_predictions([("E1", PHISHING, PHISHING, STATUS_EVALUATED)])
        wrong = misclassified(predictions)
        self.assertEqual(len(wrong), 0)
        self.assertEqual(list(wrong.columns),
                         ["email_id", "actual", "predicted", "score", "categories"])


# ---------------------------------------------------------------------------
# 13. Zero evaluated rows and empty datasets
# ---------------------------------------------------------------------------

class TestZeroEvaluatedRows(unittest.TestCase):

    def test_all_rows_skipped_gives_zero_coverage_and_no_errors(self):
        predictions = make_predictions([
            ("E1", PHISHING, None, STATUS_SKIPPED_EMPTY),
            ("E2", LEGITIMATE, None, STATUS_SKIPPED_ERROR),
        ])
        counts = count_by_status(predictions)
        self.assertEqual(counts["evaluated"], 0)
        self.assertEqual(counts["coverage"], 0.0)

        actual, predicted = evaluated_labels(predictions)
        metrics = compute_metrics(actual, predicted)
        self.assertIsNone(metrics["accuracy"])
        self.assertEqual(len(misclassified(predictions)), 0)
        self.assertEqual(int(confusion_matrix(actual, predicted).values.sum()), 0)

    def test_header_only_dataset_gives_empty_predictions(self):
        predictions = predict_dataset(make_dataset([]))
        self.assertEqual(len(predictions), 0)
        self.assertEqual(list(predictions.columns), PREDICTION_COLUMNS)

    def test_empty_dataset_has_no_coverage_value(self):
        counts = count_by_status(predict_dataset(make_dataset([])))
        self.assertEqual(counts["total"], 0)
        self.assertIsNone(counts["coverage"])


class TestSingleClassDataset(unittest.TestCase):

    def test_all_phishing_dataset_is_evaluated_without_errors(self):
        df = make_dataset([{"email_id": "E1", "actual_label": PHISHING},
                           {"email_id": "E2", "actual_label": PHISHING}])
        with mock.patch.object(ev, "analyze_email",
                               return_value=fake_result(PHISHING, score=60)):
            predictions = predict_dataset(df)
        actual, predicted = evaluated_labels(predictions)
        metrics = compute_metrics(actual, predicted)
        self.assertAlmostEqual(metrics["accuracy"], 1.0)
        self.assertAlmostEqual(metrics["recall"], 1.0)


if __name__ == "__main__":
    unittest.main()