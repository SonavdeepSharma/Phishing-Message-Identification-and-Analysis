import sys
import unittest
from pathlib import Path

import pandas as pd

# Add the src folder so we can import preprocessing.py
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

import preprocessing as pp


class TestPreprocessing(unittest.TestCase):

    def setUp(self):
        # Load the actual project dataset for tests
        self.df = pp.load_dataset(
            PROJECT_ROOT / "dataset" / "phishing_dataset.csv"
        )

    # Test 1: Dataset loading
    def test_load_dataset(self):
        self.assertEqual(self.df.shape, (10, 6))

    # Test 2: Required columns
    def test_required_columns(self):
        for column in pp.REQUIRED_COLUMNS:
            self.assertIn(column, self.df.columns)

    # Test 3: Missing column detection
    def test_missing_column(self):
        df_missing = self.df.drop(columns=["message"])

        with self.assertRaises(ValueError):
            pp.validate_columns(df_missing, pp.REQUIRED_COLUMNS)

    # Test 4: Text cleaning
    def test_clean_text(self):
        result = pp.clean_text("  Hello \n   world  ")
        self.assertEqual(result, "Hello world")

    # Test 5: Missing values
    def test_missing_values(self):
        self.assertEqual(pp.clean_text(None), "")
        self.assertEqual(pp.clean_text(float("nan")), "")

    # Test 6: Lowercase normalization
    def test_normalize_for_matching(self):
        result = pp.normalize_for_matching("URGENT Action")
        self.assertEqual(result, "urgent action")

    # Test 7: Sender domain extraction
    def test_extract_domain(self):
        result = pp.extract_domain("Security@Bank-Alert.example")
        self.assertEqual(result, "bank-alert.example")

    # Test 8: Invalid sender
    def test_invalid_sender(self):
        result = pp.extract_domain("no-at-sign")
        self.assertEqual(result, "")

    # Test 9: Valid label
    def test_valid_label(self):
        result = pp.normalize_label(" Phishing ")
        self.assertEqual(result, "Phishing")

    # Test 10: Invalid label
    def test_invalid_label(self):
        with self.assertRaises(ValueError):
            pp.normalize_label("Spam")

    # Test 11: Preprocessing creates new columns
    def test_preprocess_dataframe(self):
        clean = pp.preprocess_dataframe(self.df)

        self.assertIn("sender_clean", clean.columns)
        self.assertIn("sender_domain", clean.columns)
        self.assertIn("subject_lower", clean.columns)
        self.assertIn("message_lower", clean.columns)
        self.assertIn("actual_label_clean", clean.columns)

    # Test 12: Original data remains unchanged
    def test_original_data_preserved(self):
        clean = pp.preprocess_dataframe(self.df)

        self.assertEqual(
            clean["message"].iloc[0],
            self.df["message"].iloc[0]
        )

    # Test 13: Detection inputs exclude annotations
    def test_no_data_leakage(self):
        clean = pp.preprocess_dataframe(self.df)
        inputs, labels = pp.split_inputs_and_labels(clean)

        self.assertEqual(
            inputs.columns.tolist(),
            ["sender", "subject", "message"]
        )

        self.assertNotIn("suspicious_indicators", inputs.columns)
        self.assertNotIn("actual_label", inputs.columns)
        self.assertEqual(len(inputs), len(labels))

    # Test 14: Dataset labels
    def test_label_counts(self):
        clean = pp.preprocess_dataframe(self.df)
        _, labels = pp.split_inputs_and_labels(clean)

        self.assertEqual(labels.value_counts()["Phishing"], 5)
        self.assertEqual(labels.value_counts()["Legitimate"], 5)

    # Test 15: Dataset quality summary
    def test_quality_summary(self):
        quality = pp.summarize_quality(self.df)

        self.assertEqual(quality["rows"], 10)
        self.assertEqual(quality["duplicate_rows"], 0)
        self.assertEqual(quality["label_counts"]["Phishing"], 5)
        self.assertEqual(quality["label_counts"]["Legitimate"], 5)


if __name__ == "__main__":
    unittest.main()