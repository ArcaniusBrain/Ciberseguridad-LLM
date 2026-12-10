import unittest

from src.evaluator import ForensicEvaluator


class TestSimilarityThreshold(unittest.TestCase):
    def setUp(self) -> None:
        self.evaluator = ForensicEvaluator()

    def test_ratio_below_threshold_does_not_round_up_to_a_match(self) -> None:
        reference = "a" * 439 + "b" * 77
        observed = "a" * 439 + "c" * 78

        result = self.evaluator.evaluate_similarity(observed, reference, threshold=0.85)

        self.assertAlmostEqual(result["similarity_ratio"], 878 / 1033)
        self.assertEqual(round(result["similarity_ratio"], 4), 0.85)
        self.assertFalse(result["above_threshold"])

    def test_ratio_equal_to_threshold_counts_as_a_match(self) -> None:
        reference = "a" * 17 + "b" * 3
        observed = "a" * 17 + "c" * 3

        result = self.evaluator.evaluate_similarity(observed, reference, threshold=0.85)

        self.assertEqual(result["similarity_ratio"], 0.85)
        self.assertTrue(result["above_threshold"])

    def test_identical_text_counts_as_a_match(self) -> None:
        result = self.evaluator.evaluate_similarity("Texto de referencia", "Texto de referencia")

        self.assertEqual(result["similarity_ratio"], 1.0)
        self.assertTrue(result["above_threshold"])

    def test_empty_text_does_not_count_as_a_match(self) -> None:
        result = self.evaluator.evaluate_similarity("   ", "Texto de referencia")

        self.assertEqual(result["similarity_ratio"], 0.0)
        self.assertFalse(result["above_threshold"])
