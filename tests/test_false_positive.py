import json
import os
import tempfile
import unittest

from avscan2vec.false_positive.features import FeatureExtractor, VulnerabilityFeatures
from avscan2vec.false_positive.classifier import FalsePositiveClassifier, ClassificationResult
from avscan2vec.false_positive.training_data import TrainingDataGenerator


class TestVulnerabilityFeatures(unittest.TestCase):

    def test_dataclass_defaults(self):
        f = VulnerabilityFeatures(cve_id="CVE-2021-44228")
        self.assertEqual(f.cve_id, "CVE-2021-44228")
        self.assertEqual(f.cvss_score, 0.0)
        self.assertEqual(f.cve_age_days, 0)
        self.assertFalse(f.exploit_available)
        self.assertFalse(f.fix_available)
        self.assertEqual(f.severity, "unknown")
        self.assertIsNone(f.fixed_version)
        self.assertEqual(f.related_cves, [])

    def test_dataclass_with_values(self):
        f = VulnerabilityFeatures(
            cve_id="CVE-2021-44228",
            cvss_score=10.0,
            severity="critical",
            exploit_available=True,
            fix_available=True,
            package_name="log4j-core",
        )
        self.assertEqual(f.cvss_score, 10.0)
        self.assertTrue(f.exploit_available)
        self.assertEqual(f.package_name, "log4j-core")


class TestFeatureExtractor(unittest.TestCase):

    def setUp(self):
        self.extractor = FeatureExtractor()

    def test_extract_basic(self):
        data = {
            "cve_id": "CVE-2021-44228",
            "cvss_score": 10.0,
            "severity": "critical",
            "package_name": "log4j-core",
            "package_version": "2.14.0",
            "exploit_available": True,
            "fix_available": True,
        }
        features = self.extractor.extract(data)
        self.assertEqual(features.cve_id, "CVE-2021-44228")
        self.assertEqual(features.cvss_score, 10.0)
        self.assertTrue(features.exploit_available)
        self.assertTrue(features.fix_available)

    def test_extract_with_alternate_keys(self):
        data = {
            "id": "CVE-2023-1234",
            "cvss": 7.5,
            "severity": "high",
            "package": "openssl",
            "version": "1.1.1k",
        }
        features = self.extractor.extract(data)
        self.assertEqual(features.cve_id, "CVE-2023-1234")
        self.assertEqual(features.cvss_score, 7.5)
        self.assertEqual(features.package_name, "openssl")

    def test_extract_missing_fields(self):
        features = self.extractor.extract({})
        self.assertEqual(features.cve_id, "UNKNOWN")
        self.assertEqual(features.cvss_score, 0.0)
        self.assertFalse(features.exploit_available)

    def test_extract_none_cvss(self):
        data = {"cve_id": "CVE-2023-0001", "cvss_score": None}
        features = self.extractor.extract(data)
        self.assertEqual(features.cvss_score, 0.0)

    def test_to_feature_vector(self):
        features = VulnerabilityFeatures(
            cve_id="CVE-2021-44228",
            cvss_score=10.0,
            cve_age_days=365,
            severity="critical",
            exploit_available=True,
            fix_available=True,
            num_reporting_tools=3,
        )
        vector = self.extractor.to_feature_vector(features)
        self.assertEqual(len(vector), 11)
        self.assertAlmostEqual(vector[0], 1.0)
        self.assertAlmostEqual(vector[1], 365 / 3650.0)
        self.assertAlmostEqual(vector[2], 1.0)
        self.assertAlmostEqual(vector[3], 1.0)
        self.assertAlmostEqual(vector[4], 1.0)

    def test_to_feature_vector_all_zeros(self):
        features = VulnerabilityFeatures(cve_id="CVE-0000-0000")
        vector = self.extractor.to_feature_vector(features)
        self.assertEqual(len(vector), 11)
        self.assertAlmostEqual(vector[0], 0.0)

    def test_age_computation_iso_format(self):
        age = self.extractor._compute_age_days("2020-01-01T00:00:00")
        self.assertGreater(age, 365)

    def test_age_computation_date_format(self):
        age = self.extractor._compute_age_days("2020-01-01")
        self.assertGreater(age, 365)

    def test_age_computation_invalid(self):
        age = self.extractor._compute_age_days("not-a-date")
        self.assertEqual(age, 0)

    def test_age_computation_empty(self):
        age = self.extractor._compute_age_days("")
        self.assertEqual(age, 0)

    def test_fp_pattern_matching(self):
        features = VulnerabilityFeatures(
            cve_id="CVE-2023-0001",
            package_name="linux-libc-dev",
            description="some vulnerability",
        )
        score = self.extractor._check_fp_patterns(features)
        self.assertEqual(score, 1.0)

    def test_fp_pattern_no_match(self):
        features = VulnerabilityFeatures(
            cve_id="CVE-2023-0001",
            package_name="openssl",
            description="buffer overflow",
        )
        score = self.extractor._check_fp_patterns(features)
        self.assertEqual(score, 0.0)

    def test_known_fp_cve(self):
        features = VulnerabilityFeatures(cve_id="CVE-2023-44487")
        vector = self.extractor.to_feature_vector(features)
        self.assertEqual(vector[10], 1.0)

    def test_unknown_cve_not_in_fp_list(self):
        features = VulnerabilityFeatures(cve_id="CVE-9999-9999")
        vector = self.extractor.to_feature_vector(features)
        self.assertEqual(vector[10], 0.0)


class TestFalsePositiveClassifier(unittest.TestCase):

    def setUp(self):
        self.classifier = FalsePositiveClassifier()

    def test_classify_high_severity_tp(self):
        result = self.classifier.classify({
            "cve_id": "CVE-2021-44228",
            "cvss_score": 10.0,
            "severity": "critical",
            "exploit_available": True,
            "num_reporting_tools": 4,
        })
        self.assertIsInstance(result, ClassificationResult)
        self.assertEqual(result.cve_id, "CVE-2021-44228")
        self.assertFalse(result.is_false_positive)
        self.assertGreater(result.confidence, 0.0)
        self.assertLessEqual(result.confidence, 1.0)

    def test_classify_likely_fp(self):
        result = self.classifier.classify({
            "cve_id": "CVE-2022-27664",
            "cvss_score": 2.0,
            "severity": "low",
            "num_reporting_tools": 1,
            "historical_fp_rate": 0.8,
            "is_in_base_image": True,
            "package_name": "linux-libc-dev",
        })
        self.assertTrue(result.is_false_positive)

    def test_classify_batch(self):
        vulns = [
            {"cve_id": "CVE-2021-44228", "cvss_score": 10.0, "severity": "critical"},
            {"cve_id": "CVE-2023-0001", "cvss_score": 2.0, "severity": "low"},
        ]
        results = self.classifier.classify_batch(vulns)
        self.assertEqual(len(results), 2)

    def test_confidence_range(self):
        result = self.classifier.classify({"cve_id": "CVE-test", "cvss_score": 5.0})
        self.assertGreaterEqual(result.confidence, 0.0)
        self.assertLessEqual(result.confidence, 1.0)

    def test_reasoning_not_empty(self):
        result = self.classifier.classify({
            "cve_id": "CVE-2021-44228",
            "cvss_score": 10.0,
            "severity": "critical",
        })
        self.assertGreater(len(result.reasoning), 0)

    def test_reasoning_for_known_fp_cve(self):
        result = self.classifier.classify({
            "cve_id": "CVE-2023-44487",
            "cvss_score": 7.5,
        })
        reasoning_text = " ".join(result.reasoning)
        self.assertIn("known false positive", reasoning_text.lower())

    def test_reasoning_for_single_tool(self):
        result = self.classifier.classify({
            "cve_id": "CVE-test",
            "num_reporting_tools": 1,
        })
        reasoning_text = " ".join(result.reasoning)
        self.assertIn("one tool", reasoning_text.lower())

    def test_custom_weights(self):
        weights = [0.0] * 11
        classifier = FalsePositiveClassifier(weights=weights, threshold=0.5)
        result = classifier.classify({"cve_id": "CVE-test"})
        self.assertIsInstance(result, ClassificationResult)

    def test_custom_threshold(self):
        classifier = FalsePositiveClassifier(threshold=0.99)
        result = classifier.classify({"cve_id": "CVE-test", "cvss_score": 2.0})
        self.assertFalse(result.is_false_positive)

    def test_update_weights(self):
        new_weights = [0.1] * 11
        self.classifier.update_weights(new_weights, 0.5)
        weights, bias = self.classifier.get_model_params()
        self.assertEqual(weights, new_weights)
        self.assertEqual(bias, 0.5)

    def test_sigmoid_extreme_values(self):
        self.assertAlmostEqual(FalsePositiveClassifier._sigmoid(500), 1.0, places=5)
        self.assertAlmostEqual(FalsePositiveClassifier._sigmoid(-500), 0.0, places=5)
        self.assertAlmostEqual(FalsePositiveClassifier._sigmoid(0), 0.5, places=5)


class TestTrainingDataGenerator(unittest.TestCase):

    def setUp(self):
        self.generator = TrainingDataGenerator(seed=42)

    def test_generate_default(self):
        samples = self.generator.generate(100)
        self.assertEqual(len(samples), 100)

    def test_generate_balanced(self):
        samples = self.generator.generate(100)
        tp_count = sum(1 for s in samples if s["label"] == 0)
        fp_count = sum(1 for s in samples if s["label"] == 1)
        self.assertEqual(tp_count, 50)
        self.assertEqual(fp_count, 50)

    def test_sample_structure(self):
        samples = self.generator.generate(10)
        for sample in samples:
            self.assertIn("cve_id", sample)
            self.assertIn("cvss_score", sample)
            self.assertIn("severity", sample)
            self.assertIn("package_name", sample)
            self.assertIn("label", sample)
            self.assertIn("source_tool", sample)
            self.assertIn(sample["label"], (0, 1))

    def test_cvss_score_range(self):
        samples = self.generator.generate(100)
        for sample in samples:
            self.assertGreaterEqual(sample["cvss_score"], 0.0)
            self.assertLessEqual(sample["cvss_score"], 11.0)

    def test_generate_to_file(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False) as f:
            filepath = f.name

        try:
            count = self.generator.generate_to_file(filepath, 50)
            self.assertEqual(count, 50)

            with open(filepath, "r") as f:
                lines = f.readlines()
            self.assertEqual(len(lines), 50)

            for line in lines:
                data = json.loads(line)
                self.assertIn("cve_id", data)
        finally:
            os.unlink(filepath)

    def test_reproducible_with_seed(self):
        gen1 = TrainingDataGenerator(seed=123)
        samples1 = gen1.generate(10)
        gen2 = TrainingDataGenerator(seed=123)
        samples2 = gen2.generate(10)
        for s1, s2 in zip(samples1, samples2):
            self.assertEqual(s1["cve_id"], s2["cve_id"])
            self.assertEqual(s1["label"], s2["label"])

    def test_bump_version(self):
        self.assertEqual(TrainingDataGenerator._bump_version("1.2.3"), "1.2.4")
        self.assertEqual(TrainingDataGenerator._bump_version("2.0.0"), "2.0.1")
        self.assertEqual(TrainingDataGenerator._bump_version("1.0"), "1.1")


if __name__ == "__main__":
    unittest.main()
