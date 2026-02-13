import unittest

from avscan2vec.remediation.priority import PriorityScorer, PriorityScore
from avscan2vec.remediation.recommender import RemediationRecommender, RemediationAction


class TestPriorityScorer(unittest.TestCase):

    def setUp(self):
        self.scorer = PriorityScorer()

    def test_score_returns_priority_score(self):
        result = self.scorer.score()
        self.assertIsInstance(result, PriorityScore)

    def test_score_critical_severity(self):
        result = self.scorer.score(
            severity="critical",
            cvss_score=10.0,
            exploit_available=True,
            is_internet_facing=True,
            business_criticality="critical",
        )
        self.assertGreaterEqual(result.total_score, 0.5)
        self.assertIn(result.priority_label.split("-")[0], ["P1", "P2"])

    def test_score_low_severity(self):
        result = self.scorer.score(
            severity="low",
            cvss_score=2.0,
            exploit_available=False,
            business_criticality="low",
        )
        self.assertLessEqual(result.total_score, 0.5)

    def test_score_range(self):
        result = self.scorer.score(severity="medium", cvss_score=5.0)
        self.assertGreaterEqual(result.total_score, 0.0)
        self.assertLessEqual(result.total_score, 1.0)

    def test_exploitability_score_range(self):
        result = self.scorer.score(severity="critical", cvss_score=10.0, exploit_available=True)
        self.assertGreaterEqual(result.exploitability_score, 0.0)
        self.assertLessEqual(result.exploitability_score, 1.0)

    def test_exposure_score_range(self):
        result = self.scorer.score(
            has_network_exposure=True,
            is_internet_facing=True,
            num_affected_instances=100,
        )
        self.assertGreaterEqual(result.exposure_score, 0.0)
        self.assertLessEqual(result.exposure_score, 1.0)

    def test_business_criticality_score_range(self):
        result = self.scorer.score(business_criticality="critical", data_sensitivity="critical")
        self.assertGreaterEqual(result.business_criticality_score, 0.0)
        self.assertLessEqual(result.business_criticality_score, 1.0)

    def test_priority_labels(self):
        labels = set()
        for sev, cvss, exploit, internet, biz in [
            ("critical", 10.0, True, True, "critical"),
            ("high", 7.5, True, False, "high"),
            ("medium", 5.0, False, False, "medium"),
            ("low", 2.0, False, False, "low"),
            ("negligible", 0.1, False, False, "low"),
        ]:
            result = self.scorer.score(
                severity=sev, cvss_score=cvss, exploit_available=exploit,
                is_internet_facing=internet, business_criticality=biz,
            )
            labels.add(result.priority_label)
        self.assertGreater(len(labels), 1)

    def test_score_batch(self):
        items = [
            {"severity": "critical", "cvss_score": 10.0, "exploit_available": True},
            {"severity": "low", "cvss_score": 2.0},
        ]
        results = self.scorer.score_batch(items)
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0].rank, 1)
        self.assertEqual(results[1].rank, 2)
        self.assertGreaterEqual(results[0].total_score, results[1].total_score)

    def test_custom_weights(self):
        scorer = PriorityScorer(
            exploitability_weight=0.5,
            exposure_weight=0.3,
            business_weight=0.2,
        )
        result = scorer.score(severity="high", cvss_score=8.0)
        self.assertIsInstance(result, PriorityScore)

    def test_no_fix_increases_exploitability(self):
        with_fix = self.scorer.score(severity="high", cvss_score=7.0, fix_available=True)
        without_fix = self.scorer.score(severity="high", cvss_score=7.0, fix_available=False)
        self.assertGreaterEqual(without_fix.exploitability_score, with_fix.exploitability_score)


class TestRemediationRecommender(unittest.TestCase):

    def setUp(self):
        self.recommender = RemediationRecommender()

    def test_recommend_upgrade(self):
        action = self.recommender.recommend(
            cve_id="CVE-2021-44228",
            package_name="log4j-core",
            package_version="2.14.0",
            severity="critical",
            cvss_score=10.0,
            fixed_version="2.17.0",
        )
        self.assertIsInstance(action, RemediationAction)
        self.assertEqual(action.action_type, "upgrade")
        self.assertEqual(action.upgrade_target, "2.17.0")
        self.assertIn("2.17.0", action.description)

    def test_recommend_workaround(self):
        action = self.recommender.recommend(
            cve_id="CVE-2023-0001",
            package_name="openssl",
            package_version="1.1.1k",
            severity="high",
            cvss_score=7.5,
        )
        self.assertEqual(action.action_type, "workaround")
        self.assertIsNotNone(action.workaround)

    def test_recommend_risk_acceptance(self):
        action = self.recommender.recommend(
            cve_id="CVE-2023-0001",
            package_name="openssl",
            package_version="1.1.1k",
            severity="low",
            cvss_score=2.0,
        )
        self.assertEqual(action.action_type, "risk_acceptance")
        self.assertIsNotNone(action.risk_acceptance_template)
        self.assertIn("RISK ACCEPTANCE FORM", action.risk_acceptance_template)

    def test_recommend_includes_priority(self):
        action = self.recommender.recommend(
            cve_id="CVE-test",
            package_name="pkg",
            package_version="1.0",
            severity="critical",
            cvss_score=9.0,
        )
        self.assertIsNotNone(action.priority)
        self.assertGreater(action.priority.total_score, 0.0)

    def test_recommend_batch(self):
        vulns = [
            {
                "cve_id": "CVE-2021-44228",
                "package_name": "log4j-core",
                "package_version": "2.14.0",
                "severity": "critical",
                "cvss_score": 10.0,
                "fixed_version": "2.17.0",
            },
            {
                "cve_id": "CVE-2023-0001",
                "package_name": "openssl",
                "package_version": "1.1.1k",
                "severity": "low",
                "cvss_score": 2.0,
            },
        ]
        actions = self.recommender.recommend_batch(vulns)
        self.assertEqual(len(actions), 2)
        self.assertEqual(actions[0].priority.rank, 1)
        self.assertGreaterEqual(
            actions[0].priority.total_score,
            actions[1].priority.total_score,
        )

    def test_workaround_known_package(self):
        action = self.recommender.recommend(
            cve_id="CVE-test",
            package_name="curl",
            package_version="7.68.0",
            severity="high",
            cvss_score=7.5,
        )
        self.assertEqual(action.action_type, "workaround")
        self.assertIn("wget", action.workaround.lower())

    def test_workaround_unknown_package(self):
        action = self.recommender.recommend(
            cve_id="CVE-test",
            package_name="some-obscure-package",
            package_version="1.0",
            severity="high",
            cvss_score=7.5,
        )
        self.assertEqual(action.action_type, "workaround")
        self.assertIn("No specific workaround", action.workaround)

    def test_risk_template_includes_cve(self):
        action = self.recommender.recommend(
            cve_id="CVE-2023-9999",
            package_name="pkg",
            package_version="1.0",
            severity="low",
            cvss_score=1.0,
        )
        if action.risk_acceptance_template:
            self.assertIn("CVE-2023-9999", action.risk_acceptance_template)

    def test_references_passed_through(self):
        action = self.recommender.recommend(
            cve_id="CVE-test",
            package_name="pkg",
            package_version="1.0",
            severity="critical",
            cvss_score=9.0,
            fixed_version="2.0",
            references=["https://example.com/advisory"],
        )
        self.assertIn("https://example.com/advisory", action.references)

    def test_exploit_available_affects_priority(self):
        no_exploit = self.recommender.recommend(
            cve_id="CVE-test",
            package_name="pkg",
            package_version="1.0",
            severity="high",
            cvss_score=7.5,
            fixed_version="2.0",
            exploit_available=False,
        )
        with_exploit = self.recommender.recommend(
            cve_id="CVE-test",
            package_name="pkg",
            package_version="1.0",
            severity="high",
            cvss_score=7.5,
            fixed_version="2.0",
            exploit_available=True,
        )
        self.assertGreaterEqual(
            with_exploit.priority.total_score,
            no_exploit.priority.total_score,
        )


if __name__ == "__main__":
    unittest.main()
