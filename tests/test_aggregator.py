import json
import os
import tempfile
import unittest

from avscan2vec.aggregator.parsers import Finding, GrypeParser, TrivyParser, SonarQubeParser
from avscan2vec.aggregator.deduplicator import Deduplicator, DeduplicatedFinding
from avscan2vec.aggregator.aggregator import ScanAggregator


SAMPLE_GRYPE = {
    "matches": [
        {
            "vulnerability": {
                "id": "CVE-2021-44228",
                "severity": "Critical",
                "description": "Log4Shell RCE",
                "cvss": [{"metrics": {"baseScore": 10.0}}],
                "fix": {"state": "fixed", "versions": ["2.17.0"]},
                "urls": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
            },
            "artifact": {
                "name": "log4j-core",
                "version": "2.14.0",
                "type": "java-archive",
            },
        },
        {
            "vulnerability": {
                "id": "CVE-2023-0286",
                "severity": "High",
                "description": "OpenSSL X.509 parsing issue",
                "cvss": [{"metrics": {"baseScore": 7.4}}],
                "fix": {"state": "fixed", "versions": ["1.1.1t"]},
            },
            "artifact": {
                "name": "openssl",
                "version": "1.1.1k",
                "type": "deb",
            },
        },
    ]
}

SAMPLE_TRIVY = {
    "Results": [
        {
            "Target": "alpine:3.15",
            "Type": "alpine",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2021-44228",
                    "Severity": "CRITICAL",
                    "PkgName": "log4j-core",
                    "InstalledVersion": "2.14.0",
                    "FixedVersion": "2.17.0",
                    "Description": "Log4Shell in Apache Log4j",
                    "CVSS": {"nvd": {"V3Score": 10.0}},
                    "PrimaryURL": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
                    "References": [],
                },
                {
                    "VulnerabilityID": "CVE-2022-0778",
                    "Severity": "HIGH",
                    "PkgName": "openssl",
                    "InstalledVersion": "1.1.1k",
                    "FixedVersion": "1.1.1n",
                    "Description": "Infinite loop in BN_mod_sqrt()",
                    "CVSS": {"nvd": {"V3Score": 7.5}},
                    "PrimaryURL": "https://nvd.nist.gov/vuln/detail/CVE-2022-0778",
                },
            ],
        },
        {
            "Target": "app/package.json",
            "Type": "npm",
            "Vulnerabilities": None,
        },
    ]
}

SAMPLE_SONARQUBE = {
    "issues": [
        {
            "rule": "java:S5344",
            "message": "CVE-2021-44228: Log4Shell vulnerability detected",
            "severity": "BLOCKER",
            "component": "com.example:log4j-core",
        },
        {
            "rule": "security:CVE-2023-5678",
            "message": "Potential SQL injection",
            "severity": "CRITICAL",
            "component": "src/main/java/App.java",
        },
        {
            "rule": "java:S1234",
            "message": "Minor code quality issue",
            "severity": "MINOR",
            "component": "src/test/Test.java",
        },
    ]
}


class TestFinding(unittest.TestCase):

    def test_unique_key(self):
        f = Finding(
            cve_id="CVE-2021-44228",
            severity="critical",
            package_name="log4j-core",
            package_version="2.14.0",
            fixed_version="2.17.0",
            source_tool="grype",
        )
        self.assertEqual(f.unique_key, "CVE-2021-44228:log4j-core")

    def test_finding_defaults(self):
        f = Finding(
            cve_id="CVE-test",
            severity="low",
            package_name="pkg",
            package_version="1.0",
            fixed_version=None,
            source_tool="trivy",
        )
        self.assertEqual(f.cvss_score, 0.0)
        self.assertEqual(f.urls, [])


class TestGrypeParser(unittest.TestCase):

    def setUp(self):
        self.parser = GrypeParser()

    def test_parse(self):
        findings = self.parser.parse(SAMPLE_GRYPE)
        self.assertEqual(len(findings), 2)

    def test_parse_cve_id(self):
        findings = self.parser.parse(SAMPLE_GRYPE)
        self.assertEqual(findings[0].cve_id, "CVE-2021-44228")
        self.assertEqual(findings[1].cve_id, "CVE-2023-0286")

    def test_parse_severity(self):
        findings = self.parser.parse(SAMPLE_GRYPE)
        self.assertEqual(findings[0].severity, "critical")

    def test_parse_cvss(self):
        findings = self.parser.parse(SAMPLE_GRYPE)
        self.assertEqual(findings[0].cvss_score, 10.0)
        self.assertEqual(findings[1].cvss_score, 7.4)

    def test_parse_package(self):
        findings = self.parser.parse(SAMPLE_GRYPE)
        self.assertEqual(findings[0].package_name, "log4j-core")
        self.assertEqual(findings[0].package_version, "2.14.0")

    def test_parse_fix_version(self):
        findings = self.parser.parse(SAMPLE_GRYPE)
        self.assertEqual(findings[0].fixed_version, "2.17.0")

    def test_parse_source_tool(self):
        findings = self.parser.parse(SAMPLE_GRYPE)
        self.assertEqual(findings[0].source_tool, "grype")

    def test_parse_empty(self):
        findings = self.parser.parse({"matches": []})
        self.assertEqual(len(findings), 0)

    def test_parse_no_matches_key(self):
        findings = self.parser.parse({})
        self.assertEqual(len(findings), 0)

    def test_parse_file(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(SAMPLE_GRYPE, f)
            filepath = f.name
        try:
            findings = self.parser.parse_file(filepath)
            self.assertEqual(len(findings), 2)
        finally:
            os.unlink(filepath)

    def test_parse_no_fix(self):
        data = {
            "matches": [{
                "vulnerability": {
                    "id": "CVE-test",
                    "severity": "Low",
                    "fix": {"state": "not-fixed"},
                },
                "artifact": {"name": "pkg", "version": "1.0", "type": "deb"},
            }]
        }
        findings = self.parser.parse(data)
        self.assertIsNone(findings[0].fixed_version)


class TestTrivyParser(unittest.TestCase):

    def setUp(self):
        self.parser = TrivyParser()

    def test_parse(self):
        findings = self.parser.parse(SAMPLE_TRIVY)
        self.assertEqual(len(findings), 2)

    def test_parse_cve_id(self):
        findings = self.parser.parse(SAMPLE_TRIVY)
        cve_ids = {f.cve_id for f in findings}
        self.assertIn("CVE-2021-44228", cve_ids)
        self.assertIn("CVE-2022-0778", cve_ids)

    def test_parse_severity(self):
        findings = self.parser.parse(SAMPLE_TRIVY)
        self.assertEqual(findings[0].severity, "critical")

    def test_parse_cvss(self):
        findings = self.parser.parse(SAMPLE_TRIVY)
        self.assertEqual(findings[0].cvss_score, 10.0)

    def test_parse_source_tool(self):
        findings = self.parser.parse(SAMPLE_TRIVY)
        self.assertEqual(findings[0].source_tool, "trivy")

    def test_parse_null_vulnerabilities(self):
        findings = self.parser.parse(SAMPLE_TRIVY)
        self.assertEqual(len(findings), 2)

    def test_parse_empty(self):
        findings = self.parser.parse({"Results": []})
        self.assertEqual(len(findings), 0)

    def test_parse_file(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(SAMPLE_TRIVY, f)
            filepath = f.name
        try:
            findings = self.parser.parse_file(filepath)
            self.assertEqual(len(findings), 2)
        finally:
            os.unlink(filepath)


class TestSonarQubeParser(unittest.TestCase):

    def setUp(self):
        self.parser = SonarQubeParser()

    def test_parse(self):
        findings = self.parser.parse(SAMPLE_SONARQUBE)
        self.assertEqual(len(findings), 3)

    def test_parse_extracts_cve_from_message(self):
        findings = self.parser.parse(SAMPLE_SONARQUBE)
        self.assertEqual(findings[0].cve_id, "CVE-2021-44228")

    def test_parse_extracts_cve_from_rule(self):
        findings = self.parser.parse(SAMPLE_SONARQUBE)
        self.assertEqual(findings[1].cve_id, "CVE-2023-5678")

    def test_parse_severity_mapping(self):
        findings = self.parser.parse(SAMPLE_SONARQUBE)
        self.assertEqual(findings[0].severity, "critical")
        self.assertEqual(findings[1].severity, "high")
        self.assertEqual(findings[2].severity, "low")

    def test_parse_no_cve_uses_rule(self):
        findings = self.parser.parse(SAMPLE_SONARQUBE)
        self.assertEqual(findings[2].cve_id, "java:S1234")

    def test_parse_empty(self):
        findings = self.parser.parse({"issues": []})
        self.assertEqual(len(findings), 0)


class TestDeduplicator(unittest.TestCase):

    def setUp(self):
        self.deduplicator = Deduplicator()

    def _make_finding(self, cve_id, pkg, tool, severity="high", cvss=7.0):
        return Finding(
            cve_id=cve_id,
            severity=severity,
            package_name=pkg,
            package_version="1.0",
            fixed_version=None,
            source_tool=tool,
            cvss_score=cvss,
        )

    def test_deduplicate_removes_duplicates(self):
        findings = [
            self._make_finding("CVE-2021-44228", "log4j-core", "grype", "critical", 10.0),
            self._make_finding("CVE-2021-44228", "log4j-core", "trivy", "critical", 10.0),
        ]
        deduped = self.deduplicator.deduplicate(findings)
        self.assertEqual(len(deduped), 1)
        self.assertEqual(deduped[0].tool_count, 2)

    def test_deduplicate_preserves_unique(self):
        findings = [
            self._make_finding("CVE-2021-44228", "log4j-core", "grype"),
            self._make_finding("CVE-2023-0286", "openssl", "trivy"),
        ]
        deduped = self.deduplicator.deduplicate(findings)
        self.assertEqual(len(deduped), 2)

    def test_severity_ordering(self):
        findings = [
            self._make_finding("CVE-low", "pkg-a", "grype", "low", 2.0),
            self._make_finding("CVE-crit", "pkg-b", "grype", "critical", 10.0),
            self._make_finding("CVE-med", "pkg-c", "grype", "medium", 5.0),
        ]
        deduped = self.deduplicator.deduplicate(findings)
        self.assertEqual(deduped[0].severity, "critical")
        self.assertEqual(deduped[1].severity, "medium")
        self.assertEqual(deduped[2].severity, "low")

    def test_merge_preserves_tools(self):
        findings = [
            self._make_finding("CVE-2021-44228", "log4j-core", "grype"),
            self._make_finding("CVE-2021-44228", "log4j-core", "trivy"),
            self._make_finding("CVE-2021-44228", "log4j-core", "anchore"),
        ]
        deduped = self.deduplicator.deduplicate(findings)
        self.assertEqual(len(deduped), 1)
        self.assertEqual(deduped[0].tool_count, 3)
        self.assertEqual(len(deduped[0].reporting_tools), 3)

    def test_disagreement_detection(self):
        findings = [
            self._make_finding("CVE-test", "pkg", "grype", "critical", 10.0),
            self._make_finding("CVE-test", "pkg", "trivy", "high", 7.5),
        ]
        deduped = self.deduplicator.deduplicate(findings)
        disagreements = self.deduplicator.find_disagreements(deduped)
        self.assertEqual(len(disagreements), 1)
        self.assertTrue(disagreements[0].has_disagreement)

    def test_no_disagreement(self):
        findings = [
            self._make_finding("CVE-test", "pkg", "grype", "critical", 10.0),
            self._make_finding("CVE-test", "pkg", "trivy", "critical", 10.0),
        ]
        deduped = self.deduplicator.deduplicate(findings)
        disagreements = self.deduplicator.find_disagreements(deduped)
        self.assertEqual(len(disagreements), 0)

    def test_single_tool_findings(self):
        findings = [
            self._make_finding("CVE-1", "pkg-a", "grype"),
            self._make_finding("CVE-2", "pkg-b", "grype"),
            self._make_finding("CVE-2", "pkg-b", "trivy"),
        ]
        deduped = self.deduplicator.deduplicate(findings)
        single = self.deduplicator.find_single_tool_findings(deduped)
        self.assertEqual(len(single), 1)
        self.assertEqual(single[0].cve_id, "CVE-1")

    def test_merge_fixed_version(self):
        f1 = Finding(
            cve_id="CVE-test", severity="high", package_name="pkg",
            package_version="1.0", fixed_version=None, source_tool="grype",
        )
        f2 = Finding(
            cve_id="CVE-test", severity="high", package_name="pkg",
            package_version="1.0", fixed_version="1.1", source_tool="trivy",
        )
        deduped = self.deduplicator.deduplicate([f1, f2])
        self.assertEqual(deduped[0].fixed_version, "1.1")


class TestScanAggregator(unittest.TestCase):

    def setUp(self):
        self.aggregator = ScanAggregator()

    def test_ingest_grype(self):
        count = self.aggregator.ingest_grype(SAMPLE_GRYPE)
        self.assertEqual(count, 2)

    def test_ingest_trivy(self):
        count = self.aggregator.ingest_trivy(SAMPLE_TRIVY)
        self.assertEqual(count, 2)

    def test_ingest_sonarqube(self):
        count = self.aggregator.ingest_sonarqube(SAMPLE_SONARQUBE)
        self.assertEqual(count, 3)

    def test_aggregate_deduplicates(self):
        self.aggregator.ingest_grype(SAMPLE_GRYPE)
        self.aggregator.ingest_trivy(SAMPLE_TRIVY)
        results = self.aggregator.aggregate()
        cve_ids = [r.cve_id for r in results]
        self.assertEqual(cve_ids.count("CVE-2021-44228"), 1)

    def test_summary(self):
        self.aggregator.ingest_grype(SAMPLE_GRYPE)
        self.aggregator.ingest_trivy(SAMPLE_TRIVY)
        summary = self.aggregator.get_summary()
        self.assertEqual(summary["total_raw_findings"], 4)
        self.assertGreater(summary["duplicates_removed"], 0)
        self.assertIn("severity_counts", summary)
        self.assertIn("tool_counts", summary)

    def test_disagreements(self):
        self.aggregator.ingest_grype(SAMPLE_GRYPE)
        self.aggregator.ingest_trivy(SAMPLE_TRIVY)
        self.aggregator.aggregate()
        disagreements = self.aggregator.get_disagreements()
        self.assertIsInstance(disagreements, list)

    def test_html_output(self):
        self.aggregator.ingest_grype(SAMPLE_GRYPE)
        self.aggregator.ingest_trivy(SAMPLE_TRIVY)
        html = self.aggregator.to_html()
        self.assertIn("<!DOCTYPE html>", html)
        self.assertIn("CVE-2021-44228", html)
        self.assertIn("Vulnerability Scan Report", html)

    def test_reset(self):
        self.aggregator.ingest_grype(SAMPLE_GRYPE)
        self.aggregator.reset()
        results = self.aggregator.aggregate()
        self.assertEqual(len(results), 0)

    def test_ingest_grype_file(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(SAMPLE_GRYPE, f)
            filepath = f.name
        try:
            count = self.aggregator.ingest_grype_file(filepath)
            self.assertEqual(count, 2)
        finally:
            os.unlink(filepath)

    def test_ingest_trivy_file(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(SAMPLE_TRIVY, f)
            filepath = f.name
        try:
            count = self.aggregator.ingest_trivy_file(filepath)
            self.assertEqual(count, 2)
        finally:
            os.unlink(filepath)

    def test_full_pipeline(self):
        self.aggregator.ingest_grype(SAMPLE_GRYPE)
        self.aggregator.ingest_trivy(SAMPLE_TRIVY)
        self.aggregator.ingest_sonarqube(SAMPLE_SONARQUBE)
        results = self.aggregator.aggregate()
        self.assertGreater(len(results), 0)
        summary = self.aggregator.get_summary()
        self.assertGreater(summary["total_raw_findings"], summary["total_unique_findings"])


if __name__ == "__main__":
    unittest.main()
