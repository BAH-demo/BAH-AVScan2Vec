import datetime
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class VulnerabilityFeatures:
    cve_id: str
    cvss_score: float = 0.0
    cve_age_days: int = 0
    exploit_available: bool = False
    fix_available: bool = False
    package_name: str = ""
    package_version: str = ""
    package_type: str = ""
    severity: str = "unknown"
    num_reporting_tools: int = 1
    historical_fp_rate: float = 0.0
    is_in_base_image: bool = False
    has_network_exposure: bool = False
    description: str = ""
    source_tool: str = ""
    fixed_version: Optional[str] = None
    related_cves: list = field(default_factory=list)


class FeatureExtractor:

    SEVERITY_SCORES = {
        "critical": 1.0,
        "high": 0.8,
        "medium": 0.5,
        "low": 0.2,
        "negligible": 0.05,
        "unknown": 0.1,
    }

    KNOWN_FP_PATTERNS = [
        "golang-fips",
        "kernel-headers",
        "linux-libc-dev",
        "false positive",
        "disputed",
        "won't fix",
        "wontfix",
    ]

    KNOWN_FP_CVES = {
        "CVE-2023-44487",
        "CVE-2023-39325",
        "CVE-2022-27664",
        "CVE-2022-41723",
    }

    def extract(self, vuln_data: dict) -> VulnerabilityFeatures:
        cve_id = vuln_data.get("cve_id", vuln_data.get("id", "UNKNOWN"))
        cvss = vuln_data.get("cvss_score", vuln_data.get("cvss", 0.0))
        if cvss is None:
            cvss = 0.0

        published = vuln_data.get("published_date", vuln_data.get("published", ""))
        age_days = self._compute_age_days(published)

        severity = vuln_data.get("severity", "unknown").lower()
        fix_available = bool(vuln_data.get("fixed_version") or vuln_data.get("fix_available"))
        exploit_available = bool(
            vuln_data.get("exploit_available")
            or vuln_data.get("exploit_db")
            or vuln_data.get("has_exploit")
        )

        return VulnerabilityFeatures(
            cve_id=cve_id,
            cvss_score=float(cvss),
            cve_age_days=age_days,
            exploit_available=exploit_available,
            fix_available=fix_available,
            package_name=vuln_data.get("package_name", vuln_data.get("package", "")),
            package_version=vuln_data.get("package_version", vuln_data.get("version", "")),
            package_type=vuln_data.get("package_type", vuln_data.get("type", "")),
            severity=severity,
            num_reporting_tools=vuln_data.get("num_reporting_tools", 1),
            historical_fp_rate=vuln_data.get("historical_fp_rate", 0.0),
            is_in_base_image=vuln_data.get("is_in_base_image", False),
            has_network_exposure=vuln_data.get("has_network_exposure", False),
            description=vuln_data.get("description", ""),
            source_tool=vuln_data.get("source_tool", ""),
            fixed_version=vuln_data.get("fixed_version"),
            related_cves=vuln_data.get("related_cves", []),
        )

    def to_feature_vector(self, features: VulnerabilityFeatures) -> list:
        severity_score = self.SEVERITY_SCORES.get(features.severity, 0.1)
        age_normalized = min(features.cve_age_days / 3650.0, 1.0)
        cvss_normalized = features.cvss_score / 10.0
        fp_pattern_match = self._check_fp_patterns(features)
        known_fp_cve = 1.0 if features.cve_id in self.KNOWN_FP_CVES else 0.0

        return [
            cvss_normalized,
            age_normalized,
            severity_score,
            1.0 if features.exploit_available else 0.0,
            1.0 if features.fix_available else 0.0,
            min(features.num_reporting_tools / 5.0, 1.0),
            features.historical_fp_rate,
            1.0 if features.is_in_base_image else 0.0,
            1.0 if features.has_network_exposure else 0.0,
            fp_pattern_match,
            known_fp_cve,
        ]

    def _compute_age_days(self, date_str: str) -> int:
        if not date_str:
            return 0
        for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d", "%Y-%m-%dT%H:%M:%SZ"):
            try:
                pub_date = datetime.datetime.strptime(date_str, fmt)
                return (datetime.datetime.now() - pub_date).days
            except ValueError:
                continue
        return 0

    def _check_fp_patterns(self, features: VulnerabilityFeatures) -> float:
        text = f"{features.package_name} {features.description}".lower()
        for pattern in self.KNOWN_FP_PATTERNS:
            if pattern in text:
                return 1.0
        return 0.0
