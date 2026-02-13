import json
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class Finding:
    cve_id: str
    severity: str
    package_name: str
    package_version: str
    fixed_version: Optional[str]
    source_tool: str
    cvss_score: float = 0.0
    description: str = ""
    package_type: str = ""
    installed_version: str = ""
    data_source: str = ""
    urls: list = field(default_factory=list)

    @property
    def unique_key(self) -> str:
        return f"{self.cve_id}:{self.package_name}"


class GrypeParser:

    TOOL_NAME = "grype"

    def parse_file(self, filepath: str) -> List[Finding]:
        with open(filepath, "r") as f:
            data = json.load(f)
        return self.parse(data)

    def parse(self, data: dict) -> List[Finding]:
        findings = []
        matches = data.get("matches", [])
        for match in matches:
            vuln = match.get("vulnerability", {})
            artifact = match.get("artifact", {})

            cve_id = vuln.get("id", "")
            severity = vuln.get("severity", "Unknown").lower()
            cvss_score = self._extract_cvss(vuln)
            description = vuln.get("description", "")
            urls = vuln.get("urls", [])
            data_source = vuln.get("dataSource", "")

            pkg_name = artifact.get("name", "")
            pkg_version = artifact.get("version", "")
            pkg_type = artifact.get("type", "")

            fixed_version = None
            fix_data = vuln.get("fix", {})
            if fix_data.get("state") == "fixed":
                versions = fix_data.get("versions", [])
                if versions:
                    fixed_version = versions[0]

            findings.append(Finding(
                cve_id=cve_id,
                severity=severity,
                package_name=pkg_name,
                package_version=pkg_version,
                fixed_version=fixed_version,
                source_tool=self.TOOL_NAME,
                cvss_score=cvss_score,
                description=description,
                package_type=pkg_type,
                installed_version=pkg_version,
                data_source=data_source,
                urls=urls,
            ))
        return findings

    @staticmethod
    def _extract_cvss(vuln: dict) -> float:
        for cvss_entry in vuln.get("cvss", []):
            metrics = cvss_entry.get("metrics", {})
            if "baseScore" in metrics:
                return float(metrics["baseScore"])
        return 0.0


class TrivyParser:

    TOOL_NAME = "trivy"

    def parse_file(self, filepath: str) -> List[Finding]:
        with open(filepath, "r") as f:
            data = json.load(f)
        return self.parse(data)

    def parse(self, data: dict) -> List[Finding]:
        findings = []
        results = data.get("Results", [])
        for result in results:
            vulns = result.get("Vulnerabilities", [])
            if vulns is None:
                continue
            target = result.get("Target", "")
            target_type = result.get("Type", "")

            for vuln in vulns:
                cve_id = vuln.get("VulnerabilityID", "")
                severity = vuln.get("Severity", "UNKNOWN").lower()
                pkg_name = vuln.get("PkgName", "")
                pkg_version = vuln.get("InstalledVersion", "")
                fixed_version = vuln.get("FixedVersion")
                description = vuln.get("Description", "")
                cvss_score = self._extract_cvss(vuln)
                urls = []
                primary_url = vuln.get("PrimaryURL", "")
                if primary_url:
                    urls.append(primary_url)
                urls.extend(vuln.get("References", []))

                findings.append(Finding(
                    cve_id=cve_id,
                    severity=severity,
                    package_name=pkg_name,
                    package_version=pkg_version,
                    fixed_version=fixed_version if fixed_version else None,
                    source_tool=self.TOOL_NAME,
                    cvss_score=cvss_score,
                    description=description,
                    package_type=target_type,
                    installed_version=pkg_version,
                    data_source=target,
                    urls=urls,
                ))
        return findings

    @staticmethod
    def _extract_cvss(vuln: dict) -> float:
        cvss_data = vuln.get("CVSS", {})
        for source_data in cvss_data.values():
            if "V3Score" in source_data:
                return float(source_data["V3Score"])
        return 0.0


class SonarQubeParser:

    TOOL_NAME = "sonarqube"

    SEVERITY_MAP = {
        "BLOCKER": "critical",
        "CRITICAL": "high",
        "MAJOR": "medium",
        "MINOR": "low",
        "INFO": "negligible",
    }

    def parse_file(self, filepath: str) -> List[Finding]:
        with open(filepath, "r") as f:
            data = json.load(f)
        return self.parse(data)

    def parse(self, data: dict) -> List[Finding]:
        findings = []
        issues = data.get("issues", [])
        for issue in issues:
            rule = issue.get("rule", "")
            message = issue.get("message", "")
            severity = issue.get("severity", "MINOR")
            component = issue.get("component", "")

            cve_id = self._extract_cve(rule, message)
            mapped_severity = self.SEVERITY_MAP.get(severity, "unknown")

            pkg_name = component.split(":")[-1] if ":" in component else component

            findings.append(Finding(
                cve_id=cve_id,
                severity=mapped_severity,
                package_name=pkg_name,
                package_version="",
                fixed_version=None,
                source_tool=self.TOOL_NAME,
                cvss_score=0.0,
                description=message,
                package_type="sonarqube",
                installed_version="",
                data_source=component,
            ))
        return findings

    @staticmethod
    def _extract_cve(rule: str, message: str) -> str:
        import re

        for text in (rule, message):
            match = re.search(r"CVE-\d{4}-\d{4,}", text)
            if match:
                return match.group(0)
        return rule
