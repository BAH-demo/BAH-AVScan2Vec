from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .parsers import Finding


@dataclass
class DeduplicatedFinding:
    cve_id: str
    package_name: str
    severity: str
    cvss_score: float
    description: str
    package_version: str
    fixed_version: Optional[str]
    package_type: str
    reporting_tools: List[str] = field(default_factory=list)
    tool_count: int = 0
    severity_disagreements: Dict[str, str] = field(default_factory=dict)
    all_urls: List[str] = field(default_factory=list)

    @property
    def has_disagreement(self) -> bool:
        severities = set(self.severity_disagreements.values())
        return len(severities) > 1


class Deduplicator:

    SEVERITY_ORDER = {
        "critical": 5,
        "high": 4,
        "medium": 3,
        "low": 2,
        "negligible": 1,
        "unknown": 0,
    }

    def deduplicate(self, findings: List[Finding]) -> List[DeduplicatedFinding]:
        grouped: Dict[str, List[Finding]] = defaultdict(list)
        for finding in findings:
            grouped[finding.unique_key].append(finding)

        deduped = []
        for key, group in grouped.items():
            deduped.append(self._merge_findings(group))

        deduped.sort(
            key=lambda f: (
                -self.SEVERITY_ORDER.get(f.severity, 0),
                -f.cvss_score,
                -f.tool_count,
            )
        )
        return deduped

    def _merge_findings(self, findings: List[Finding]) -> DeduplicatedFinding:
        best = max(
            findings,
            key=lambda f: (
                self.SEVERITY_ORDER.get(f.severity, 0),
                f.cvss_score,
            ),
        )

        reporting_tools = list({f.source_tool for f in findings})
        severity_map = {f.source_tool: f.severity for f in findings}

        all_urls: List[str] = []
        seen_urls: set = set()
        for f in findings:
            for url in f.urls:
                if url not in seen_urls:
                    all_urls.append(url)
                    seen_urls.add(url)

        fixed_version = None
        for f in findings:
            if f.fixed_version:
                fixed_version = f.fixed_version
                break

        description = best.description
        if not description:
            for f in findings:
                if f.description:
                    description = f.description
                    break

        return DeduplicatedFinding(
            cve_id=best.cve_id,
            package_name=best.package_name,
            severity=best.severity,
            cvss_score=best.cvss_score,
            description=description,
            package_version=best.package_version,
            fixed_version=fixed_version,
            package_type=best.package_type,
            reporting_tools=reporting_tools,
            tool_count=len(reporting_tools),
            severity_disagreements=severity_map,
            all_urls=all_urls,
        )

    def find_disagreements(
        self, findings: List[DeduplicatedFinding]
    ) -> List[DeduplicatedFinding]:
        return [f for f in findings if f.has_disagreement]

    def find_single_tool_findings(
        self, findings: List[DeduplicatedFinding]
    ) -> List[DeduplicatedFinding]:
        return [f for f in findings if f.tool_count == 1]
