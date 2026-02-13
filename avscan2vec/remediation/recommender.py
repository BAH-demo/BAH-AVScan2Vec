from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .priority import PriorityScorer, PriorityScore


@dataclass
class RemediationAction:
    cve_id: str
    package_name: str
    package_version: str
    severity: str
    action_type: str
    description: str
    priority: PriorityScore
    upgrade_target: Optional[str] = None
    workaround: Optional[str] = None
    risk_acceptance_template: Optional[str] = None
    references: List[str] = field(default_factory=list)


COMMON_WORKAROUNDS: Dict[str, str] = {
    "openssl": "Restrict TLS versions and cipher suites; use network segmentation to limit exposure",
    "curl": "Use wget as an alternative; restrict outbound network access; apply WAF rules",
    "glibc": "Use container isolation; restrict process capabilities with seccomp/AppArmor",
    "log4j": "Set log4j2.formatMsgNoLookups=true; remove JndiLookup class from classpath",
    "spring": "Disable debug endpoints; restrict ClassLoader access; apply WAF rules for Spring4Shell patterns",
    "lodash": "Replace vulnerable functions with native JS equivalents; use lodash-es with tree shaking",
    "express": "Apply helmet middleware; restrict HTTP methods; enable rate limiting",
    "django": "Enable CSRF protection; restrict DEBUG mode; apply security middleware",
    "flask": "Disable debug mode in production; apply Talisman for security headers",
    "golang.org/x/net": "Restrict HTTP/2 concurrent streams; apply rate limiting at load balancer",
    "linux-libc-dev": "Typically a false positive in container scans; verify against running kernel version",
    "kernel-headers": "Development dependency only; remove from production images",
}


class RemediationRecommender:

    def __init__(self, priority_scorer: Optional[PriorityScorer] = None):
        self.priority_scorer = priority_scorer or PriorityScorer()

    def recommend(
        self,
        cve_id: str,
        package_name: str,
        package_version: str,
        severity: str = "unknown",
        cvss_score: float = 0.0,
        fixed_version: Optional[str] = None,
        exploit_available: bool = False,
        has_network_exposure: bool = False,
        is_internet_facing: bool = False,
        business_criticality: str = "medium",
        data_sensitivity: str = "low",
        is_in_production: bool = True,
        num_affected_instances: int = 1,
        references: Optional[List[str]] = None,
    ) -> RemediationAction:
        priority = self.priority_scorer.score(
            severity=severity,
            cvss_score=cvss_score,
            exploit_available=exploit_available,
            fix_available=bool(fixed_version),
            has_network_exposure=has_network_exposure,
            is_internet_facing=is_internet_facing,
            num_affected_instances=num_affected_instances,
            business_criticality=business_criticality,
            data_sensitivity=data_sensitivity,
            is_in_production=is_in_production,
        )

        if fixed_version:
            action = self._build_upgrade_action(
                cve_id, package_name, package_version, severity,
                fixed_version, priority, references,
            )
        elif severity in ("low", "negligible") and not exploit_available:
            action = self._build_risk_acceptance(
                cve_id, package_name, package_version, severity,
                priority, references,
            )
        else:
            action = self._build_workaround_action(
                cve_id, package_name, package_version, severity,
                priority, references,
            )

        return action

    def recommend_batch(self, vulns: List[dict]) -> List[RemediationAction]:
        actions = [self.recommend(**v) for v in vulns]
        actions.sort(key=lambda a: -a.priority.total_score)
        for i, a in enumerate(actions):
            a.priority.rank = i + 1
        return actions

    def _build_upgrade_action(
        self,
        cve_id: str,
        package_name: str,
        package_version: str,
        severity: str,
        fixed_version: str,
        priority: PriorityScore,
        references: Optional[List[str]],
    ) -> RemediationAction:
        return RemediationAction(
            cve_id=cve_id,
            package_name=package_name,
            package_version=package_version,
            severity=severity,
            action_type="upgrade",
            description=f"Upgrade {package_name} from {package_version} to {fixed_version}",
            priority=priority,
            upgrade_target=fixed_version,
            references=references or [],
        )

    def _build_workaround_action(
        self,
        cve_id: str,
        package_name: str,
        package_version: str,
        severity: str,
        priority: PriorityScore,
        references: Optional[List[str]],
    ) -> RemediationAction:
        workaround = self._find_workaround(package_name)
        return RemediationAction(
            cve_id=cve_id,
            package_name=package_name,
            package_version=package_version,
            severity=severity,
            action_type="workaround",
            description=f"No fix available for {cve_id} in {package_name}. Apply workaround.",
            priority=priority,
            workaround=workaround,
            references=references or [],
        )

    def _build_risk_acceptance(
        self,
        cve_id: str,
        package_name: str,
        package_version: str,
        severity: str,
        priority: PriorityScore,
        references: Optional[List[str]],
    ) -> RemediationAction:
        template = self._generate_risk_template(
            cve_id, package_name, package_version, severity
        )
        return RemediationAction(
            cve_id=cve_id,
            package_name=package_name,
            package_version=package_version,
            severity=severity,
            action_type="risk_acceptance",
            description=f"Low-severity {cve_id} in {package_name} - risk acceptance recommended",
            priority=priority,
            risk_acceptance_template=template,
            references=references or [],
        )

    @staticmethod
    def _find_workaround(package_name: str) -> str:
        pkg_lower = package_name.lower()
        for key, workaround in COMMON_WORKAROUNDS.items():
            if key in pkg_lower or pkg_lower in key:
                return workaround
        return (
            "No specific workaround available. Consider: "
            "(1) Network segmentation to limit exposure, "
            "(2) Web Application Firewall rules, "
            "(3) Runtime application self-protection (RASP), "
            "(4) Monitor for exploit attempts via SIEM/IDS"
        )

    @staticmethod
    def _generate_risk_template(
        cve_id: str,
        package_name: str,
        package_version: str,
        severity: str,
    ) -> str:
        return f"""RISK ACCEPTANCE FORM
====================
Vulnerability: {cve_id}
Package: {package_name} {package_version}
Severity: {severity.upper()}

Justification:
- This vulnerability is rated {severity} severity
- No known exploits in the wild
- Compensating controls are in place
- The affected component has limited exposure

Accepted By: ____________________
Date: ____________________
Review Date: ____________________
Expiration: 90 days from acceptance

Compensating Controls:
1. Network access restrictions applied
2. Monitoring and alerting configured
3. Regular vulnerability reassessment scheduled"""
