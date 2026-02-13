from dataclasses import dataclass
from typing import Optional


@dataclass
class PriorityScore:
    total_score: float
    exploitability_score: float
    exposure_score: float
    business_criticality_score: float
    priority_label: str
    rank: int = 0


class PriorityScorer:

    SEVERITY_EXPLOITABILITY = {
        "critical": 1.0,
        "high": 0.8,
        "medium": 0.5,
        "low": 0.2,
        "negligible": 0.05,
        "unknown": 0.1,
    }

    def __init__(
        self,
        exploitability_weight: float = 0.4,
        exposure_weight: float = 0.35,
        business_weight: float = 0.25,
    ):
        self.exploitability_weight = exploitability_weight
        self.exposure_weight = exposure_weight
        self.business_weight = business_weight

    def score(
        self,
        severity: str = "unknown",
        cvss_score: float = 0.0,
        exploit_available: bool = False,
        fix_available: bool = False,
        has_network_exposure: bool = False,
        is_internet_facing: bool = False,
        num_affected_instances: int = 1,
        business_criticality: str = "medium",
        data_sensitivity: str = "low",
        is_in_production: bool = True,
    ) -> PriorityScore:
        exploitability = self._compute_exploitability(
            severity, cvss_score, exploit_available, fix_available
        )
        exposure = self._compute_exposure(
            has_network_exposure, is_internet_facing, num_affected_instances
        )
        business = self._compute_business_criticality(
            business_criticality, data_sensitivity, is_in_production
        )

        total = (
            self.exploitability_weight * exploitability
            + self.exposure_weight * exposure
            + self.business_weight * business
        )

        label = self._score_to_label(total)

        return PriorityScore(
            total_score=round(total, 4),
            exploitability_score=round(exploitability, 4),
            exposure_score=round(exposure, 4),
            business_criticality_score=round(business, 4),
            priority_label=label,
        )

    def score_batch(self, items: list) -> list:
        scored = []
        for item in items:
            ps = self.score(**item)
            scored.append(ps)

        scored.sort(key=lambda s: -s.total_score)
        for i, s in enumerate(scored):
            s.rank = i + 1
        return scored

    def _compute_exploitability(
        self,
        severity: str,
        cvss_score: float,
        exploit_available: bool,
        fix_available: bool,
    ) -> float:
        base = self.SEVERITY_EXPLOITABILITY.get(severity, 0.1)
        cvss_factor = cvss_score / 10.0

        score = 0.5 * base + 0.3 * cvss_factor
        if exploit_available:
            score += 0.2
        if not fix_available:
            score = min(score * 1.1, 1.0)

        return min(max(score, 0.0), 1.0)

    @staticmethod
    def _compute_exposure(
        has_network_exposure: bool,
        is_internet_facing: bool,
        num_affected_instances: int,
    ) -> float:
        score = 0.0
        if has_network_exposure:
            score += 0.35
        if is_internet_facing:
            score += 0.35
        instance_factor = min(num_affected_instances / 100.0, 0.3)
        score += instance_factor
        return min(max(score, 0.0), 1.0)

    @staticmethod
    def _compute_business_criticality(
        business_criticality: str,
        data_sensitivity: str,
        is_in_production: bool,
    ) -> float:
        crit_scores = {
            "critical": 1.0,
            "high": 0.75,
            "medium": 0.5,
            "low": 0.25,
        }
        sensitivity_scores = {
            "critical": 1.0,
            "high": 0.75,
            "medium": 0.5,
            "low": 0.25,
        }

        base = crit_scores.get(business_criticality, 0.5)
        sensitivity = sensitivity_scores.get(data_sensitivity, 0.25)

        score = 0.5 * base + 0.3 * sensitivity
        if is_in_production:
            score += 0.2

        return min(max(score, 0.0), 1.0)

    @staticmethod
    def _score_to_label(score: float) -> str:
        if score >= 0.8:
            return "P1-Critical"
        if score >= 0.6:
            return "P2-High"
        if score >= 0.4:
            return "P3-Medium"
        if score >= 0.2:
            return "P4-Low"
        return "P5-Informational"
