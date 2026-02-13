import math
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .features import FeatureExtractor, VulnerabilityFeatures


@dataclass
class ClassificationResult:
    cve_id: str
    is_false_positive: bool
    confidence: float
    reasoning: List[str]
    features: VulnerabilityFeatures


class FalsePositiveClassifier:

    def __init__(
        self,
        weights: Optional[List[float]] = None,
        threshold: float = 0.5,
    ):
        self.feature_extractor = FeatureExtractor()
        self.threshold = threshold

        if weights is not None:
            self.weights = weights
        else:
            self.weights = [
                -0.35,
                0.20,
                -0.30,
                -0.25,
                -0.05,
                -0.20,
                0.30,
                0.15,
                -0.10,
                0.25,
                0.30,
            ]
        self.bias = 0.45

    def classify(self, vuln_data: dict) -> ClassificationResult:
        features = self.feature_extractor.extract(vuln_data)
        feature_vector = self.feature_extractor.to_feature_vector(features)
        raw_score = self._compute_score(feature_vector)
        fp_probability = self._sigmoid(raw_score)
        is_fp = fp_probability >= self.threshold
        reasoning = self._generate_reasoning(features, fp_probability)

        return ClassificationResult(
            cve_id=features.cve_id,
            is_false_positive=is_fp,
            confidence=round(fp_probability if is_fp else 1.0 - fp_probability, 4),
            reasoning=reasoning,
            features=features,
        )

    def classify_batch(self, vuln_data_list: List[dict]) -> List[ClassificationResult]:
        return [self.classify(v) for v in vuln_data_list]

    def _compute_score(self, feature_vector: List[float]) -> float:
        score = self.bias
        for w, f in zip(self.weights, feature_vector):
            score += w * f
        return score

    @staticmethod
    def _sigmoid(x: float) -> float:
        return 1.0 / (1.0 + math.exp(-max(min(x, 500), -500)))

    def _generate_reasoning(
        self, features: VulnerabilityFeatures, fp_probability: float
    ) -> List[str]:
        reasons: List[str] = []

        if features.cvss_score >= 7.0:
            reasons.append(
                f"High CVSS score ({features.cvss_score}) indicates likely true positive"
            )
        elif features.cvss_score <= 3.0 and features.cvss_score > 0:
            reasons.append(
                f"Low CVSS score ({features.cvss_score}) increases false positive likelihood"
            )

        if features.exploit_available:
            reasons.append("Known exploit exists - likely true positive")

        if features.cve_age_days > 1825:
            reasons.append(
                f"CVE is {features.cve_age_days} days old with no resolution - may be disputed or FP"
            )

        if features.num_reporting_tools == 1:
            reasons.append("Only reported by one tool - higher FP likelihood")
        elif features.num_reporting_tools >= 3:
            reasons.append(
                f"Reported by {features.num_reporting_tools} tools - likely true positive"
            )

        if features.is_in_base_image:
            reasons.append("Found in base image layer - common source of false positives")

        if features.historical_fp_rate > 0.5:
            reasons.append(
                f"Historical FP rate of {features.historical_fp_rate:.0%} for similar findings"
            )

        if features.cve_id in FeatureExtractor.KNOWN_FP_CVES:
            reasons.append("CVE is in known false positive database")

        pkg_desc = f"{features.package_name} {features.description}".lower()
        for pattern in FeatureExtractor.KNOWN_FP_PATTERNS:
            if pattern in pkg_desc:
                reasons.append(f"Package matches known FP pattern: {pattern}")
                break

        if not reasons:
            if fp_probability >= 0.5:
                reasons.append("Aggregate feature analysis suggests likely false positive")
            else:
                reasons.append("Aggregate feature analysis suggests likely true positive")

        return reasons

    def update_weights(self, weights: List[float], bias: float) -> None:
        self.weights = weights
        self.bias = bias

    def get_model_params(self) -> Tuple[List[float], float]:
        return self.weights, self.bias
