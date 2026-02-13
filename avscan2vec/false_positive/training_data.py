import json
import random
from typing import List, Optional


class TrainingDataGenerator:

    COMMON_PACKAGES = [
        ("openssl", "1.1.1k", "deb"),
        ("libssl1.1", "1.1.1f-1ubuntu2", "deb"),
        ("curl", "7.68.0", "deb"),
        ("zlib", "1.2.11", "deb"),
        ("glibc", "2.31", "deb"),
        ("busybox", "1.30.1", "deb"),
        ("golang.org/x/net", "0.0.0-20211112202133", "go"),
        ("golang.org/x/text", "0.3.7", "go"),
        ("django", "3.2.12", "pip"),
        ("flask", "2.0.1", "pip"),
        ("lodash", "4.17.21", "npm"),
        ("express", "4.17.1", "npm"),
        ("spring-core", "5.3.18", "maven"),
        ("log4j-core", "2.17.0", "maven"),
        ("linux-libc-dev", "5.4.0-100", "deb"),
        ("kernel-headers", "5.4.0", "rpm"),
    ]

    TRUE_POSITIVE_CVES = [
        ("CVE-2021-44228", 10.0, "critical", "log4j-core", True, True),
        ("CVE-2021-45046", 9.0, "critical", "log4j-core", True, True),
        ("CVE-2022-22965", 9.8, "critical", "spring-core", True, True),
        ("CVE-2023-44487", 7.5, "high", "golang.org/x/net", True, False),
        ("CVE-2021-3711", 9.8, "critical", "openssl", True, True),
        ("CVE-2023-0286", 7.4, "high", "openssl", False, True),
        ("CVE-2022-1292", 9.8, "critical", "openssl", True, True),
        ("CVE-2021-22945", 9.1, "critical", "curl", True, True),
        ("CVE-2023-38545", 9.8, "critical", "curl", True, True),
        ("CVE-2021-33574", 9.8, "critical", "glibc", True, True),
    ]

    FALSE_POSITIVE_CVES = [
        ("CVE-2022-27664", 7.5, "high", "golang.org/x/net", False, False),
        ("CVE-2022-41723", 7.5, "high", "golang.org/x/net", False, False),
        ("CVE-2020-1971", 5.9, "medium", "openssl", False, True),
        ("CVE-2021-23840", 7.5, "high", "openssl", False, True),
        ("CVE-2019-1563", 3.7, "low", "openssl", False, True),
        ("CVE-2022-0778", 7.5, "high", "openssl", False, True),
        ("CVE-2020-8169", 7.5, "high", "curl", False, True),
        ("CVE-2022-35252", 3.7, "low", "curl", False, True),
        ("CVE-2023-28321", 5.9, "medium", "curl", False, True),
        ("CVE-2021-4160", 5.9, "medium", "openssl", False, True),
    ]

    TOOL_NAMES = ["grype", "trivy", "anchore", "sonarqube", "snyk"]

    def __init__(self, seed: Optional[int] = None):
        if seed is not None:
            random.seed(seed)

    def generate(self, num_samples: int = 1000) -> List[dict]:
        samples = []
        num_tp = num_samples // 2
        num_fp = num_samples - num_tp

        for _ in range(num_tp):
            samples.append(self._generate_true_positive())
        for _ in range(num_fp):
            samples.append(self._generate_false_positive())

        random.shuffle(samples)
        return samples

    def generate_to_file(self, filepath: str, num_samples: int = 1000) -> int:
        samples = self.generate(num_samples)
        with open(filepath, "w") as f:
            for sample in samples:
                f.write(json.dumps(sample) + "\n")
        return len(samples)

    def _generate_true_positive(self) -> dict:
        cve_id, cvss, severity, pkg, exploit, fix = random.choice(
            self.TRUE_POSITIVE_CVES
        )
        pkg_info = self._find_package(pkg)
        num_tools = random.randint(2, 5)
        age_days = random.randint(30, 1000)

        return {
            "cve_id": cve_id,
            "cvss_score": cvss + random.uniform(-0.5, 0.5),
            "severity": severity,
            "package_name": pkg_info[0],
            "package_version": pkg_info[1],
            "package_type": pkg_info[2],
            "exploit_available": exploit,
            "fix_available": fix,
            "fixed_version": self._bump_version(pkg_info[1]) if fix else None,
            "published_date": self._random_date(age_days),
            "num_reporting_tools": num_tools,
            "historical_fp_rate": random.uniform(0.0, 0.15),
            "is_in_base_image": random.random() < 0.3,
            "has_network_exposure": random.random() < 0.6,
            "source_tool": random.choice(self.TOOL_NAMES),
            "description": f"Vulnerability in {pkg_info[0]} allows remote code execution",
            "label": 0,
        }

    def _generate_false_positive(self) -> dict:
        cve_id, cvss, severity, pkg, exploit, fix = random.choice(
            self.FALSE_POSITIVE_CVES
        )
        pkg_info = self._find_package(pkg)
        num_tools = random.randint(1, 2)
        age_days = random.randint(365, 3650)

        return {
            "cve_id": cve_id,
            "cvss_score": max(0, cvss + random.uniform(-2.0, 0.5)),
            "severity": severity,
            "package_name": pkg_info[0],
            "package_version": pkg_info[1],
            "package_type": pkg_info[2],
            "exploit_available": exploit,
            "fix_available": fix,
            "fixed_version": self._bump_version(pkg_info[1]) if fix else None,
            "published_date": self._random_date(age_days),
            "num_reporting_tools": num_tools,
            "historical_fp_rate": random.uniform(0.4, 0.95),
            "is_in_base_image": random.random() < 0.7,
            "has_network_exposure": random.random() < 0.2,
            "source_tool": random.choice(self.TOOL_NAMES),
            "description": f"Potential issue in {pkg_info[0]} - disputed or context-dependent",
            "label": 1,
        }

    def _find_package(self, name_prefix: str) -> tuple:
        for pkg_name, pkg_ver, pkg_type in self.COMMON_PACKAGES:
            if pkg_name.startswith(name_prefix) or name_prefix.startswith(pkg_name):
                return (pkg_name, pkg_ver, pkg_type)
        return (name_prefix, "1.0.0", "unknown")

    @staticmethod
    def _bump_version(version: str) -> str:
        parts = version.split(".")
        if parts and parts[-1].isdigit():
            parts[-1] = str(int(parts[-1]) + 1)
        return ".".join(parts)

    @staticmethod
    def _random_date(max_age_days: int) -> str:
        import datetime

        days_ago = random.randint(0, max_age_days)
        date = datetime.datetime.now() - datetime.timedelta(days=days_ago)
        return date.strftime("%Y-%m-%dT%H:%M:%S")
