import argparse
import json
import sys

from .recommender import RemediationRecommender


def main():
    parser = argparse.ArgumentParser(
        description="Generate remediation recommendations for vulnerabilities"
    )
    parser.add_argument("input", help="Input JSON/JSONL file with vulnerability data")
    parser.add_argument("--output", default=None, help="Output file path")
    parser.add_argument("--business-criticality", default="medium",
                        choices=["critical", "high", "medium", "low"],
                        help="Business criticality of affected system")
    parser.add_argument("--production", action="store_true", default=True,
                        help="System is in production")
    args = parser.parse_args()

    recommender = RemediationRecommender()
    vulns = []
    with open(args.input, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            vulns.append(json.loads(line))

    actions = []
    for vuln in vulns:
        action = recommender.recommend(
            cve_id=vuln.get("cve_id", "UNKNOWN"),
            package_name=vuln.get("package_name", ""),
            package_version=vuln.get("package_version", ""),
            severity=vuln.get("severity", "unknown"),
            cvss_score=vuln.get("cvss_score", 0.0),
            fixed_version=vuln.get("fixed_version"),
            exploit_available=vuln.get("exploit_available", False),
            has_network_exposure=vuln.get("has_network_exposure", False),
            business_criticality=args.business_criticality,
            is_in_production=args.production,
        )
        actions.append(action)

    actions.sort(key=lambda a: -a.priority.total_score)
    for i, a in enumerate(actions):
        a.priority.rank = i + 1

    print(f"[+] Generated {len(actions)} remediation recommendations:")
    action_types = {}
    for a in actions:
        action_types[a.action_type] = action_types.get(a.action_type, 0) + 1
    for atype, count in action_types.items():
        print(f"    {atype:20s} {count}")

    if args.output:
        output_data = []
        for a in actions:
            output_data.append({
                "cve_id": a.cve_id,
                "package": f"{a.package_name}@{a.package_version}",
                "severity": a.severity,
                "action_type": a.action_type,
                "description": a.description,
                "priority_score": a.priority.total_score,
                "priority_label": a.priority.priority_label,
                "rank": a.priority.rank,
                "upgrade_target": a.upgrade_target,
                "workaround": a.workaround,
            })
        with open(args.output, "w") as f:
            json.dump(output_data, f, indent=2)
        print(f"\n[+] Recommendations written to {args.output}")
    else:
        print("\n[+] Recommendations (ordered by priority):")
        for a in actions:
            print(f"    [{a.priority.priority_label}] {a.cve_id} in {a.package_name}")
            print(f"      Action: {a.description}")
            if a.upgrade_target:
                print(f"      Upgrade to: {a.upgrade_target}")
            if a.workaround:
                print(f"      Workaround: {a.workaround}")


if __name__ == "__main__":
    main()
