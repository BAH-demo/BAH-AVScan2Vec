import argparse
import sys

from .aggregator import ScanAggregator


def main():
    parser = argparse.ArgumentParser(
        description="Aggregate vulnerability scan results from multiple tools"
    )
    parser.add_argument("--grype", nargs="*", default=[], help="Grype JSON result file(s)")
    parser.add_argument("--trivy", nargs="*", default=[], help="Trivy JSON result file(s)")
    parser.add_argument("--sonarqube", nargs="*", default=[], help="SonarQube JSON result file(s)")
    parser.add_argument("--output", default=None, help="Output file path (HTML report)")
    parser.add_argument("--format", choices=["html", "summary"], default="html", help="Output format")
    args = parser.parse_args()

    if not args.grype and not args.trivy and not args.sonarqube:
        parser.error("At least one scan result file is required (--grype, --trivy, or --sonarqube)")

    aggregator = ScanAggregator()

    for filepath in args.grype:
        count = aggregator.ingest_grype_file(filepath)
        print(f"[+] Ingested {count} findings from Grype: {filepath}")

    for filepath in args.trivy:
        count = aggregator.ingest_trivy_file(filepath)
        print(f"[+] Ingested {count} findings from Trivy: {filepath}")

    for filepath in args.sonarqube:
        count = aggregator.ingest_sonarqube_file(filepath)
        print(f"[+] Ingested {count} findings from SonarQube: {filepath}")

    results = aggregator.aggregate()
    summary = aggregator.get_summary()

    print(f"\n[+] Aggregation Summary:")
    print(f"    Total raw findings:    {summary['total_raw_findings']}")
    print(f"    Unique findings:       {summary['total_unique_findings']}")
    print(f"    Duplicates removed:    {summary['duplicates_removed']}")
    print(f"    Tool disagreements:    {summary['disagreements']}")
    print(f"    Single-tool findings:  {summary['single_tool_only']}")
    print(f"\n    Severity breakdown:")
    for sev, count in summary["severity_counts"].items():
        if count > 0:
            print(f"      {sev.upper():15s} {count}")

    if args.format == "html" and args.output:
        html_content = aggregator.to_html()
        with open(args.output, "w") as f:
            f.write(html_content)
        print(f"\n[+] HTML report written to {args.output}")
    elif args.output:
        import json

        output_data = {
            "summary": summary,
            "findings": [
                {
                    "cve_id": f.cve_id,
                    "package_name": f.package_name,
                    "severity": f.severity,
                    "cvss_score": f.cvss_score,
                    "package_version": f.package_version,
                    "fixed_version": f.fixed_version,
                    "reporting_tools": f.reporting_tools,
                    "tool_count": f.tool_count,
                    "has_disagreement": f.has_disagreement,
                }
                for f in results
            ],
        }
        with open(args.output, "w") as f:
            json.dump(output_data, f, indent=2)
        print(f"\n[+] Summary report written to {args.output}")


if __name__ == "__main__":
    main()
