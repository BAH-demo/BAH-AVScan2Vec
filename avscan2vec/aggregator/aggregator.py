import html
from typing import Dict, List, Optional

from .parsers import Finding, GrypeParser, TrivyParser, SonarQubeParser
from .deduplicator import Deduplicator, DeduplicatedFinding


class ScanAggregator:

    def __init__(self):
        self.grype_parser = GrypeParser()
        self.trivy_parser = TrivyParser()
        self.sonarqube_parser = SonarQubeParser()
        self.deduplicator = Deduplicator()
        self._all_findings: List[Finding] = []
        self._deduped: Optional[List[DeduplicatedFinding]] = None

    def ingest_grype(self, data: dict) -> int:
        findings = self.grype_parser.parse(data)
        self._all_findings.extend(findings)
        self._deduped = None
        return len(findings)

    def ingest_grype_file(self, filepath: str) -> int:
        findings = self.grype_parser.parse_file(filepath)
        self._all_findings.extend(findings)
        self._deduped = None
        return len(findings)

    def ingest_trivy(self, data: dict) -> int:
        findings = self.trivy_parser.parse(data)
        self._all_findings.extend(findings)
        self._deduped = None
        return len(findings)

    def ingest_trivy_file(self, filepath: str) -> int:
        findings = self.trivy_parser.parse_file(filepath)
        self._all_findings.extend(findings)
        self._deduped = None
        return len(findings)

    def ingest_sonarqube(self, data: dict) -> int:
        findings = self.sonarqube_parser.parse(data)
        self._all_findings.extend(findings)
        self._deduped = None
        return len(findings)

    def ingest_sonarqube_file(self, filepath: str) -> int:
        findings = self.sonarqube_parser.parse_file(filepath)
        self._all_findings.extend(findings)
        self._deduped = None
        return len(findings)

    def aggregate(self) -> List[DeduplicatedFinding]:
        self._deduped = self.deduplicator.deduplicate(self._all_findings)
        return self._deduped

    def get_disagreements(self) -> List[DeduplicatedFinding]:
        if self._deduped is None:
            self.aggregate()
        return self.deduplicator.find_disagreements(self._deduped)

    def get_single_tool_findings(self) -> List[DeduplicatedFinding]:
        if self._deduped is None:
            self.aggregate()
        return self.deduplicator.find_single_tool_findings(self._deduped)

    def get_summary(self) -> Dict:
        if self._deduped is None:
            self.aggregate()

        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "negligible": 0, "unknown": 0}
        for f in self._deduped:
            sev = f.severity if f.severity in severity_counts else "unknown"
            severity_counts[sev] += 1

        tool_counts: Dict[str, int] = {}
        for f in self._all_findings:
            tool_counts[f.source_tool] = tool_counts.get(f.source_tool, 0) + 1

        return {
            "total_raw_findings": len(self._all_findings),
            "total_unique_findings": len(self._deduped),
            "duplicates_removed": len(self._all_findings) - len(self._deduped),
            "severity_counts": severity_counts,
            "tool_counts": tool_counts,
            "disagreements": len(self.get_disagreements()),
            "single_tool_only": len(self.get_single_tool_findings()),
        }

    def to_html(self) -> str:
        if self._deduped is None:
            self.aggregate()

        summary = self.get_summary()
        disagreements = self.get_disagreements()

        rows = []
        for f in self._deduped:
            sev_class = f"severity-{f.severity}"
            disagreement_flag = " *" if f.has_disagreement else ""
            fixed = html.escape(f.fixed_version) if f.fixed_version else "No fix available"
            tools = ", ".join(f.reporting_tools)

            rows.append(f"""<tr class="{sev_class}">
    <td>{html.escape(f.cve_id)}</td>
    <td>{html.escape(f.severity.upper())}{disagreement_flag}</td>
    <td>{f.cvss_score:.1f}</td>
    <td>{html.escape(f.package_name)}</td>
    <td>{html.escape(f.package_version)}</td>
    <td>{fixed}</td>
    <td>{html.escape(tools)}</td>
    <td>{f.tool_count}</td>
</tr>""")

        disagreement_rows = []
        for f in disagreements:
            details = ", ".join(
                f"{tool}: {sev}" for tool, sev in f.severity_disagreements.items()
            )
            disagreement_rows.append(f"""<tr>
    <td>{html.escape(f.cve_id)}</td>
    <td>{html.escape(f.package_name)}</td>
    <td>{html.escape(details)}</td>
</tr>""")

        return f"""<!DOCTYPE html>
<html>
<head>
<title>Vulnerability Scan Report</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 20px; background: #f5f5f5; }}
h1 {{ color: #333; }}
h2 {{ color: #555; margin-top: 30px; }}
.summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin: 20px 0; }}
.summary-card {{ background: white; padding: 15px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
.summary-card .value {{ font-size: 2em; font-weight: bold; }}
.summary-card .label {{ color: #666; font-size: 0.9em; }}
table {{ width: 100%; border-collapse: collapse; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
th {{ background: #333; color: white; padding: 12px 8px; text-align: left; }}
td {{ padding: 10px 8px; border-bottom: 1px solid #eee; }}
tr:hover {{ background: #f0f0f0; }}
.severity-critical {{ border-left: 4px solid #d32f2f; }}
.severity-high {{ border-left: 4px solid #f57c00; }}
.severity-medium {{ border-left: 4px solid #fbc02d; }}
.severity-low {{ border-left: 4px solid #388e3c; }}
.severity-negligible {{ border-left: 4px solid #90a4ae; }}
.severity-unknown {{ border-left: 4px solid #bdbdbd; }}
</style>
</head>
<body>
<h1>Vulnerability Scan Report</h1>

<div class="summary">
    <div class="summary-card">
        <div class="value">{summary['total_raw_findings']}</div>
        <div class="label">Total Raw Findings</div>
    </div>
    <div class="summary-card">
        <div class="value">{summary['total_unique_findings']}</div>
        <div class="label">Unique Findings</div>
    </div>
    <div class="summary-card">
        <div class="value">{summary['duplicates_removed']}</div>
        <div class="label">Duplicates Removed</div>
    </div>
    <div class="summary-card">
        <div class="value">{summary['disagreements']}</div>
        <div class="label">Tool Disagreements</div>
    </div>
</div>

<h2>Severity Breakdown</h2>
<div class="summary">
    <div class="summary-card"><div class="value" style="color:#d32f2f">{summary['severity_counts']['critical']}</div><div class="label">Critical</div></div>
    <div class="summary-card"><div class="value" style="color:#f57c00">{summary['severity_counts']['high']}</div><div class="label">High</div></div>
    <div class="summary-card"><div class="value" style="color:#fbc02d">{summary['severity_counts']['medium']}</div><div class="label">Medium</div></div>
    <div class="summary-card"><div class="value" style="color:#388e3c">{summary['severity_counts']['low']}</div><div class="label">Low</div></div>
</div>

<h2>All Findings ({summary['total_unique_findings']})</h2>
<table>
<thead>
<tr><th>CVE</th><th>Severity</th><th>CVSS</th><th>Package</th><th>Version</th><th>Fix</th><th>Tools</th><th># Tools</th></tr>
</thead>
<tbody>
{"".join(rows)}
</tbody>
</table>

{"<h2>Tool Disagreements (" + str(len(disagreement_rows)) + ")</h2>" + '''
<table>
<thead>
<tr><th>CVE</th><th>Package</th><th>Severity by Tool</th></tr>
</thead>
<tbody>
''' + "".join(disagreement_rows) + """
</tbody>
</table>""" if disagreement_rows else ""}

</body>
</html>"""

    def reset(self) -> None:
        self._all_findings = []
        self._deduped = None
