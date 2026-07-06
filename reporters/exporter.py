import csv
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import List

from core.models import AuditFinding

# Configure module-level logger
logger = logging.getLogger(__name__)

# ==============================================================================
# CONFIGURATION
# ==============================================================================

# Column order in the exported file — mirrors the real audit report format
EXPORT_COLUMNS = [
    "api_name",
    "layer",
    "category",
    "check",
    "status",
    "severity",
    "finding_note",
    "recommendation",
]

# Severity order for sorting findings in the report (most critical first)
SEVERITY_ORDER = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Info": 4,
}


# ==============================================================================
# INTERNAL HELPERS
# ==============================================================================

def _sort_findings(findings: List[AuditFinding]) -> List[AuditFinding]:
    """
    Sorts findings by severity (Critical first) and then by api_name alphabetically.

    Args:
        findings: The unsorted list of AuditFinding objects.

    Returns:
        A new sorted list of AuditFinding objects.
    """
    return sorted(
        findings,
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 99),
            f.api_name.lower()
        )
    )


def _generate_output_path(output_dir: Path, api_name: str, extension: str) -> Path:
    """
    Generates a timestamped output file path.

    Args:
        output_dir: The directory where the file will be saved.
        api_name: The name of the API being audited.
        extension: The file extension (e.g., 'csv', 'tsv', 'json').

    Returns:
        A Path object pointing to the output file.
    """
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"audit_{api_name}_{timestamp}.{extension}"
    return output_dir / filename


# ==============================================================================
# EXPORTERS
# ==============================================================================

def export_to_csv(
    findings: List[AuditFinding],
    api_name: str,
    output_dir: Path = Path("reports")
) -> Path:
    """
    Exports audit findings to a CSV file.
    Findings are sorted by severity before export.

    Args:
        findings: The list of AuditFinding objects to export.
        api_name: The name of the API being audited.
        output_dir: The directory where the CSV file will be saved.

    Returns:
        The Path to the generated CSV file.

    Raises:
        OSError: If the output directory cannot be created or the file cannot be written.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = _generate_output_path(output_dir, api_name, "csv")
    sorted_findings = _sort_findings(findings)

    try:
        with open(output_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=EXPORT_COLUMNS)
            writer.writeheader()
            for finding in sorted_findings:
                writer.writerow({
                    col: getattr(finding, col, "") for col in EXPORT_COLUMNS
                })

        logger.info(f"CSV report exported: {output_path} ({len(findings)} findings)")
        return output_path

    except OSError as e:
        logger.error(f"Failed to write CSV report to '{output_path}': {e}")
        raise


def export_to_tsv(
    findings: List[AuditFinding],
    api_name: str,
    output_dir: Path = Path("reports")
) -> Path:
    """
    Exports audit findings to a TSV (Tab-Separated Values) file.
    TSV is directly pasteable into Excel and Google Sheets without import wizards.
    Findings are sorted by severity before export.

    Args:
        findings: The list of AuditFinding objects to export.
        api_name: The name of the API being audited.
        output_dir: The directory where the TSV file will be saved.

    Returns:
        The Path to the generated TSV file.

    Raises:
        OSError: If the output directory cannot be created or the file cannot be written.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = _generate_output_path(output_dir, api_name, "tsv")
    sorted_findings = _sort_findings(findings)

    try:
        with open(output_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=EXPORT_COLUMNS, delimiter="\t")
            writer.writeheader()
            for finding in sorted_findings:
                writer.writerow({
                    col: getattr(finding, col, "") for col in EXPORT_COLUMNS
                })

        logger.info(f"TSV report exported: {output_path} ({len(findings)} findings)")
        return output_path

    except OSError as e:
        logger.error(f"Failed to write TSV report to '{output_path}': {e}")
        raise


def export_to_json(
    findings: List[AuditFinding],
    api_name: str,
    output_dir: Path = Path("reports")
) -> Path:
    """
    Exports audit findings to a JSON file.
    Useful for further programmatic processing or integration with other tools.
    Findings are sorted by severity before export.

    Args:
        findings: The list of AuditFinding objects to export.
        api_name: The name of the API being audited.
        output_dir: The directory where the JSON file will be saved.

    Returns:
        The Path to the generated JSON file.

    Raises:
        OSError: If the output directory cannot be created or the file cannot be written.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = _generate_output_path(output_dir, api_name, "json")
    sorted_findings = _sort_findings(findings)

    try:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "api_name": api_name,
                    "generated_at": datetime.now().isoformat(),
                    "total_findings": len(sorted_findings),
                    "severity_summary": _build_severity_summary(sorted_findings),
                    "findings": [f.model_dump() for f in sorted_findings]
                },
                f,
                indent=2,
                ensure_ascii=False
            )

        logger.info(f"JSON report exported: {output_path} ({len(findings)} findings)")
        return output_path

    except OSError as e:
        logger.error(f"Failed to write JSON report to '{output_path}': {e}")
        raise


def _build_severity_summary(findings: List[AuditFinding]) -> dict:
    """
    Builds a summary dictionary counting findings per severity level.

    Args:
        findings: The list of AuditFinding objects.

    Returns:
        A dictionary mapping severity levels to their counts.
    """
    summary = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        if finding.severity in summary:
            summary[finding.severity] += 1
    return summary


# ==============================================================================
# PRINT SUMMARY
# ==============================================================================

def print_summary(findings: List[AuditFinding], api_name: str) -> None:
    """
    Prints a human-readable summary of the audit findings to stdout.

    Args:
        findings: The list of AuditFinding objects.
        api_name: The name of the API being audited.
    """
    sorted_findings = _sort_findings(findings)
    summary = _build_severity_summary(sorted_findings)

    print(f"\n{'='*60}")
    print(f"  AUDIT REPORT SUMMARY — {api_name.upper()}")
    print(f"{'='*60}")
    print(f"  Total findings: {len(findings)}")
    print(f"  {'─'*40}")
    for severity, count in summary.items():
        if count > 0:
            print(f"  {severity:<12}: {count} finding(s)")
    print(f"{'='*60}\n")

    for i, finding in enumerate(sorted_findings, 1):
        print(f"  [{i:02d}] [{finding.severity.upper():<8}] [{finding.category}]")
        print(f"        Check : {finding.check}")
        print(f"        Note  : {finding.finding_note[:120]}...")
        print(f"        Fix   : {finding.recommendation[:120]}...")
        print()





# --- Quick validation block ---
if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")

    # Sample findings simulating what the AI engine would produce
    test_findings = [
        AuditFinding(
            api_name="account-prc-api",
            layer="Process",
            category="Security",
            check="Plaintext credential in YAML config",
            status="Open",
            severity="Critical",
            finding_note="The keystore password is stored in plaintext in config-dev.yaml.",
            recommendation="Encrypt all sensitive values using Mule Secure Configuration Properties with AES-256."
        ),
        AuditFinding(
            api_name="account-prc-api",
            layer="Process",
            category="Error Handling",
            check="Missing flow error-handler",
            status="Open",
            severity="High",
            finding_note="Flow 'getAccountFlow' does not define an error-handler.",
            recommendation="Define a shared error-handler.xml and reference it in every flow."
        ),
        AuditFinding(
            api_name="account-prc-api",
            layer="Process",
            category="Logging",
            check="Logger missing category attribute",
            status="Open",
            severity="High",
            finding_note="6 loggers are missing the category attribute in account-prc-api.xml.",
            recommendation="Add category attribute using the fully qualified flow name."
        ),
        AuditFinding(
            api_name="account-prc-api",
            layer="Process",
            category="Best Practice",
            check="HTTP Listener without TLS",
            status="Open",
            severity="Medium",
            finding_note="HTTP Listener exposed over plain HTTP on port 8081.",
            recommendation="Configure TLS context or enforce HTTPS at the DLB level."
        ),
    ]

    print(f"\n{'='*55}")
    print(f"  MuleSoft Local Auditor — Exporter Test")
    print(f"{'='*55}\n")

    # Test all three export formats
    csv_path = export_to_csv(test_findings, "account-prc-api")
    tsv_path = export_to_tsv(test_findings, "account-prc-api")
    json_path = export_to_json(test_findings, "account-prc-api")

    print(f"\n✅ Reports generated:")
    print(f"   CSV  → {csv_path}")
    print(f"   TSV  → {tsv_path}")
    print(f"   JSON → {json_path}")

    # Print summary to stdout
    print_summary(test_findings, "account-prc-api")