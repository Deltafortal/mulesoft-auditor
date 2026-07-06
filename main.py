import argparse
import logging
import sys
from pathlib import Path
from typing import List

from core.models import AuditFinding, Fact
from parsers.scanner import scan_project
from parsers.xml_parser import parse_xml_file
from parsers.prop_parser import parse_properties_file, parse_yaml_file
from ai_engine.ollama_client import analyze_facts
from reporters.exporter import export_to_csv, export_to_tsv, export_to_json, print_summary

# ==============================================================================
# LOGGING SETUP
# ==============================================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
    ]
)
logger = logging.getLogger(__name__)


# ==============================================================================
# PIPELINE STAGES
# ==============================================================================

def stage_scan(project_path: str) -> dict:
    """
    Stage 1: Scans the project directory and categorizes all relevant files.

    Args:
        project_path: Path to the root of the MuleSoft project.

    Returns:
        A dictionary of categorized file paths.
    """
    logger.info("=" * 60)
    logger.info("STAGE 1 — Project Scan")
    logger.info("=" * 60)

    discovered = scan_project(project_path)

    total = sum(len(files) for files in discovered.values())
    if total == 0:
        logger.warning("No supported files found in the project directory.")

    return discovered


def stage_parse(discovered_files: dict) -> List[Fact]:
    """
    Stage 2: Runs all deterministic parsers against the discovered files
    and collects all Facts.

    Args:
        discovered_files: The categorized file dictionary from stage_scan.

    Returns:
        A flat list of all Facts discovered across all files.
    """
    logger.info("=" * 60)
    logger.info("STAGE 2 — Deterministic Parsing")
    logger.info("=" * 60)

    all_facts: List[Fact] = []

    # Parse XML files
    for xml_file in discovered_files.get("mule_xml", []):
        facts = parse_xml_file(xml_file)
        all_facts.extend(facts)

    # Parse .properties files
    for props_file in discovered_files.get("config_properties", []):
        facts = parse_properties_file(props_file)
        all_facts.extend(facts)

    # Parse .yaml / .yml files
    for yaml_file in discovered_files.get("config_yaml", []):
        facts = parse_yaml_file(yaml_file)
        all_facts.extend(facts)

    logger.info(f"Total facts extracted: {len(all_facts)}")
    return all_facts


def stage_analyze(facts: List[Fact], api_name: str) -> List[AuditFinding]:
    """
    Stage 3: Sends all Facts to the AI engine (Ollama) for analysis
    and returns validated AuditFindings.

    Args:
        facts: The list of Facts produced by stage_parse.
        api_name: The name of the API being audited.

    Returns:
        A list of validated AuditFinding objects.
    """
    logger.info("=" * 60)
    logger.info("STAGE 3 — AI Analysis (Ollama)")
    logger.info("=" * 60)

    if not facts:
        logger.warning("No facts to analyze. Skipping AI stage.")
        return []

    findings = analyze_facts(facts, api_name)
    logger.info(f"Total findings generated: {len(findings)}")
    return findings


def stage_export(
    findings: List[AuditFinding],
    api_name: str,
    output_dir: Path,
    formats: List[str]
) -> None:
    """
    Stage 4: Exports the audit findings to the requested formats
    and prints a summary to stdout.

    Args:
        findings: The list of AuditFinding objects from stage_analyze.
        api_name: The name of the API being audited.
        output_dir: The directory where reports will be saved.
        formats: List of export formats requested (e.g., ['csv', 'tsv', 'json']).
    """
    logger.info("=" * 60)
    logger.info("STAGE 4 — Export")
    logger.info("=" * 60)

    if not findings:
        logger.warning("No findings to export.")
        print_summary(findings, api_name)
        return

    export_map = {
        "csv": export_to_csv,
        "tsv": export_to_tsv,
        "json": export_to_json,
    }

    for fmt in formats:
        if fmt in export_map:
            output_path = export_map[fmt](findings, api_name, output_dir)
            logger.info(f"Report saved: {output_path}")
        else:
            logger.warning(f"Unknown export format '{fmt}' — skipping.")

    print_summary(findings, api_name)
# ==============================================================================
# CLI ARGUMENT PARSER
# ==============================================================================

def build_arg_parser() -> argparse.ArgumentParser:
    """
    Builds the CLI argument parser for the MuleSoft Local Auditor.

    Returns:
        A configured ArgumentParser instance.
    """
    parser = argparse.ArgumentParser(
        prog="mulesoft-auditor",
        description="MuleSoft Local Auditor — Offline static analysis tool for MuleSoft projects.",
        formatter_class=argparse.RawTextHelpFormatter
    )

    parser.add_argument(
        "project_path",
        type=str,
        help="Path to the root of the unzipped MuleSoft project to audit."
    )

    parser.add_argument(
        "--api-name",
        type=str,
        default=None,
        help=(
            "Name of the API being audited (e.g., 'account-prc-api').\n"
            "If not provided, the project directory name will be used."
        )
    )

    parser.add_argument(
        "--output-dir",
        type=str,
        default="reports",
        help="Directory where audit reports will be saved. Default: ./reports"
    )

    parser.add_argument(
        "--format",
        type=str,
        nargs="+",
        choices=["csv", "tsv", "json"],
        default=["tsv"],
        help=(
            "Export format(s) for the audit report.\n"
            "Choices: csv, tsv, json. Default: tsv\n"
            "Example: --format csv json"
        )
    )

    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable DEBUG level logging for detailed output."
    )

    parser.add_argument(
        "--no-ai",
        action="store_true",
        help=(
            "Skip the AI analysis stage and only output raw Facts as JSON.\n"
            "Useful for debugging the parser output without needing Ollama."
        )
    )

    return parser


# ==============================================================================
# ENTRY POINT
# ==============================================================================

def main() -> None:
    """
    Main entry point of the MuleSoft Local Auditor.
    Orchestrates all pipeline stages: Scan → Parse → Analyze → Export.
    """
    arg_parser = build_arg_parser()
    args = arg_parser.parse_args()

    # --- Configure logging level ---
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
        logger.debug("DEBUG logging enabled.")

    # --- Resolve API name ---
    api_name = args.api_name or Path(args.project_path).resolve().name
    output_dir = Path(args.output_dir)

    print(f"\n{'='*60}")
    print(f"  MuleSoft Local Auditor")
    print(f"  API     : {api_name}")
    print(f"  Project : {Path(args.project_path).resolve()}")
    print(f"  Output  : {output_dir.resolve()}")
    print(f"  Formats : {', '.join(args.format)}")
    print(f"{'='*60}\n")

    # --- Stage 1: Scan ---
    try:
        discovered_files = stage_scan(args.project_path)
    except (FileNotFoundError, NotADirectoryError) as e:
        logger.error(f"Scan failed: {e}")
        sys.exit(1)

    # --- Stage 2: Parse ---
    all_facts = stage_parse(discovered_files)

    # --- Handle --no-ai flag ---
    if args.no_ai:
        logger.info("--no-ai flag set. Skipping AI analysis.")
        print(f"\n📋 Raw Facts ({len(all_facts)} total):\n")
        for i, fact in enumerate(all_facts, 1):
            print(f"  [{i:02d}] {fact.model_dump_json(indent=2)}\n")
        sys.exit(0)

    # --- Stage 3: Analyze ---
    findings = stage_analyze(all_facts, api_name)

    # --- Stage 4: Export ---
    stage_export(findings, api_name, output_dir, args.format)


if __name__ == "__main__":
    main()
