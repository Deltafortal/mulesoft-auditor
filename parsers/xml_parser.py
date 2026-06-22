import logging
from pathlib import Path
from typing import List
from lxml import etree
from core.models import Fact
from collections import defaultdict

AGGREGATION_THRESHOLD: int = 2

# Configure module-level logger
logger = logging.getLogger(__name__)


MULE_NAMESPACES = {
    "mule": "http://www.mulesoft.org/schema/mule/core",
    "http": "http://www.mulesoft.org/schema/mule/http",
    "ee": "http://www.mulesoft.org/schema/mule/ee/core",
    "db": "http://www.mulesoft.org/schema/mule/db",
    "tls": "http://www.mulesoft.org/schema/mule/tls",
    "apikit": "http://www.mulesoft.org/schema/mule/mule-apikit",
    "secure": "http://www.mulesoft.org/schema/mule/secure-configuration-properties",
    "doc": "http://www.mulesoft.org/schema/mule/documentation"
}


def _aggregate_facts(facts: List[Fact], threshold: int = AGGREGATION_THRESHOLD) -> List[Fact]:
    """
    Aggregates repeated Facts of the same type to avoid flooding the AI engine
    with redundant information. If the number of Facts for a specific
    (component_type, issue_detected prefix) pair exceeds the threshold,
    they are collapsed into a single summary Fact.

    Args:
        facts: The raw list of Facts produced by all parsing rules.
        threshold: Maximum number of individual Facts allowed per group
                   before aggregation is applied.

    Returns:
        A new list of Facts, with repetitive entries collapsed into summaries.
    """

    # Group facts by (file_path, component_type, first 60 chars of issue)
    # The 60-char prefix is used as a "fingerprint" of the issue type
    groups: dict = defaultdict(list)
    for fact in facts:
        key = fact.rule_id
        groups[key].append(fact)

    aggregated: List[Fact] = []
    for (rule_id), group in groups.items():
        if len(group) < threshold:
            # Under threshold: keep all individual facts as-is
            aggregated.extend(group)
        else:
            # Over threshold: collapse into a single summary Fact
            summary = Fact(
                file_path=group[0].file_path,
                component_type=group[0].component_type,
                issue_detected=(
                    f"[AGGREGATED — {len(group)} occurrences] {group[0].issue_detected} "
                    f"(and {len(group) - 1} more similar issues in the same file)"
                ),
                rule_id=rule_id,
                raw_code_snippet=f"First occurrence:\n{group[0].raw_code_snippet}"
            )
            aggregated.append(summary)
            logger.info(
                f"Aggregated {len(group)} facts for [{group[0].component_type}] "
                f"in '{group[0].file_path}' → 1 summary fact."
            )

    return aggregated



def _parse_xml_file(file_path: Path) -> etree._Element | None:
    """
    Parses an XML file and returns the root element.
    Returns None if the file cannot be parsed.

    Args:
        file_path: Path to the XML file to parse.

    Returns:
        The root element of the parsed XML tree, or None on failure.
    """
    try:
        tree = etree.parse(str(file_path))
        return tree.getroot()
    except etree.XMLSyntaxError as e:
        logger.warning(f"XML Syntax Error in '{file_path}': {e}")
        return None
    except Exception as e:
        logger.error(f"Unexpected error parsing '{file_path}': {e}")
        return None


def _get_snippet(element: etree._Element, max_length: int = 300) -> str:
    """
    Serializes an XML element to a string snippet for use in a Fact.

    Args:
        element: The XML element to serialize.
        max_length: Maximum character length of the snippet.

    Returns:
        A truncated string representation of the XML element.
    """
    try:
        snippet = etree.tostring(element, pretty_print=True).decode("utf-8")
        return snippet[:max_length] + "..." if len(snippet) > max_length else snippet
    except Exception:
        return "[snippet unavailable]"


# ==============================================================================
# PARSING RULES
# Each function below represents a specific audit check.
# They all follow the same contract:
#   Input:  root element (etree._Element), file_path (Path)
#   Output: List[Fact]
# ==============================================================================


def check_http_listener_without_tls(root: etree._Element, file_path: Path) -> List[Fact]:
    """
    RULE: SEC-001
    Detects HTTP Listener configurations that do not reference a TLS context,
    meaning the API is exposed over plain HTTP instead of HTTPS.
    """
    facts: List[Fact] = []
    rule_id = "SEC-001"

    # Find all http:listener-config elements WITHOUT a child tls:context
    listeners = root.xpath(
        "//http:listener-config[not(.//tls:context)]",
        namespaces=MULE_NAMESPACES
    )

    for listener in listeners:
        listener_name = listener.get("name", "UNNAMED")
        facts.append(Fact(
            file_path=str(file_path),
            component_type="http:listener-config",
            issue_detected=f"HTTP Listener '{listener_name}' has no TLS context configured. "
                           f"The API may be exposed over plain HTTP.",
            rule_id=rule_id,
            raw_code_snippet=_get_snippet(listener)
        ))
        logger.debug(f"[SEC-001] Found HTTP listener without TLS: '{listener_name}' in {file_path}")

    return facts


def check_hardcoded_credentials(root: etree._Element, file_path: Path) -> List[Fact]:
    """
    RULE: SEC-002
    Detects attributes that likely contain hardcoded credentials
    (passwords, secrets, tokens) instead of secure property placeholders.
    A safe value should reference a property placeholder: ${...}
    """
    facts: List[Fact] = []
    rule_id = "SEC-002"

    # Sensitive attribute names to inspect across ALL elements
    sensitive_attrs = {"password", "secret", "token", "apiKey", "api-key", "clientSecret"}

    # Find all elements that have at least one sensitive attribute
    for element in root.iter():
        for attr_name, attr_value in element.attrib.items():
            if attr_name.lower() in {a.lower() for a in sensitive_attrs}:
                # Flag it only if the value is NOT a property placeholder
                if not attr_value.startswith("${"):
                    facts.append(Fact(
                        file_path=str(file_path),
                        component_type=element.tag.split("}")[-1],  # Strip namespace prefix
                        issue_detected=f"Potentially hardcoded credential found in attribute "
                                       f"'{attr_name}' with value '{attr_value}'. "
                                       f"Use a secure property placeholder instead.",
                        rule_id=rule_id,
                        raw_code_snippet=_get_snippet(element)
                    ))
                    logger.debug(f"[SEC-002] Hardcoded credential in attribute '{attr_name}' in {file_path}")

    return facts


def check_missing_error_handler(root: etree._Element, file_path: Path) -> List[Fact]:
    """
    RULE: BP-001
    Detects Mule flows that do not have an error-handler defined.
    Every flow should have explicit error handling to avoid unhandled exceptions.
    """
    facts: List[Fact] = []
    rule_id = "BP-001"

    # Find all flow elements (excluding sub-flows, which inherit error handling)
    flows = root.xpath("//mule:flow", namespaces=MULE_NAMESPACES)

    for flow in flows:
        flow_name = flow.get("name", "UNNAMED")
        error_handlers = flow.xpath(".//mule:error-handler", namespaces=MULE_NAMESPACES)

        if not error_handlers:
            facts.append(Fact(
                file_path=str(file_path),
                component_type="mule:flow",
                issue_detected=f"Flow '{flow_name}' has no error-handler defined. "
                               f"Unhandled exceptions may cause unexpected behavior.",
                rule_id=rule_id,
                raw_code_snippet=_get_snippet(flow)
            ))
            logger.debug(f"[BP-001] Flow without error-handler: '{flow_name}' in {file_path}")

    return facts


def check_missing_doc_name(root: etree._Element, file_path: Path) -> List[Fact]:
    """
    RULE: BP-002
    Detects MuleSoft components that are missing the 'doc:name' attribute.
    The doc:name is essential for readability in Anypoint Studio.
    """
    facts: List[Fact] = []
    rule_id = "BP-002"

    # Target the most critical components that should always have a doc:name
    target_tags = {
        f"{{{MULE_NAMESPACES['http']}}}request",
        f"{{{MULE_NAMESPACES['http']}}}listener",
        f"{{{MULE_NAMESPACES['ee']}}}transform",
        f"{{{MULE_NAMESPACES['db']}}}select",
        f"{{{MULE_NAMESPACES['db']}}}insert",
        f"{{{MULE_NAMESPACES['db']}}}update",
        f"{{{MULE_NAMESPACES['db']}}}delete",
        f"{{{MULE_NAMESPACES['mule']}}}flow-ref",
        f"{{{MULE_NAMESPACES['mule']}}}logger",
        f"{{{MULE_NAMESPACES['mule']}}}set-variable",
        f"{{{MULE_NAMESPACES['mule']}}}set-payload",
    }

    doc_name_attr = f"{{{MULE_NAMESPACES['doc']}}}name"

    for element in root.iter():
        if element.tag in target_tags:
            if doc_name_attr not in element.attrib:
                tag_local = element.tag.split("}")[-1]
                facts.append(Fact(
                    file_path=str(file_path),
                    component_type=tag_local,
                    issue_detected=f"Component '<{tag_local}>' is missing the 'doc:name' attribute, "
                                   f"reducing readability in Anypoint Studio.",
                    rule_id=rule_id,
                    raw_code_snippet=_get_snippet(element)
                ))
                logger.debug(f"[BP-002] Missing doc:name on <{tag_local}> in {file_path}")

    return facts


def check_logger_missing_category(root: etree._Element, file_path: Path) -> List[Fact]:
    """
    RULE: BP-003
    Detects <mule:logger> components that are missing the 'category' attribute.
    Without a category, logs cannot be filtered by class/module in production.
    """
    facts: List[Fact] = []
    rule_id = "BP-003"

    loggers = root.xpath("//mule:logger[not(@category)]", namespaces=MULE_NAMESPACES)

    for logger_el in loggers:
        doc_name = logger_el.get(f"{{{MULE_NAMESPACES['doc']}}}name", "UNNAMED")
        facts.append(Fact(
            file_path=str(file_path),
            component_type="mule:logger",
            issue_detected=f"Logger '{doc_name}' is missing the 'category' attribute. "
                           f"Add a category (e.g., the flow name) for better log filtering.",
            rule_id=rule_id,
            raw_code_snippet=_get_snippet(logger_el)
        ))
        logger.debug(f"[BP-003] Logger missing category: '{doc_name}' in {file_path}")

    return facts


def check_http_request_without_https(root: etree._Element, file_path: Path) -> List[Fact]:
    """
    RULE: SEC-003
    Detects HTTP Request configurations that connect to external services
    over plain HTTP (port 80) instead of HTTPS (port 443).
    """
    facts: List[Fact] = []
    rule_id = "SEC-003"

    # Find http:request-config elements where protocol is HTTP or port is 80
    insecure_requests = root.xpath(
        "//http:request-config[@protocol='HTTP' or @port='80']",
        namespaces=MULE_NAMESPACES
    )

    for req in insecure_requests:
        req_name = req.get("name", "UNNAMED")
        host = req.get("host", "unknown")
        facts.append(Fact(
            file_path=str(file_path),
            component_type="http:request-config",
            issue_detected=f"HTTP Request config '{req_name}' targets host '{host}' "
                           f"over plain HTTP. Consider enforcing HTTPS.",
            rule_id=rule_id,
            raw_code_snippet=_get_snippet(req)
        ))
        logger.debug(f"[SEC-003] HTTP request without HTTPS: '{req_name}' in {file_path}")

    return facts


def check_flow_ref_missing_target(root: etree._Element, file_path: Path) -> List[Fact]:
    """
    RULE: CQ-001
    Detects flow-ref elements where the 'name' attribute is missing or empty,
    which would cause a runtime error.
    """
    facts: List[Fact] = []
    rule_id = "CQ-001"

    # Find flow-ref elements with no 'name' attribute or an empty one
    broken_refs = root.xpath(
        "//mule:flow-ref[not(@name) or @name='']",
        namespaces=MULE_NAMESPACES
    )

    for ref in broken_refs:
        facts.append(Fact(
            file_path=str(file_path),
            component_type="mule:flow-ref",
            issue_detected="A <flow-ref> element is missing its 'name' attribute or has an empty value. "
                           "This will cause a runtime error.",
            rule_id=rule_id,
            raw_code_snippet=_get_snippet(ref)
        ))
        logger.debug(f"[CQ-001] flow-ref with missing/empty name in {file_path}")

    return facts


# ==============================================================================
# MAIN ORCHESTRATOR
# ==============================================================================

# Registry of all active parsing rules.
# To add a new rule, simply define a new function above and add it here.
PARSING_RULES = [
    check_http_listener_without_tls,
    check_hardcoded_credentials,
    check_missing_error_handler,
    check_missing_doc_name,
    check_logger_missing_category,
    check_http_request_without_https,
    check_flow_ref_missing_target,
]


def parse_xml_file(file_path: Path) -> List[Fact]:
    """
    Orchestrates all parsing rules against a single XML file.
    This is the main public interface of this module.

    Args:
        file_path: Path to the MuleSoft XML file to analyze.

    Returns:
        A flat, aggregated list of all Facts discovered across all rules.
    """
    logger.info(f"Parsing XML file: {file_path}")
    all_facts: List[Fact] = []

    root = _parse_xml_file(file_path)
    if root is None:
        logger.warning(f"Skipping file due to parse error: {file_path}")
        return all_facts

    for rule in PARSING_RULES:
        try:
            facts = rule(root, file_path)
            all_facts.extend(facts)
        except Exception as e:
            logger.error(f"Error executing rule '{rule.__name__}' on '{file_path}': {e}")

    # --- Aggregate repetitive facts before returning ---
    aggregated_facts = _aggregate_facts(all_facts)

    logger.info(
        f"Completed '{file_path.name}': "
        f"{len(all_facts)} raw fact(s) → "
        f"{len(aggregated_facts)} after aggregation."
    )

    return aggregated_facts






# --- Quick validation block (remove or move to tests/ in production) ---
if __name__ == "__main__":
    import sys
    import json

    test_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")

    print(f"\n{'='*55}")
    print(f"  MuleSoft Local Auditor — XML Parser")
    print(f"{'='*55}\n")

    # If a single file is passed, parse it directly
    if test_path.is_file():
        xml_files = [test_path]
    else:
        # Otherwise scan for all XML files in the directory
        xml_files = list(test_path.rglob("*.xml"))

    if not xml_files:
        print("⚠️  No XML files found.")
        sys.exit(0)

    total_facts = []
    for xml_file in xml_files:
        facts = parse_xml_file(xml_file)
        total_facts.extend(facts)

    print(f"\n📋 Total Facts Extracted: {len(total_facts)}\n")
    for i, fact in enumerate(total_facts, 1):
        print(f"  [{i}] {fact.model_dump_json(indent=2)}\n")