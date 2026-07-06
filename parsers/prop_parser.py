import re
import logging
import yaml
from pathlib import Path
from typing import List

from core.models import Fact

# Configure module-level logger
logger = logging.getLogger(__name__)

# ==============================================================================
# REGEX PATTERNS
# Each pattern targets a specific security or best practice issue.
# ==============================================================================

# SEC-004: Detects plaintext credentials in .properties files.
# Matches lines like: db.password=mySecret123
# Does NOT match: db.password=${secure::db.password} or db.password=${db.password}
PLAINTEXT_CREDENTIAL_PATTERN = re.compile(
    r"^(?P<key>[\w.\-]+\.)?"
    r"(?P<attr>[\w](?:password|secret|token|apikey|api[-]key|credential|private[-]key)[\w])"  # Ora cattura anche superPassword, myToken, ecc.
    r"\s*=\s*"
    r"(?P<value>(?!\$\{)(?!\!$)[^\s#]+)",
    re.IGNORECASE | re.MULTILINE
)

# SEC-005: Detects URLs with embedded credentials.
# Matches patterns like: jdbc:mysql://user:password@host or http://user:pass@api.example.com
EMBEDDED_CREDENTIALS_URL_PATTERN = re.compile(
    r"(?P<protocol>[\w+]+://)"                       # Protocol (e.g., jdbc:mysql://, http://)
    r"(?P<user>[^:@\s]+)"                            # Username
    r":(?P<password>[^@\s]+)"                        # Password (separated by colon)
    r"@(?P<host>[^\s/]+)",                           # Host (after @)
    re.IGNORECASE | re.MULTILINE
)

# BP-004: Detects properties that do NOT use an environment prefix placeholder.
# A well-structured property should look like: ${env}.db.host=...
# This flags properties that look like raw keys without environment segmentation.
ENV_PREFIX_PATTERN = re.compile(
    r"^(?!\$\{env\})"                               # Does NOT start with ${env}
    r"(?P<key>(?:db|api|http|queue|topic|host|port|url|endpoint)\.[^\s=]+)"  # Common infra key prefixes
    r"\s*=",                                         # Followed by equals sign
    re.IGNORECASE | re.MULTILINE
)

# BP-005: Detects .properties keys that use inconsistent naming conventions.
# MuleSoft best practice: use dot-notation (e.g., db.host.name).
# Flags keys that mix camelCase with dot-notation (e.g., db.hostName=...).
INCONSISTENT_NAMING_PATTERN = re.compile(
    r"^(?P<key>[a-z]+\.[a-zA-Z][A-Z][a-zA-Z])"   # Key with dot followed by camelCase segment
    r"\s*=",                                         # Followed by equals sign
    re.IGNORECASE | re.MULTILINE
)


# ==============================================================================
# PARSING RULES — .properties files
# ==============================================================================

def check_plaintext_credentials(file_path: Path, content: str) -> List[Fact]:
    """
    RULE: SEC-004
    Detects sensitive attributes (password, secret, token, etc.) in .properties
    files that are assigned plaintext values instead of secure property placeholders.
    """
    facts: List[Fact] = []
    rule_id = "SEC-004"

    for match in PLAINTEXT_CREDENTIAL_PATTERN.finditer(content):
        key = (match.group("key") or "") + match.group("attr")
        value = match.group("value")

        if value.startswith("!["):
            logger.debug(f"{rule_id} Skippng encrypted value for key '{key} in {file_path}")
            continue

        facts.append(Fact(
            file_path=str(file_path),
            component_type="properties:credential",
            issue_detected=(
                f"Plaintext credential detected. Key: '{key}', Value: '{value}'. "
                f"Use a secure property placeholder (e.g., '${{secure::{key}}}') instead."
            ),
            rule_id=rule_id,
            raw_code_snippet=match.group(0)
        ))
        logger.debug(f"[{rule_id}] Plaintext credential found: '{key}' in {file_path}")

    return facts


def check_embedded_credentials_in_urls(file_path: Path, content: str) -> List[Fact]:
    """
    RULE: SEC-005
    Detects URLs that contain embedded credentials (user:password@host),
    which is a critical security anti-pattern.
    """
    facts: List[Fact] = []
    rule_id = "SEC-005"

    for match in EMBEDDED_CREDENTIALS_URL_PATTERN.finditer(content):
        protocol = match.group("protocol")
        host = match.group("host")
        user = match.group("user")
        password = match.group("password")

        if password.startswith("!["):
            logger.debug(f"{rule_id} Skipping encrypted password in URL in {file_path}")
            continue

        facts.append(Fact(
            file_path=str(file_path),
            component_type="properties:url",
            issue_detected=(
                f"URL with embedded credentials detected. "
                f"Protocol: '{protocol}', Host: '{host}', User: '{user}', "
                f"Password: '{password}'"
                f"Credentials must never be embedded in URLs."
            ),
            rule_id=rule_id,
            raw_code_snippet=match.group(0)
        ))
        logger.debug(f"[{rule_id}] Embedded credentials in URL found in {file_path}")

    return facts


def check_missing_env_prefix(file_path: Path, content: str) -> List[Fact]:
    """
    RULE: BP-004
    Detects infrastructure-related properties (db, api, http, etc.) that
    do not use an environment prefix placeholder (e.g., ${env}.db.host).
    This makes environment-specific configuration harder to manage.
    """
    facts: List[Fact] = []
    rule_id = "BP-004"

    for match in ENV_PREFIX_PATTERN.finditer(content):
        key = match.group("key")

        facts.append(Fact(
            file_path=str(file_path),
            component_type="properties:key",
            issue_detected=(
                f"Property key '{key}' does not use an environment prefix placeholder. "
                f"Consider renaming it to '${{env}}.{key}' for environment segmentation."
            ),
            rule_id=rule_id,
            raw_code_snippet=match.group(0)
        ))
        logger.debug(f"[{rule_id}] Missing env prefix on key: '{key}' in {file_path}")

    return facts


def check_inconsistent_naming(file_path: Path, content: str) -> List[Fact]:
    """
    RULE: BP-005
    Detects property keys that mix camelCase with dot-notation,
    violating MuleSoft naming conventions.
    """
    facts: List[Fact] = []
    rule_id = "BP-005"

    for match in INCONSISTENT_NAMING_PATTERN.finditer(content):
        key = match.group("key")

        facts.append(Fact(
            file_path=str(file_path),
            component_type="properties:key",
            issue_detected=(
                f"Property key '{key}' mixes camelCase with dot-notation. "
                f"Use consistent dot-notation (e.g., '{key.lower()}') instead."
            ),
            rule_id=rule_id,
            raw_code_snippet=match.group(0)
        ))
        logger.debug(f"[{rule_id}] Inconsistent naming on key: '{key}' in {file_path}")

    return facts


# ==============================================================================
# PARSING RULES — .yaml files
# ==============================================================================

def check_yaml_plaintext_credentials(file_path: Path, content: str) -> List[Fact]:
    """
    RULE: SEC-006
    Detects sensitive keys in YAML files that contain plaintext values
    instead of secure property placeholders.
    """
    facts: List[Fact] = []
    rule_id = "SEC-006"

    sensitive_keys = {"password", "secret", "token", "apikey", "api_key",
                      "credential", "private_key", "privatekey"}

    try:
        data = yaml.safe_load(content)
    except yaml.YAMLError as e:
        logger.warning(f"YAML parse error in '{file_path}': {e}")
        return facts

    if not isinstance(data, dict):
        return facts

    # Recursively walk the YAML tree
    def _walk(node: dict, parent_key: str = "") -> None:
        if not isinstance(node, dict):
            return
        for k, v in node.items():
            full_key = f"{parent_key}.{k}" if parent_key else k
            if any(sensitive_word in k.lower() for sensitive_word in sensitive_keys):
                # Flag only if the value is a non-empty string and not a placeholder
                if isinstance(v, str) and v:

                    if v.startswith("${"):
                        logger.debug(f"{rule_id} Skipping placeholder value for key '{full_key}'")
                        continue
                    if v.startswith("!["):
                        logger.debug(f"{rule_id} Skipping encrypted value for key '{full_key}'")
                        continue

                    facts.append(Fact(
                        file_path=str(file_path),
                        component_type="yaml:credential",
                        issue_detected=(
                            f"Plaintext credential detected in YAML. Key: '{full_key}', Value '{v}'. "
                            f"Use a secure property placeholder instead."
                        ),
                        rule_id=rule_id,
                        raw_code_snippet=f"{full_key}: {v}"
                    ))
                    logger.debug(f"[{rule_id}] Plaintext credential in YAML key: '{full_key}' in {file_path}")
            # Recurse into nested dicts
            if isinstance(v, dict):
                _walk(v, full_key)

    _walk(data)
    return facts


# ==============================================================================
# MAIN ORCHESTRATORS
# ==============================================================================

# Registry for .properties rules
PROPERTIES_RULES = [
    check_plaintext_credentials,
    check_embedded_credentials_in_urls,
    check_missing_env_prefix,
    check_inconsistent_naming,
]

# Registry for .yaml/.yml rules
YAML_RULES = [
    check_yaml_plaintext_credentials,
]


def parse_properties_file(file_path: Path) -> List[Fact]:
    """
    Orchestrates all .properties parsing rules against a single file.

    Args:
        file_path: Path to the .properties file to analyze.

    Returns:
        A flat list of all Facts discovered.
    """
    logger.info(f"Parsing properties file: {file_path}")
    all_facts: List[Fact] = []

    try:
        content = file_path.read_text(encoding="utf-8")
    except Exception as e:
        logger.error(f"Cannot read file '{file_path}': {e}")
        return all_facts

    for rule in PROPERTIES_RULES:
        try:
            facts = rule(file_path, content)
            all_facts.extend(facts)
        except Exception as e:
            logger.error(f"Error executing rule '{rule.__name__}' on '{file_path}': {e}")

    logger.info(f"Completed parsing '{file_path.name}': {len(all_facts)} fact(s) found.")
    return all_facts


def parse_yaml_file(file_path: Path) -> List[Fact]:
    """
    Orchestrates all .yaml/.yml parsing rules against a single file.

    Args:
        file_path: Path to the .yaml or .yml file to analyze.

    Returns:
        A flat list of all Facts discovered.
    """
    logger.info(f"Parsing YAML file: {file_path}")
    all_facts: List[Fact] = []

    try:
        content = file_path.read_text(encoding="utf-8")
    except Exception as e:
        logger.error(f"Cannot read file '{file_path}': {e}")
        return all_facts

    for rule in YAML_RULES:
        try:
            facts = rule(file_path, content)
            all_facts.extend(facts)
        except Exception as e:
            logger.error(f"Error executing rule '{rule.__name__}' on '{file_path}': {e}")

    logger.info(f"Completed parsing '{file_path.name}': {len(all_facts)} fact(s) found.")
    return all_facts





# --- Quick validation block ---
if __name__ == "__main__":
    import sys

    test_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("test_project")

    print(f"\n{'='*55}")
    print(f"  MuleSoft Local Auditor — Properties/YAML Parser")
    print(f"{'='*55}\n")

    all_facts = []

    # Parse .properties files
    for props_file in test_path.rglob("*.properties"):
        facts = parse_properties_file(props_file)
        all_facts.extend(facts)

    # Parse .yaml/.yml files
    for yaml_file in test_path.rglob("*.yaml"):
        facts = parse_yaml_file(yaml_file)
        all_facts.extend(facts)
    for yaml_file in test_path.rglob("*.yml"):
        facts = parse_yaml_file(yaml_file)
        all_facts.extend(facts)

    print(f"\n📋 Total Facts Extracted: {len(all_facts)}\n")
    for i, fact in enumerate(all_facts, 1):
        print(f"  [{i}] {fact.model_dump_json(indent=2)}\n")