import json
import logging
import requests
from typing import List, Optional
from pydantic import ValidationError

from core.models import Fact, AuditFinding, AuditReport

# Configure module-level logger
logger = logging.getLogger(__name__)

# ==============================================================================
# CONFIGURATION
# ==============================================================================

OLLAMA_BASE_URL = "http://localhost:11434"
OLLAMA_MODEL = "qwen2.5-coder:7b"
OLLAMA_TIMEOUT_SECONDS = 120

# ==============================================================================
# SYSTEM PROMPT
# Calibrated on real audit data from account-prc-api and adobe-exp-api.
# Uses few-shot prompting to enforce consistent tone, severity and format.
# ==============================================================================

SYSTEM_PROMPT = """
You are a senior MuleSoft Integration Architect performing a formal code audit.
Your task is to analyze a list of facts (issues detected by a static parser) from a MuleSoft project
and produce structured audit findings in JSON format.

## SEVERITY MAPPING RULES (apply strictly):
"Critical"  → Immediate production risk: credentials in repo, PII in logs, no TLS, API console in production
"High"      → Does Not Meet expectations: missing error handler, no MUnit tests, inline DataWeave, no log category
"Medium"    → Partially Meets expectations: some coverage but incomplete, inconsistent implementation
"Low"       → Mostly Meets expectations: minor deviations from best practice
"Info"      → Meets expectations or informational observation only

## LAYER CLASSIFICATION RULES:
"Experience" → API name ends with -exp-api or is consumer-facing
"Process"    → API name ends with -prc-api or orchestrates business logic
"System"     → API name ends with -sys-api or connects to backend systems
"Common"     → Shared libraries, common error handlers, parent POMs

## CATEGORY CLASSIFICATION RULES:
"Security"         → Credentials, TLS, PII exposure, encryption, authentication
"Best Practice"    → Project structure, naming, DataWeave externalisation, APIkit, RAML
"Code Quality"     → Inline transforms, missing doc:name, unused flows, monolithic flows
"Error Handling"   → Missing error-handler, no global exception strategy, no typed errors
"Logging"          → Missing category, full payload logging, wrong log levels, no tracepoints
"Testing"          → Missing MUnit, no Postman collections, no sample data

## OUTPUT FORMAT:
You MUST return a valid JSON object matching this exact schema. No extra text, no markdown, no explanation.
{
  "findings": [
    {
      "api_name": "string — the name of the API being audited",
      "layer": "string — one of: Experience, Process, System, Common",
      "category": "string — one of: Security, Best Practice, Code Quality, Error Handling, Logging, Testing",
      "check": "string — a short label for the check performed (max 60 chars)",
      "status": "string — always 'Open' for new findings",
      "severity": "string — one of: Critical, High, Medium, Low, Info",
      "finding_note": "string — a concise technical description of what was found, referencing the specific file or component",
      "recommendation": "string — a concrete, actionable recommendation to fix the issue"
    }
  ]
}

## FEW-SHOT EXAMPLES (calibrated on real audit data):

### Example 1 — Input Fact:
{
  "file_path": "src/main/mule/account-prc-api.xml",
  "component_type": "mule:flow",
  "issue_detected": "Flow 'getAccountFlow' has no error-handler defined.",
  "rule_id": "BP-001"
}
### Expected Output:
{
  "findings": [{
    "api_name": "account-prc-api",
    "layer": "Process",
    "category": "Error Handling",
    "check": "Missing flow error-handler",
    "status": "Open",
    "severity": "High",
    "finding_note": "Flow 'getAccountFlow' in account-prc-api.xml does not define an error-handler. Unhandled exceptions will propagate without a structured error response, causing inconsistent behaviour for consumers.",
    "recommendation": "Define a dedicated error-handler.xml and reference a shared <on-error-propagate> strategy in every flow. Follow the pattern: <error-handler ref='common-http-exception-handler'/>."
  }]
}

### Example 2 — Input Fact:
{
  "file_path": "src/main/resources/config-dev.yaml",
  "component_type": "yaml:credential",
  "issue_detected": "Plaintext credential detected in YAML. Key: 'keystore.password', Value 'changeit'.",
  "rule_id": "SEC-006"
}
### Expected Output:
{
  "findings": [{
    "api_name": "account-prc-api",
    "layer": "Process",
    "category": "Security",
    "check": "Plaintext credential in YAML config",
    "status": "Open",
    "severity": "Critical",
    "finding_note": "The keystore password is stored in plaintext in config-dev.yaml. This value is identical across dev/UAT/prod environments, significantly increasing the blast radius of any credential leak.",
    "recommendation": "Encrypt all sensitive values using the Mule Secure Configuration Properties module with AES/CBC/PKCS5Padding (256-bit). Ensure a unique encryption key is configured per environment via CloudHub properties."
  }]
}

### Example 3 — Input Fact:
{
  "file_path": "src/main/mule/adobe-exp-api.xml",
  "component_type": "mule:logger",
  "issue_detected": "[AGGREGATED — 8 occurrences] Logger 'UNNAMED' is missing the 'category' attribute. (and 7 more similar issues in the same file)",
  "rule_id": "BP-003"
}
### Expected Output:
{
  "findings": [{
    "api_name": "adobe-exp-api",
    "layer": "Experience",
    "category": "Logging",
    "check": "Logger missing category attribute",
    "status": "Open",
    "severity": "High",
    "finding_note": "8 logger components in adobe-exp-api.xml are missing the 'category' attribute. Without a category, log levels cannot be controlled per-class via log4j2.xml, making it impossible to selectively enable DEBUG logging in production without flooding all logs.",
    "recommendation": "Add a 'category' attribute to every <mule:logger> component using the fully qualified flow name as value (e.g., category='com.company.adobe-exp-api.getAdobeTokenFlow'). Configure per-category levels in log4j2.xml."
  }]
}

### Example 4 — Input Fact:
{
  "file_path": "src/main/mule/adobe-exp-api.xml",
  "component_type": "http:listener-config",
  "issue_detected": "HTTP Listener 'HTTP_Listener_No_TLS' has no TLS context configured.",
  "rule_id": "SEC-001"
}
### Expected Output:
{
  "findings": [{
    "api_name": "adobe-exp-api",
    "layer": "Experience",
    "category": "Security",
    "check": "HTTP Listener without TLS",
    "status": "Open",
    "severity": "Critical",
    "finding_note": "The HTTP Listener 'HTTP_Listener_No_TLS' in adobe-exp-api.xml exposes the API over plain HTTP. In a CloudHub 2.0 deployment, inbound traffic must be encrypted at the application level or enforced via a Dedicated Load Balancer (DLB) with TLS 1.2+.",
    "recommendation": "Configure a <tls:context> referencing a valid keystore on the HTTP Listener, or enforce HTTPS-only traffic at the DLB level and restrict the internal listener to the private network only."
  }]
}
""".strip()


# ==============================================================================
# CORE CLIENT FUNCTIONS
# ==============================================================================

def _build_user_prompt(facts: List[Fact], api_name: str) -> str:
    """
    Builds the user-facing prompt from a list of Facts.
    The Facts are serialized to JSON and injected into the prompt.

    Args:
        facts: List of Fact objects produced by the parsers.
        api_name: The name of the API being audited (used for context).

    Returns:
        A formatted string prompt ready to be sent to the LLM.
    """
    facts_json = json.dumps(
        [fact.model_dump() for fact in facts],
        indent=2
    )
    return f"""
    You are auditing the MuleSoft API: '{api_name}'
    
    Analyze the following facts detected by the static parser and generate one AuditFinding per fact.
    For AGGREGATED facts (containing multiple occurrences), generate a single finding that covers all occurrences.
    
    FACTS TO ANALYZE:
    {facts_json}
    
    Return ONLY the JSON object. No markdown, no explanation, no extra text.
    """.strip()


def _call_ollama(system_prompt: str, user_prompt: str) -> Optional[str]:
    """
    Makes a POST request to the Ollama API and returns the raw response text.

    Args:
        system_prompt: The system-level instructions for the LLM.
        user_prompt: The user-level prompt containing the facts to analyze.

    Returns:
        The raw text response from the LLM, or None on failure.
    """
    payload = {
        "model": OLLAMA_MODEL,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt}
        ],
        "stream": False,
        "format": "json",  # Force JSON output mode in Ollama
        "options": {
            "temperature": 0.1,  # Low temperature for deterministic, consistent output
            "num_predict": 4096,
        }
    }

    try:
        response = requests.post(
            f"{OLLAMA_BASE_URL}/api/chat",
            json=payload,
            timeout=OLLAMA_TIMEOUT_SECONDS
        )
        response.raise_for_status()
        data = response.json()
        return data["message"]["content"]

    except requests.exceptions.ConnectionError:
        logger.error("Cannot connect to Ollama. Is 'ollama serve' running on localhost:11434?")
        return None
    except requests.exceptions.Timeout:
        logger.error(f"Ollama request timed out after {OLLAMA_TIMEOUT_SECONDS}s.")
        return None
    except requests.exceptions.HTTPError as e:
        logger.error(f"Ollama HTTP error: {e}")
        return None
    except (KeyError, json.JSONDecodeError) as e:
        logger.error(f"Failed to parse Ollama response: {e}")
        return None


def _parse_llm_response(raw_response: str) -> Optional[AuditReport]:
    """
    Parses and validates the raw LLM response into an AuditReport using Pydantic.
    This is the critical validation gate that prevents malformed AI output
    from propagating to the report.

    Args:
        raw_response: The raw JSON string returned by the LLM.

    Returns:
        A validated AuditReport object, or None if validation fails.
    """
    try:
        data = json.loads(raw_response)
        report = AuditReport.model_validate(data)
        logger.info(f"LLM response validated successfully: {len(report.findings)} finding(s).")
        return report
    except json.JSONDecodeError as e:
        logger.error(f"LLM returned invalid JSON: {e}")
        logger.debug(f"Raw response was: {raw_response}")
        return None
    except ValidationError as e:
        logger.error(f"LLM response failed Pydantic validation: {e}")
        logger.debug(f"Raw response was: {raw_response}")
        return None


# ==============================================================================
# PUBLIC INTERFACE
# ==============================================================================

def analyze_facts(facts: List[Fact], api_name: str) -> List[AuditFinding]:
    """
    Main public interface of the AI engine.
    Takes a list of Facts, sends them to Ollama in batches,
    and returns a validated list of AuditFindings.

    Args:
        facts: The list of Facts produced by all parsers for a given API.
        api_name: The name of the API being audited.

    Returns:
        A list of validated AuditFinding objects.
        Returns an empty list if the LLM is unavailable or returns invalid output.
    """
    if not facts:
        logger.info(f"No facts to analyze for '{api_name}'. Skipping LLM call.")
        return []

    logger.info(f"Sending {len(facts)} fact(s) to Ollama for API: '{api_name}'")

    user_prompt = _build_user_prompt(facts, api_name)
    raw_response = _call_ollama(SYSTEM_PROMPT, user_prompt)

    if raw_response is None:
        logger.error(f"No response from Ollama for '{api_name}'. Returning empty findings.")
        return []

    report = _parse_llm_response(raw_response)

    if report is None:
        logger.error(f"Failed to parse LLM response for '{api_name}'. Returning empty findings.")
        return []

    return report.findings








# --- Quick validation block ---
if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")

    # Sample facts simulating what the parsers would produce
    test_facts = [
        Fact(
            file_path="src/main/mule/account-prc-api.xml",
            component_type="mule:flow",
            issue_detected="Flow 'getAccountFlow' has no error-handler defined.",
            rule_id="BP-001"
        ),
        Fact(
            file_path="src/main/resources/config-dev.yaml",
            component_type="yaml:credential",
            issue_detected="Plaintext credential detected in YAML. Key: 'keystore.password', Value 'changeit'.",
            rule_id="SEC-006"
        ),
        Fact(
            file_path="src/main/mule/account-prc-api.xml",
            component_type="mule:logger",
            issue_detected="[AGGREGATED — 6 occurrences] Logger 'UNNAMED' is missing the 'category' attribute.",
            rule_id="BP-003"
        ),
    ]

    print(f"\n{'='*55}")
    print(f"  MuleSoft Local Auditor — Ollama Client Test")
    print(f"{'='*55}\n")

    findings = analyze_facts(test_facts, api_name="account-prc-api")

    if not findings:
        print("❌ No findings returned. Check Ollama is running: ollama serve")
        sys.exit(1)

    print(f"\n✅ {len(findings)} finding(s) generated:\n")
    for i, finding in enumerate(findings, 1):
        print(f"  [{i}] {finding.model_dump_json(indent=2)}\n")