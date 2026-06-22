import os
import logging
from pathlib import Path
from typing import Dict, List
from venv import logger

# Configure module-level logger
logging.basicConfig(level = logging.INFO, format = "%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)


# File extensions that the auditor is interested in
SUPPORTED_EXTENSIONS: Dict[str,str] = {
    ".xml": "mule_xml",
    ".yaml": "config_yaml",
    ".yml": "config_yaml",
    ".properties": "config_properties"
}


EXCLUDED_DIRS: set[str] = {
    "target",
    ".git",
    ".mvn"

}

def scan_project(project_path: str) -> Dict[str, List[Path]]:
    """
    Recursively scans mulesoft directory and categorizes all relevant files by their type.
    Args:
        project_path: The absolute or relative path to the root of the unzipped Mulesoft project

    Returns:
        A dictionary where keys are file type categories and values are lists of path object pointing to the discovered files
    """

    root = Path(project_path)

    # --- Input validation ---
    if not root.exists():
        logger.error(f"Project path not found: {project_path}")
        raise FileNotFoundError(f"Project path not found: {project_path}")

    if not root.is_dir():
        logger.error(f"Project path is not a directory: {project_path}")
        raise NotADirectoryError(f"Project path is not a directory: {project_path}")


    logger.info(f"Starting project scan at: {root.resolve()}")


    # --- Initialize results dictionary ---
    discovered_files: Dict[str, List[Path]] = {
        category: [] for category in set(SUPPORTED_EXTENSIONS.values())
    }


    # --- Recursive directory walk ---
    for file_path in root.rglob("*"):

        if any(part in EXCLUDED_DIRS for part in file_path.parts):
            logger.debug(f"Skipping excluded path: {file_path}")
            continue

        if not file_path.is_file():
            continue

        file_extension = file_path.suffix.lower()

        if file_extension in SUPPORTED_EXTENSIONS:
            category = SUPPORTED_EXTENSIONS[file_extension]
            discovered_files[category].append(file_path)
            logger.debug(f"Discovered [{category}]: {file_path}")


    # --- Summary log ---
    total_files = sum(len(files) for files in discovered_files.values())
    logger.info(f"Scan complete. Total files discovered: {total_files}")
    for category, files in discovered_files.items():
        logger.info(f" -> [{category}]: {len(files)} file(s) found")


    return discovered_files



# --- Quick validation block (remove or move to tests/ in production) ---
if __name__ == "__main__":
    import sys

    # Use command-line argument or fall back to current directory
    test_path = sys.argv[1] if len(sys.argv) > 1 else "."

    print(f"\n{'='*50}")
    print(f"  MuleSoft Local Auditor — Project Scanner")
    print(f"{'='*50}\n")

    try:
        results = scan_project(test_path)

        print("\n📂 Scan Results:")
        for category, files in results.items():
            print(f"\n  [{category.upper()}] — {len(files)} file(s):")
            for f in files:
                print(f"    • {f}")

    except (FileNotFoundError, NotADirectoryError) as e:
        print(f"\n❌ Error: {e}")
        sys.exit(1)