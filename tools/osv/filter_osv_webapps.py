#!/usr/bin/env python3
"""Filter OSV vulnerabilities to web framework packages."""

import json
import sys
from pathlib import Path
from typing import Set

# Web frameworks we recognize in package names
WEB_FRAMEWORKS = {
    # Python backends
    "django": ["django", "djangorestframework", "django-"],
    "flask": ["flask", "flask-"],
    "fastapi": ["fastapi"],
    "tornado": ["tornado"],
    "pyramid": ["pyramid"],
    # JavaScript/Node.js backends
    "express": ["express"],
    "nestjs": ["@nestjs", "nestjs"],
    "react": ["react"],
    "vue": ["vue"],
    "angular": ["@angular", "angular"],
}

# Flatten to searchable list
FRAMEWORK_PACKAGES = {}
for framework, patterns in WEB_FRAMEWORKS.items():
    for pattern in patterns:
        FRAMEWORK_PACKAGES[pattern.lower()] = framework


def detect_framework(package_name: str) -> Set[str]:
    """Detect frameworks from package name."""
    pkg_lower = package_name.lower()
    frameworks = set()

    for pattern, framework in FRAMEWORK_PACKAGES.items():
        if pattern in pkg_lower:
            frameworks.add(framework)

    return frameworks


def filter_osv_webapps(input_jsonl: str, output_jsonl: str) -> int:
    """Filter OSV vulnerabilities to web framework packages."""
    print(f"Loading {input_jsonl}...")
    records = []
    total = 0

    with open(input_jsonl) as f:
        for line in f:
            total += 1
            records.append(json.loads(line))

    print(f"Total records: {total}")

    # Filter by framework
    filtered = []
    for record in records:
        # Extract package name from affected field
        if "affected" not in record or not record["affected"]:
            continue

        # Get package names from all affected entries
        frameworks = set()
        for affected in record["affected"]:
            pkg_name = affected.get("package", {}).get("name", "")
            frameworks.update(detect_framework(pkg_name))

        # Keep if we detected a web framework
        if frameworks:
            record["_detected_frameworks"] = list(frameworks)
            filtered.append(record)

    print(f"After framework filter: {len(filtered)} records")

    if not filtered:
        print("Warning: No records with web frameworks found")
        return 0

    # Export to JSONL
    output_path = Path(output_jsonl)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    print(f"Writing to {output_jsonl}...")
    with open(output_path, "w") as f:
        for record in filtered:
            # Remove internal tracking field before export
            if "_detected_frameworks" in record:
                del record["_detected_frameworks"]
            f.write(json.dumps(record) + "\n")

    print(f"✓ Exported {len(filtered)} records to {output_jsonl}")
    return len(filtered)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python filter_osv_webapps.py <input_jsonl> <output_jsonl>")
        sys.exit(1)

    count = filter_osv_webapps(sys.argv[1], sys.argv[2])
    sys.exit(0 if count > 0 else 1)
