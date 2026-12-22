#!/usr/bin/env python3
"""Filter NVD vulnerabilities to web framework products."""

import json
import re
import sys
from pathlib import Path

# Web frameworks we recognize in CPE product names
WEB_FRAMEWORKS = {
    # Python backends
    "django": ["django"],
    "flask": ["flask"],
    "fastapi": ["fastapi"],
    "tornado": ["tornado"],
    "pyramid": ["pyramid"],
    "bottle": ["bottle"],
    "cherrypy": ["cherrypy"],
    # Python web related
    "wagtail": ["wagtail"],
    "mezzanine": ["mezzanine"],
    # JavaScript/Node.js backends
    "express": ["express"],
    "nestjs": ["nest", "nestjs"],
    "next.js": ["next.js", "next"],
    "nuxt": ["nuxt"],
    "gatsby": ["gatsby"],
    "remix": ["remix"],
    "hapi": ["hapi"],
    "koa": ["koa"],
    "restify": ["restify"],
    "feathers": ["feathers"],
    # Frontend frameworks
    "react": ["react"],
    "vue": ["vue.js", "vue"],
    "angular": ["angular"],
    "angular.js": ["angular.js"],
    "svelte": ["svelte"],
    "solid": ["solid"],
    "ember": ["ember"],
    "backbone": ["backbone"],
    # PHP
    "laravel": ["laravel"],
    "symfony": ["symfony"],
    "wordpress": ["wordpress"],
    "drupal": ["drupal"],
    "joomla": ["joomla"],
    "magento": ["magento"],
    "yii": ["yii"],
    "zend": ["zend"],
    "codeigniter": ["codeigniter"],
    # Ruby
    "rails": ["rails", "ruby_on_rails"],
    "sinatra": ["sinatra"],
    "hanami": ["hanami"],
    # Go
    "gin": ["gin-gonic", "gin"],
    "echo": ["echo"],
    "fiber": ["fiber"],
    "chi": ["chi"],
    "mux": ["mux"],
    # Java/Spring
    "spring": ["spring"],
    "quarkus": ["quarkus"],
    "grails": ["grails"],
    # .NET
    "asp.net": ["asp.net"],
    "dotnet": [".net"],
    # Other frameworks
    "django-rest-framework": ["django-rest"],
    "fastapi": ["fastapi"],
    "aiohttp": ["aiohttp"],
    "httpx": ["httpx"],
    "requests": ["requests"],
}

# Flatten to searchable list
FRAMEWORK_PRODUCTS = {}
for framework, patterns in WEB_FRAMEWORKS.items():
    for pattern in patterns:
        FRAMEWORK_PRODUCTS[pattern.lower()] = framework


def extract_cpe_info(cpe_string):
    """Extract vendor and product from CPE string.
    Format: cpe:2.3:a:vendor:product:version:...
    """
    parts = cpe_string.split(":")
    if len(parts) >= 5:
        return {
            "vendor": parts[3],
            "product": parts[4],
        }
    return None


def detect_frameworks(cpe_string):
    """Detect frameworks from CPE string."""
    cpe_info = extract_cpe_info(cpe_string)
    if not cpe_info:
        return set()

    frameworks = set()
    product = cpe_info["product"].lower()
    vendor = cpe_info["vendor"].lower()

    # Check product name
    for pattern, framework in FRAMEWORK_PRODUCTS.items():
        if pattern in product or pattern in vendor:
            frameworks.add(framework)

    return frameworks


def filter_nvd_webapps(input_jsonl, output_jsonl):
    """Filter NVD vulnerabilities to web framework products."""
    print(f"Loading {input_jsonl}...")
    total = 0
    filtered_count = 0
    framework_count = {}

    with open(input_jsonl) as f_in:
        with open(output_jsonl, "w") as f_out:
            for line in f_in:
                total += 1
                if total % 5000 == 0:
                    print(f"  Processed {total} records...")

                record = json.loads(line)

                # Extract CPE strings and detect frameworks
                frameworks = set()
                if "configurations" in record:
                    for config in record["configurations"]:
                        for node in config.get("nodes", []):
                            for cpe_match in node.get("cpeMatch", []):
                                if "criteria" in cpe_match:
                                    cpe = cpe_match["criteria"]
                                    frameworks.update(detect_frameworks(cpe))

                # Keep if we detected a web framework
                if frameworks:
                    record["_detected_frameworks"] = list(frameworks)
                    f_out.write(json.dumps(record) + "\n")
                    filtered_count += 1

                    # Count framework occurrences
                    for fw in frameworks:
                        framework_count[fw] = framework_count.get(fw, 0) + 1

    print(f"\nTotal records: {total}")
    print(f"After framework filter: {filtered_count} records")
    print(f"\nFramework breakdown:")
    for fw in sorted(framework_count.keys()):
        print(f"  {fw}: {framework_count[fw]}")

    return filtered_count


def main():
    if len(sys.argv) < 3:
        print("Usage: python filter_nvd_webapps.py <input_jsonl> <output_jsonl>")
        sys.exit(1)

    count = filter_nvd_webapps(sys.argv[1], sys.argv[2])
    sys.exit(0 if count > 0 else 1)


if __name__ == "__main__":
    main()
