#!/usr/bin/env python3
"""Filter NVD webapp vulnerabilities by specific frameworks."""

import json
import sys
from pathlib import Path


def filter_by_frameworks(input_jsonl, output_jsonl, frameworks):
    """Filter NVD webapp vulnerabilities by framework names."""
    frameworks_set = set(f.lower() for f in frameworks)

    print(f"Loading {input_jsonl}...")
    total = 0
    filtered = 0
    framework_counts = {}

    with open(input_jsonl) as f_in:
        with open(output_jsonl, "w") as f_out:
            for line in f_in:
                total += 1
                record = json.loads(line)

                # Get detected frameworks
                detected = set(
                    f.lower() for f in record.get("_detected_frameworks", [])
                )

                # Check if any detected framework matches our filter
                matching = detected & frameworks_set
                if matching:
                    # Remove the internal tracking field
                    if "_detected_frameworks" in record:
                        del record["_detected_frameworks"]

                    f_out.write(json.dumps(record) + "\n")
                    filtered += 1

                    # Count matches
                    for fw in matching:
                        framework_counts[fw] = framework_counts.get(fw, 0) + 1

    print(f"Total webapp records: {total}")
    print(f"Filtered to {len(frameworks)} framework(s): {filtered} records")
    print(f"\nFramework breakdown:")
    for fw in sorted(framework_counts.keys()):
        print(f"  {fw}: {framework_counts[fw]}")

    return filtered


def main():
    if len(sys.argv) < 4:
        print(
            "Usage: python filter_nvd_by_framework.py <input_jsonl> <output_jsonl> <framework1> [framework2] ..."
        )
        print("\nAvailable frameworks:")
        print(
            "  Python: django, flask, fastapi, tornado, pyramid, bottle, cherrypy, wagtail, mezzanine"
        )
        print(
            "  Node/JS: express, nestjs, next.js, nuxt, gatsby, remix, hapi, koa, restify, feathers"
        )
        print(
            "  Frontend: react, vue, angular, angular.js, svelte, solid, ember, backbone"
        )
        print(
            "  PHP: laravel, symfony, wordpress, drupal, joomla, magento, yii, zend, codeigniter"
        )
        print("  Ruby: rails, sinatra, hanami")
        print("  Go: gin, echo, fiber, chi, mux")
        print("  Java: spring, quarkus, grails")
        print("  .NET: asp.net, dotnet")
        sys.exit(1)

    input_file = sys.argv[1]
    output_file = sys.argv[2]
    frameworks = sys.argv[3:]

    if not Path(input_file).exists():
        print(f"Error: {input_file} not found")
        sys.exit(1)

    count = filter_by_frameworks(input_file, output_file, frameworks)
    print(f"\nOutput: {output_file}")
    sys.exit(0 if count > 0 else 1)


if __name__ == "__main__":
    main()
