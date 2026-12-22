#!/usr/bin/env python3
"""Filter NVD by specific CWEs."""
import json
import sys

def filter_by_cwe(input_jsonl, output_jsonl, cwes):
    """Filter by CWE IDs."""
    cwe_set = set(cwes)
    total = 0
    kept = 0
    
    with open(input_jsonl) as f_in:
        with open(output_jsonl, "w") as f_out:
            for line in f_in:
                total += 1
                record = json.loads(line)
                
                # Extract CWEs from record
                record_cwes = set()
                for weakness in record.get("weaknesses", []):
                    for desc in weakness.get("description", []):
                        value = desc.get("value", "")
                        if value.startswith("CWE-"):
                            record_cwes.add(value[4:])
                
                # Check if any CWE matches
                if record_cwes & cwe_set:
                    f_out.write(json.dumps(record) + "\n")
                    kept += 1
    
    return total, kept

if __name__ == "__main__":
    if len(sys.argv) < 4:
        print("Usage: python filter_nvd_by_cwe.py <input> <output> <cwe1> [cwe2] ...")
        sys.exit(1)
    
    total, kept = filter_by_cwe(sys.argv[1], sys.argv[2], sys.argv[3:])
    print(f"Total: {total}, Kept: {kept} ({100*kept/total:.1f}%)")
