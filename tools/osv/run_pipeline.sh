#!/bin/bash
# Complete vulnerability data pipeline for OSV and NVD

set -e

# Colors for output
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${BLUE}=== Vulnerability Data Pipeline ===${NC}"
echo ""

# Parse arguments
DOWNLOAD_OSV=false
DOWNLOAD_NVD=false
FILTER_TO_PYTHON=false
FILTER_TO_GO=false
FILTER_TO_PHP=false

while [[ $# -gt 0 ]]; do
    case $1 in
        --osv)
            DOWNLOAD_OSV=true
            shift
            ;;
        --nvd)
            DOWNLOAD_NVD=true
            shift
            ;;
        --python)
            FILTER_TO_PYTHON=true
            shift
            ;;
        --go)
            FILTER_TO_GO=true
            shift
            ;;
        --php)
            FILTER_TO_PHP=true
            shift
            ;;
        --all)
            DOWNLOAD_OSV=true
            DOWNLOAD_NVD=true
            FILTER_TO_PYTHON=true
            FILTER_TO_GO=true
            FILTER_TO_PHP=true
            shift
            ;;
        *)
            echo "Unknown option: $1"
            echo "Usage: $0 [--osv] [--nvd] [--python] [--go] [--php] [--all]"
            exit 1
            ;;
    esac
done

# If no options, show help
if [ "$DOWNLOAD_OSV" = false ] && [ "$DOWNLOAD_NVD" = false ]; then
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Download options:"
    echo "  --osv      Download OSV 2026 data (PyPI, npm, Go)"
    echo "  --nvd      Download NVD 2024-2026 data"
    echo "  --all      Download both OSV and NVD"
    echo ""
    echo "Framework filters (applied after download):"
    echo "  --python   Filter to Python frameworks (Django, Flask, FastAPI)"
    echo "  --go       Filter to Go frameworks (Gin, Chi, Echo, Fiber)"
    echo "  --php      Filter to PHP frameworks (Laravel, WordPress, Drupal)"
    echo ""
    echo "Examples:"
    echo "  $0 --osv --python          # OSV Python webapps"
    echo "  $0 --nvd --go              # NVD Go webapps"
    echo "  $0 --all --python --go     # Both OSV and NVD, Python and Go"
    exit 0
fi

# Create output directory
mkdir -p output data/osv data/nvd

# ============================================================================
# OSV Pipeline
# ============================================================================
if [ "$DOWNLOAD_OSV" = true ]; then
    echo -e "${BLUE}Step 1: Downloading OSV 2026 data...${NC}"
    python download_and_filter.py -o data/osv/fresh_2026_all -f all_vulns_2026_scoped.jsonl --since "2026-01-01T00:00:00Z"

    echo -e "${BLUE}Step 2: Filtering OSV to webapps...${NC}"
    python filter_osv_webapps.py data/osv/fresh_2026_all/all_vulns_2026_scoped.jsonl data/osv/fresh_2026_all/all_vulns_2026_webapps.jsonl

    echo -e "${GREEN}✓ OSV pipeline complete${NC}"
    echo ""
fi

# ============================================================================
# NVD Pipeline
# ============================================================================
if [ "$DOWNLOAD_NVD" = true ]; then
    echo -e "${BLUE}Step 1: Downloading NVD 2024-2026 data...${NC}"
    python download_nvd_feeds.py -o data/nvd/feeds_2026 --years "2024,2025,2026"

    echo -e "${BLUE}Step 2: Filtering NVD to webapps...${NC}"
    python filter_nvd_webapps.py data/nvd/feeds_2026/nvd_vulns_all.jsonl data/nvd/feeds_2026/nvd_vulns_webapps.jsonl

    echo -e "${GREEN}✓ NVD pipeline complete${NC}"
    echo ""
fi

# ============================================================================
# Framework Filtering
# ============================================================================
if [ "$FILTER_TO_PYTHON" = true ]; then
    echo -e "${BLUE}Filtering to Python frameworks...${NC}"
    if [ "$DOWNLOAD_OSV" = true ]; then
        python filter_nvd_by_framework.py data/osv/fresh_2026_all/all_vulns_2026_webapps.jsonl output/osv_python_webapps.jsonl django flask fastapi tornado pyramid
        echo -e "${GREEN}✓ OSV Python: output/osv_python_webapps.jsonl${NC}"
    fi
    if [ "$DOWNLOAD_NVD" = true ]; then
        python filter_nvd_by_framework.py data/nvd/feeds_2026/nvd_vulns_webapps.jsonl output/nvd_python_webapps.jsonl django flask fastapi tornado pyramid
        echo -e "${GREEN}✓ NVD Python: output/nvd_python_webapps.jsonl${NC}"
    fi
    echo ""
fi

if [ "$FILTER_TO_GO" = true ]; then
    echo -e "${BLUE}Filtering to Go frameworks...${NC}"
    if [ "$DOWNLOAD_OSV" = true ]; then
        python filter_nvd_by_framework.py data/osv/fresh_2026_all/all_vulns_2026_webapps.jsonl output/osv_go_webapps.jsonl gin chi echo fiber
        echo -e "${GREEN}✓ OSV Go: output/osv_go_webapps.jsonl${NC}"
    fi
    if [ "$DOWNLOAD_NVD" = true ]; then
        python filter_nvd_by_framework.py data/nvd/feeds_2026/nvd_vulns_webapps.jsonl output/nvd_go_webapps.jsonl gin chi echo fiber
        echo -e "${GREEN}✓ NVD Go: output/nvd_go_webapps.jsonl${NC}"
    fi
    echo ""
fi

if [ "$FILTER_TO_PHP" = true ]; then
    echo -e "${BLUE}Filtering to PHP frameworks...${NC}"
    if [ "$DOWNLOAD_OSV" = true ]; then
        python filter_nvd_by_framework.py data/osv/fresh_2026_all/all_vulns_2026_webapps.jsonl output/osv_php_webapps.jsonl laravel symfony wordpress drupal
        echo -e "${GREEN}✓ OSV PHP: output/osv_php_webapps.jsonl${NC}"
    fi
    if [ "$DOWNLOAD_NVD" = true ]; then
        python filter_nvd_by_framework.py data/nvd/feeds_2026/nvd_vulns_webapps.jsonl output/nvd_php_webapps.jsonl laravel symfony wordpress drupal
        echo -e "${GREEN}✓ NVD PHP: output/nvd_php_webapps.jsonl${NC}"
    fi
    echo ""
fi

# ============================================================================
# Summary
# ============================================================================
echo -e "${GREEN}=== Pipeline Complete ===${NC}"
echo ""
echo "Output files in:"
echo "  - output/       (filtered JSONL files)"
echo "  - data/osv/     (OSV raw data)"
echo "  - data/nvd/     (NVD raw data)"
echo ""
echo "For more info, see: README_COMPLETE.md"
