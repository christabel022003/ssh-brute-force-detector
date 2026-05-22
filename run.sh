#!/bin/bash
# ============================================================================
# SSH Brute Force Detector - Quick Run Script
# ============================================================================
# Cara pakai:
#   ./run.sh           - Batch mode (scan + generate report)
#   ./run.sh watch     - Watch mode (real-time monitoring)
#   ./run.sh attack    - Simulate attack (untuk testing watch mode)
# ============================================================================

# ===== COLORS =====
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BLUE='\033[0;34m'
NC='\033[0m'

print_header() {
    echo ""
    echo -e "${BLUE}=====================================================${NC}"
    echo -e "${BLUE}  SSH Brute Force Detector${NC}"
    echo -e "${BLUE}=====================================================${NC}"
    echo ""
}

print_step() {
    echo -e "${YELLOW}[STEP]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[OK]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# ===== VALIDATION & SETUP =====
print_header

# Cek venv
if [ ! -d "venv" ]; then
    print_error "Virtual environment not found!"
    exit 1
fi

# Activate venv
source venv/bin/activate

# Cek sample log
SAMPLE_LOG="samples/sample_auth.log"
if [ ! -f "$SAMPLE_LOG" ]; then
    print_step "Generating sample log..."
    python3 samples/generate_sample.py
fi

# ===== DISPATCH BERDASARKAN ARGUMENT =====
MODE=${1:-batch}

case "$MODE" in
    "watch"|"w")
        # Watch mode — real-time monitoring
        print_step "Starting WATCH MODE..."
        print_success "Tip: open another terminal and run './run.sh attack' to simulate"
        echo ""
        python3 main.py --log "$SAMPLE_LOG" --watch
        ;;

    "attack"|"a")
        # Simulate attack — helper untuk test watch mode
        COUNT=${2:-5}
        print_step "Simulating $COUNT attack attempts..."
        ./simulate_attack.sh "$COUNT"
        ;;

    "batch"|"b"|*)
        # Batch mode — default
        print_step "Running batch detection..."
        echo ""
        python3 main.py --log "$SAMPLE_LOG"

        # Show recent reports
        if [ -d "output" ]; then
            LATEST_REPORTS=$(ls -t output/brute_force_report_*.* 2>/dev/null | head -4)
            if [ -n "$LATEST_REPORTS" ]; then
                echo ""
                print_success "Latest reports:"
                echo "$LATEST_REPORTS" | while read file; do
                    echo "  - $file"
                done
            fi
        fi

        echo ""
        echo -e "${BLUE}=====================================================${NC}"
        echo ""
        echo "Press Enter to exit..."
        read
        ;;
esac