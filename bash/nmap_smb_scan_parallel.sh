#!/usr/bin/env bash

set -uo pipefail

# ==========================================
# Configuration
# ==========================================

DATE=$(date +%F_%H-%M-%S)

BASE_OUTPUT_DIR="./smb_scan_parallel"
OUTPUT_DIR="${BASE_OUTPUT_DIR}/${DATE}_nmap_smb_scan_parallel"

INPUT_FILE="${BASE_OUTPUT_DIR}/${1:-ip_ranges.txt}"
MAX_PARALLEL="${2:-5}"

OUTPUT_FILE="${OUTPUT_DIR}/${DATE}_nmap_smb_scan.gnmap"
LOG_FILE="${OUTPUT_DIR}/${DATE}_nmap_smb_scan_logs.log"
LOG_DIR="${OUTPUT_DIR}/${DATE}_nmap_smb_scan_logs"
TEMP_DIR=$(mktemp -d)

# ============================================================
# LOGGING FUNCTIONS
# ============================================================

function _log {
    local level="$1"
    local level_num="$2"
    shift 2
    local message="$*"
    local timestamp
    timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    local line="[$timestamp] [$level] $message"

    if [[ $level_num -ge $LOG_LEVEL ]]; then
        if [[ $level_num -ge 2 ]]; then
            echo "$line" >&2     # WARN and ERROR → stderr
        else
            echo "$line"         # DEBUG and INFO → stdout
        fi
    fi

    if [[ -n "$LOG_FILE" ]]; then
        echo "$line" >> "$LOG_FILE"
    fi
}

log_debug() {
    _log "DEBUG" 0 "$@";
}

log_info() {
    _log "INFO" 0 "$@";
}

log_warn() {
    _log "WARN" 0 "$@";
}

log_error() {
    _log "ERROR" 0 "$@";
}

# ==========================================
# Validation
# ==========================================

if [[ ! -f "$INPUT_FILE" ]]; then
    log_error "Input file not found: $INPUT_FILE"
    exit 1
fi

if ! [[ "$MAX_PARALLEL" =~ ^[1-9][0-9]*$ ]]; then
    log_error "MAX_PARALLEL must be a positive integer"
    exit 1
fi

if ! command -v nmap >/dev/null 2>&1; then
    log_error "Nmap is not installed"
    exit 1
fi

if (( BASH_VERSINFO[0] < 5 ||
      (BASH_VERSINFO[0] == 5 && BASH_VERSINFO[1] < 1) )); then
    log_error "Bash 5.1 or newer is required"
    exit 1
fi

mkdir -p "$OUTPUT_DIR"
mkdir -p "$LOG_DIR"

# ==========================================
# Cleanup
# ==========================================

cleanup() {
    local status=$?

    trap - EXIT

    # Wait for outstanding scans before cleanup
    wait 2>/dev/null || true

    rm -rf "$TEMP_DIR"

    exit "$status"
}

trap cleanup EXIT

# ==========================================
# Port-state detection
# ==========================================

count_port_states() {

    local file="$1"

    local open=0
    local closed=0
    local filtered=0
    local open_filtered=0
    local unfiltered=0

    if [[ -f "$file" ]]; then

        read -r open closed filtered open_filtered unfiltered < <(
            awk '
                /^Host: / && /Ports: / {
                    ports = $0
                    sub(/^.*Ports: /, "", ports)
                    sub(/[[:space:]]+Ignored State:.*/, "", ports)

                    n = split(ports, entries, /,[[:space:]]*/)

                    for (i = 1; i <= n; i++) {
                        split(entries[i], fields, "/")

                        state = fields[2]

                        if (state == "open")
                            o++
                        else if (state == "closed")
                            c++
                        else if (state == "filtered")
                            f++
                        else if (state == "open|filtered")
                            of++
                        else if (state == "unfiltered")
                            u++
                    }
                }

                END {
                    printf "%d %d %d %d %d\n",
                        o, c, f, of, u
                }
            ' "$file"
        )
    fi

    log_info "$open $closed $filtered $open_filtered $unfiltered"
}

# ==========================================
# Global scan statistics
# ==========================================

global_statistics() {

    local file="$1"

    awk '
        /^Host: / {

            # Extract IP address
            ip = $2

            # Extract hostname from parentheses
            hostname = $0
            sub(/^Host: [^ ]+ \(/, "", hostname)
            sub(/\).*$/, "", hostname)

            if (hostname == "")
                hostname = "UNKNOWN"

            # Count unique hosts
            if (!(ip in hosts)) {
                hosts[ip] = 1
                total_hosts++
            }

            # Store hostname
            if (!(ip in hostnames) ||
                hostnames[ip] == "UNKNOWN") {
                hostnames[ip] = hostname
            }

            # Process ports
            if ($0 ~ /Ports: /) {

                ports = $0

                sub(/^.*Ports: /, "", ports)
                sub(/[[:space:]]+Ignored State:.*/, "", ports)

                n = split(ports, entries, /,[[:space:]]*/)

                for (i = 1; i <= n; i++) {

                    split(entries[i], fields, "/")

                    port = fields[1]
                    state = fields[2]

                    if (state == "open") {

                        open++
                        host_open[ip] = 1

                        # Track individual open ports
                        if (port == "139") {
                            hosts_139[ip] = 1
                        }

                        if (port == "445") {
                            hosts_445[ip] = 1
                        }

                    }
                    else if (state == "closed") {
                        closed++
                        host_closed[ip] = 1
                    }
                    else if (state == "filtered") {
                        filtered++
                        host_filtered[ip] = 1
                    }
                    else if (state == "open|filtered") {
                        open_filtered++
                    }
                    else if (state == "unfiltered") {
                        unfiltered++
                    }
                }
            }
        }

        END {

            for (ip in host_open)
                hosts_open++

            for (ip in host_closed)
                hosts_closed++

            for (ip in host_filtered)
                hosts_filtered++

            for (ip in hosts_139)
                total_139++

            for (ip in hosts_445)
                total_445++

            # ==========================================
            # Global statistics
            # ==========================================

            printf "Total hosts found   : %d\n", total_hosts
            printf "Hosts with open     : %d\n", hosts_open
            printf "Hosts with closed   : %d\n", hosts_closed
            printf "Hosts with filtered : %d\n", hosts_filtered

            print "----------------------------------------"
            print " PORT STATES"
            print "----------------------------------------"

            printf "Open ports          : %d\n", open
            printf "Hosts with TCP/139  : %d\n", total_139
            printf "Hosts with TCP/445  : %d\n", total_445
            printf "Closed ports        : %d\n", closed
            printf "Filtered ports      : %d\n", filtered
            printf "Open|Filtered       : %d\n", open_filtered
            printf "Unfiltered ports    : %d\n", unfiltered

            # ==========================================
            # Hosts with open SMB ports
            # ==========================================

            print "----------------------------------------"
            print " HOSTS WITH OPEN SMB PORTS"
            print "----------------------------------------"

            printf "%-18s %-35s %s\n",
                "IP Address", "Hostname", "Open Ports"

            print "--------------------------------------------------------------------"

            for (ip in host_open) {

                open_ports = ""

                if (ip in hosts_139)
                    open_ports = "139"

                if (ip in hosts_445) {

                    if (open_ports != "")
                        open_ports = open_ports ","

                    open_ports = open_ports "445"
                }

                printf "%-18s %-35s %s\n",
                    ip, hostnames[ip], open_ports
            }

            print "--------------------------------------------------------------------"

            printf "Total unique hosts with open ports: %d\n",
                hosts_open
        }
    ' "$file"
}

# ==========================================
# Scan function
# ==========================================

scan_range() {
    local range="$1"
    local index="$2"
    local range_string="${range//\//_}"

    local result_file="$TEMP_DIR/scan_${index}_${range_string}.gnmap"
    local log_file="$LOG_DIR/scan_${index}_${range_string}.log"

    log_info "[START] $range" | tee "$log_file"

    nmap \
        -Pn \
        -sT \
        -p 139,445 \
        --reason \
		--host-timeout 5m \
		--max-retries 2 \
		--stats-every 90s \
        "$range" \
        -oG "$result_file" \
        #2>&1 | sed -u "s|^|[$range] |" | tee -a "$log_file"
		2>&1 | tee -a "$log_file"

    local status=${PIPESTATUS[0]}

    if [[ "$status" -eq 0 ]]; then
		# Detect port states
		local open closed filtered open_filtered unfiltered

        read -r open closed filtered open_filtered unfiltered < <(
            count_port_states "$result_file"
        )

        log_info "[DONE] $range - OPEN=$open CLOSED=$closed FILTERED=$filtered OPEN_FILTERED=$open_filtered UNFILTERED=$unfiltered" |
            tee -a "$log_file"
    else
        log_error "$range (exit code: $status)" | tee -a "$log_file"
    fi

    return "$status"
}

# ==========================================
# Load IP ranges
# ==========================================

declare -a RANGES=()

while IFS= read -r range || [[ -n "$range" ]]; do

    range="${range//$'\r'/}"

    # Remove comments and trim whitespace
    range="${range%%#*}"
    range="${range#"${range%%[![:space:]]*}"}"
    range="${range%"${range##*[![:space:]]}"}"

    [[ -z "$range" ]] && continue

    RANGES+=("$range")

done < "$INPUT_FILE"

TOTAL=${#RANGES[@]}

if (( TOTAL == 0 )); then
    log_error "No valid IP ranges found in $INPUT_FILE"
    exit 1
fi

echo "========================================"
echo " SMB Parallel Scanner"
echo "========================================"
echo "Ranges       : $TOTAL"
echo "Concurrency  : $MAX_PARALLEL"
echo "Output       : $OUTPUT_FILE"
echo "Logs         : $LOG_DIR"
echo "Logs output  : $LOG_FILE"
echo "========================================"

# ==========================================
# Dynamic worker pool
# ==========================================

declare -A ACTIVE_PIDS=()

FAILED=0
COMPLETED=0
NEXT=0

start_scan() {

    local index="$1"

    scan_range "${RANGES[$index]}" "$index" &

    local pid=$!

    ACTIVE_PIDS["$pid"]="$index"
}

# Start initial workers
while (( NEXT < TOTAL &&
         ${#ACTIVE_PIDS[@]} < MAX_PARALLEL )); do

    start_scan "$NEXT"

    ((NEXT+=1))

done

# Dynamic scheduling
while (( ${#ACTIVE_PIDS[@]} > 0 )); do

    finished_pid=""

    # Wait for any active worker
    if wait -n -p finished_pid "${!ACTIVE_PIDS[@]}"; then
        status=0
    else
        status=$?
    fi

    # Handle completed worker
    if [[ -n "$finished_pid" && -v ACTIVE_PIDS[$finished_pid] ]]; then

        if (( status != 0 )); then
            ((FAILED+=1))
        fi

        unset 'ACTIVE_PIDS[$finished_pid]'

        ((COMPLETED+=1))

        log_info "[PROGRESS] $COMPLETED / $TOTAL completed - Failed: $FAILED"

    else
        log_error "Unable to identify completed worker"
        ((FAILED+=1))
        break
    fi

    # Start next scan immediately
    if (( NEXT < TOTAL )); then

        start_scan "$NEXT"

        ((NEXT+=1))

    fi

done

# ==========================================
# Merge results
# ==========================================

shopt -s nullglob

# Merge Nmap results
: > "$OUTPUT_FILE"
for file in "$TEMP_DIR"/*.gnmap; do
    cat -- "$file" >> "$OUTPUT_FILE"
done

# Merge logs
: > "$LOG_FILE"
for file in "$LOG_DIR"/*.log; do
    cat -- "$file" >> "$LOG_FILE"
done

# ==========================================
# Summary
# ==========================================

echo ""
echo "========================================"
echo " Scan completed"
echo "========================================"
echo "Total ranges : $TOTAL"
echo "Completed    : $COMPLETED"
echo "Failed       : $FAILED"
echo "Results      : $OUTPUT_FILE"
echo "Logs         : $LOG_DIR"
echo "Logs output  : $LOG_FILE"
echo "----------------------------------------"
echo " GLOBAL STATISTICS"
echo "----------------------------------------"
global_statistics "$OUTPUT_FILE" | tee -a "$LOG_FILE"
echo "========================================"

if (( FAILED > 0 )); then
    exit 1
fi
