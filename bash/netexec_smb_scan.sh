#!/usr/bin/env bash

set -Eeuo pipefail

# ============================================================
# CONFIGURATION
# ============================================================

DOMAIN=YOUR_DOMAIN_HERE
USERNAME=YOUR_USERNAME_HERE

DATE=$(date +%F_%H-%M-%S)

BASE_OUTPUT_DIR="./netexec_smb_scan"
OUTPUT_DIR="${BASE_OUTPUT_DIR}/${DATE}_netexec_smb_scan"

SMB_IPS="${BASE_OUTPUT_DIR}/smb_ips.txt"
WORDLIST="${1:-${BASE_OUTPUT_DIR}/wordlist.txt}"
SCANNEDBYVARONIS="${2:-${BASE_OUTPUT_DIR}/scannedbyvaronis.txt}"

# Log level: DEBUG=0, INFO=1, WARN=2, ERROR=3
LOG_LEVEL=0
LOG_FILE="${OUTPUT_DIR}/${DATE}_netexec_smb_scan.log"

SHARES_LOG="${OUTPUT_DIR}/${DATE}_netexec_smb_scan_shares.log"
SHARES_CSV="${OUTPUT_DIR}/${DATE}_netexec_smb_scan_shares.csv"

SPIDER_LOG="${OUTPUT_DIR}/${DATE}_netexec_smb_scan_spider.log"
#SPIDER_CSV="${OUTPUT_DIR}/${DATE}_netexec_smb_scan_spider_targets.csv"
SPIDER_CSV="${BASE_OUTPUT_DIR}/netexec_smb_scan_spider_targets.csv"
SPIDER_ERROR_LOG="${OUTPUT_DIR}/${DATE}_netexec_smb_scan_spider_errors.log"

# Exclude IPC$ because it is not a regular file share.
EXCLUDE_IPC=true

# Exclude administrative shares from spidering.
EXCLUDE_ADMIN=true

# Exclude shares already scanned by Varonis from spidering.
EXCLUDE_VARONIS=false

# Spider file content 
SPIDER_FILE_CONTENT=true

# Maximum recursion depth.
MAX_DEPTH=3

# Associative array containing excluded hostnames
declare -A VARONISHOSTNAMES=()

EXCLUDE_EXTENSIONS=true

# Windows executables : exe,dll,sys,ocx,scr,com
# Linux binaries : so,o,a,ko,elf
# Compiled bytecode : class,pyc,pyo
# Disk images : iso,img,vhd,vhdx,vmdk,vdi,qcow2
# Images : jpg,jpeg,png,gif,bmp,tif,tiff,webp,ico,heic
# Audio : mp3,wav,flac,aac,ogg,wma,m4a,opus
# Video : mp4,avi,mkv,mov,wmv,flv,webm,mpeg,mpg
# Fonts : ttf,otf,woff,woff2,eot
# Binary resources : bin,pak
# Archives : zip,7z,rar,gz,bz2,xz,tar,tgz,cab
EXCLUDED_EXTENSIONS=(
	exe,dll,sys,ocx,scr,com,so,o,a,ko,elf,class,pyc,pyo,iso,img,vhd,vhdx,vmdk,vdi,qcow2,jpg,jpeg,png,gif,bmp,tif,tiff,webp,ico,heic,mp3,wav,flac,aac,ogg,wma,m4a,opus,mp4,avi,mkv,mov,wmv,flv,webm,mpeg,mpg,ttf,otf,woff,woff2,eot,bin,pak,zip,7z,rar,gz,bz2,xz,tar,tgz,cab
)

REGEX=(
	"^(?i:passw(?:or)?d|psw|[_.-]pw)\\b[ \\t'\"\\\\]{0,3}(?:=>|:=|=|:)[ \\t]*(?:[$@][A-Za-z_][A-Za-z0-9_]*(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*|\\[[^]\\r\\n]+\\]|\\([^,\\r\\n)]*\\)?)*|:[A-Za-z_][A-Za-z0-9_]*|(?:::)?[A-Za-z_][A-Za-z0-9_]*(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*)*::[A-Za-z_][A-Za-z0-9_]*(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*)*|(?i:process\\.env|config|settings|credentials?|secrets?|var|local|module|data)(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*|\\[[^]\\r\\n]+\\])+|[A-Za-z_][A-Za-z0-9_]*(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*)*(?:\\[[^]\\r\\n]+\\]|\\([^,\\r\\n)]*\\)?)(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*|\\[[^]\\r\\n]+\\]|\\([^,\\r\\n)]*\\)?)*|[A-Za-z_][A-Za-z0-9_]*(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*)*\\.(?i:(?:[a-z0-9]+_)*(?:passw(?:or)?d|psw|token|secret|hex)))[)}\\]]*\\\\?(?:[ \\t]*[,;)}\\]\\r\\n]|[ \\t]*$|\\\\[nr])"
)

# ============================================================
# INITIALIZATION
# ============================================================

mkdir -p "$OUTPUT_DIR"

touch "$SHARES_LOG" "$SPIDER_LOG" "$SPIDER_ERROR_LOG"

# Remove terminal color codes from captured NetExec output.
#export TERM=dumb
#export NO_COLOR=1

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

# ============================================================
# VALIDATION
# ============================================================

if [[ ! -s "$SMB_IPS" ]]; then
    log_error "Target file missing or empty: $SMB_IPS"
    exit 1
fi

if ! command -v netexec >/dev/null 2>&1; then
    log_error "NetExec is not installed."
    exit 1
fi

if [[ ! -s "$SPIDER_CSV" ]]; then
    log_warn "Target SMB file missing or empty: $SPIDER_CSV"
    log_warn "Netexec will scan shares to create a new one."
    SKIP_NETEXEC_ENUMERATION=false
else
	SKIP_NETEXEC_ENUMERATION=true
fi

if [[ ! -f "$WORDLIST" ]]; then
    log_warn "Wordlist not found: $WORDLIST"
    log_warn "Spidering will run without filename patterns."
fi

if [[ "$EXCLUDE_VARONIS" == true ]]; then

    if [[ ! -s "$SCANNEDBYVARONIS" ]]; then

        log_warn "Server list not found or empty: $SCANNEDBYVARONIS"
        log_warn "Spidering will run without excluding shares."

        EXCLUDE_VARONIS=false

    else

        while IFS= read -r hostname || [[ -n "$hostname" ]]; do

            # Remove Windows carriage returns
            hostname="${hostname%$'\r'}"

            # Ignore empty lines and comments
            [[ "$hostname" =~ ^[[:space:]]*(#|$) ]] && continue

            # Store hostname in uppercase for case-insensitive matching
            VARONISHOSTNAMES["${hostname^^}"]=1

        done < "$SCANNEDBYVARONIS"

        log_info "Loaded ${#VARONISHOSTNAMES[@]} scanned by Varonis server hostnames."

    fi
fi

# ============================================================
# PASSWORD
# ============================================================

read -r -s -p "Password: " PASSWORD
echo

if [[ -z "$PASSWORD" ]]; then
    log_error "Password cannot be empty."
    exit 1
fi

# Password is kept in memory for both scan phases.
# Note: -p exposes it in NetExec process arguments.

cleanup() {
    unset PASSWORD
}

trap cleanup EXIT

# ============================================================
# LOAD SEARCH PATTERNS
# ============================================================

PATTERNS=()

if [[ -f "$WORDLIST" ]]; then

    mapfile -t PATTERNS < <(
        grep -vE '^[[:space:]]*(#|$)' "$WORDLIST" |
        sed 's/\r$//'
    )

    log_info "Loaded ${#PATTERNS[@]} search patterns."

fi

if [[ "$SKIP_NETEXEC_ENUMERATION" == false ]]; then

	# ============================================================
	# PHASE 1: SMB SHARE ENUMERATION
	# ============================================================

	echo
	echo "============================================================"
	echo " PHASE 1 - SMB SHARE ENUMERATION"
	echo "============================================================"
	echo

	log_info "Starting share enumeration..."

	set +e

	netexec smb "$SMB_IPS" \
		-d "$DOMAIN" \
		-u "$USERNAME" \
		-p "$PASSWORD" \
		--shares \
		2>&1 | tee "$SHARES_LOG"

	NXC_STATUS=${PIPESTATUS[0]}

	set -e

	if [[ "$NXC_STATUS" -ne 0 ]]; then
		log_warn "NetExec enumeration exited with status $NXC_STATUS."
		log_warn "Continuing with any results already collected."
	fi

	log_info "Share enumeration completed."

	# ============================================================
	# PHASE 2: PARSE SMB SHARES
	# ============================================================

	echo
	echo "============================================================"
	echo " PHASE 2 - PARSING SHARE PERMISSIONS"
	echo "============================================================"
	echo

	log_info "Generating CSV report..."

	# Output:
	# IP,Hostname,Share,Permissions

	awk '
	BEGIN {
		OFS=","
		print "IP,Hostname,Share,Permissions"
	}

	/^SMB[[:space:]]/ {

		ip=$2
		hostname=$4
		share=$5
		permissions=$6

		# Only accept explicit permission tokens.
		if (permissions == "READ" || permissions == "WRITE" || permissions == "READ,WRITE" || permissions == "WRITE,READ") {

			key=ip SUBSEP hostname SUBSEP share

			if (!seen[key]++) {
				print ip,hostname,share,permissions
			}
		}
	}
	' "$SHARES_LOG" > "$SHARES_CSV"

	log_info "CSV generated: $SHARES_CSV"

	# ============================================================
	# PHASE 3: IDENTIFY READABLE SHARES
	# ============================================================

	echo
	echo "============================================================"
	echo " PHASE 3 - IDENTIFYING READABLE SHARES"
	echo "============================================================"
	echo

	echo "IP,Hostname,Share,Permissions" > "$SPIDER_CSV"

	TOTAL_SHARES=0
	READABLE_SHARES=0
	SKIPPED_SHARES=0

	while IFS=, read -r IP HOSTNAME SHARE PERMISSIONS; do

		[[ "$IP" == "IP" ]] && continue
		[[ -z "$IP" ]] && continue

		((TOTAL_SHARES+=1))

		# Only spider shares with READ permission.
		if [[ "$PERMISSIONS" != *READ* ]]; then
			((SKIPPED_SHARES+=1))
			continue
		fi

		# Exclude IPC$.
		if [[ "$EXCLUDE_IPC" == true && "$SHARE" == 'IPC$' ]]; then
			((SKIPPED_SHARES+=1))
			continue
		fi

		# Exclude administrative shares.
		if [[ "$EXCLUDE_ADMIN" == true ]]; then

			case "$SHARE" in
				'ADMIN$'|[A-Za-z]'$')
					((SKIPPED_SHARES+=1))
					continue
					;;
			esac

		fi

		# Exclude shares already scanned by Varonis from spidering.
		if [[ "$EXCLUDE_VARONIS" == true ]]; then

			if [[ -v 'VARONISHOSTNAMES[${HOSTNAME^^}]' ]]; then

				((SKIPPED_SHARES+=1))

				log_info "Skipping $HOSTNAME: already scanned by Varonis."

				continue 2

			fi

		fi

		echo "$IP,$HOSTNAME,$SHARE,$PERMISSIONS" >> "$SPIDER_CSV"

		((READABLE_SHARES+=1))

	done < "$SHARES_CSV"

	log_info "Total accessible shares: $TOTAL_SHARES"
	log_info "Readable shares selected: $READABLE_SHARES"
	log_info "Shares skipped: $SKIPPED_SHARES"

fi

# ============================================================
# PHASE 4: SPIDER READABLE SHARES
# ============================================================

echo
echo "============================================================"
echo " PHASE 4 - SMB SPIDERING"
echo "============================================================"
echo

SPIDER_SUCCESS=0
SPIDER_FAILED=0

while IFS=, read -r IP HOSTNAME SHARE PERMISSIONS; do

    [[ "$IP" == "IP" ]] && continue
    [[ -z "$IP" ]] && continue
	
	SPIDER_LOG="${OUTPUT_DIR}/${DATE}_${HOSTNAME}_netexec_smb_scan_spider.log"

    echo
    echo "------------------------------------------------------------"
    echo "[SPIDER] Host:  $HOSTNAME"
    echo "[SPIDER] IP:    $IP"
    echo "[SPIDER] Share: $SHARE"
    echo "[SPIDER] Log: $SPIDER_LOG"	
    echo "------------------------------------------------------------"

    # Build command using a Bash array.
    # This preserves spaces and special characters.

	if [[ "$SPIDER_FILE_CONTENT" == false ]]; then
		log_info "Spidering based on file names..."
		CMD=(
			netexec smb "$IP"
			-d "$DOMAIN"
			-u "$USERNAME"
			-p "$PASSWORD"
			--spider "$SHARE"
			--only-files
			--exclude-dirs Windows,System32
		)
		#--depth "$MAX_DEPTH"
	else
		log_info "Spidering based on file content..."
		if [[ "$SPIDER_FILE_CONTENT" == false ]]; then
			log_info "No filter on extensions."
			CMD=(
				netexec smb "$IP"
				-d "$DOMAIN"
				-u "$USERNAME"
				-p "$PASSWORD"
				--spider "$SHARE"
				--only-files
				--content
			)
		else
			log_info "Excluding extensions : ${EXCLUDED_EXTENSIONS[@]}"
			CMD=(
				netexec smb "$IP"
				-d "$DOMAIN"
				-u "$USERNAME"
				-p "$PASSWORD"
				-t 5
				--spider "$SHARE"
				--only-files
				--content
				-M spider_plus
				-o EXCLUDE_EXTS=${EXCLUDED_EXTENSIONS[@]}
				EXCLUDE_FILTER=ADMIN$,IPC$
				OUTPUT_FOLDER=${OUTPUT_DIR}
			)
			#--verbose
		fi
	fi
    # Add patterns only if the wordlist contains entries.
    if (( ${#PATTERNS[@]} > 0 )); then
        CMD+=(--pattern "${PATTERNS[@]}")
		#CMD+=(--regex "${REGEX[@]}")
    fi

    {
        echo
        echo "============================================================"
        echo "HOST: $HOSTNAME"
        echo "IP: $IP"
        echo "SHARE: $SHARE"
        echo "DATE: $(date)"
        #echo "CMD: ${CMD[@]}"
        echo "============================================================"
    } >> "$SPIDER_LOG"

    set +e

    "${CMD[@]}" 2>&1 | tee -a "$SPIDER_LOG"

    STATUS=${PIPESTATUS[0]}

    set -e

    if [[ "$STATUS" -eq 0 ]]; then

        ((SPIDER_SUCCESS+=1))

        log_info "Spidering completed: $IP / $SHARE"

    else

        ((SPIDER_FAILED+=1))

        log_warn "Spidering failed: $IP / $SHARE"

        echo "$IP,$HOSTNAME,$SHARE,$STATUS" >> "$SPIDER_ERROR_LOG"

    fi

done < "$SPIDER_CSV"

# ============================================================
# PHASE 5: GLOBAL STATISTICS
# ============================================================

# ============================================================
# FUNCTION: PRINT GLOBAL STATISTICS
# ============================================================

print_scan_summary() {

    {
        printf '\n'
        printf '%s\n' "============================================================"
        printf '%s\n' " SMB SCAN SUMMARY"
        printf '%s\n' "============================================================"
        printf '\n'

        printf 'Date: %s\n' "$(date)"
        printf '\n'
		
		if [[ "$SKIP_NETEXEC_ENUMERATION" == false ]]; then
			printf 'Total accessible shares : %s\n' "$TOTAL_SHARES"
			printf 'Readable shares selected: %s\n' "$READABLE_SHARES"
			printf 'Shares skipped          : %s\n' "$SKIPPED_SHARES"
			printf '\n'
		fi

        printf 'Spider successful       : %s\n' "$SPIDER_SUCCESS"
        printf 'Spider failed           : %s\n' "$SPIDER_FAILED"
        printf '\n'

        printf 'Output directory        : %s\n' "$OUTPUT_DIR"
        printf 'Share enumeration log   : %s\n' "$SHARES_LOG"
        printf 'Share CSV               : %s\n' "$SHARES_CSV"
        printf 'Spider log              : %s\n' "$SPIDER_LOG"
        printf 'Spider targets CSV      : %s\n' "$SPIDER_CSV"
        printf 'Error log               : %s\n' "$SPIDER_ERROR_LOG"

        printf '\n'
        printf '%s\n' "============================================================"
        printf '%s\n' " SCAN COMPLETED"
        printf '%s\n' "============================================================"

    } | tee -a "$SHARES_LOG"
}

print_scan_summary
