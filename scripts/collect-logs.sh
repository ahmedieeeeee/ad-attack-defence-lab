#!/usr/bin/env bash
# collect-logs.sh — export the Windows Security events this lab analyzes.
#
# WHERE THIS RUNS
#   The wevtutil commands below are Windows commands. Run them on the lab
#   domain controller from an elevated PowerShell / cmd prompt, or from
#   Git Bash on that same Windows VM (wevtutil.exe is on the Windows PATH).
#   On Linux/macOS this script only prints the commands and, if given a
#   JSONL file, validates + analyzes it — it never contacts a real network.
#
# SAFETY
#   Lab use only: isolated host-only network, snapshots taken first.
#   Never point log collection (or anything else in this repo) at a
#   network you do not own and control. See docs/lab-setup.md.
#
# Usage:
#   bash scripts/collect-logs.sh                 # print Windows commands
#   bash scripts/collect-logs.sh events.jsonl    # validate + analyze a file
set -euo pipefail

EVENT_IDS="4624 4625 4662 4768 4769"

print_windows_commands() {
    cat <<'EOF'
Run these on the lab DC (elevated PowerShell/cmd, or Git Bash on Windows).
They export the last 24h of the Security events the analyzer understands:

  :: One query per event ID keeps each export small and reviewable.
  wevtutil qe Security /q:"*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= 86400000]]]" /f:text > 4624.txt
  wevtutil qe Security /q:"*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= 86400000]]]" /f:text > 4625.txt
  wevtutil qe Security /q:"*[System[(EventID=4662) and TimeCreated[timediff(@SystemTime) <= 86400000]]]" /f:text > 4662.txt
  wevtutil qe Security /q:"*[System[(EventID=4768) and TimeCreated[timediff(@SystemTime) <= 86400000]]]" /f:text > 4768.txt
  wevtutil qe Security /q:"*[System[(EventID=4769) and TimeCreated[timediff(@SystemTime) <= 86400000]]]" /f:text > 4769.txt

  :: Or archive the whole Security channel for offline review:
  wevtutil epl Security C:\lab-exports\security.evtx

Notes:
  * 4662 needs the "Audit Directory Service Access" policy + a SACL on the
    domain object, or replication access will not be logged (see
    docs/lab-setup.md). Sysmon (config in docs) complements, not replaces,
    these native events.
  * wevtutil text/XML output must be converted to the JSONL schema in
    scripts/analyze_logs.py before analysis; sample-data/events.jsonl
    shows the target shape. That converter is intentionally out of scope
    for this lab project.
  * In a larger lab, prefer Windows Event Forwarding (WEF) to a collector
    VM on the same host-only network over manual exports.
EOF
    echo
    echo "Event IDs of interest: ${EVENT_IDS}"
}

analyze_file() {
    local file="$1"
    local script_dir
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

    if [[ ! -f "$file" ]]; then
        echo "error: file not found: $file" >&2
        exit 2
    fi

    # Cheap sanity check before handing off to the analyzer: every
    # non-empty line should at least look like a JSON object.
    if grep -qvE '^[[:space:]]*(\{.*\})?[[:space:]]*$' "$file"; then
        echo "warning: some lines do not look like JSON objects;" \
             "the analyzer will report the exact line." >&2
    fi

    echo "Analyzing $file ..."
    # Analyzer exits 1 when it finds something; that is a result, not a
    # script failure, so do not let `set -e` abort on it.
    python3 "${script_dir}/analyze_logs.py" "$file" --format text || true
}

main() {
    if [[ $# -eq 0 ]]; then
        print_windows_commands
    elif [[ $# -eq 1 ]]; then
        analyze_file "$1"
    else
        echo "usage: $0 [events.jsonl]" >&2
        exit 2
    fi
}

main "$@"
