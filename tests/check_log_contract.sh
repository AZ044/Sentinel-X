#!/usr/bin/env bash

set -uo pipefail

CONTAINER_LOG=/var/log/supportdesk/app.log
JQ_IMAGE=${JQ_IMAGE:-ghcr.io/jqlang/jq:1.7.1}
MAX_SHOWN=5

REQUIRED_FIELDS='["timestamp","level","event_type","request_id","source_ip","remote_addr","method","endpoint","status_code","duration_ms","message"]'
OPTIONAL_FIELDS='["user","user_id","user_role","resource_id","resource_owner","is_owner","user_agent","x_forwarded_for","referer","content_type","host","query","body","input_truncated"]'
EVENT_TYPES='["auth_success","auth_failure","logout","ticket_list","ticket_search","ticket_view","ticket_export","ticket_comment","kb_view","profile_update","admin_access","admin_fetch","access_denied","not_found","server_error","http_request"]'
SECRET_KEYS='password|new_password|current_password|confirm_password|token|csrf|_csrf'

log_file=''
metrics_url=''
coverage=0

usage() {
    sed -n '3,16p' "$0" | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}

while [ $# -gt 0 ]; do
    case "$1" in
        -f|--file) log_file=${2:?fichier manquant après $1}; shift 2 ;;
        --metrics) metrics_url=${2:?URL manquante après $1}; shift 2 ;;
        --coverage) coverage=1; shift ;;
        -h|--help) usage 0 ;;
        *) echo "argument inconnu : $1" >&2; usage 1 ;;
    esac
done

if command -v jq >/dev/null 2>&1; then
    JQ=(jq)
elif command -v docker >/dev/null 2>&1; then
    JQ=(docker run --rm -i "$JQ_IMAGE")
else
    echo "jq introuvable (ni installé, ni Docker disponible)" >&2
    exit 2
fi

tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT

if [ -z "$log_file" ]; then
    log_file="$tmp_dir/app.log"
    if ! docker compose cp "supportdesk:$CONTAINER_LOG" "$log_file" >/dev/null 2>&1; then
        echo "impossible de récupérer $CONTAINER_LOG depuis le service supportdesk (la pile tourne ?)" >&2
        exit 2
    fi
fi

if [ ! -s "$log_file" ]; then
    echo "$log_file est vide ou absent" >&2
    exit 2
fi

total_lines=$(wc -l < "$log_file")
failures=0

jq_lines() {
    "${JQ[@]}" -Rr \
        --argjson required "$REQUIRED_FIELDS" \
        --argjson optional "$OPTIONAL_FIELDS" \
        --argjson events "$EVENT_TYPES" \
        --arg secrets "$SECRET_KEYS" \
        "$1" < "$log_file"
}

offending() {
    jq_lines ". as \$raw | (fromjson? // empty) | select(type == \"object\") | select($1)
        | \"ligne \(input_line_number): \(\$raw[0:200])\""
}

report() {
    local num=$1 title=$2 output=$3
    if [ -z "$output" ]; then
        printf 'OK    %-2s %s\n' "$num" "$title"
    else
        failures=$((failures + 1))
        printf 'FAIL  %-2s %s (%s ligne(s))\n' "$num" "$title" "$(printf '%s\n' "$output" | wc -l)"
        printf '%s\n' "$output" | head -n "$MAX_SHOWN" | sed 's/^/        /'
    fi
}

echo "Fichier vérifié : $log_file ($total_lines lignes)"
echo

report 1 "toutes les lignes sont des objets JSON valides" \
    "$(jq_lines '. as $raw | select((try fromjson catch null) | type != "object")
        | "ligne \(input_line_number): \($raw[0:200])"')"

report 2 "chaque ligne commence par {" \
    "$(grep -vn '^{' "$log_file" | cut -c1-200)"

report 3 "champs obligatoires présents (1.1)" \
    "$(offending '. as $e | $required | any(. as $k | $e | has($k) | not)')"

report 4 "schéma plat, ni null, ni chaîne vide (1.1)" \
    "$(offending 'to_entries | any(.value == null or .value == ""
        or (.value | type) == "object" or (.value | type) == "array")')"

report 5 "event_type dans la liste fermée (1.2)" \
    "$(offending '.event_type as $t | $events | index($t) | not')"

report 6 "aucun secret en clair dans body (1.4)" \
    "$(offending '(.body // "" | if type == "string" then . else tojson end) | test("\"(" + $secrets + ")\"\\s*:\\s*\"(?!\\*\\*\\*\")"; "i")')"

report 7 "aucun champ hors contrat, ni cookie ni authorization (1.6)" \
    "$(offending '($required + $optional) as $allowed | keys | any(. as $k | $allowed | index($k) | not)')"

report 8 "aucune ligne pour /metrics (6)" \
    "$(offending '.endpoint == "/metrics"')"

report 8b "types et formats conformes à docs/log-schema.json" \
    "$(offending '
        (.timestamp | type != "string" or (test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z$") | not))
        or ((.level as $l | ["INFO","WARN","ERROR"] | index($l)) | not)
        or (.request_id | type != "string" or (test("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$") | not))
        or (.endpoint | type != "string" or (startswith("/") | not))
        or (.status_code | type != "number" or . != floor or . < 100 or . > 599)
        or (.duration_ms | type != "number" or . < 0)
        or (has("user_id") and (.user_id | type != "number" or . != floor))
        or (has("resource_id") and (.resource_id | type != "number" or . != floor))
        or (has("resource_owner") and (.resource_owner | type != "number" or . != floor))
        or (has("is_owner") and (.is_owner | type != "boolean"))
        or (has("is_owner") != has("resource_owner"))
        or (has("user_role") and ((.user_role as $r | ["user","admin"] | index($r)) | not))
        or (has("input_truncated") and .input_truncated != true)
        or (has("query") and (.query | length > 1024))
        or (has("body") and (.body | length > 1024))
        or ([.user_agent, .x_forwarded_for, .referer, .content_type, .host] | any(. != null and length > 256))')"

report 8c "level cohérent avec event_type (1.2)" \
    "$(offending '
        (if (.event_type | IN("auth_failure", "access_denied", "not_found")) then "WARN"
         elif .event_type == "server_error" then "ERROR"
         else "INFO" end) as $expected
        | .level != $expected')"

if [ -n "$metrics_url" ]; then
    if ! curl -fsS "$metrics_url" -o "$tmp_dir/metrics.txt"; then
        report 9 "cohérence logs / supportdesk_events_total" "impossible de lire $metrics_url"
    else
        jq_lines 'fromjson? // empty | select(type == "object") | "\(.event_type) \(.level)"' \
            | sort | uniq -c | awk '{print $2" "$3" "$1}' > "$tmp_dir/from_logs.txt"
        sed -n 's/^supportdesk_events_total{\(.*\)} \([0-9.e+]*\)$/\1 \2/p' "$tmp_dir/metrics.txt" \
            | awk '{
                match($0, /event_type="[^"]*"/); t = substr($0, RSTART + 12, RLENGTH - 13)
                match($0, /level="[^"]*"/);      l = substr($0, RSTART + 7,  RLENGTH - 8)
                printf "%s %s %d\n", t, l, $NF
              }' | sort > "$tmp_dir/from_metrics.txt"
        diff_out=$(join -a1 -a2 -e 0 -o 0,1.2,2.2 \
                <(awk '{print $1"/"$2" "$3}' "$tmp_dir/from_logs.txt" | sort) \
                <(awk '{print $1"/"$2" "$3}' "$tmp_dir/from_metrics.txt" | sort) \
            | awk '$2 != $3 {print $1": logs="$2" metrics="$3}')
        report 9 "cohérence logs / supportdesk_events_total" "$diff_out"
        if [ -n "$diff_out" ]; then
            echo "        (le compteur repart à 0 au redémarrage de l'app et LOG_LEVEL filtre le fichier :"
            echo "         comparer sur une pile neuve, docker compose down -v, avec LOG_LEVEL=INFO)"
        fi
    fi
fi

if [ "$coverage" -eq 1 ]; then
    report C "chaque event_type de 1.2 apparaît au moins une fois (9.3)" \
        "$("${JQ[@]}" -nRr --argjson events "$EVENT_TYPES" \
            '[inputs | fromjson? // empty | .event_type?] as $seen
             | $events[] | select(. as $t | $seen | index($t) | not) | "absent : \(.)"' < "$log_file")"
fi

echo
echo "Répartition des event_type :"
jq_lines 'fromjson? // empty | .event_type? // "(sans event_type)"' | sort | uniq -c | sort -rn | sed 's/^/  /'
echo

if [ "$failures" -eq 0 ]; then
    echo "CONFORME"
    exit 0
fi
echo "NON CONFORME : $failures vérification(s) en échec"
exit 1
