#!/bin/sh
# notify.sh: tell an operator that `pqtlsn-sol status --watch` saw the verdict change.
#
#   pqtlsn-sol status --watch --every-s 300 --on-change 'sh /path/to/notify.sh'
#
# It reads what `--on-change` gives (the look's JSON on stdin; PQTLSN_STATUS_VERDICT,
# PQTLSN_STATUS_PREVIOUS and PQTLSN_STATUS_SUMMARY in the environment) and makes ONE line:
#
#   devnet FAILING (was ok): collateral_missing TCB info 00806f050000 … (+1 more)
#
# Where it goes, each optional, at least one set:
#   PQTLSN_NOTIFY_URL   POSTs the line to this URL: an ntfy topic (https://ntfy.sh/<your topic>,
#                       or your own ntfy server) or any webhook that takes a text body.
#   PQTLSN_NOTIFY_JSON  1: POST {"text": <line>} as application/json instead (Slack-style webhooks).
#   PQTLSN_NOTIFY_LOG   appends "<UTC time> <line>" to this file.
#
# Nothing is sent anywhere unless you name it. The line never goes on a command line: curl reads
# it from stdin. Exit 0 when every named destination took the line.
set -u

json=$(cat)
verdict=${PQTLSN_STATUS_VERDICT:-unknown}
previous=${PQTLSN_STATUS_PREVIOUS:-none}
url=${PQTLSN_NOTIFY_URL:-}
log=${PQTLSN_NOTIFY_LOG:-}

if [ -z "$url" ] && [ -z "$log" ]; then
  echo "notify.sh: set PQTLSN_NOTIFY_URL (an ntfy topic or a webhook) or PQTLSN_NOTIFY_LOG (a file)" >&2
  exit 2
fi

# The profile's name, from the JSON serde writes compact ("profile":"devnet").
profile=$(printf '%s' "$json" | sed -n 's/.*"profile":"\([^"]*\)".*/\1/p' | head -n 1)
# The worst finding first (status sorts them), without its level word; how many more.
first=$(printf '%s\n' "${PQTLSN_STATUS_SUMMARY:-}" | sed -n '1s/^[A-Z]* //p')
count=$(printf '%s\n' "${PQTLSN_STATUS_SUMMARY:-}" | grep -c .)
VERDICT=$(printf '%s' "$verdict" | tr '[:lower:]' '[:upper:]')

line="${profile:-pqtlsn} $VERDICT (was $previous)"
if [ -n "$first" ]; then
  line="$line: $first"
  [ "$count" -gt 1 ] && more=" (+$((count - 1)) more)" || more=""
else
  line="$line: no findings"
  more=""
fi
# One short line: the finding cut to fit 200 characters with its count kept.
max=$((200 - ${#more}))
if [ "${#line}" -gt "$max" ]; then
  line="$(printf '%s' "$line" | cut -c "1-$((max - 3))")..."
fi
line="$line$more"

rc=0
if [ -n "$log" ]; then
  printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$line" >> "$log" || rc=1
fi
if [ -n "$url" ]; then
  case $verdict in
    failing) priority=high ;;
    warning) priority=default ;;
    *) priority=low ;;
  esac
  if [ "${PQTLSN_NOTIFY_JSON:-0}" = 1 ]; then
    # JSON-escape the line: backslashes and quotes (it holds no control characters).
    esc=$(printf '%s' "$line" | sed 's/\\/\\\\/g; s/"/\\"/g')
    printf '{"text":"%s"}' "$esc" |
      curl -fsS --max-time 20 -H 'Content-Type: application/json' --data-binary @- "$url" > /dev/null || rc=1
  else
    printf '%s' "$line" |
      curl -fsS --max-time 20 -H 'Content-Type: text/plain' -H "Title: pqtlsn $verdict" -H "Priority: $priority" --data-binary @- "$url" > /dev/null || rc=1
  fi
fi
exit $rc
