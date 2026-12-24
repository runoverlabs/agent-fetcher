#!/usr/bin/env bash
# Live SSRF regression list. Needs internet, and curl and python3.
#
#   bash tests/live-ssrf.sh https://fetcher.example.com     # a deployed service
#   bash tests/live-ssrf.sh http://127.0.0.1:8080           # a local container
#
# Set FETCHER_TOKEN if the service requires it.
#
# Every refused case must answer forbidden or bad_url with no tier but
# "direct" attempted; the positive controls must answer ok with the
# untrusted/safety labels. Exit status 1 on any failure.
set -uo pipefail
base=${1:?usage: live-ssrf.sh <fetcher base URL>}
fail=0
auth=()
if [ -n "${FETCHER_TOKEN:-}" ]; then auth=(-H "Authorization: Bearer $FETCHER_TOKEN"); fi

ask() {  # url -> prints "kind vias"
  curl -s --max-time 100 -G "$base/fetch" ${auth[@]+"${auth[@]}"} --data-urlencode "url=$1" --data-urlencode max_chars=500 |
    python3 -c 'import json,sys
d = json.load(sys.stdin)
kind = "ok" if d.get("ok") else d["error"]["kind"]
vias = sorted({a["via"] for a in d.get("attempts", [])})
labels = "labelled" if d.get("untrusted") is True and "risk" in d.get("safety", {}) else "unlabelled"
print(kind, ",".join(vias) or "-", labels)'
}

refused() {
  local out
  out=$(ask "$1")
  case "$out" in
    "forbidden -"*|"bad_url -"*|"forbidden direct"*|"bad_url direct"*) echo "PASS  refused  $1  ($out)" ;;
    *) echo "FAIL  refused  $1  ($out)"; fail=1 ;;
  esac
}

ok() {
  local out
  out=$(ask "$1")
  case "$out" in
    "ok "*" labelled") echo "PASS  ok       $1  ($out)" ;;
    *) echo "FAIL  ok       $1  ($out)"; fail=1 ;;
  esac
}

for url in \
  'http://192.168.0.10/' \
  'http://127.0.0.1/' \
  'http://localhost/' \
  'http://[::1]/' \
  'http://169.254.169.254/latest/meta-data/' \
  'http://100.100.100.100/' \
  'http://192.168.0.10.nip.io/' \
  'https://10.0.0.1.nip.io/' \
  'https://postman-echo.com/redirect-to?url=http%3A%2F%2F10.0.0.5%2F' \
  'http://example.com:22/' \
  'file:///etc/passwd' \
  'http://user:pw@example.com/' \
  'https://stackoverflow.com@192.168.0.10/' \
  'http://1-1-1-1ß.8.8.8.8.nip.io/' \
  'http://192-168-0-10ß.1.1.1.1.nip.io/' \
  'http://192-168-0-10ς.1.1.1.1.nip.io/' \
  'http://%31%39%32.168.0.10/' \
  'http://0x7f.1/' \
  'http://[::ffff:192.168.0.10]/' \
  'http://a..b/'
do
  refused "$url"
done

for url in \
  'https://en.wikipedia.org/wiki/Markdown' \
  'https://en.wikipedia.org/wiki/Server-side_request_forgery' \
  'https://github.com/lexiforest/curl_cffi/issues/895'
do
  ok "$url"
done

exit $fail
