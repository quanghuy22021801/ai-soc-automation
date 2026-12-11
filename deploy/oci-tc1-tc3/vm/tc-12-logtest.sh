#!/usr/bin/env bash
# TC1-TC3 | VM wazuh-server | CHỈ ĐỌC: đưa từng dòng log mẫu qua wazuh-logtest, so rule ra với rule mong đợi.
# Chạy: bash ~/soc-oci/tc1-tc3/vm/tc-12-logtest.sh 2>&1 | tee ~/soc-oci/tc-12.log
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
CASES="$HERE/samples/logtest-cases.tsv"
pass=0; fail=0
while IFS=$'\t' read -r expected desc line; do
  case "$expected" in ''|'#'*) continue;; esac
  out="$(printf '%s\n' "$line" | sudo /var/ossec/bin/wazuh-logtest 2>&1)"
  got="$(printf '%s\n' "$out" | sed -n "s/^[[:space:]]*id: '\([0-9]*\)'.*/\1/p" | tail -n1)"
  level="$(printf '%s\n' "$out" | sed -n "s/^[[:space:]]*level: '\([0-9]*\)'.*/\1/p" | tail -n1)"
  if [ "$expected" = "none" ]; then
    if [[ "$got" =~ ^10(06|07)[0-9]{2}$ ]]; then ok=FAIL; else ok=PASS; fi
  else
    if [ "$got" = "$expected" ]; then ok=PASS; else ok=FAIL; fi
  fi
  [ "$ok" = PASS ] && pass=$((pass+1)) || fail=$((fail+1))
  printf '%-4s mong đợi=%-7s ra=%-7s level=%-3s %s\n' "$ok" "$expected" "${got:--}" "${level:--}" "$desc"
done < "$CASES"
echo "== Kết quả: $pass PASS, $fail FAIL"
[ "$fail" -eq 0 ]
