#!/usr/bin/env bash
# TC2 | Ubuntu agent 001 (10.10.30.20) | người dùng tự chạy.
# Ghi 2 dòng LOG MẪU (không khai thác thật) mô phỏng path traversal CVE-2021-41773/42013 được trả HTTP 200:
#   /var/log/soc-replay/tc2-eve.json     dạng Suricata eve alert (sid 1042013, http.status 200) -> rule 100601
#   /var/log/soc-replay/tc2-access.json  dạng Docker json log Apache (200)                       -> rule 100701
# Mỗi dòng có trường "soc_replay":"TC2" để ai đọc alert cũng biết đây là log mô phỏng.
# Cần: VM đã chạy tc-13-agent-conf.sh (agent đọc /var/log/soc-replay/*.json).
# Chạy: sudo bash tc2-replay.sh --yes
set -euo pipefail
[ "${1:-}" = "--yes" ] || { echo "Ghi log mẫu TC2 vào /var/log/soc-replay. Chạy lại với --yes để xác nhận."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Cần sudo."; exit 1; }
DIR=/var/log/soc-replay
install -d -m 750 "$DIR"
python3 - "$DIR" <<'PY'
import json, random, sys
from datetime import datetime, timezone
d = sys.argv[1]
now = datetime.now(timezone.utc)
url = "/cgi-bin/%%32%65%%32%65/%%32%65%%32%65/%%32%65%%32%65/etc/passwd"
sport = random.randint(40000, 60000)
eve = {"timestamp": now.strftime("%Y-%m-%dT%H:%M:%S.%f") + "+0000", "flow_id": random.randint(10**15, 10**16 - 1),
       "in_iface": "ens34", "event_type": "alert", "src_ip": "10.10.20.40", "src_port": sport,
       "dest_ip": "10.10.30.20", "dest_port": 8081, "proto": "TCP",
       "alert": {"action": "allowed", "gid": 1, "signature_id": 1042013, "rev": 1,
                 "signature": "SOCV4 CASE06 Apache path traversal CVE-2021-41773/42013",
                 "category": "Web Application Attack", "severity": 1},
       "http": {"hostname": "10.10.30.20", "url": url, "http_user_agent": "curl/8.11.1", "http_method": "GET",
                "protocol": "HTTP/1.1", "status": 200, "length": 1100},
       "soc_replay": "TC2"}
acc = {"log": f'10.10.20.40 - - [{now.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {url} HTTP/1.1" 200 1100\n',
       "stream": "stdout", "time": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "soc_replay": "TC2"}
for name, obj in (("tc2-eve.json", eve), ("tc2-access.json", acc)):
    with open(f"{d}/{name}", "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, separators=(",", ":")) + "\n")
    print(f"ghi {d}/{name}")
print("thời điểm (UTC):", now.isoformat(timespec="seconds"))
PY
tail -n 1 "$DIR/tc2-eve.json" | cut -c1-160
tail -n 1 "$DIR/tc2-access.json"
echo "Xong. Khoảng 1 phút sau, trên VM: bash ~/soc-oci/tc1-tc3/vm/tc-14-alerts.sh 5"
