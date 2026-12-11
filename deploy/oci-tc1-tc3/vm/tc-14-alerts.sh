#!/usr/bin/env bash
# TC1-TC3 | VM wazuh-server | CHỈ ĐỌC: liệt kê alert của TC trong N phút gần nhất (mặc định 15).
# Rule: 86601 (Suricata), 100601-100604, 100700-100703, 87701/87702 (pfSense block).
# Chạy: bash ~/soc-oci/tc1-tc3/vm/tc-14-alerts.sh 15 2>&1 | tee ~/soc-oci/tc-14-$(date +%H%M).log
set -uo pipefail
MIN="${1:-15}"
sudo tail -n 300000 /var/ossec/logs/alerts/alerts.json | python3 -c '
import json,sys,re
from datetime import datetime,timezone,timedelta
minutes=int(sys.argv[1]); since=datetime.now(timezone.utc)-timedelta(minutes=minutes)
want=re.compile(r"^(86601|1006\d\d|1007\d\d|8770[12])$")
def ts(s):
    base=datetime.strptime(s[:19],"%Y-%m-%dT%H:%M:%S")
    sign=-1 if s[23]=="-" else 1
    off=timedelta(hours=int(s[24:26]),minutes=int(s[26:28]))
    return (base-sign*off).replace(tzinfo=timezone.utc)
n=0
print("%-23s %-7s %-3s %-15s %-15s %-5s %-6s %s"%("timestamp","rule","lvl","src","dst","dport","http","mô tả"))
for line in sys.stdin:
    try: a=json.loads(line)
    except ValueError: continue
    r=a.get("rule",{}); d=a.get("data",{}) or {}
    if not want.match(str(r.get("id",""))) or ts(a["timestamp"])<since: continue
    status=(d.get("http") or {}).get("status","")
    m=re.search(r"\" (\d{3}) ",d.get("log","") or "")
    if m and not status: status=m.group(1)
    print("%-23s %-7s %-3s %-15s %-15s %-5s %-6s %s"%(a["timestamp"][:23],r.get("id"),r.get("level"),
          d.get("src_ip") or d.get("srcip") or "",d.get("dest_ip") or d.get("dstip") or "",d.get("dest_port") or d.get("dstport") or "",
          status,(r.get("description") or "")[:70]))
    n+=1
print("== %d alert trong %d phút gần nhất"%(n,minutes))
' "$MIN"
