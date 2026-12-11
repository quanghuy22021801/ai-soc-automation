#!/usr/bin/env bash
# TC1-TC3 | VM wazuh-server (10.99.0.1) | CHỈ ĐỌC.
# Kiểm tra agent 001 đang gửi những nguồn log nào: cấu hình localfile (Wazuh API) và alert 60 phút gần nhất theo nguồn.
# Chạy: bash ~/soc-oci/tc1-tc3/vm/tc-10-check-sources.sh 2>&1 | tee ~/soc-oci/tc-10.log
set -uo pipefail
AGENT="${1:-001}"
echo "== [1] Trạng thái agent $AGENT"
sudo /var/ossec/bin/agent_control -i "$AGENT" | grep -E "Agent ID|Agent Name|IP address|Status|Last keep alive" || true

echo; echo "== [2] Cấu hình localfile agent $AGENT đang chạy (Wazuh API 127.0.0.1:55000)"
API_PASS="$(sudo tar -O -xf ~/wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt 2>/dev/null \
  | grep -A1 "api_username: 'wazuh'" | sed -n "s/.*api_password: '\(.*\)'.*/\1/p" | head -n1)"
if [ -z "$API_PASS" ]; then
  echo "   (bỏ qua: không lấy được mật khẩu API user 'wazuh' từ wazuh-install-files.tar)"
else
  TOKEN="$(curl -sk -u "wazuh:${API_PASS}" -X POST 'https://127.0.0.1:55000/security/user/authenticate?raw=true')"
  unset API_PASS
  curl -sk -H "Authorization: Bearer ${TOKEN}" "https://127.0.0.1:55000/agents/${AGENT}/config/logcollector/localfile" \
    | python3 -c '
import json,sys
d=json.load(sys.stdin)
items=d.get("data",{}).get("localfile",[]) or []
if not items: print("   (API không trả về localfile:", json.dumps(d)[:300], ")")
for i in items: print("   %-10s %s" % (i.get("logformat") or i.get("log_format"), i.get("file") or i.get("location") or i.get("command")))
'
  unset TOKEN
fi

echo; echo "== [3] Alert của agent $AGENT trong 60 phút gần nhất, theo nguồn (location)"
sudo tail -n 300000 /var/ossec/logs/alerts/alerts.json | python3 -c '
import json,sys,collections
from datetime import datetime,timezone,timedelta
agent=sys.argv[1]; since=datetime.now(timezone.utc)-timedelta(minutes=60)
c=collections.Counter()
for line in sys.stdin:
    try: a=json.loads(line)
    except ValueError: continue
    if a.get("agent",{}).get("id")!=agent: continue
    s=a["timestamp"]; sign=-1 if s[23]=="-" else 1
    t=(datetime.strptime(s[:19],"%Y-%m-%dT%H:%M:%S")-sign*timedelta(hours=int(s[24:26]),minutes=int(s[26:28]))).replace(tzinfo=timezone.utc)
    if t>=since: c[a.get("location","?")]+=1
for loc,n in c.most_common(): print("   %6d  %s" % (n,loc))
if not c: print("   (không có alert nào)")
' "$AGENT"

echo; echo "== Cần thấy đủ 3 nguồn cho TC1-TC3:"
echo "   json  /var/log/suricata/eve.json"
echo "   json  /var/lib/docker/containers/<id>/<id>-json.log   (container socv4-case06-apache)"
echo "   audit /var/log/audit/audit.log"
echo "   Thiếu nguồn nào thì ghi lại, dùng cờ tương ứng ở tc-13-agent-conf.sh."
