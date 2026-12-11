#!/usr/bin/env bash
# TC1-TC3 | Ubuntu agent 001 (10.10.30.20) | CHỈ ĐỌC, người dùng tự chạy.
# Kiểm tra trước khi bắn: agent nối SIEM mới, Suricata + rule 1042013, container Apache, auditd, disk, user cô lập.
# Chạy: bash tc-20-check-agent.sh 2>&1 | tee ~/tc-20.log
set -uo pipefail
ok(){ printf '  [OK]   %s\n' "$*"; }; bad(){ printf '  [THIẾU] %s\n' "$*"; }
echo "== [1] Wazuh agent"
systemctl is-active --quiet wazuh-agent && ok "wazuh-agent active" || bad "wazuh-agent không chạy"
addr="$(sudo sed -n 's:.*<address>\(.*\)</address>.*:\1:p' /var/ossec/etc/ossec.conf | head -n1)"
[ "$addr" = "10.99.0.1" ] && ok "manager address = $addr" || bad "manager address = '$addr' (phải là 10.99.0.1)"
sudo grep -q "Connected to the server" /var/ossec/logs/ossec.log && ok "$(sudo grep 'Connected to the server' /var/ossec/logs/ossec.log | tail -n1 | cut -c1-110)"
echo "   localfile trong ossec.conf của agent:"
sudo grep -A1 "<log_format>" /var/ossec/etc/ossec.conf | grep -E "location" | sed 's/^ */     /'

echo "== [2] Suricata"
systemctl is-active --quiet suricata && ok "suricata active" || bad "suricata không chạy"
[ -s /var/log/suricata/eve.json ] && ok "eve.json $(sudo stat -c '%s byte, sửa lúc %y' /var/log/suricata/eve.json | cut -c1-60)" || bad "/var/log/suricata/eve.json"
f="$(sudo grep -rl 'sid:1042013' /etc/suricata 2>/dev/null | head -n1)"
[ -n "$f" ] && ok "rule sid 1042013 trong $f" || bad "không thấy sid 1042013 trong /etc/suricata (xem README mục B2)"
sudo grep -rqs 'sid:1099001' /etc/suricata && ok "rule outbound sid 1099001 có" || echo "  [--]   sid 1099001 (outbound) chưa có: không bắt buộc cho TC1-TC3"

echo "== [3] Container Apache"
c="$(sudo docker ps --filter publish=8081 --format '{{.Names}} {{.Image}} {{.Status}}')"
[ -n "$c" ] && ok "cổng 8081: $c" || bad "không có container nào publish 8081"
name="$(sudo docker ps --filter publish=8081 --format '{{.Names}}' | head -n1)"
[ -n "$name" ] && echo "   log path: $(sudo docker inspect -f '{{.LogPath}}' "$name")"
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 http://127.0.0.1:8081/ || true)"
echo "   curl http://127.0.0.1:8081/ -> $code"

echo "== [4] auditd"
systemctl is-active --quiet auditd && ok "auditd active" || bad "auditd không chạy"
sudo auditctl -l | grep -E 'socv4_case06_exec|soc_websvc_exec' | sed 's/^/     /' || bad "chưa có rule auditd socv4_case06_exec / soc_websvc_exec (không bắt buộc cho TC1-TC3)"

echo "== [5] Disk (nên < 80%)"
df -P / /var | awk 'NR>1{print "     "$6" "$5}'

echo "== [6] User cô lập (TC2)"
id socisolate >/dev/null 2>&1 && ok "user socisolate có" || bad "user socisolate chưa có (docs/lab-deployment-vi.md mục 3)"
[ -x /usr/local/sbin/soc-isolate ] && ok "/usr/local/sbin/soc-isolate có" || bad "/usr/local/sbin/soc-isolate"

echo "== [7] Thư mục log mẫu TC2"
[ -d /var/log/soc-replay ] && ok "/var/log/soc-replay có" || echo "  [--]   /var/log/soc-replay chưa có (tc2-replay.sh sẽ tạo)"
