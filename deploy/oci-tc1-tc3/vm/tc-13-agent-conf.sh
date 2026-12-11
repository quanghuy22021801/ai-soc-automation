#!/usr/bin/env bash
# TC1-TC3 | VM wazuh-server | Thêm localfile cho agent nhóm "default" qua cấu hình tập trung (shared agent.conf).
# Luôn thêm /var/log/soc-replay/*.json (log mẫu TC2). Thêm các nguồn khác CHỈ khi tc-10 báo thiếu:
#   --eve     /var/log/suricata/eve.json
#   --docker  /var/lib/docker/containers/*/*-json.log
#   --audit   /var/log/audit/audit.log
# Agent 001 sẽ tự khởi động lại khi nhận cấu hình mới (khoảng 1-2 phút).
# Chạy: bash ~/soc-oci/tc1-tc3/vm/tc-13-agent-conf.sh [--eve] [--docker] [--audit] 2>&1 | tee ~/soc-oci/tc-13.log
set -euo pipefail
CONF=/var/ossec/etc/shared/default/agent.conf
MARK="SOC-TC1-TC3"
EVE=0; DOCKER=0; AUDIT=0
for a in "$@"; do case "$a" in --eve) EVE=1;; --docker) DOCKER=1;; --audit) AUDIT=1;; *) echo "Cờ lạ: $a"; exit 1;; esac; done
if sudo grep -q "$MARK" "$CONF"; then echo "agent.conf đã có khối $MARK, không thêm lần hai."; sudo cat "$CONF"; exit 0; fi
sudo cp -p "$CONF" "$CONF.bak-$(date +%F-%H%M%S)"
block="<!-- $MARK: nguồn log cho TC1-TC3 -->
<agent_config os=\"Linux\">
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/soc-replay/*.json</location>
  </localfile>"
[ $EVE = 1 ]    && block="$block
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/suricata/eve.json</location>
  </localfile>"
[ $DOCKER = 1 ] && block="$block
  <localfile>
    <log_format>json</log_format>
    <location>/var/lib/docker/containers/*/*-json.log</location>
  </localfile>"
[ $AUDIT = 1 ]  && block="$block
  <localfile>
    <log_format>audit</log_format>
    <location>/var/log/audit/audit.log</location>
  </localfile>"
block="$block
</agent_config>"
printf '\n%s\n' "$block" | sudo tee -a "$CONF" >/dev/null
echo "== agent.conf mới:"; sudo cat "$CONF"
echo "== Kiểm tra cú pháp"
sudo /var/ossec/bin/verify-agent-conf -f "$CONF"
echo "== Xong. Sau 1-2 phút, trên agent: sudo grep -i 'soc-replay' /var/ossec/logs/ossec.log | tail -n 2"
echo "   Gỡ: chép bản $CONF.bak-* về chỗ cũ."
