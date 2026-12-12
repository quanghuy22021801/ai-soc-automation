#!/usr/bin/env bash
# TC1-TC3 | VM wazuh-server (10.99.0.1)
# Cài /var/ossec/etc/rules/soc_tc_rules.xml (rule 100601-100604, 100700-100703, 100705), kiểm tra cú pháp, restart manager.
# Có sao lưu; lỗi cú pháp thì tự trả bản cũ và KHÔNG restart.
# Chạy: bash ~/soc-oci/tc1-tc3/vm/tc-11-install-rules.sh 2>&1 | tee ~/soc-oci/tc-11.log
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$HERE/wazuh/soc_tc_rules.xml"
DST=/var/ossec/etc/rules/soc_tc_rules.xml
BAKDIR=/var/ossec/etc/soc-backup   # ngoài thư mục rules, để Wazuh không nạp và grep ID không vấp bản sao lưu
STAMP="$(date +%F-%H%M%S)"
[ -f "$SRC" ] || { echo "Không thấy $SRC"; exit 1; }

echo "== [1] Kiểm tra ID chưa bị file khác dùng"
if sudo grep -rnE 'id="(10060[1-4]|10070[0-35])"' /var/ossec/etc/rules/ --exclude=soc_tc_rules.xml --exclude='soc_tc_rules.xml.bak-*'; then
  echo "DỪNG: ID trên đã có trong file khác. Gửi output này cho Claude."; exit 1
fi
echo "   OK, không trùng."
if sudo grep -qE 'id="1099[0-9]{2}"' "$SRC"; then echo "DỪNG: file rule dùng dải 1099xx (dành cho hạ tầng)."; exit 1; fi

echo "== [2] Sao lưu và chép rule"
sudo install -d -o root -g wazuh -m 750 "$BAKDIR"
BAK="$BAKDIR/soc_tc_rules.xml.bak-$STAMP"
if sudo test -f "$DST"; then sudo cp -p "$DST" "$BAK"; echo "   Sao lưu: $BAK"; fi
sudo install -o wazuh -g wazuh -m 660 "$SRC" "$DST"
echo "   Đã chép $DST"

echo "== [3] Kiểm tra cú pháp (wazuh-analysisd -t)"
if ! sudo /var/ossec/bin/wazuh-analysisd -t; then
  echo "LỖI cú pháp: trả bản cũ."
  if sudo test -f "$BAK"; then sudo cp -p "$BAK" "$DST"; else sudo rm -f "$DST"; fi
  exit 1
fi
echo "   OK"

echo "== [4] Restart wazuh-manager"
sudo systemctl restart wazuh-manager
sleep 5
sudo systemctl is-active wazuh-manager
echo "== Xong. Chạy tiếp tc-12-logtest.sh"
echo "   Gỡ: sudo rm $DST (hoặc chép bản trong $BAKDIR) rồi sudo systemctl restart wazuh-manager"
