# Triển khai phía lab cho AI SOC (sau Phase 1)

Tài liệu này liệt kê mọi thứ còn phải cấu hình trên lab, theo **từng máy**. Mỗi bước có lệnh để dán, kết quả đúng (✅), cách kiểm tra và cách gỡ (↩).

**Nguyên tắc:**
- Không đổi thiết kế zone của mạng V4.
- Cả tài liệu chỉ cần thêm tối đa 2 rule firewall. Một rule Block bắt buộc (mục 2.5). Một rule Pass chỉ thêm nếu bài kiểm tra kết nối thất bại (mục 2.6 / 3.4).
- Trước khi sửa file nào cũng sao lưu: `sudo cp FILE FILE.bak-$(date +%F)`. Muốn gỡ thì chép bản `.bak` về chỗ cũ rồi restart dịch vụ.
- Bước nào ra kết quả khác ✅ thì dừng lại, gửi nguyên output.
- Chỗ nào có `<...>` là giá trị bạn tự điền:

| Giá trị | Ý nghĩa |
|---|---|
| `192.168.210.254` | IP pfSense mà Windows đi tới được (đã điền, API đã kiểm tra OK) |
| `<WIN_IP>` | IP của máy Windows chạy pipeline |
| `<IFACE_ATTACKER>` | Interface pfSense phía zone attacker `10.10.20.0/24` |

**Bảng máy và IP đã biết:**

| Máy | IP | Vai trò |
|---|---|---|
| Windows (SOC-AI-BTL) | `<WIN_IP>` | Chạy pipeline, tunnel tới Indexer |
| Wazuh server | 10.10.10.10 | Manager + Indexer |
| pfSense V4 | `192.168.210.254` | Firewall giữa các zone |
| Ubuntu `ubuntu-endpoint` (agent 001) | 10.10.30.20 | Docker lab, Suricata (`ens34`, `/var/log/suricata/eve.json`), auditd |
| Kali | 10.10.20.40 | Máy tấn công |
| Windows agent 005 | (theo lab) | Tùy chọn |

**Thứ tự nên làm:**
1. Mục 0, 1 (bắt buộc để chạy live).
2. Mục 4 (nguồn log).
3. Mục 2 và 3 (chỉ khi muốn chặn và cô lập thật).
4. Mục 5 (kiểm tra cuối).

---

## 0. Chuẩn bị trên Windows

> **Mục đích:** Chắc chắn bạn đang ở đúng nhánh code Phase 1 và code chạy đúng trên máy bạn, trước khi đụng tới lab.

```powershell
cd $HOME\SOC-AI-BTL
git status
git branch --show-current
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
```

✅ Đúng khi:
- Nhánh hiện tại là `feature/soc-core-phase1`.
- Dòng cuối là `OK`, với 103 test.

---

## 1. Windows ↔ Wazuh: khởi động lại tunnel Indexer

> **Mục đích:** Pipeline trên Windows đọc alert từ Wazuh Indexer qua đường hầm SSH này. Tunnel chết thì pipeline không thấy alert mới nào.

Hiện tượng hiện tại: cổng `127.0.0.1:9201` vẫn mở, nhưng TLS handshake bị timeout. Đó là một tiến trình `ssh` cũ bị treo.

**1.1. Tìm và tắt tunnel cũ:**
```powershell
Get-CimInstance Win32_Process -Filter "Name='ssh.exe'" | Where-Object CommandLine -match '9201' | Select-Object ProcessId,CommandLine
Get-CimInstance Win32_Process -Filter "Name='ssh.exe'" | Where-Object CommandLine -match '9201' | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
```
✅ Đúng khi chạy lại lệnh thứ nhất mà không in ra gì.

**1.2. Mở tunnel mới.** Mở một cửa sổ PowerShell riêng và để nguyên nó chạy. Lệnh này hỏi mật khẩu `wazuh-user`:
```powershell
ssh -N -o ServerAliveInterval=30 -o ExitOnForwardFailure=yes -L 127.0.0.1:9201:127.0.0.1:9200 wazuh-user@10.10.10.10
```

**1.3. Kiểm tra (ở cửa sổ khác):**
```powershell
.\.venv\Scripts\python.exe app\collector.py doctor
```
✅ Đúng khi lệnh kết thúc không có `Traceback` hay `PermissionError`.
- Nếu `Read timed out`: kiểm tra trên Wazuh server bằng `sudo systemctl is-active wazuh-indexer`, kết quả phải là `active`.

**1.4. (Nên làm) Dùng SSH key để tunnel tự mở khi bật máy (`Start_M4.ps1 -StartTunnel`, task AtStartup):**
```powershell
ssh-keygen -t ed25519 -f $HOME\.ssh\id_ed25519 -C soc-tunnel
type $HOME\.ssh\id_ed25519.pub | ssh wazuh-user@10.10.10.10 "umask 077; mkdir -p ~/.ssh; cat >> ~/.ssh/authorized_keys"
ssh -o BatchMode=yes wazuh-user@10.10.10.10 "echo KEY_OK"
```
✅ Đúng khi lệnh cuối in `KEY_OK` mà không hỏi mật khẩu.

Để siết chặt hơn: trên Wazuh server, sửa dòng key vừa thêm trong `~/.ssh/authorized_keys` để key chỉ được mở đúng cổng forward:
```
restrict,port-forwarding,permitopen="127.0.0.1:9200" ssh-ed25519 AAAA... soc-tunnel
```
Sau đó thử lại `.\Start_M4.ps1 -Once -StartTunnel`.

↩ Gỡ: xóa dòng `soc-tunnel` trong `~/.ssh/authorized_keys` trên Wazuh server.

---

## 2. pfSense: REST API để chặn IP (chỉ chạy sau khi analyst duyệt)

> **Mục đích:** Cho pipeline cách chặn IP tấn công trên pfSense, nhưng chỉ khi bạn đã duyệt hành động đó. Không làm mục này thì pipeline vẫn chạy, chỉ là không chặn được thật.

Pipeline gọi API theo thứ tự sau:
1. Đọc danh sách alias.
2. Thêm IP vào alias `SOC_BLOCKLIST`.
3. Gọi apply.

Pipeline không tự sửa rule nào. Rule Block dùng alias là rule duy nhất bạn tạo tay.

**2.1. Kiểm tra phiên bản pfSense.** Xem trên Dashboard, mục Version.
- Package `pfSense-pkg-RESTAPI` bản mới nhất (v2.11.1) có bản build cho CE **2.8.1, 2.9.0, 2.9.1, 2.9.2**.
- Nếu bạn đang chạy CE 2.7.x thì dừng lại và báo mình. Cần chọn bản package cũ hơn trên trang releases.

**2.2. Cài package.** Vào Diagnostics → Command Prompt, hoặc SSH vào pfSense chọn menu 8 (Shell). pfSense cần có Internet. Đổi `2.8.1` cho đúng phiên bản của bạn:
```sh
pkg-static add https://github.com/pfrest/pfSense-pkg-RESTAPI/releases/latest/download/pfSense-2.8.1-pkg-RESTAPI.pkg
```
✅ Đúng khi menu **System → REST API** xuất hiện.
- ⚠️ Sau mỗi lần nâng cấp pfSense phải cài lại package.
- ↩ Gỡ: `pfsense-restapi delete`.

**2.3. Cấu hình REST API** tại System → REST API → Settings:
- **Allowed Interfaces:** chọn đúng interface có IP `192.168.210.254`, là interface mà Windows đi tới.
- **Authentication Methods:** bật **Key**.
- **Access Lists:** thêm một dòng chỉ cho phép nguồn `<WIN_IP>/32`.

**2.4. Tạo user và key riêng.** Key mang quyền của user tạo ra nó.
1. Tạo user và group:
   - Vào System → User Manager → Groups → Add, đặt tên `soc-api`.
   - Ở phần Privileges, chỉ thêm các quyền REST API có tên chứa `firewall/alias`, `firewall/aliases` và `firewall/apply`.
   - Vào System → User Manager → Users → Add, tạo user `soc-api` thuộc group `soc-api`.
2. Đăng xuất, đăng nhập lại bằng `soc-api`.
3. Vào System → REST API → Keys → Add. Copy key (key chỉ hiện một lần).
4. Trên Windows, thêm vào `.env` (không commit):
   ```
   PFSENSE_API_KEY=<key vừa copy>
   ```

**2.5. Tạo alias và rule Block.** _(Mục đích: pipeline chỉ thêm IP vào alias, còn rule này mới thực sự chặn.)_ Đây là rule firewall bắt buộc duy nhất.

Tạo alias:
- Vào Firewall → Aliases → IP → Add.
- Name `SOC_BLOCKLIST`, Type **Host(s)**, Description `SOC AI approved blocks`.
- Nếu pfSense không cho lưu alias rỗng: thêm `192.0.2.1` (TEST-NET-1, không bao giờ được dùng).
- Bấm Save, rồi Apply.

Tạo rule:
- Vào Firewall → Rules → `<IFACE_ATTACKER>` → Add (mũi tên lên, đặt **trên cùng**).

| Trường | Giá trị |
|---|---|
| Action | Block |
| Interface | `<IFACE_ATTACKER>` |
| Protocol | Any |
| Source | Address or Alias = `SOC_BLOCKLIST` |
| Destination | any |
| Log | ✔ |
| Description | `SOC AI block (approved)` |

- Bấm Save, rồi Apply.

✅ Đúng khi rule mới nằm trên cùng và các rule cũ của zone giữ nguyên.

↩ Gỡ: disable hoặc xóa rule này. Alias có thể để lại.

⚠️ Rule Block không cắt kết nối đang mở. Khi chặn một IP đang tấn công, vào thêm Diagnostics → States, lọc theo IP đó rồi Kill.

**2.6. Kiểm tra từ Windows (chỉ đọc):** _(Mục đích: chắc chắn Windows gọi được API và key đúng, chưa thay đổi gì.)_
```powershell
$k = ((Get-Content .env | Select-String '^PFSENSE_API_KEY=').ToString() -split '=',2)[1]
curl.exe -sk -H "X-API-Key: $k" "https://192.168.210.254/api/v2/firewall/aliases" | Select-String SOC_BLOCKLIST
Remove-Variable k
```
✅ Đúng khi in ra một dòng có `SOC_BLOCKLIST`.
- **Timeout:** Windows chưa đi tới được `192.168.210.254:443`. Thêm **một** rule Pass trên interface phía Windows: Source `<WIN_IP>`, Destination `This Firewall`, TCP 443.
- **HTTP 401/403:** kiểm tra lại key, phần Authentication Methods và Access Lists.

**2.7. Khai báo cho pipeline** _(Mục đích: cho pipeline biết địa chỉ pfSense và tên alias.)_ trong `config/soc.json`, mục `response.pfsense`:
```json
"base_url": "https://192.168.210.254",
"alias_name": "SOC_BLOCKLIST",
"verify_tls": false
```
- `verify_tls=false` chỉ dùng cho lab, vì pfSense dùng chứng chỉ tự ký.
- Tạm thời giữ `"execute_live": false`. Chạy thử dry-run ở mục 5.4 trước.

---

## 3. Ubuntu 10.10.30.20: SSH key để cô lập container (pause, không xóa)

> **Mục đích:** Cho pipeline cách tạm dừng (pause) container bị xâm nhập, chỉ sau khi bạn duyệt. Key bị giới hạn chỉ chạy được vài lệnh docker, nên lộ key cũng không chiếm được máy Ubuntu.

Pipeline chạy lệnh `ssh <target> -- docker pause <container>`. Phía Ubuntu, một script bắt buộc chỉ cho phép đúng `docker pause`, `docker unpause` và `docker network disconnect` với tên hợp lệ.

**3.1. Windows: tạo key riêng.** _(Mục đích: key riêng cho việc cô lập, không dùng chung key cá nhân.)_ Không đặt passphrase, vì lệnh chạy không cần người gõ:
```powershell
ssh-keygen -t ed25519 -f $HOME\.ssh\soc_docker -C soc-isolate
Add-Content $HOME\.ssh\config "`nHost soc-docker`n  HostName 10.10.30.20`n  User socisolate`n  IdentityFile ~/.ssh/soc_docker`n  IdentitiesOnly yes`n"
type $HOME\.ssh\soc_docker.pub
```

**3.2. Ubuntu: tạo user và script giới hạn lệnh.** _(Mục đích: user này chỉ chạy được pause/unpause/disconnect, không có shell.)_

Tạo user:
```bash
sudo useradd -m -s /bin/bash socisolate
sudo usermod -aG docker socisolate
```

Tạo script `/usr/local/sbin/soc-isolate`:
```bash
sudo tee /usr/local/sbin/soc-isolate >/dev/null <<'EOF'
#!/bin/bash
# Forced command for the SOC isolation key: only pause/unpause/network disconnect, validated names.
set -euo pipefail
cmd="${SSH_ORIGINAL_COMMAND:-}"
name='[A-Za-z0-9][A-Za-z0-9_.-]{0,127}'
if [[ "$cmd" =~ ^docker\ (pause|unpause)\ ($name)$ ]]; then
  logger -t soc-isolate "run: docker ${BASH_REMATCH[1]} ${BASH_REMATCH[2]}"
  exec /usr/bin/docker "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
elif [[ "$cmd" =~ ^docker\ network\ disconnect\ ($name)\ ($name)$ ]]; then
  logger -t soc-isolate "run: docker network disconnect ${BASH_REMATCH[1]} ${BASH_REMATCH[2]}"
  exec /usr/bin/docker network disconnect "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
fi
logger -t soc-isolate "refused: ${cmd:0:200}"
echo "refused" >&2
exit 1
EOF
sudo chmod 755 /usr/local/sbin/soc-isolate
```

Gắn key vào user. Dán nội dung `soc_docker.pub` từ bước 3.1 vào chỗ `ssh-ed25519 AAAA... soc-isolate`:
```bash
sudo install -d -m 700 -o socisolate -g socisolate /home/socisolate/.ssh
echo 'restrict,command="/usr/local/sbin/soc-isolate" ssh-ed25519 AAAA... soc-isolate' | sudo tee /home/socisolate/.ssh/authorized_keys
sudo chown socisolate:socisolate /home/socisolate/.ssh/authorized_keys
sudo chmod 600 /home/socisolate/.ssh/authorized_keys
```

⚠️ Group `docker` có quyền tương đương root. Script bắt buộc là lớp bảo vệ chính, nên chỉ dùng key này cho lab.

**3.3. Windows: lần đầu chấp nhận host key, rồi kiểm tra.** _(Mục đích: lưu dấu vân tay của Ubuntu một lần, để lệnh tự động sau này không bị hỏi và không bị giả mạo.)_
```powershell
ssh soc-docker -- id
ssh -o BatchMode=yes socisolate@soc-docker -- docker pause khong-ton-tai
```
✅ Đúng khi:
- Lệnh 1 (sau khi gõ `yes` để chấp nhận host key) in ra `refused`.
- Lệnh 2 báo lỗi kiểu `No such container: khong-ton-tai`. Lỗi này chứng tỏ script đã cho lệnh hợp lệ đi qua.
- Nếu timeout: thêm **một** rule Pass trên pfSense: Source `<WIN_IP>`, Destination `10.10.30.20`, TCP 22.

**3.4. Khai báo cho pipeline** _(Mục đích: cho pipeline biết SSH tới đâu và cô lập kiểu nào.)_ trong `config/soc.json`:
```json
"docker_host": {"ssh_target": "socisolate@soc-docker", "isolate_mode": "pause", "network": ""}
```
- `config/assets.json` đã map cổng `8081` → container `socv4-case06-apache`, để đề xuất cô lập trỏ đúng tên container.
- Kiểm tra lại tên container: `sudo docker ps --filter publish=8081 --format '{{.Names}}'`.

↩ Gỡ cô lập: `ssh socisolate@soc-docker -- docker unpause socv4-case06-apache`.

↩ Gỡ quyền SSH: `sudo userdel -r socisolate`, rồi `sudo rm /usr/local/sbin/soc-isolate`.

---

## 4. Nguồn log Phase 2 (để phân biệt chắc chắn thành công / thất bại)

> **Mục đích:** Thêm loại log giúp pipeline trả lời câu hỏi "tấn công có thành công không": server trả mã gì, có tiến trình lạ chạy không, có kết nối ngược về máy tấn công không.

### 4.1. Wazuh manager (10.10.10.10): rule hành vi chung, ID 100700–100709

> **Mục đích:** Rule theo hành vi, không gắn CVE cụ thể: request có dạng tấn công, tấn công nhận 2xx, user web chạy lệnh, kết nối ra zone attacker. Nhờ vậy CVE mới cũng được phát hiện mà không phải viết rule riêng.

Các rule này không gắn với CVE nào. Pipeline đã hiểu sẵn qua `rule.groups` và level, nên không cần sửa code.

**A1. Kiểm tra ID chưa bị dùng.** Lệnh phải không in ra gì:
```bash
sudo grep -rnE 'id="1007(0[0-9])"' /var/ossec/etc/rules/
```

**A2. Sao lưu file rule và dán đoạn XML xuống cuối file.**

Sao lưu: `sudo cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak-$(date +%F)`. Sau đó dán đoạn sau xuống **cuối** `local_rules.xml`:
```xml
<!-- SOC Phase 2: generic behaviour rules (100700-100709 reserved) -->
<group name="soc_behavior,web,attack,web_attack,">
  <!-- Attack pattern in any container access log line (Docker json log: field "log"). -->
  <rule id="100700" level="7">
    <decoded_as>json</decoded_as>
    <field name="log" type="pcre2">(?i)^\S+ \S+ \S+ \[[^\]]+\] "[A-Z]{3,7} \S*(\.\./|%2e%2e|%%32%65|/etc/passwd|/etc/shadow|\$\{jndi:|union(\+|%20)+select|%3cscript|/bin/(ba)?sh)</field>
    <description>Web attack pattern in container access log</description>
    <mitre><id>T1190</id></mitre>
  </rule>
  <!-- Same request answered 2xx: possible success (pipeline: possible_success_http_2xx -> P1). -->
  <rule id="100701" level="12">
    <if_sid>100602, 100700</if_sid>
    <field name="log" type="pcre2">HTTP/[0-9.]+" 2\d\d </field>
    <description>Web attack request answered with HTTP 2xx (possible successful exploitation)</description>
    <mitre><id>T1190</id></mitre>
  </rule>
</group>

<group name="soc_behavior,audit,">
  <!-- Process started by a web-service account (www-data uid 33, apache uid 48); see 4.2. -->
  <rule id="100702" level="12">
    <if_sid>80700</if_sid>
    <field name="audit.key">^soc_websvc_exec$</field>
    <description>Process executed by a web-service account (possible web RCE)</description>
    <mitre><id>T1059.004</id></mitre>
  </rule>
</group>

<group name="soc_behavior,ids,suricata,outbound,">
  <!-- Suricata sid 1099001 (see 4.3): server zone opens a connection to the attacker zone. -->
  <rule id="100703" level="12">
    <if_sid>86601</if_sid>
    <field name="alert.signature_id">^1099001$</field>
    <description>Outbound connection from server zone to attacker zone (possible reverse shell / C2)</description>
    <mitre><id>T1071</id></mitre>
  </rule>
</group>
```
Group `outbound` của rule 100703 rất quan trọng. Nhờ group này pipeline hiểu đây là máy bị tấn công đang kết nối ra ngoài, chứ không phải một đợt tấn công mới.

**A3. Thử bằng `sudo /var/ossec/bin/wazuh-logtest`.** Dán lần lượt từng dòng rồi Enter.

- Dòng 1 (404):
  ```
  {"log":"10.10.20.40 - - [05/Dec/2026:12:58:40 +0000] \"GET /cgi-bin/%%32%65%%32%65/etc/passwd HTTP/1.1\" 404 196\n","stream":"stdout"}
  ```
  ✅ Đúng khi ra `id: '100602'` (hoặc `100700`) và level `8` (hoặc `7`).
- Dòng 2 (200):
  ```
  {"log":"10.10.20.40 - - [05/Dec/2026:12:58:40 +0000] \"GET /cgi-bin/%%32%65%%32%65/etc/passwd HTTP/1.1\" 200 1100\n","stream":"stdout"}
  ```
  ✅ Đúng khi ra `id: '100701'`, `level: '12'`.
- Dòng 3, request bình thường:
  ```
  {"log":"10.10.20.40 - - [05/Dec/2026:12:58:40 +0000] \"GET /index.html HTTP/1.1\" 200 45\n","stream":"stdout"}
  ```
  ✅ Đúng khi **không** ra 1007xx (không có alert).

**A4. Áp dụng:**
```bash
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
sudo systemctl is-active wazuh-manager
```
✅ Đúng khi lệnh `-t` không báo lỗi và lệnh cuối in `active`.

↩ Gỡ: chép bản `.bak` về chỗ cũ, rồi restart manager.

### 4.2. Ubuntu: auditd cho mọi tài khoản dịch vụ web

> **Mục đích:** Ghi lại mọi lệnh do user web (www-data, apache) chạy. Web server tự nhiên chạy `sh`/`id` là dấu hiệu RCE thành công, nên dữ liệu này quyết định P1.

Rule `uid=1` (`socv4_case06_exec`) cũ giữ nguyên. Phần này thêm www-data (33) và apache (48).

**B1.** Xem tài khoản web của các container đang chạy:
```bash
for c in $(sudo docker ps --format '{{.Names}}'); do echo "$c: $(sudo docker exec "$c" sh -c 'id www-data 2>/dev/null; id apache 2>/dev/null' | tr '\n' ' ')"; done
```

**B2.** Thêm rule và nạp lại:
```bash
printf '%s\n' '-a always,exit -F arch=b64 -S execve -F uid=33 -k soc_websvc_exec' \
              '-a always,exit -F arch=b64 -S execve -F uid=48 -k soc_websvc_exec' | sudo tee /etc/audit/rules.d/soc-websvc.rules
sudo augenrules --load
sudo auditctl -l | grep soc_websvc
```
✅ Đúng khi lệnh cuối in ra 2 dòng.
- Nếu `auditctl -s` báo `enabled 2` (rule đang bị khóa), phải reboot Ubuntu.
- ⚠️ Trên host Ubuntu, nginx/apache thật chạy bằng www-data cũng sẽ sinh alert. Lab của bạn chạy web trong container, nên vẫn ổn.
- ⚠️ Đừng dùng `docker exec -u www-data` để thử sau khi rule 100702 đã chạy trên manager. Pipeline có nhận ra `docker exec` (nhờ docker event) và không tính là bị chiếm quyền, nhưng nó vẫn tạo case.

↩ Gỡ: `sudo rm /etc/audit/rules.d/soc-websvc.rules && sudo augenrules --load`.

### 4.3. Ubuntu: Suricata (ET Open + rule outbound)

> **Mục đích:** Giữ bộ rule IDS luôn mới và bắt kết nối từ server ra zone attacker (dấu hiệu reverse shell). Đã làm xong và kiểm tra được alert 100703.

Suricata đã chạy trên `ens34` và đã có ET Open: alert `ET EXPLOIT ... CVE-2021-42013` đã về Wazuh. Phần này để bộ rule luôn mới và thêm một rule outbound.

**C1. Kiểm tra nguồn rule và nơi đặt rule tự viết:**
```bash
sudo suricata-update list-enabled-sources
sudo grep -rl "sid:1042013" /etc/suricata /var/lib/suricata 2>/dev/null
sudo grep -n -A6 "^rule-files" /etc/suricata/suricata.yaml
```
✅ Đúng khi:
- Thấy `et/open`. Nếu danh sách trống thì ET Open là nguồn mặc định, vẫn đúng.
- Rule `1042013` nằm trong **file riêng**, ví dụ `/etc/suricata/rules/local.rules`, và file đó có trong `rule-files`.
- Nếu `1042013` chỉ nằm trong `/var/lib/suricata/rules/suricata.rules` thì dừng lại và báo mình: `suricata-update` sẽ ghi đè mất rule đó.

**C2. Thêm rule outbound vào chính file local ở C1.** Kiểm tra `sid` chưa bị dùng (lệnh `grep -rn "sid:1099001" /etc/suricata /var/lib/suricata` không in ra gì), rồi thêm:
```
alert tcp 10.10.30.0/24 any -> 10.10.20.0/24 any (msg:"SOC outbound connection from server zone to attacker zone"; flow:to_server; flags:S; threshold:type limit, track by_src, count 1, seconds 60; classtype:trojan-activity; sid:1099001; rev:1;)
```

**C3. Cập nhật ET Open, kiểm tra cấu hình, nạp lại:**
```bash
sudo suricata-update
sudo suricata -T -c /etc/suricata/suricata.yaml -v 2>&1 | tail -n 3
sudo systemctl reload suricata || sudo systemctl restart suricata
```
✅ Đúng khi lệnh `-T` có dòng `Configuration provided was successfully loaded`.

Cập nhật hằng tuần (Chủ nhật 3h sáng):
```bash
echo '0 3 * * 0 root suricata-update && suricata -T -c /etc/suricata/suricata.yaml && systemctl reload suricata' | sudo tee /etc/cron.d/soc-suricata-update
```

**C4. Thử rule outbound.** Chỉ làm khi **cách lần tấn công CASE06 gần nhất hơn 30 phút**, nếu không pipeline sẽ ghép vào case đó và lên P1.
- Trên Kali: `python3 -m http.server 8000`
- Trên Ubuntu: `curl -m 3 http://10.10.20.40:8000/ || true`

Rồi trên manager:
```bash
sudo grep '"id":"100703"' /var/ossec/logs/alerts/alerts.json | tail -n 1 | cut -c1-200
```
✅ Đúng khi thấy alert 100703. Pipeline sẽ tạo một case riêng. Đánh dấu nó là thử nghiệm:
```powershell
.\.venv\Scripts\python.exe app\soc_feedback.py record --case <CASE_ID> --verdict benign_true_positive --outcome unknown --analyst <ten> --note "Thử rule outbound"
```

↩ Gỡ:
- Xóa dòng `sid:1099001` khỏi file local rules, rồi `sudo systemctl reload suricata`.
- `sudo rm /etc/cron.d/soc-suricata-update`.

### 4.4. pfSense V4 → Wazuh: gửi log firewall

> **Mục đích:** Đưa log firewall của pfSense V4 về Wazuh. Có log này thì thấy được IP tấn công dò quét / bị chặn giữa các zone, và có bằng chứng là `block_ip` đã có tác dụng (gói từ IP đó bị drop).

> ✅ **Lab đã chạy sẵn (kiểm tra 06/12):** alert 87702 lúc 13:10 đến từ `/var/log/socv2-pfsense.log`, interface `em1`. Chỉ cần chạy D4 để xác nhận; D1–D3 dùng khi phải dựng lại.

Hiện chỉ có log V2 cũ (`/var/log/socv2-pfsense.log`).

**D1. Trên manager, tìm bộ nhận log cũ:**
```bash
sudo grep -rn "socv2-pfsense\|514" /etc/rsyslog.conf /etc/rsyslog.d/ 2>/dev/null
sudo grep -n -B2 -A3 "socv2-pfsense\|<remote>" /var/ossec/etc/ossec.conf
```

**D2. Chọn một trong hai cách:**

- **Cách A (nếu D1 thấy rsyslog ghi ra `socv2-pfsense.log`):** giữ nguyên, chỉ sửa điều kiện lọc IP nguồn trong file rsyslog đó thành IP của pfSense V4. Sau đó `sudo systemctl restart rsyslog`. Wazuh vẫn đọc file cũ qua `<localfile>`.
  - **Lab của bạn đang ở trường hợp này** (đã kiểm tra 06/12): `/etc/rsyslog.d/30-socv2-pfsense.conf` nhận ở **cổng 5514** và ghi ra `/var/log/socv2-pfsense.log`; `ossec.conf` dòng 342–345 đọc file đó. File chỉ nhận log khi `$fromhost-ip == "10.10.10.254"`. Nếu pfSense V4 vẫn có IP `10.10.10.254` ở zone 10.10.10.x (`ip route | grep default` trên Wazuh ra `via 10.10.10.254`) thì **không sửa gì cả**; nếu khác thì sao lưu file, đổi IP ở dòng `if`, chạy `sudo rsyslogd -N1` rồi `sudo systemctl restart rsyslog`.
- **Cách B (chưa có gì):** sao lưu `ossec.conf`, rồi thêm vào trong `<ossec_config>` (dùng `<PF_IP_PHIA_WAZUH>` là IP của pfSense ở zone 10.10.10.x):
  ```xml
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>udp</protocol>
    <allowed-ips><PF_IP_PHIA_WAZUH>/32</allowed-ips>
  </remote>
  ```
  Sau đó `sudo systemctl restart wazuh-manager`.
  - Nếu Wazuh server có ufw: `sudo ufw allow from <PF_IP_PHIA_WAZUH> to any port 514 proto udp`.

**D3. Trên pfSense:** vào Status → System Logs → Settings → Remote Logging Options:
- Tick **Send log messages to remote syslog server**.
- Source Address = interface phía 10.10.10.x.
- IP Protocol = IPv4.
- Log Message Format = **BSD (RFC 3164)** (Cách A bắt buộc: rsyslog tách thời gian theo dạng `Dec  6 07:30:00`, định dạng RFC 5424 sẽ bị bỏ qua).
- Remote log servers = `10.10.10.10:<CỔNG>`: Cách A dùng cổng rsyslog đang nghe (**lab của bạn: `10.10.10.10:5514`**), Cách B dùng `10.10.10.10:514`.
- Remote Syslog Contents: tick **Firewall Events**.
- Bấm Save.
- Log do chính pfSense gửi đi không bị rule interface chặn, nên **không cần thêm rule firewall**.
- Rule Pass muốn có log thì phải tick "Log" trong rule đó. Rule Block mặc định đã có log.

**D4. Kiểm tra trên manager:**
```bash
sudo tcpdump -ni any udp port 5514 -c 3     # Cách B: đổi thành 514
sudo tail -n 3 /var/log/socv2-pfsense.log    # chỉ với Cách A
sudo grep -i '"pfsense\|filterlog' /var/ossec/logs/alerts/alerts.json | tail -n 2 | cut -c1-200
```
✅ Đúng khi tcpdump thấy gói từ pfSense, file log có dòng `filterlog` mới, và có alert thuộc group `pfsense`. Wazuh có sẵn decoder `filterlog`. Alert "nhiều lần block từ cùng nguồn" có level 10, nên pipeline sẽ thu.

↩ Gỡ: bỏ tick Remote Logging trên pfSense. Cách A: chép bản `.bak` của file rsyslog về rồi `sudo systemctl restart rsyslog`. Cách B: gỡ khối `<remote>` vừa thêm, rồi restart manager.

### 4.5. Wazuh Vulnerability Detection (tình trạng vá thực tế)

> **Mục đích:** Biết host Ubuntu đang có lỗ hổng nào chưa vá, để cập nhật `patch_status` trong `config/assets.json`. AI dùng thông tin này khi đánh giá mức độ nguy hiểm.

**E1.** Xem phiên bản: `sudo /var/ossec/bin/wazuh-control info | grep VERSION`.

**E2.** Với bản 4.8 trở lên, `ossec.conf` của manager phải có khối sau. Mặc định đã bật, chỉ cần kiểm tra:
```xml
<vulnerability-detection>
  <enabled>yes</enabled>
  <index-status>yes</index-status>
  <feed-update-interval>60m</feed-update-interval>
</vulnerability-detection>
```
- Manager cần Internet để tải feed CTI.
- Agent 001 phải bật `syscollector` (mặc định đã bật).

**E3.** Sau khoảng 1 giờ, xem trong Dashboard, mục Vulnerability Detection → agent `ubuntu-endpoint`.

**E4. Cho Wazuh tải kho CVE (lab đã chốt 06/12).** Log `content-updater ... Timeout was reached` nghĩa là pfSense chặn 10.10.10.10 ra Internet. Mở hẹp đúng một đích:
1. Firewall → Aliases → Add: Name `CTI_WAZUH`, Type **Host(s)**, Host `cti.wazuh.com` → Save → Apply.
2. Firewall → Rules → interface phía 10.10.10.x (`em1`) → Add (mũi tên lên): Action **Pass**, Protocol TCP, Source **Single host** `10.10.10.10`, Destination **Single host or alias** `CTI_WAZUH`, Destination port HTTPS (443), Description `Wazuh CTI feed` → Save → kéo lên **trên** rule đang chặn → Apply.
3. Trên Wazuh: `curl -sS -m 15 -o /dev/null -w "%{http_code}\n" https://cti.wazuh.com/` → ✅ ra một mã HTTP (200/301/403/404 đều được), không phải `timed out`.
4. `sudo systemctl restart wazuh-manager` để tải ngay (log pfSense không mất vì rsyslog vẫn ghi file). Sau 10–30 phút: `sudo grep -i "content-updater\|vulnerability" /var/ossec/logs/ossec.log | tail -n 5` → ✅ không còn `Timeout`.
- Nếu bước 3 vẫn timeout: Status → System Logs → Firewall, lọc nguồn `10.10.10.10`, xem IP đích bị chặn và báo mình.

↩ Gỡ: xóa rule `Wazuh CTI feed` và alias `CTI_WAZUH` → Apply.

⚠️ Mục này chỉ quét **gói trên host Ubuntu**, không quét image trong container (httpd 2.4.49, ActiveMQ). Vì vậy pipeline vẫn lấy `patch_status` từ `config/assets.json`. Bạn cập nhật tay giá trị đó theo kết quả quét.

### 4.6. Ubuntu: thông tin tiến trình cha (Sysmon for Linux, tùy chọn nhưng nên có)

> **Mục đích:** Biết lệnh được chạy bởi ai (web server hay `docker exec`), để phân biệt RCE với quản trị viên thao tác.

auditd chỉ cho `ppid`, không cho biết tiến trình cha là `httpd` hay `containerd-shim`. Có thông tin tiến trình cha thì pipeline phân biệt được RCE (cha là web server) với `docker exec` (cha là runc/containerd-shim) chắc chắn hơn. `soc.json → normalize` đã sẵn đường dẫn cho `parent_exe`.

**F1.** Cài theo hướng dẫn chính thức của Microsoft cho Ubuntu: thêm kho `packages.microsoft.com`, rồi `sudo apt install sysmonforlinux`.

**F2.** Bật sự kiện tạo tiến trình (Event ID 1):
```bash
sudo tee /etc/sysmon-soc.xml >/dev/null <<'EOF'
<Sysmon schemaversion="4.81">
  <EventFiltering>
    <ProcessCreate onmatch="exclude"/>
  </EventFiltering>
</Sysmon>
EOF
sudo sysmon -accepteula -i /etc/sysmon-soc.xml
systemctl is-active sysmon
```
✅ Đúng khi in `active`.
- Nếu `sysmon -i` báo sai `schemaversion`, chạy `sysmon -s | head -n 3` để xem phiên bản schema. Sửa giá trị trong file cho khớp rồi cài lại.

**F3.** Lấy một dòng sự kiện mẫu và thử trên manager:
```bash
sudo journalctl -t sysmon -n 1 -o cat
sudo grep -m1 "Linux-Sysmon" /var/log/syslog
```
Copy dòng đó, dán vào `wazuh-logtest` trên manager.
- **Thấy trường `ParentImage` được decode:** gửi mình output. Mình sẽ viết rule `100704` (tiến trình cha là web server → level 12) và nối field.
- **Không decode được:** cũng gửi output. Mình sẽ viết decoder. Chưa viết bây giờ để tránh đoán sai định dạng.

↩ Gỡ: `sudo sysmon -u`, rồi `sudo apt remove sysmonforlinux`.

### 4.7. Windows 10.10.50.30: agent Wazuh + Sysmon (tùy chọn)

> **Mục đích:** Đưa máy Windows zone WINDOWS_ASSETS vào giám sát (đăng nhập, tạo tiến trình kèm tiến trình cha). Không bắt buộc cho CASE04/CASE06.

**G0. Đăng ký lại agent sau khi đổi sang mạng V4 (đã làm 07/12).** Agent tới được 1514 nhưng 1515 (đăng ký tự động) bị chặn, nên cấp khóa bằng tay, không mở thêm cổng:
- Manager: `sudo /var/ossec/bin/manage_agents -a 10.10.50.30 -n win-assets-01`, rồi `manage_agents -e <ID>` (chuỗi khóa là bí mật, không gửi ai).
- Windows (PowerShell Admin): `$k = Read-Host "Dan khoa"`, rồi `[Text.Encoding]::ASCII.GetString([Convert]::FromBase64String($k.Trim())) | Set-Content -Encoding ascii "C:\Program Files (x86)\ossec-agent\client.keys"`, rồi `Restart-Service WazuhSvc`.
- Agent không được mới hơn manager (agent đang là v4.14.6).
- ✅ `agent_control -l` thấy `win-assets-01` **Active**.

**G1. Cài Sysmon.** Tải `Sysmon.zip` từ Microsoft Sysinternals (`https://download.sysinternals.com/files/Sysmon.zip`) và file cấu hình `sysmonconfig-export.xml` của SwiftOnSecurity (`https://github.com/SwiftOnSecurity/sysmon-config`). Nếu máy Windows lab không ra Internet thì tải trên máy khác rồi chép sang. Giải nén vào `C:\Tools\Sysmon`, rồi trong PowerShell Admin:
```powershell
cd C:\Tools\Sysmon
.\Sysmon64.exe -accepteula -i .\sysmonconfig-export.xml
Get-Service Sysmon64
```
✅ `Status` là `Running`.

**G2. Cho agent đọc log Sysmon.** Sao lưu rồi thêm khối vào cuối `ossec.conf` (trước `</ossec_config>` cuối cùng):
```powershell
$f = "C:\Program Files (x86)\ossec-agent\ossec.conf"
Copy-Item $f "$f.bak-$(Get-Date -Format yyyy-MM-dd)"
notepad $f
```
```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```
Lưu, rồi `Restart-Service WazuhSvc`.

**G3. Kiểm tra.**
- Windows: `Select-String -Path "C:\Program Files (x86)\ossec-agent\ossec.log" -Pattern "Sysmon" | Select-Object -Last 3` → ✅ có dòng `Analyzing event log: 'Microsoft-Windows-Sysmon/Operational'`.
- Dashboard → Discover, lọc `agent.name: win-assets-01` và `rule.groups: sysmon` → ✅ có sự kiện. Sự kiện tạo tiến trình thường level thấp nên không lên Telegram; pipeline chỉ thu alert level ≥ 7 và đã map sẵn `data.win.eventdata.parentImage`.
- `config/assets.json` đã có `win-assets-01` (criticality `medium`, patch_status `unknown`). Bạn tự chỉnh nếu khác.

↩ Gỡ: `.\Sysmon64.exe -u`, chép bản `.bak` của `ossec.conf` về chỗ cũ, `Restart-Service WazuhSvc`.

---

## 5. Kiểm tra cuối trên Windows

> **Mục đích:** Chạy toàn bộ pipeline trên dữ liệu thật và xác nhận từng phần: thu log, ghép case, AI kết luận, Telegram, chặn / cô lập có duyệt, ghi kết luận.

Đã kiểm tra từ Windows (07/12, chỉ đọc): rule `SOC AI block` (SOC_BLOCKLIST) đứng đầu interface SEC_TEST (Kali); rule `Wazuh CTI feed` trên LAN; SSH cô lập `soc-docker` trả `refused` cho lệnh lạ và cho `docker pause` đi qua. Alert dpkg (cài gói) không còn tự mở case.

**5.0. Tunnel và kết nối Indexer.** Mở tunnel theo mục 1.2 (cửa sổ riêng, để nguyên), rồi:
```powershell
.\.venv\Scripts\python.exe app\collector.py doctor
```
✅ Không có dòng `COLLECTOR_FAILED`.

**5.1. Chạy một vòng pipeline.**
```powershell
.\Start_M4.ps1 -Once
.\.venv\Scripts\python.exe app\m4_engine.py status
```
✅ Log có `M4_CORRELATION_OK`, `M4_NOTIFY_OK`, `M4_CYCLE=OK`; agent L2 là `SOC_AGENT_OK` hoặc `SOC_AGENT_RATE_LIMITED` (Groq free tier, tự thử lại vòng sau). Lần này thu bù mọi alert từ 06/12 07:00, nên có thể có vài case P2 do các thao tác cài đặt; ghi feedback `benign_true_positive` cho chúng (5.6).

**5.2. Bắn lại CASE06 (thất bại, HTTP 404).** Từ Kali, gửi đúng request CASE06 đã dùng trước đây, cách lần thử trước hơn 15 phút. Đợi khoảng 2 phút rồi chạy lại 5.1.

✅ Case mới `M4E-...`:
- Có 100601, 86601 và 100602 hoặc 100700.
- `Kết quả: attempt_failed_http_4xx_5xx (HTTP 404)`, Telegram **P2**.
- Chỉ đề xuất `block_ip 10.10.20.40`, không có `isolate_container`.

Xem kết luận của agent L2:
```powershell
.\.venv\Scripts\python.exe app\soc_agent.py show --case <CASE_ID>
```
✅ `verdict` là `failed`, timeline dẫn các ref `E01`...

**5.3. Đường "thành công" (P1): kiểm bằng test, không khai thác thật.**
```powershell
.\.venv\Scripts\python.exe -m unittest tests.test_phase1 -v
```
✅ `OK`, trong đó có `test_rce_success_is_p1_and_isolation_proposed` và `ReverseConnectionTests`. Trên lab, case lên P1 khi có **một trong ba** dấu hiệu: request tấn công nhận 2xx (100701), user web chạy lệnh trong 60 giây sau request (100603 / 100702), hoặc 10.10.30.20 kết nối về zone attacker (100703, đã thấy ở 4.3).

**5.4. Duyệt và chạy `block_ip` (dry-run trước).**
```powershell
.\.venv\Scripts\python.exe app\m4_response.py list --case <CASE_ID>
.\.venv\Scripts\python.exe app\m4_response.py decide --id <N> --decision approved --analyst analyst1 --note "Xac minh nguon tan cong Kali"
.\.venv\Scripts\python.exe app\soc_actions.py execute --id <N> --operator analyst1
.\.venv\Scripts\python.exe app\soc_actions.py audit
```
✅ `SOC_ACTION MODE=dry_run ...`; audit ghi kế hoạch; lab chưa đổi gì.

Chạy thật: đặt `"execute_live": true` trong `config/soc.json`, rồi chạy lại lệnh `execute` kèm `--live`.

✅ Kết quả:
- `SOC_ACTION MODE=live ... RESULT=added 10.10.20.40 to alias SOC_BLOCKLIST (applied)`.
- pfSense → Firewall → Aliases → `SOC_BLOCKLIST` có `10.10.20.40`.
- Từ Kali, `curl -m 5 http://10.10.30.20:8081/` bị timeout. Kết nối đang mở sẵn thì Diagnostics → States → Kill states của 10.10.20.40.
- Vài phút sau, log pfSense về Wazuh có các gói bị chặn từ 10.10.20.40 (rule 87701/87702): bằng chứng việc chặn có hiệu lực. Chạy lại 5.1 để thấy chúng ghép vào case.

↩ Gỡ sau khi thử: pfSense xóa `10.10.20.40` khỏi `SOC_BLOCKLIST` rồi Apply; đặt lại `"execute_live": false`.

**5.5. (Tùy chọn) Thử cô lập container thật.** Chỉ có đề xuất `isolate_container` khi case thành công, nên thử trực tiếp đường SSH bằng lệnh pipeline sẽ chạy:
```powershell
ssh -o BatchMode=yes soc-docker -- docker pause socv4-case06-apache
```
✅ Trên Ubuntu `sudo docker ps` thấy `(Paused)`; `sudo journalctl -t soc-isolate -n 2` có dòng `run: docker pause ...`.

↩ Gỡ: `ssh -o BatchMode=yes soc-docker -- docker unpause socv4-case06-apache`.

**5.6. Ghi kết luận cho case (để AI học dần) và xem chỉ số.**
```powershell
.\.venv\Scripts\python.exe app\soc_feedback.py record --case <CASE_ID> --verdict true_positive --outcome failed --analyst analyst1 --note "CASE06 404, chan Kali thanh cong"
.\.venv\Scripts\python.exe app\soc_feedback.py metrics
```
✅ `SOC_FEEDBACK_RECORDED ...`; `metrics` có MTTD/MTTR và `false_positive_rate`.

**5.7. Rà nguồn log trên Wazuh server (cuối buổi).**
```bash
sudo /var/ossec/bin/agent_control -l
sudo tail -n 2 /var/log/socv2-pfsense.log
sudo grep -i "content-updater" /var/ossec/logs/ossec.log | tail -n 2
```
✅ `ubuntu-endpoint` và `win-assets-01` **Active**; log pfSense có giờ hiện tại; không còn `Timeout`.

---

## Tóm tắt thay đổi firewall

| Rule | Bắt buộc? | Ở đâu |
|---|---|---|
| Block `SOC_BLOCKLIST` | Có, nếu muốn chặn thật | `<IFACE_ATTACKER>`, trên cùng |
| Pass `<WIN_IP>` → This Firewall TCP 443 | Chỉ khi 2.6 timeout | Interface phía Windows |
| Pass `<WIN_IP>` → 10.10.30.20 TCP 22 | Chỉ khi 3.3 timeout | Interface phía Windows |

Không cần rule nào cho syslog từ pfSense, vì log đó do chính pfSense gửi đi.
