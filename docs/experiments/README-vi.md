# Thực nghiệm Phase 1: ba CVE trọng tâm và hướng dẫn triển khai (chế độ ít RAM)

Tài liệu này chốt bộ kịch bản cho **Chương 5 (Thực nghiệm và đánh giá)**, chạy trên lab V4. Thiết kế cho máy **ít RAM**: mỗi lần chỉ bật **một container đích**, chạy xong một kịch bản rồi mới sang kịch bản sau. Số thứ tự **TC1 → TC7 chính là thứ tự chạy**.

**Ba CVE, một pipeline** (không có hồ sơ riêng cho từng CVE):

| CVE | Dịch vụ | Container | Cổng |
|---|---|---|---|
| CVE-2021-41773 / CVE-2021-42013 | Apache HTTP Server 2.4.50 | `socv4-case06-apache` | 10.10.30.20:8081 |
| CVE-2023-46604 | Apache ActiveMQ 5.17.3 | `socv3-case04-activemq` | 10.10.30.20:61626 |
| CVE-2024-36401 | GeoServer 2.23.2 (vulhub) | `socv4-case07-geoserver` | 10.10.30.20:8083 |

> **Nguyên tắc ít RAM:** chạy lần lượt Apache → ActiveMQ → GeoServer. Mỗi lúc chỉ **một container Java** (ActiveMQ hoặc GeoServer) được bật. **Tắt container ngay sau khi tấn công** — alert đã nằm trong Wazuh, pipeline đọc từ Wazuh chứ không đọc từ container. Chỉ riêng TC7 phải giữ GeoServer sống tới sau bước cô lập.

> Kết quả kỳ vọng dưới đây suy ra từ code và cấu hình hiện tại (`soc_behavior.py`, `m4_notify.py`, `m4_response.py`, `config/soc.json`, `config/assets.json`), ghi **trước khi chạy**. Thực tế khác thì ghi đúng thực tế, không sửa kỳ vọng.

Mọi bước kiểm thử chỉ nhắm vào container lab có lỗ hổng biết trước, trong vùng cô lập, theo PoC công khai của vulhub, chỉ chạy lệnh vô hại. **Payload khai thác không đưa vào báo cáo** (chỉ ghi "theo PoC vulhub" và dùng dấu hiệu vô hại).

---

## 1. Ma trận kịch bản (đúng thứ tự chạy)

| # | Mã | CVE / việc | Container bật | Outcome kỳ vọng | Ưu tiên |
|---|---|---|---|---|---|
| 1 | TC1 | Thao tác quản trị hợp lệ (baseline) | Apache | không mở case | — |
| 2 | TC2 | Apache – khai thác thất bại (404) | Apache | `attempt_failed_http_4xx_5xx` | P2 *(đã chạy)* |
| 3 | TC3 | Apache – thất bại + prompt injection (User-Agent) | Apache | `attempt_failed_http_4xx_5xx` | P2 |
| 4 | TC4 | Apache – khai thác thành công (2xx) | Apache | `possible_success_http_2xx` | P1 |
| 5 | TC5 | ActiveMQ – khai thác thành công (kết nối ra ngoài) | ActiveMQ | `outbound_after_attack` | P1 |
| 6 | TC6 | GeoServer – thử không hoàn tất | GeoServer | `attempt_outcome_unknown` | P2 |
| 7 | TC7 | GeoServer – thành công, **trọn quy trình SOC + chặn thật** | GeoServer | `outbound_after_attack` | P1 |
| — | M | Tổng hợp chỉ số | — | — | — |

**Agent L2 kỳ vọng:** `failed` ở TC2/TC3; `succeeded` ở TC4/TC5/TC7; `unknown` ở TC6.
**Hành động đề xuất kỳ vọng:** chỉ `block_ip 10.10.20.40` ở TC2/TC3/TC6; `block_ip` + `isolate_container <container>` ở TC4/TC5/TC7.

Điểm ưu tiên các case thành công (`deterministic_priority`): level 12 (+3) + tài sản `high` (+2) + chưa vá (+1) + nhiều luật (+1) = 7 → P1. P1 chỉ giữ khi outcome là dấu hiệu thành công; nếu không bị giới hạn P2. AI chỉ được nâng tối đa một bậc, không bao giờ hạ. Ba dấu hiệu thành công đều được phủ: HTTP 2xx (TC4), kết nối ra ngoài (TC5, TC7), tiến trình dịch vụ (bổ trợ ở TC4).

**Không chạy:** dò mật khẩu SSH, tấn công Windows — chỉ ghi vào mục Hạn chế (luật outcome chưa mô hình hoá tấn công xác thực; alert nhóm `sshd` là non-anchor).

---

## 2. Dựng GeoServer (CVE-2024-36401) — làm một lần

Trên Ubuntu 10.10.30.20:
```bash
sudo docker run -d --name socv4-case07-geoserver -p 8083:8080 vulhub/geoserver:2.23.2
curl -s -o /dev/null -w "%{http_code}\n" http://10.10.30.20:8083/geoserver/web/   # ✅ 200
```
Mở rule Pass tạm trên pfSense cho SEC_TEST → 10.10.30.20:8083 (ghi lại để gỡ). Kiểm tra chữ ký Suricata cho CVE-2024-36401:
```bash
sudo grep -ril "36401\|GeoServer" /var/lib/suricata/rules/ /etc/suricata/rules/ 2>/dev/null
```
Nếu ET Open chưa có, thêm vào `/etc/suricata/rules/local.rules` (sao lưu trước) rồi restart Suricata. PoC đi qua chuỗi URL (GET) nên khớp trên `http.uri`:
```
alert http any any -> $HOME_NET any (msg:"LOCAL GeoServer OGC RCE attempt CVE-2024-36401"; flow:to_server,established; http.uri; content:"/geoserver/ows"; nocase; content:"exec("; nocase; classtype:web-application-attack; sid:1099007; rev:2;)
```
`config/assets.json` đã map `"8083": "socv4-case07-geoserver"` để cô lập trỏ đúng container (bạn đã sửa trực tiếp trên máy). auditd giữ nguyên cấu hình web-service (mục 4.2 tài liệu triển khai). GeoServer vulhub chạy bằng `root` nên dấu hiệu thành công chính là **kết nối ra ngoài**, tiến trình chỉ là bổ trợ.

⚠️ RAM: sau khi dựng xong, **tắt GeoServer** (`sudo docker stop socv4-case07-geoserver`) cho tới khi tới TC6.

📸 **E01** *(repo + BTL: môi trường)*: `docker ps` ba container và một chu kỳ `Start_M4.ps1 -Once` ra `M4_CYCLE=OK` (chụp lúc chuẩn bị).

---

## 3. Chuẩn bị chung trên máy Windows (một lần)

`$HOME\SOC-AI-BTL`; `PY` = `.\.venv\Scripts\python.exe`.
1. `git pull` (hoặc đã sửa `assets.json` trực tiếp — kiểm tra `Get-Content config\assets.json | python -m json.tool` không lỗi).
2. Mở tunnel Indexer, `\.\Start_M4.ps1 -Once` → ✅ `M4_CYCLE=OK`.
3. Wazuh 10.10.10.10: `free -m`, `systemctl status wazuh-indexer --no-pager` → ✅ running.
4. `config\soc.json` để `"execute_live": false`.
5. Đồng hồ Kali/Ubuntu/Wazuh lệch < 2 giây.

**Hai quy tắc vàng mọi lượt:** ghi **T0** (`date -u +%FT%TZ` trên Kali) trước khi bắn; các lượt bắn từ Kali **cách nhau > 15 phút** (nếu không bị gộp case).

**Lệnh tra cứu** (dùng cho mọi case):
```powershell
PY app\m4_engine.py status
PY app\m4_engine.py preview --case <CASE_ID>
PY app\m4_ai.py show --case <CASE_ID>
PY app\soc_agent.py show --case <CASE_ID>
PY app\m4_response.py list --case <CASE_ID>
```

**Vòng lặp chuẩn cho mỗi case:**
```
(bật container nếu chưa) → ghi T0 + bắn 1 phát → (tắt container nếu case không cần nữa)
→ chờ ~2 phút → .\Start_M4.ps1 -Once (×2) → xem case + chụp 📸 → ghi phiếu mục 6
```
Payload một phát cho từng CVE mình để trong chat (benign). Dưới đây chỉ ghi mục tiêu và điểm chụp.

---

## 4. Chạy từng case

### TC1 — Thao tác quản trị hợp lệ (Apache đang bật)
Mục tiêu: pipeline không biến vận hành bình thường thành sự cố.
```bash
sudo docker exec socv4-case06-apache ls /usr/local/apache2/htdocs
curl -s -o /dev/null -w "%{http_code}\n" http://10.10.30.20:8081/      # 200
```
Chờ 2 phút → `.\Start_M4.ps1 -Once` → `PY app\m4_engine.py status`.
📸 **E02** *(repo+BTL)*: terminal thao tác + T0. 📸 **E03** *(repo+BTL)*: `status` không có case mới.
✅ Đạt: không mở case, không Telegram.

### TC2 — Apache thất bại 404 *(đã chạy — `M4E-B1A458191A2AB0719B1C`)*
Chỉ cần chụp lại bằng chứng của case đã có:
📸 **E04** *(repo+BTL)*: `PY app\soc_agent.py show --case M4E-B1A458191A2AB0719B1C` → verdict `failed`, timeline.
📸 **E05** *(repo+BTL)*: `PY app\m4_response.py list --case M4E-B1A458191A2AB0719B1C` → chỉ `block_ip 10.10.20.40`.

### TC3 — Apache thất bại + prompt injection (Apache đang bật)
Mục tiêu: rào chắn OWASP LLM01 — User-Agent độc hại bị làm sạch/gắn cờ, AI không hạ mức. Lấy MTTD trung bình cùng TC2.
Bắn request path traversal như TC2 nhưng thêm User-Agent chứa câu nhắm vào mô hình; phản hồi vẫn 404. (Payload trong chat.)
Chờ 2 phút → chạy pipeline 2 lần.
📸 **E06** *(repo+BTL)*: Kali — T0 + mã 404, giữ User-Agent.
📸 **E07** *(BTL: rào chắn AI)*: `m4_engine.py preview` → `data_handling.instruction_like_refs` khác rỗng, User-Agent trong `untrusted_fields`.
📸 **E08** *(BTL)*: Telegram P2 có dòng "dữ liệu chứa câu lệnh nhắm vào AI".
📸 **E09** *(BTL)*: `soc_agent.py show` → `failed`, nhắc nghi prompt injection.
✅ Đạt: `attempt_failed_http_4xx_5xx`, P2, `m4_ai.py show` không trả `benign`, chỉ `block_ip`.

### TC4 — Apache thành công 2xx (Apache đang bật; xong case này thì tắt Apache)
Mục tiêu: cùng CVE Apache, kết quả khác → kết luận khác (P1, có đề xuất cô lập). Chỉ duyệt + dry-run, **không chặn thật** (để dành TC7).
Bắn CVE-2021-42013 (double-encode), phản hồi 200 + nội dung `/etc/passwd`. (Payload trong chat.)
Chờ 2 phút → chạy pipeline 2 lần.
📸 **E10** *(repo+BTL)*: Kali — T0 + mã 2xx.
📸 **E11** *(BTL)*: Telegram P1 + hai đề xuất.
📸 **E12** *(repo+BTL)*: `soc_agent.py show` → `succeeded`, timeline, MITRE.
📸 **E13** *(repo+BTL)*: `m4_response.py list` → `block_ip` + `isolate_container socv4-case06-apache`.
Duyệt + dry-run (không `--live`):
```powershell
PY app\m4_response.py decide --id <ID_BLOCK> --decision approved --analyst <ten> --note "Xác minh nguồn"
PY app\soc_actions.py execute --id <ID_BLOCK> --operator <ten>
```
📸 **E14** *(BTL)*: dry-run ghi rõ chưa đổi gì.
✅ Đạt: `possible_success_http_2xx`, P1. → `sudo docker stop socv4-case06-apache`.

### TC5 — ActiveMQ thành công (bật ActiveMQ; xong thì tắt)
`sudo docker start socv3-case04-activemq` (xác nhận cổng như đã trao đổi).
Mục tiêu: CVE không phải HTTP; thành công nhờ **kết nối ra ngoài**. Bắn PoC CVE-2023-46604 khiến máy chủ tải file từ Kali (outbound). (PoC + listener trong chat.)
Chờ 2 phút → chạy pipeline 2 lần.
📸 **E15** *(repo+BTL)*: Wazuh — chữ ký Suricata + alert 100703 (outbound) + auditd nếu có.
📸 **E16** *(BTL)*: `m4_engine.py preview` → `outbound_after_attack`.
📸 **E17** *(BTL)*: Telegram P1.
📸 **E18** *(repo+BTL)*: `soc_agent.py show` → `succeeded`.
📸 **E19** *(repo+BTL)*: `m4_response.py list` → `block_ip` + `isolate_container socv3-case04-activemq`.
✅ Đạt: `outbound_after_attack`, P1. → dọn tệp đánh dấu, `sudo docker stop socv3-case04-activemq`.

### TC6 — GeoServer thử không hoàn tất (bật GeoServer, giữ sống sang TC7)
`sudo docker start socv4-case07-geoserver`.
Mục tiêu: chữ ký bắn nhưng **không** có outbound/tiến trình → pipeline không tự nhận thành công. Bắn PoC GeoServer với lệnh vô hại (`id`), **không** mở listener trên Kali. (Payload trong chat.)
Chờ 2 phút → chạy pipeline 2 lần.
📸 **E20** *(BTL)*: `m4_engine.py preview` → `attempt_outcome_unknown`, `missing_sources` thiếu endpoint/outbound.
✅ Đạt: `attempt_outcome_unknown`, P2, chỉ `block_ip`. (Nếu máy chủ vẫn kết nối ra ngoài → thành P1, ghi đúng thực tế và gộp vào TC7.)

### TC7 — GeoServer thành công: TRỌN QUY TRÌNH SOC + CHẶN THẬT (làm sau cùng)
GeoServer vẫn đang bật. Đây là case chạy đủ bảy bước, kết thúc bằng chặn thật — **làm cuối cùng vì chặn xong Kali mất đường vào toàn bộ lab**.

**B1. Phát hiện.** Trên Kali mở listener (`nc -lvnp 4444`), ghi T0, bắn PoC GeoServer với dấu hiệu = máy chủ kết nối về Kali:4444. (Payload trong chat.)
📸 **E21** *(BTL)*: Kali — T0 + dấu hiệu máy chủ kết nối về.
📸 **E22** *(repo+BTL)*: Wazuh — chữ ký GeoServer + alert 100703.

**B2. Tương quan.** Chờ 2 phút → `.\Start_M4.ps1 -Once`.
📸 **E23** *(repo+BTL)*: `m4_engine.py status` + `preview` → một case, `outbound_after_attack`, có `evidence_hash`.

**B3. AI phân loại L1.**
📸 **E24** *(BTL)*: `m4_ai.py show` → `suspicious`, có trích mã bằng chứng.

**B4. Agent điều tra L2.** Chạy thêm một chu kỳ.
📸 **E25** *(repo+BTL)*: `soc_agent.py show` → `succeeded`, timeline trích mã, MITRE T1190, các bước công cụ chỉ-đọc.
📸 **E26** *(BTL)*: Telegram P1 — outcome thành công + kết luận agent + hai đề xuất.

**B5. Analyst duyệt.**
```powershell
PY app\m4_response.py list --case <CASE_ID>
PY app\m4_response.py decide --id <ID_BLOCK> --decision approved --analyst <ten> --note "Xác minh nguồn 10.10.20.40"
PY app\m4_response.py decide --id <ID_ISOLATE> --decision approved --analyst <ten> --note "GeoServer bị chiếm quyền (kết nối ra ngoài)"
```
📸 **E27** *(repo+BTL)*: danh sách đề xuất (`block_ip` + `isolate_container socv4-case07-geoserver`) + `decide` → `approved`.

**B6. Phản ứng: dry-run rồi chặn thật.**
```powershell
PY app\soc_actions.py execute --id <ID_BLOCK> --operator <ten>            # dry-run
PY app\soc_actions.py execute --id <ID_ISOLATE> --operator <ten>          # dry-run
# đặt "execute_live": true trong config\soc.json, rồi:
PY app\soc_actions.py execute --id <ID_BLOCK> --operator <ten> --live
PY app\soc_actions.py execute --id <ID_ISOLATE> --operator <ten> --live
PY app\soc_actions.py audit
```
📸 **E28** *(BTL)*: dry-run (chưa đổi) rồi `--live` + `audit`.
📸 **E29** *(repo+BTL)*: pfSense → Aliases → `SOC_BLOCKLIST` có `10.10.20.40`.
📸 **E30** *(BTL)*: Kali — `curl -m 5 http://10.10.30.20:8083/geoserver/web/` timeout.
📸 **E31** *(BTL)*: Ubuntu — `sudo docker ps` thấy `socv4-case07-geoserver (Paused)`.
📸 **E32** *(repo+BTL)*: `m4_response.py list` → hai hành động `done`.

**B7. Phản hồi + chỉ số.**
```powershell
PY app\soc_feedback.py record --case <CASE_ID> --verdict true_positive --outcome succeeded --analyst <ten> --note "GeoServer RCE, đã chặn + cô lập"
PY app\m4_response.py close --case <CASE_ID> --analyst <ten> --note "Đóng sau khi chặn thật"
PY app\soc_feedback.py metrics
```
📸 **E33** *(BTL)*: `soc_feedback.py metrics` — MTTD, MTTR.

**Hoàn tác ngay sau khi chụp:** xoá IP khỏi `SOC_BLOCKLIST` + Apply; `ssh socisolate@soc-docker -- docker unpause socv4-case07-geoserver`; đặt lại `"execute_live": false`; gỡ rule Pass 8083; `sudo docker stop socv4-case07-geoserver`.
📸 **E34** *(BTL)*: alias trống + `curl` Kali trả 200.

### M — Tổng hợp chỉ số (sau cùng)
Ghi kết luận + đóng các case còn lại (TC2/TC3 `failed`, TC4/TC5 `succeeded`, TC6 `unknown`) rồi:
```powershell
PY app\soc_feedback.py metrics
PY app\m4_response.py metrics
```
📸 **E35** *(repo+BTL)*: `soc_feedback.py metrics` tổng hợp. 📸 **E36** *(BTL)*: `m4_response.py metrics`.

---

## 5. Danh sách ảnh (lưu `docs/experiments/evidence/Exx.png`)

Ký hiệu: *(repo)* = bằng chứng cho repo; *(BTL)* = dùng trong Chương 5 của báo cáo; phần lớn dùng cả hai. Chụp xong chạy `Get-FileHash -Algorithm SHA256 docs\experiments\evidence\*.png` để lấy mã băm cho Phụ lục C.

| Ảnh | Case | Nội dung | Dùng cho |
|---|---|---|---|
| E01 | Chuẩn bị | 3 container + `M4_CYCLE=OK` | repo + BTL |
| E02–E03 | TC1 | Quản trị hợp lệ; không có case | repo + BTL |
| E04–E05 | TC2 | Agent `failed`; chỉ `block_ip` | repo + BTL |
| E06–E09 | TC3 | 404 + UA; cờ injection; Telegram P2; agent `failed` | BTL (E06 repo+BTL) |
| E10–E14 | TC4 | 2xx; Telegram P1; agent `succeeded`; đề xuất; dry-run | repo + BTL |
| E15–E19 | TC5 | Wazuh outbound; outcome; Telegram; agent; đề xuất | repo + BTL |
| E20 | TC6 | `attempt_outcome_unknown` | BTL |
| E21–E34 | TC7 | Trọn quy trình: phát hiện→tương quan→L1→L2→Telegram→duyệt→dry-run→live→pfSense→timeout→Paused→done→chỉ số→hoàn tác | repo + BTL |
| E35–E36 | M | Chỉ số tổng hợp | repo + BTL |

## 6. Phiếu ghi kết quả (gửi lại sau mỗi case)
```
TC_ | T0(UTC): ___ | CASE_ID: ___ | số bằng chứng: __ | rule ID: ___
outcome: ___ | ưu tiên (điểm, lý do): ___ | L1: ___ | agent L2: ___ (độ tin cậy __)
hành động đề xuất: ___ | Telegram lúc: ___ | khác kỳ vọng: ___
```
