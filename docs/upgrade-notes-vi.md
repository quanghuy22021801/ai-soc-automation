# SOC V4 — Nâng cấp M4 (05/12/2026)

Bổ sung lên M4.7, không xóa bảng hay dữ liệu cũ. Chỉ thêm bảng mới: `m4_case_meta`, `m4_ip_reputation`, `m4_notifications`, `m4_response_actions`.

## Có gì mới

| Tính năng | File | Ghi chú |
|---|---|---|
| Hết hard-code CASE04 | `config/m4_profiles.json` | `assessment_context` riêng từng profile; IP ActiveMQ = `10.10.30.20` (V4), giữ `10.10.10.20` để chứng cứ 18/11 vẫn khớp và giữ nguyên hash |
| Correlation theo thực thể | `m4_engine.py correlate_entities` | Alert không thuộc profile nào được gom theo cùng `src_ip` hoặc cùng host trong 15 phút → case `M4E-...` (profile `ENTITY_CORRELATION`). Alert đã thuộc case profile không bị nhân đôi |
| MITRE ATT&CK | `config/soc.json` → `rules` | Theo từng rule, cộng thêm `rule.mitre` của Wazuh nếu có. Có trong payload AI, `m4_ai.py show`, Workbench và tin Telegram |
| Enrichment | `app/m4_enrich.py`, `config/assets.json` | AbuseIPDB chỉ cho IP công cộng, cache 24h; IP lab nội bộ không bao giờ gửi đi. Độ quan trọng + trạng thái vá từ `assets.json` (bạn tự xác minh) |
| Chống prompt injection | `m4_engine.py`, `m4_ai.py` | URI/URL/user-agent/command tách sang `untrusted_fields`, bỏ ký tự điều khiển/bidi, cắt 600 ký tự, gắn cờ câu lệnh nhắm vào AI; system prompt mới cấm làm theo dữ liệu đó. AI không thể hạ mức ưu tiên |
| Báo on-call | `app/m4_notify.py` | Telegram, P1–P4 tính theo luật xác định; AI chỉ được nâng mức. P1/P2 báo cả khi AI lỗi/chưa chạy (chờ 10 phút); P3/P4 chỉ báo khi AI = suspicious. Không gửi URL/command của kẻ tấn công vào chat |
| Đề xuất phản ứng | `app/m4_response.py` | `block_ip`, `isolate_container` chỉ là đề xuất; module không có subprocess/os. Không đề xuất chặn IP tài sản của mình hoặc `never_block` |
| MTTD/MTTR | `m4_response.py metrics` | MTTD = lúc M4 tạo case − event đầu; MTTR = lúc analyst đóng case − lúc phát hiện |

## Thêm key (tùy chọn)

Mở `.env` và thêm (xem `.env.example`): `ABUSEIPDB_API_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`. Thiếu key thì tính năng tự bỏ qua, pipeline vẫn chạy.

## Lệnh cho analyst

```powershell
.\.venv\Scripts\python.exe .\app\m4_response.py list
.\.venv\Scripts\python.exe .\app\m4_response.py decide --id 1 --decision approved --analyst ten --note "ly do"
.\.venv\Scripts\python.exe .\app\m4_response.py done --id 1 --analyst ten --note "da chan tay tren pfSense"
.\.venv\Scripts\python.exe .\app\m4_response.py close --case M4E-... --analyst ten --note "da xu ly"
.\.venv\Scripts\python.exe .\app\m4_response.py metrics
.\.venv\Scripts\python.exe .\app\m4_notify.py pending           # xem trước tin nhắn, không gửi
```

## Chạy tự động khi bật máy

`Register_M4_Task.ps1` giờ dùng `-AtStartup` (trễ 2 phút) với S4U, phải chạy trong PowerShell "Run as administrator". Chỉ đăng ký sau khi `.\Start_M4.ps1 -Once -StartTunnel` chạy ổn.

## CASE06: bổ sung nguồn log phía lab (bạn tự làm, pipeline không đụng vào)

Pipeline đã nối sẵn rule `100602` (role http, đọc IP + mã HTTP từ dòng access log) và `100603` (role endpoint) vào `config/collector.json` và `config/soc.json`. Hướng dẫn từng bước: xem tin nhắn "Hướng dẫn bổ sung log CASE06" trong thread dự án; tóm tắt:

1. Manager: thêm rule 100602 (traversal trong access log container, level 8) và 100603 (`audit.key=socv4_case06_exec`, level 12) vào `local_rules.xml`, kiểm tra bằng `wazuh-logtest`, restart manager.
2. Ubuntu 10.10.30.20: `docker inspect -f '{{.LogPath}}' socv4-case06-apache` rồi thêm `<localfile><log_format>json</log_format><location>ĐƯỜNG_DẪN</location></localfile>` vào `ossec.conf` của agent, restart agent.
3. Ubuntu: `/etc/audit/rules.d/socv4-case06.rules` với `-a always,exit -F arch=b64 -S execve -F uid=1 -k socv4_case06_exec`, `augenrules --load`. Thử bằng `docker exec -u daemon` TRƯỚC khi bật rule 100603 trên manager để không sinh alert giả.
4. Kali: bắn lại đúng request CASE06, rồi `.\Start_M4.ps1 -Once` trên Windows.

## Phase 1 — lõi SOC chuẩn (nhánh `feature/soc-core-phase1`)

Cấu hình chính duy nhất: `config/soc.json` (thay `m4_settings.json`). Khóa bí mật chỉ nằm trong `.env`.

| Thành phần | File | Ý nghĩa |
|---|---|---|
| Collector generic | `config/collector.json` → `GENERIC_BEHAVIOR` | Lấy mọi alert level ≥ 7 hoặc thuộc group ids/web/attack/authentication/docker; không cần thêm rule ID cho CVE mới. Các nhóm cũ giữ nguyên checkpoint. |
| Chuẩn hóa | `app/soc_normalize.py` | Mọi alert về một schema (ts, src/dst ip, host, user, process + parent, url, http_status, rule, mitre). Nguồn log mới chỉ cần thêm đường dẫn field trong `soc.json → normalize`. |
| Correlation mặc định | `m4_engine.correlate_entities` | Gom theo src IP / host / user trong 15 phút, bỏ alert lặp trong 60 giây. Alert level < 7 hoặc thuộc group nền (docker, sca, pam…) không tự mở case. Profile cũ (CASE04) chạy trước và giữ nguyên. |
| Kết quả theo hành vi | `app/soc_behavior.py` | Không phụ thuộc CVE. P1 chỉ khi có dấu hiệu thành công: request tấn công nhận 2xx, tiến trình của user web chạy ngay sau tấn công (hoặc parent là web server), kết nối ra ngoài từ máy bị tấn công. `docker exec`, `sudo`, lệnh chạy trước tấn công = hoạt động quản trị, không tính. |
| AI điều tra L2 | `app/soc_agent.py` | Groq tool calling, 3 tool chỉ đọc (query_alerts, process_lookup, threat_intel), tối đa 6 bước, mỗi bước ghi vào `soc_agent_steps`. Kết luận succeeded/failed/unknown + timeline + MITRE. Chỉ được nâng ưu tiên, P1 vẫn cần dấu hiệu thành công. |
| Thực thi phản hồi | `app/soc_actions.py` | Chỉ hành động đã được analyst duyệt. Mặc định dry-run; chạy thật cần `response.execute_live=true` trong `soc.json` **và** `--live`. Mọi lần chạy ghi `soc_action_audit`. |
| Feedback + metrics | `app/soc_feedback.py` | Analyst ghi kết luận; vài case gần nhất làm ví dụ few-shot cho agent; metrics MTTD/MTTR + tỉ lệ false positive. |
| Plugin | `app/integrations/` | Telegram (đang dùng) và TheHive (stub, tắt mặc định). |

Lệnh:

```powershell
.venv\Scripts\python.exe app\soc_agent.py run --case <CASE_ID> --send          # điều tra L2 một case
.venv\Scripts\python.exe app\soc_agent.py show --case <CASE_ID>                 # xem kết luận + các bước
.venv\Scripts\python.exe app\soc_feedback.py record --case <CASE_ID> --verdict true_positive --outcome failed --analyst ten --note "..."
.venv\Scripts\python.exe app\soc_feedback.py metrics
.venv\Scripts\python.exe app\m4_response.py decide --id N --decision approved --analyst ten --note "..."
.venv\Scripts\python.exe app\soc_actions.py execute --id N --operator ten        # dry-run, chỉ ghi kế hoạch
.venv\Scripts\python.exe app\soc_actions.py audit
```

Hướng dẫn đầy đủ theo từng máy (lệnh, kết quả mong đợi, rollback): **DEPLOY_LAB_VI.md**. Tóm tắt phía lab (bạn tự làm khi muốn bật chạy thật; pipeline không đụng vào):
1. Chặn IP qua pfSense: cài gói pfSense-pkg-RESTAPI, tạo API key, tạo alias `SOC_BLOCKLIST` (rỗng) và một rule Block nguồn = alias đó ở interface phía attacker. Sau đó điền `response.pfsense.base_url` trong `soc.json`, thêm `PFSENSE_API_KEY` vào `.env`, đặt `execute_live=true`.
2. Cô lập container: tạo SSH key từ máy Windows tới Docker host (user trong nhóm docker), điền `response.docker_host.ssh_target` (vd `soc@10.10.30.20`).
3. Tùy chọn, nên có: ghi parent process cho tiến trình trong container (Sysmon for Linux hoặc auditd có `ppid`→exe) để phân biệt chắc chắn RCE với `docker exec`.
