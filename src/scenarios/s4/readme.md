# Endpoint Windows: Sysmon + Elastic Defend

Máy Windows 10 được giám sát bằng Sysmon và Elastic Defend, chứng minh telemetry tiến trình và phát hiện hành vi.

- Kỹ thuật ATT&CK: **T1059.001 (PowerShell)**, **T1518.001 (Security Software Discovery)**; **T1140**, **T1027** mới ở mức mô phỏng, chưa xác nhận qua kênh 4104.
- Câu hỏi cần trả lời: *Tiến trình nào chạy? Command line gì? Ai chạy? EDR có bắt hành vi không?*

## Môi trường

```text
Windows 10 (DESKTOP-A0IFTCS, 192.168.182.130)
  ├── Sysmon 64-bit     → logs-windows.sysmon_operational
  ├── Elastic Agent 9.4.5
  │     ├── output        → Elasticsearch 192.168.182.10:9200
  │     └── control plane → Fleet 192.168.182.10:8220 (enroll, policy, check-in)
  └── Elastic Defend    → logs-endpoint.events.*, logs-endpoint.alerts
```

Đường đi của dữ liệu quyết định kịch bản: output của agent đi thẳng Elasticsearch `:9200`, còn Fleet `:8220` chỉ là control plane (enroll/policy/check-in), không chở dữ liệu. Cả hai đều trên **VMnet8**, tách khỏi **VMnet2** — nơi sensor đặt cổng bắt gói `ens224`. Endpoint có thêm một NIC trên VMnet2 (MAC `00:0c:29:22:c0:4d`) nhưng không nhận được lease DHCP, nên chỉ phát DHCP DISCOVER, ARP dò APIPA `169.254.115.81`, ICMPv6 link-local và mDNS/IGMP — **434 khung**, không có gói nào mang IPv4 192.168.182.130. Cảm biến mạng thấy máy ở lớp 2 nhưng **không có phiên ứng dụng** nào.

## Chuẩn bị endpoint

1. Thêm bản ghi `192.168.182.10 shyonion` vào `C:\Windows\System32\drivers\etc\hosts` (policy đẩy dữ liệu bằng hostname).
2. Nạp CA của Security Onion vào `LocalMachine\Root`.
3. Cài Elastic Agent với `--url=https://192.168.182.10:8220 --insecure --non-interactive`.
4. Cài Sysmon, sau đó `Restart-Service elastic-agent`.

Script tham khảo: `scripts/fix-s4.ps1` (kiểm tra hosts, CA, cổng 9200, restart agent, in status).

## Tạo hành vi

*[Chèn `scripts/markers.ps1` vào phụ lục hoặc dùng trực tiếp]*

```powershell
powershell.exe -NoProfile -Command "Write-Output 'SO-LAB-POWERSHELL-MARKER-2026'"
$b = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'SO-LAB-ENCODED-2026'"))
powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand $b
Get-CimInstance -Namespace "root\SecurityCenter2" -ClassName AntiVirusProduct
```

## Bằng chứng

Số đo ngày **2026-12-01, 06:41Z** (UTC), check-in của agent `06:46:29Z`; lần chạy marker và alert gốc **2026-11-29** (`08:30:39.666Z`, `11:44:42.277Z`, `11:54:25.703Z`; alert `11:48–11:58Z`).

| Tính năng cần chứng minh | Công nghệ | Lớp | Kết quả trong lab | Bằng chứng |
|---|---|---|---|---|
| Ghi tiến trình + command line | Sysmon — event.code:1 | host | 818 sự kiện Process Create / 24 giờ | A1 |
| Ghi tiến trình song song bằng cảm biến EDR (độc lập với Sysmon) | Elastic Defend — endpoint.events.process | host | 812 process event / 24 giờ | A2 |
| Phát hiện hành vi | Elastic Defend (EDR) | host | 8 alert / 7 ngày, toàn bộ cùng rule | A3 |
| Chuyển dữ liệu về SOC | Elastic Agent → Elasticsearch :9200 (Fleet :8220 lo enroll/policy) | hạ tầng | check-in 2026-12-01T06:46:29Z, online, policy endpoints-initial | F1 |
| Truy vấn, điều tra | Kibana (Security → Hunt) trên Elasticsearch | hạ tầng | 3 bản ghi marker / 7 ngày | A4 |
| Quan sát traffic của endpoint | Zeek · Suricata · PCAP trên VMnet2 | network | 0 phiên, 0 bản ghi Zeek, 0 gói IPv4 (434 khung L2) | N0–N4 |

818 và 812 là hai cảm biến độc lập, định nghĩa sự kiện khác nhau (Sysmon Process Create so với process event của Defend) nên chênh 6 sự kiện — không phải mất dữ liệu.

Ảnh: `evidence/s4-01…06`. Tài liệu Word: `doc-4.6.md`. Truy vấn: `scripts/s4-queries.sh`. Số thô: `evidence/s4-network-vs-agent.md|.json`.

## Host visibility: network thấy gì, agent thấy gì

Cùng một endpoint, cùng bộ câu hỏi, hai lớp trả lời khác nhau. Phía network: 0 bản ghi Zeek cho `192.168.182.130` (24 giờ), 0 bản ghi `zeek.conn` với `source.ip: 192.168.182.130`, 0 gói trong segment PCAP mới nhất (không phủ đủ 24 giờ). Đối chứng N0 trên cùng index, cùng 24 giờ: **96** `zeek.conn` — Metasploitable **22**, Kali **4**, endpoint **0**.

| Câu hỏi điều tra | Network (Zeek · Suricata · PCAP) | Agent (Sysmon · Defend) |
|---|---|---|
| Có hoạt động không? | Thấy khung khởi tạo địa chỉ (434 khung L2: DHCP/ARP/ICMPv6); **0 phiên ứng dụng, 0 bản ghi Zeek, 0 gói IPv4** | **Có** — 818 sự kiện Process Create, 812 process event (24 giờ) |
| Ai chạy? | không có trường người dùng | `user.name: windows` |
| Chạy lệnh gì? | không có — tối đa chỉ thấy IP, cổng, thời lượng nếu có traffic | command line đầy đủ: powershell.exe -NoProfile -Command Write-Output SO-LAB-POWERSHELL-MARKER-2026 |
| Tiến trình cha? | không có | cmd.exe (bản 08:30:39.666Z: powershell.exe) |
| Mã định danh tệp? | không có | SHA256 9785001b…c217c7a3 — cả 3 bản ghi marker |
| Có đáng ngờ không? | không có alert vì không có phiên; khi có traffic, Suricata đánh giá theo chữ ký, không theo hành vi tiến trình | **8 alert** EDR / 7 ngày, toàn bộ cùng rule Suspicious Security Product Enumeration, event.action: rule_detection |
| Tắt agent thì mất gì? | không mất gì (vốn không thấy endpoint này) | mất host view tại SOC; Sysmon vẫn ghi trên máy nhưng không ai đọc được |

Tắt riêng từng cảm biến: tắt Sysmon thì mất Process Create; tắt Defend thì mất process event và alert hành vi; tắt agent thì mất cả hai tại SOC.

Số 0 phía network là **bằng chứng kiến trúc**, không phải lỗi truy vấn. Kể cả khi đưa endpoint vào đường dữ liệu để có `zeek.conn` và alert chữ ký, lớp mạng vẫn không trả lời được *ai chạy, lệnh gì, cha là gì, hash nào, hành vi có đáng ngờ không* — những câu đó chỉ nằm trong sự kiện của máy.

## Lưu ý khi điều tra

Cùng một hành vi có thể nằm ở ba nơi khác nhau:

| Nơi lưu | Chứa gì | Khi nào có |
|---|---|---|
| `logs-windows.sysmon_operational` | `event.code:1` — tiến trình mới | chỉ khi có process mới |
| `logs-windows.powershell_operational` | `event.code:4104` — nội dung script block | khi Script Block Logging bật |
| `logs-endpoint.alerts` | alert EDR (`event.action: rule_detection`) | khi khớp rule của Defend |

Lệnh gõ trong cửa sổ PowerShell đang mở **không** sinh Sysmon Event ID 1 — đó là lý do phải tìm thêm ở kênh 4104.

## Việc còn treo

- Chưa tạo case trong SOC cho alert EDR.
- Payload Base64 (`SO-LAB-ENCODED-2026`) chưa được đối chiếu ở kênh 4104, nên T1140/T1027 vẫn chỉ là kỹ thuật mô phỏng.
