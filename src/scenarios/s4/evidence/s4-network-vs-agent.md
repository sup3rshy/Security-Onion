# Host visibility — network thấy gì, agent thấy gì

Đo **2026-12-01T06:41Z–06:58Z** trên Security Onion 3.3.0 (192.168.182.10), endpoint **DESKTOP-A0IFTCS** (192.168.182.130).

## 1. Phía network — cảm biến đặt trên VMnet2

| # | Truy vấn | Phạm vi | Kết quả |
|---|---|---|---|
| N1 | Zeek: `source.ip` hoặc `destination.ip` = 192.168.182.130 | 24 giờ | **0** |
| N2 | `event.dataset:"zeek.conn"` và `source.ip:192.168.182.130` | 24 giờ | **0** |
| N3 | `tcpdump 'host 192.168.182.130'` trên segment PCAP mới nhất | `so-pcap.1796098345` | **0 gói** |
| N4 | `tcpdump 'ether host 00:0c:29:22:c0:4d'` | cùng segment | **434 khung** |

**Đọc N4 cho đúng:** 434 khung đó toàn là lưu lượng khởi tạo địa chỉ, không có phiên ứng dụng nào:

- DHCP DISCOVER `0.0.0.0.68 > 255.255.255.255.67`, xin địa chỉ cho MAC `00:0c:29:22:c0:4d`;
- ARP dò `169.254.115.81` (APIPA — dấu hiệu **không nhận được lease**);
- ICMPv6 link-local `fe80::cee6:b11:245c:d54c` (router/neighbor solicitation, MLD);
- mDNS `224.0.0.251` và IGMP `224.0.0.22`.

Không có gói nào mang IPv4 192.168.182.130. Cảm biến **có thấy sự tồn tại lớp 2**, nhưng **không có phiên ứng dụng** nào để Zeek dựng `conn` hay Suricata soi chữ ký.

Lý do kiến trúc: output (`:9200`) và check-in (`:8220`) của agent đi trên **VMnet8**, tách khỏi **VMnet2** — nơi sensor đặt `ens224`.

Đối chứng N0 (`event.dataset:zeek.conn`, 24 giờ): **96** bản ghi — Metasploitable 192.168.100.188 = **22**, Kali 192.168.100.50 = **4**, endpoint = **0**; 70 bản ghi còn lại là các bucket IPv6 link-local, APIPA và 0.0.0.0 của chính các máy VMnet2. (Chạy lại vài phút sau được 97/23 do cửa sổ trượt.) Vậy số 0 không phải lỗi truy vấn.

## 2. Phía agent — Sysmon + Elastic Defend

| # | Truy vấn | Phạm vi | Kết quả |
|---|---|---|---|
| A1 | `event.code:1` + `host.name:desktop-a0iftcs` | 24 giờ | **818** |
| A2 | `endpoint.events.process` cùng host | 24 giờ | **812** |
| A3 | `endpoint.alerts` | 7 ngày | **8**, toàn bộ cùng rule |
| A4 | `process.command_line:*SO-LAB*` cùng host | 7 ngày | **3** bản ghi marker |
| F1 | `.fleet-agents/_search` | hiện tại | check-in **2026-12-01T06:46:29Z**, `online`, policy `endpoints-initial` |

Ba bản ghi marker (cùng SHA256 `9785001b0dcf755eddb8af294a373c0b87b2498660f724e76c4d53f9c217c7a3`):

| Thời điểm (UTC) | User | Parent | Command line |
|---|---|---|---|
| 2026-11-29T08:30:39.666Z | windows | `powershell.exe` | `"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "Write-Output 'SO-LAB-POWERSHELL-MARKER-2026'"` |
| 2026-11-29T11:44:42.277Z | windows | `cmd.exe` | `powershell.exe  -NoProfile -Command "Write-Output 'SO-LAB-POWERSHELL-MARKER-2026'"` |
| 2026-11-29T11:54:25.703Z | windows | `cmd.exe` | như trên |

Ba alert gần nhất (8/8 cùng rule *Suspicious Security Product Enumeration*, `event.action: rule_detection`): 2026-11-29T11:48:17Z, 11:49:28Z, 11:58:40Z.

## 3. Bảng đối chiếu

| Câu hỏi điều tra | Network (Zeek · Suricata · PCAP) | Agent (Sysmon · Defend) |
|---|---|---|
| Có hoạt động không? | Thấy khung khởi tạo địa chỉ (434 khung L2: DHCP/ARP/ICMPv6); **0 phiên ứng dụng, 0 bản ghi Zeek, 0 gói IPv4** | **Có** — 818 sự kiện Process Create, 812 process event (24 giờ) |
| Ai chạy? | không có trường người dùng | `user.name: windows` |
| Chạy lệnh gì? | không có — tối đa chỉ thấy IP, cổng, thời lượng nếu có traffic | command line đầy đủ: powershell.exe -NoProfile -Command Write-Output SO-LAB-POWERSHELL-MARKER-2026 |
| Tiến trình cha? | không có | cmd.exe (bản 08:30:39.666Z: powershell.exe) |
| Mã định danh tệp? | không có | SHA256 9785001b…c217c7a3 — cả 3 bản ghi marker |
| Có đáng ngờ không? | không có alert vì không có phiên; khi có traffic, Suricata đánh giá theo chữ ký, không theo hành vi tiến trình | **8 alert** EDR / 7 ngày, toàn bộ cùng rule Suspicious Security Product Enumeration, event.action: rule_detection |
| Tắt agent thì mất gì? | không mất gì (vốn không thấy endpoint này) | mất host view tại SOC; Sysmon vẫn ghi trên máy nhưng không ai đọc được |

## 4. Tính năng → công nghệ hỗ trợ

| Tính năng cần chứng minh | Công nghệ | Lớp | Kết quả trong lab | Bằng chứng |
|---|---|---|---|---|
| Ghi tiến trình + command line | Sysmon — event.code:1 | host | 818 sự kiện Process Create / 24 giờ | A1 |
| Ghi tiến trình song song bằng cảm biến EDR (độc lập với Sysmon) | Elastic Defend — endpoint.events.process | host | 812 process event / 24 giờ | A2 |
| Phát hiện hành vi | Elastic Defend (EDR) | host | 8 alert / 7 ngày, toàn bộ cùng rule | A3 |
| Chuyển dữ liệu về SOC | Elastic Agent → Elasticsearch :9200 (Fleet :8220 lo enroll/policy) | hạ tầng | check-in 2026-12-01T06:46:29Z, online, policy endpoints-initial | F1 |
| Truy vấn, điều tra | Kibana (Security → Hunt) trên Elasticsearch | hạ tầng | 3 bản ghi marker / 7 ngày | A4 |
| Quan sát traffic của endpoint | Zeek · Suricata · PCAP trên VMnet2 | network | 0 phiên, 0 bản ghi Zeek, 0 gói IPv4 (434 khung L2) | N0–N4 |

818 và 812 là **hai cảm biến độc lập**, định nghĩa sự kiện khác nhau; chênh 6 bản ghi không phải mất dữ liệu.

## 5. Truy vấn nguyên văn

```bash
# N0, N1, N2
so-elasticsearch-query '.ds-logs-zeek-so-*/_search' -d '{"size":0,"query":{"bool":{"filter":[{"range":{"@timestamp":{"gte":"now-24h"}}},{"term":{"event.dataset":"zeek.conn"}}]}},"aggs":{"s":{"terms":{"field":"source.ip","size":10}}}}'
so-elasticsearch-query '.ds-logs-zeek-so-*/_search' -d '{"size":0,"query":{"bool":{"filter":[{"range":{"@timestamp":{"gte":"now-24h"}}},{"bool":{"should":[{"term":{"source.ip":"192.168.182.130"}},{"term":{"destination.ip":"192.168.182.130"}}],"minimum_should_match":1}}]}}}'
so-elasticsearch-query '.ds-logs-zeek-so-*/_search' -d '{"size":0,"query":{"bool":{"filter":[{"range":{"@timestamp":{"gte":"now-24h"}}},{"term":{"event.dataset":"zeek.conn"}},{"term":{"source.ip":"192.168.182.130"}}]}}}'

# N3, N4
F=$(sudo bash -c 'ls -t /nsm/suripcap/1/* | head -1')
sudo tcpdump -nn -r "$F" 'host 192.168.182.130' | wc -l
sudo tcpdump -nn -e -r "$F" 'ether host 00:0c:29:22:c0:4d' | wc -l

# A1, A2, A3
so-elasticsearch-query '.ds-logs-windows.sysmon_operational-*/_search' -d '{"size":0,"query":{"bool":{"filter":[{"range":{"@timestamp":{"gte":"now-24h"}}},{"term":{"event.code":"1"}},{"term":{"host.name":"desktop-a0iftcs"}}]}}}'
so-elasticsearch-query '.ds-logs-endpoint.events.process-*/_search' -d '{"size":0,"query":{"bool":{"filter":[{"range":{"@timestamp":{"gte":"now-24h"}}},{"term":{"host.name":"desktop-a0iftcs"}}]}}}'
so-elasticsearch-query '.ds-logs-endpoint.alerts-*/_search' -d '{"size":0,"query":{"range":{"@timestamp":{"gte":"now-7d"}}},"aggs":{"r":{"terms":{"field":"rule.name","size":10}}}}'

# A4, F1
so-elasticsearch-query '.ds-logs-windows.sysmon_operational-*/_search' -d '{"size":5,"query":{"bool":{"filter":[{"range":{"@timestamp":{"gte":"now-7d"}}},{"term":{"host.name":"desktop-a0iftcs"}},{"wildcard":{"process.command_line":"*SO-LAB*"}}]}},"sort":[{"@timestamp":"desc"}]}'
so-elasticsearch-query '.fleet-agents/_search' -d '{"size":20,"sort":[{"last_checkin":"desc"}]}'
```

## 6. Kết luận

Lớp mạng chỉ thấy **sự tồn tại lớp 2** của endpoint (DHCP/ARP/IPv6 link-local) và **không có phiên ứng dụng** nào; lớp agent thấy **ai chạy, chạy lệnh gì, cha là gì, hash bao nhiêu, hành vi có bị chặn không**. Câu hỏi của host visibility vì thế chỉ lớp agent trả lời được — kể cả khi đưa endpoint vào đường dữ liệu để có `zeek.conn`, Zeek vẫn chỉ nói được "có kết nối, tới đâu, bao lâu".

Lần chạy Base64/EncodedCommand **chưa có bản ghi tương ứng**: kênh 4104 chưa bật, nên kỹ thuật đó chỉ là mô phỏng, không tính là bằng chứng.
