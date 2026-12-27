# Bản nháp mục 4.6 cho báo cáo (Word): Kịch bản 4 — Endpoint Windows với Sysmon và Elastic Defend

Bổ sung chương 4. Khung heading: 4.6.1 Mục tiêu, 4.6.2 Ngữ cảnh và Mô hình triển khai, 4.6.3 Quy trình triển khai, 4.6.4 Kết quả và đánh giá. Đánh số 4.6 vì 4.3 là Kịch bản 6, 4.4 là Kịch bản 2, 4.5 là Kịch bản 3.

Ảnh dùng: `evidence/s4-01…s4-06`. Phần "Ghi chú cho người duyệt" không đưa vào báo cáo.

---

## 4.6. Kịch bản 4: Endpoint Windows với Sysmon và Elastic Defend

*Video demo:* bản quay cục bộ `demo/scenario4_windows_sysmon_final.mp4` (0:51). File `*.mp4` bị `.gitignore` loại nên không nằm trong repo — đưa lên Drive cùng báo cáo như Kịch bản 1.

### 4.6.1. Mục tiêu

Kịch bản bổ sung lớp telemetry trên máy trạm — thứ mà cảm biến mạng không có. Máy Windows 10 được cài Elastic Agent và Sysmon, ghi lại tiến trình cùng **command line** của lệnh chạy trên máy; Elastic Defend (EDR) độc lập đánh giá hành vi và tự sinh alert.

Mục 4.6.4 đọc kết quả theo khung **tính năng cần chứng minh → công nghệ nào đảm nhiệm → kết quả trong lab**, kèm cột *lớp* và *bằng chứng*, và đặt cạnh đó bảng đối chiếu *cùng một endpoint, hai lớp nhìn*: network thấy gì, agent thấy gì.

Kỹ thuật ATT&CK: **T1059.001 — Command and Scripting Interpreter: PowerShell** (thấy trong command line); **T1518.001 — Security Software Discovery** (hành vi duyệt sản phẩm bảo mật bị EDR bắt). Hai kỹ thuật **T1140 — Deobfuscate/Decode** và **T1027 — Obfuscated Files** mới ở mức *mô phỏng* bằng payload Base64, chưa xác nhận qua kênh 4104 nên không tính là đã chứng minh.

### 4.6.2. Ngữ cảnh và Mô hình triển khai

#### 4.6.2.1. Ngữ cảnh

Máy endpoint là **DESKTOP-A0IFTCS** (`192.168.182.130`). Elastic Agent 9.4.5 enroll vào Fleet Server của Security Onion (`:8220`) với policy `endpoints-initial`; output của agent gửi **trực tiếp** tới Elasticsearch (`:9200`). Fleet chỉ là control plane — enroll, phát policy, nhận check-in — chứ không nằm trên đường dữ liệu. Hai lớp phát hiện chạy song song trên cùng một máy: Sysmon ghi sự kiện, Elastic Defend đánh giá hành vi.

Điểm quyết định của kịch bản nằm ở đường đi của dữ liệu: cả output (`:9200`) lẫn check-in (`:8220`) của agent đều đi trên **VMnet8**, tách khỏi **VMnet2** — nơi sensor đặt cổng bắt gói `ens224`. Endpoint có thêm một NIC trên VMnet2 (MAC `00:0c:29:22:c0:4d`) nhưng **không nhận được lease DHCP**, nên nó chỉ phát lưu lượng khởi tạo địa chỉ: DHCP DISCOVER, ARP dò địa chỉ APIPA `169.254.115.81`, ICMPv6 link-local, mDNS/IGMP — đo được **434 khung** trên cổng bắt gói, **0 gói** nào mang IPv4 192.168.182.130. Hệ quả: cảm biến mạng thấy sự tồn tại lớp 2 của máy nhưng **không có phiên ứng dụng nào** để phân tích, dù agent vẫn gửi dữ liệu đều đặn (đo ở 4.6.4).

#### 4.6.2.2. Mô hình triển khai

![Mô hình triển khai Kịch bản 4](../../../assets/architecture-s4-endpoint.png)

*Hình 4.6-0: Mô hình triển khai Kịch bản 4 — Endpoint Windows 10, Sysmon + Elastic Defend qua Elastic Agent*

*[Chèn `evidence/s4-06-fleet-agent.png` — Hình 4.6-1: agent đã enroll, policy bật các kênh winlog]*

Policy bật sáu kênh winlog: `forwarded`, `powershell`, `powershell_operational`, `sysmon_operational`, `system.application`, `system.security`.

#### 4.6.2.3. Mô tả các thành phần

1. Endpoint Windows 10 — Sysmon + Elastic Agent + Elastic Defend.
2. Fleet Server trên Security Onion — control plane: enroll, phát policy, nhận check-in (không nằm trên đường dữ liệu).
3. Elasticsearch — nhận output trực tiếp từ agent; lưu `logs-windows.*` và `logs-endpoint.*`.
4. SOC — Hunt và Alerts.

### 4.6.3. Quy trình triển khai

#### 4.6.3.1. Đưa endpoint vào giám sát

Cài Elastic Agent và enroll vào Fleet; cài Sysmon với cấu hình ghi toàn bộ sự kiện, sau đó khởi động lại agent để nó mở kênh `Microsoft-Windows-Sysmon/Operational`. Với CA tự ký của Security Onion, cần nạp CA vào trust store của máy và trỏ hostname nội bộ về địa chỉ sensor — nếu thiếu bước này agent vẫn báo "online" nhưng không gửi được dữ liệu.

#### 4.6.3.2. Tạo hành vi trên endpoint

*[Chèn `evidence/s4-01-marker.png` — Hình 4.6-2: lệnh marker chạy trong PowerShell]*

Chạy `powershell.exe -NoProfile -Command "Write-Output 'SO-LAB-POWERSHELL-MARKER-2026'"` và một payload Base64 để kiểm tra việc ghi nhận dòng lệnh. Ba mốc ghi nhận dưới đây là **ba bản ghi của lệnh marker** (2026-11-29 UTC): `08:30:39.666Z`, `11:44:42.277Z`, `11:54:25.703Z`. Lần chạy Base64 **chưa có bản ghi tương ứng** vì kênh 4104 (Script Block Logging) chưa bật trên máy — kỹ thuật này chỉ là mô phỏng, không tính là bằng chứng.

#### 4.6.3.3. Kiểm tra Sysmon trên máy

*[Chèn `evidence/s4-02-sysmon-event1.png` — Hình 4.6-3: ví dụ một bản ghi Process Create (Sysmon EID 1) với UtcTime, user, parent, hash — đây là bản ghi minh hoạ, không phải bản ghi lệnh marker]*

#### 4.6.3.4. Hunt trên SOC

*[Chèn `evidence/s4-03-hunt-soc.png` — Hình 4.6-4: Hunt `event.code:1` lọc command line marker]*

Ảnh chụp lần chạy **2026-11-29T08:30:39.666Z** với truy vấn hẹp `event.code:1 AND process.command_line:*SO-LAB-POWERSHELL*` trên cửa sổ 24 giờ → 1 kết quả. Bảng ở 4.6.4 dùng truy vấn rộng hơn, `process.command_line:*SO-LAB*` trên 7 ngày → **3** bản ghi: `11:54:25.703Z` và `11:44:42.277Z` có parent `cmd.exe`; `08:30:39.666Z` có parent `powershell.exe` và command line ghi đường dẫn đầy đủ có dấu ngoặc kép của `powershell.exe` rồi mới tới lệnh marker (hai bản còn lại ghi `powershell.exe` không kèm đường dẫn) — cả ba cùng một SHA256.

#### 4.6.3.5. Hành vi bị EDR phát hiện

*[Chèn `evidence/s4-05-av-command.png` — Hình 4.6-5: lệnh Get-CimInstance duyệt sản phẩm bảo mật; `evidence/s4-04-edr-toast.png` — Hình 4.6-6: alert của Elastic Security]*

Đây là **hành vi khác**, không phải lệnh marker: khi tiến trình duyệt danh sách sản phẩm bảo mật, Elastic Defend bắn alert *Malicious Behavior Prevention: Suspicious Security Product Enumeration* (`event.action: rule_detection`) mà không cần viết rule. Toàn bộ 8 alert trong 7 ngày đều thuộc đúng rule này.

### 4.6.4. Kết quả và đánh giá

| Tính năng cần chứng minh | Công nghệ | Lớp | Kết quả trong lab | Bằng chứng |
|---|---|---|---|---|
| Ghi tiến trình + command line | Sysmon — event.code:1 | host | 818 sự kiện Process Create / 24 giờ | A1 |
| Ghi tiến trình song song bằng cảm biến EDR (độc lập với Sysmon) | Elastic Defend — endpoint.events.process | host | 812 process event / 24 giờ | A2 |
| Phát hiện hành vi | Elastic Defend (EDR) | host | 8 alert / 7 ngày, toàn bộ cùng rule | A3 |
| Chuyển dữ liệu về SOC | Elastic Agent → Elasticsearch :9200 (Fleet :8220 lo enroll/policy) | hạ tầng | check-in 2026-12-01T06:46:29Z, online, policy endpoints-initial | F1 |
| Truy vấn, điều tra | Kibana (Security → Hunt) trên Elasticsearch | hạ tầng | 3 bản ghi marker / 7 ngày | A4 |
| Quan sát traffic của endpoint | Zeek · Suricata · PCAP trên VMnet2 | network | 0 phiên, 0 bản ghi Zeek, 0 gói IPv4 (434 khung L2) | N0–N4 |

*Số đo ngày **2026-12-01, 06:41Z** (UTC) trên sensor Security Onion `192.168.182.10`, cùng endpoint DESKTOP-A0IFTCS; check-in của agent ghi lúc `06:46:29Z`. Cửa sổ truy vấn ghi ngay trong bảng: 24 giờ cho Sysmon/Defend, 7 ngày cho alert và marker. Cột "Bằng chứng" trỏ tới mã truy vấn trong `evidence/s4-network-vs-agent.md` §1–§2.*

Hai dòng đầu không mâu thuẫn nhau: **818** và **812** là hai cảm biến độc lập với định nghĩa sự kiện khác nhau (Sysmon Process Create so với process event của Elastic Defend), nên chênh 6 sự kiện — đây không phải mất dữ liệu.

#### 4.6.4.1. Host visibility: network thấy gì, agent thấy gì

Cùng một endpoint, hai lớp được hỏi cùng một bộ câu hỏi điều tra. Phía network: **0** bản ghi Zeek có `source.ip` hoặc `destination.ip` = `192.168.182.130` trong 24 giờ; **0** bản ghi `event.dataset: zeek.conn` với `source.ip: 192.168.182.130`; và **0** gói trong segment PCAP mới nhất (`so-pcap.1796098345`, không phủ đủ 24 giờ). Ở mức khung, truy vấn N4 theo MAC `00:0c:29:22:c0:4d` trả về **434 khung** — toàn bộ là DHCP DISCOVER, ARP dò `169.254.115.81` (APIPA), ICMPv6 link-local và mDNS/IGMP; **không có gói nào mang IPv4 192.168.182.130**.

Con số 0 **không phải lỗi truy vấn**. Truy vấn đối chứng N0 trên cùng index và cùng cửa sổ 24 giờ: có **96** bản ghi `zeek.conn`, trong đó Metasploitable (`192.168.100.188`) **22** và Kali (`192.168.100.50`) **4**, còn `192.168.182.130` = **0**. Cảm biến vẫn ghi bình thường cho các máy trên VMnet2; chỉ endpoint này không đi qua đường dữ liệu mà cảm biến quan sát (4.6.2.1).

Phía agent, cùng khoảng thời gian đó, máy này có **818** sự kiện Process Create (Sysmon EID 1), **812** process event của Defend trong 24 giờ, và **8** alert EDR trong 7 ngày.

| Câu hỏi điều tra | Network (Zeek · Suricata · PCAP) | Agent (Sysmon · Defend) |
|---|---|---|
| Có hoạt động không? | Thấy khung khởi tạo địa chỉ (434 khung L2: DHCP/ARP/ICMPv6); **0 phiên ứng dụng, 0 bản ghi Zeek, 0 gói IPv4** | **Có** — 818 sự kiện Process Create, 812 process event (24 giờ) |
| Ai chạy? | không có trường người dùng | `user.name: windows` |
| Chạy lệnh gì? | không có — tối đa chỉ thấy IP, cổng, thời lượng nếu có traffic | command line đầy đủ: powershell.exe -NoProfile -Command Write-Output SO-LAB-POWERSHELL-MARKER-2026 |
| Tiến trình cha? | không có | cmd.exe (bản 08:30:39.666Z: powershell.exe) |
| Mã định danh tệp? | không có | SHA256 9785001b…c217c7a3 — cả 3 bản ghi marker |
| Có đáng ngờ không? | không có alert vì không có phiên; khi có traffic, Suricata đánh giá theo chữ ký, không theo hành vi tiến trình | **8 alert** EDR / 7 ngày, toàn bộ cùng rule Suspicious Security Product Enumeration, event.action: rule_detection |
| Tắt agent thì mất gì? | không mất gì (vốn không thấy endpoint này) | mất host view tại SOC; Sysmon vẫn ghi trên máy nhưng không ai đọc được |

Tắt riêng từng cảm biến: tắt Sysmon thì mất Process Create (EID 1); tắt Elastic Defend thì mất process event và alert hành vi; tắt agent thì mất cả hai tại SOC.

Ba bản ghi marker: `2026-11-29T11:54:25.703Z` và `11:44:42.277Z` (parent `cmd.exe`), `2026-11-29T08:30:39.666Z` (parent `powershell.exe`), cả ba cùng SHA256 `9785001b0dcf755eddb8af294a373c0b87b2498660f724e76c4d53f9c217c7a3`, user `windows`, host `desktop-a0iftcs`. Ba alert gần nhất: `2026-11-29T11:48:17Z`, `11:49:28Z`, `11:58:40Z`, đều của `powershell.exe`, user `windows`.

#### 4.6.4.2. Kết luận: lớp nào trả lời câu gì

Sysmon trả lời *tiến trình nào chạy, bằng command line nào, ai chạy, cha là gì, tệp nào* (SHA256); Elastic Defend trả lời *hành vi đó có đáng ngờ không*; Elastic Agent gửi output trực tiếp tới Elasticsearch `:9200` để hai câu trả lời trên về được SOC — thiếu agent thì telemetry nằm lại trên máy, thiếu Elasticsearch thì không có chỗ truy vấn. Fleet `:8220` chỉ đứng ở vai control plane (enroll, policy, check-in), không chuyên chở dữ liệu.

Phía network, mỗi công nghệ trả lời một phần: **Zeek** trả lời *có kết nối nào, tới đâu, bao lâu*; **Suricata** trả lời *có khớp chữ ký nào không*; **PCAP** giữ lại toàn bộ gói để đối chiếu. Cả ba đều **không** trả lời câu hỏi về tiến trình. Với endpoint này, lớp mạng còn không trả lời được câu nào, vì traffic của máy không đi qua `ens224` (VMnet2) mà đi trên VMnet8.

Cần nói rõ giới hạn: kể cả khi đưa endpoint vào đường dữ liệu (cắm NIC vào VMnet2 và đặt IP, hoặc dựng topology inline như Kịch bản 5–6) để có `zeek.conn` và alert chữ ký, lớp mạng vẫn **không** trả lời được *ai chạy, chạy lệnh gì, tiến trình cha là gì, hash tệp là gì, hành vi có đáng ngờ không* — những câu đó chỉ có trong sự kiện của máy. Đó chính là lý do phải có host visibility, và là lý do hai lớp phải đứng cạnh nhau chứ không thay thế nhau.

## Ghi chú cho người duyệt (không đưa vào báo cáo)

- Ảnh PowerShell/Sysmon cắt từ bản ghi màn hình của máy endpoint; ảnh Hunt và Fleet là ảnh chụp giao diện SOC.
- Bảng ở 4.6.4 và 4.6.4.1 đo ngày **2026-12-01 (06:41Z)**, check-in của agent **06:46:29Z**. Lần chạy marker và alert gốc là **2026-11-29**: marker `08:30:39.666Z`, `11:44:42.277Z`, `11:54:25.703Z`; alert `11:48–11:58Z`. Hai mốc ngày khác nhau, không gộp.
- Ảnh Hình 4.6-4 là truy vấn hẹp `*SO-LAB-POWERSHELL*` / 24 giờ (1 kết quả); bảng 4.6.4 dùng truy vấn rộng `*SO-LAB*` / 7 ngày (3 bản ghi). Không đổi cách đánh số hình (Word đã chốt).
- Bảng đối chiếu và bảng tính năng ở 4.6.4 tương ứng từng dòng với `evidence/s4-network-vs-agent.md` (§3, §4) và `.json` (`comparison`, `features`) — cùng nội dung, khác định dạng trình bày; truy vấn N0–N4, A1–A4, F1 nằm ở §5.
- Kịch bản chạy trên VMware Workstation, khác S1/S5/S6 dùng KVM/libvirt.
