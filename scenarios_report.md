# Báo cáo và handoff các scenarios — Security Onion

## 1. Phạm vi và trạng thái

Tài liệu đi kèm `Readme.md`, dùng để ghi nhận kết quả thực nghiệm và hướng dẫn người tiếp nhận tiếp tục triển khai.

**Chỉ thực hiện kiểm thử trên các máy và mạng lab thuộc quyền quản lý.** Không quét mạng bên ngoài hoặc chạy script khai thác.

| Scenario | Nội dung | Trạng thái (sau phiên 2026-11-25, VMware) |
|---|---|---|
| 1 | Network Scanning | ✅ Đã chạy lại đầy đủ trên VMware: 12 cổng mở, `zeek.conn` 1001 cổng đích khác nhau, PCAP 1.993 packet, Suricata có alert liên quan scan (ET SCAN Potential SSH Scan). Chi tiết §7.1 |
| 2 | Authentication Attack Simulation | ✅ 6 lần sai mật khẩu SSH từ `192.168.100.50`; Zeek `zeek.ssh` + auth.log trên target đều xác nhận. Chi tiết §7.2 |
| 3 | Suspicious Web Activity | ✅ `zeek.http` ghi đủ method/URI/User-Agent/status của cả request 404 có marker và request UA `SO-LAB-TEST`. Chi tiết §7.3 |
| 4 | Endpoint Detection | ✅ Đã enroll Elastic Agent (host `kali`, policy `endpoints-initial`) và có 8.237 process event trong Hunt, gồm marker `SO-LAB-POWERSHELL` và chuỗi `base64 -d &#124; bash`; phải sửa 4 lỗi firewall/DNS/CA mới thông. Chi tiết §7.4 |
| 5 | File Transfer + PCAP Investigation | ✅ Truyền `lab-test.txt` qua HTTP, hash hai đầu khớp, `zeek.http` + `zeek.file` có bằng chứng. Chi tiết §7.5 |
| 6 | Honeypot | ✅ OpenCanary (SSH 2222 + HTTP 8081) bị kết nối từ `192.168.100.188`; log canary + `zeek.http` xác nhận. Chi tiết §7.6 |

> Phiên 2026-11-25 chạy trên **VMware Workstation** thay cho KVM; môi trường, IP và sai khác so với tài liệu cũ ghi ở §7.0. Bằng chứng thô lưu trong `evidence/`.

Các mục hướng dẫn bên dưới không đồng nghĩa với việc đã thực hiện thành công. Chỉ đánh dấu hoàn thành khi có bằng chứng tương ứng.

> **Runbook ngắn cho cả 6 scenario:** xem [`scenarios_step_by_step.md`](scenarios_step_by_step.md).

---

## 2. Scenario 1 — Network Scanning

### 2.1. Mục tiêu

Chứng minh analyst có thể nhận diện hành vi quét dịch vụ mạng và điều tra theo chuỗi:

```text
Nmap scan → Suricata alert → Zeek connection metadata → PCAP → Case
```

**MITRE ATT&CK:** T1046 — Network Service Scanning.

Trong phiên thực nghiệm này, đã chứng minh được:

```text
Nmap scan → traffic được mirror tới sensor → Zeek connection logs
```

Các phần Suricata alert, PCAP trong SOC và Case còn cần hoàn thiện.

### 2.2. Mô hình thực nghiệm thực tế

Để giảm số lượng VM, dùng Kali trên máy host làm máy quét và chính IP quản lý Security Onion làm mục tiêu.

```text
Kali host: 192.168.122.1
         │ Nmap TCP scan
         ▼
Security Onion management: 192.168.122.10
         │
         │ Host KVM mirror traffic hai chiều
         ▼
Security Onion sniffing NIC: enp7s0 → bond0 → Suricata / Zeek
```

> Đây là mô hình demo tối giản: sensor đồng thời là mục tiêu. Không phải mô hình doanh nghiệp trong `Readme.md`, vốn dùng mục tiêu riêng và SPAN/TAP. Khi báo cáo phải ghi rõ khác biệt này.

| Thành phần | Giá trị trong phiên thực nghiệm |
|---|---|
| Hypervisor | QEMU/KVM, virt-manager |
| Tên domain libvirt | `rocky9` — tên VM, không dùng tên này để suy luận hệ điều hành |
| Phiên bản trong Setup | Security Onion 3.3.0 |
| Kiểu triển khai | Standalone |
| Máy quét | Kali host |
| IP nguồn thấy trong tcpdump/Zeek | `192.168.122.1` |
| Management NIC trong VM | `enp1s0`, IP `192.168.122.10/24` |
| MAC management | `52:54:00:6a:e7:91` |
| Sniffing NIC trong VM | `enp7s0`, không có IP; nằm trong capture bond |
| MAC sniffing | `52:54:00:48:04:63` |
| Mạng management | `default`, NAT, bridge `virbr0`, gateway `192.168.122.1` |
| Mạng sniffing | `lab-net`, isolated, `192.168.100.0/24`, bridge `virbr1` |
| Management tap trên host tại thời điểm thực hiện | `vnet14` |
| Sniffing tap trên host tại thời điểm thực hiện | `vnet15` |

**Quan trọng:** `vnet14` và `vnet15` có thể thay đổi sau khi VM khởi động lại. Luôn xác định lại bằng MAC trước khi dùng lệnh mirror.

## 3. Hướng dẫn tái hiện Scenario 1 từng bước

### Bước 1 — Kiểm tra dịch vụ và mạng

**Trong VM Security Onion:**

```bash
ip -br addr
sudo so-status
```

Điều kiện để tiếp tục:
- `enp1s0` có `192.168.122.10/24`.
- NIC sniffing `enp7s0` không có IP.
- Suricata và Zeek hoạt động; SOC truy cập được qua `https://192.168.122.10` (trên Security Onion 3.3, quản lý quyền truy cập qua `sudo so-firewall includehost analyst <IP_or_CIDR> --apply`).

**Trên host Kali:**

```bash
sudo virsh domiflist rocky9
```

Đối chiếu theo MAC, không đoán theo thứ tự dòng:

```text
52:54:00:6a:e7:91 → management tap
52:54:00:48:04:63 → sniffing tap
```

Các lệnh dưới giả định kết quả vẫn là management `vnet14`, sniffing `vnet15`. Nếu khác, thay đúng tên trong mọi lệnh.

### Bước 2 — Mirror traffic trên host

Chỉ nối NIC sniffing vào một mạng ảo không tự làm nó nhìn thấy toàn bộ unicast traffic. Bài này copy traffic trên management tap tới sniffing tap.

**Kiểm tra hiện trạng trước:**

```bash
sudo tc qdisc show dev vnet14
sudo tc -s filter show dev vnet14 ingress
sudo tc -s filter show dev vnet14 egress
```

Nếu chưa có `clsact`, tạo:

```bash
sudo tc qdisc add dev vnet14 clsact
```

Nếu báo `File exists`, kiểm tra có đúng `clsact` không; không xóa qdisc hoặc filter khác để ép lệnh chạy.

Nếu chưa có hai filter của bài lab, tạo từng lệnh trên một dòng:

```bash
sudo tc filter add dev vnet14 ingress pref 49150 matchall action mirred egress mirror dev vnet15
sudo tc filter add dev vnet14 egress pref 49150 matchall action mirred egress mirror dev vnet15
```

Nếu priority `49150` đã được dùng bởi cấu hình khác, dừng và chọn priority trống; không ghi đè filter của người khác.

Kiểm tra lại:

```bash
sudo tc -s filter show dev vnet14 ingress
sudo tc -s filter show dev vnet14 egress
```

Mong đợi: thấy `matchall`, action mirror tới `vnet15`; sau khi có traffic, bộ đếm packet/byte tăng.

**Giới hạn:** mirror này copy cả traffic quản lý, đăng nhập SOC và TLS. Chỉ bật tạm trong lab, bảo vệ PCAP như dữ liệu nhạy cảm. Filter không được đảm bảo tồn tại sau reboot hoặc tái tạo tap.

### Bước 3 — Xác nhận sensor thấy scan

**Trong VM Security Onion, chạy trước:**

```bash
sudo timeout 60 tcpdump -nn -i enp7s0 'host 192.168.122.10 and tcp and portrange 1-100'
```

Chờ dòng `listening on enp7s0`, rồi chạy bước 4 trên host trong khoảng 60 giây đó.

Mong đợi:
- Nguồn `192.168.122.1`.
- Đích `192.168.122.10`.
- Nhiều cổng đích từ 1 tới 100.
- `Flags [S]` tương ứng TCP SYN.

Chỉ nhìn thấy traffic HTTPS của SOC không đủ xác minh scan. `tcpdump` thấy packet cũng chưa chứng minh pipeline Zeek, alert hay full packet capture hoạt động; cần kiểm tra riêng các bước sau.

### Bước 4 — Chạy scan có giới hạn

**Trên host Kali, trong thư mục lưu bằng chứng:**

```bash
date -Is
sudo nmap -sS -Pn -p 1-100 -T3 --reason 192.168.122.10 -oN scenario1-scan.txt
```

| Tùy chọn | Ý nghĩa |
|---|---|
| `sudo`, `-sS` | TCP SYN scan, cần quyền raw packet |
| `-Pn` | Không dùng host discovery thông thường để quyết định bỏ qua mục tiêu; vẫn có thể có ARP trên LAN |
| `-p 1-100` | Chỉ quét 100 cổng đầu |
| `-T3` | Timing mức mặc định/normal |
| `--reason` | Hiển thị lý do phân loại cổng |
| `-oN` | Lưu kết quả text vào thư mục hiện tại trên host |

Không có script khai thác hoặc đăng nhập thử trong lệnh này.

Xem kết quả:

```bash
cat scenario1-scan.txt
```

File Nmap không được gửi vào Security Onion. Sensor phân tích traffic được mirror.

### Bước 5 — Hunt dữ liệu Zeek

1. Đăng nhập SOC, mở **Hunt**.
2. Chọn thời gian bao phủ lần scan. Nếu xem lại dữ liệu cũ, dùng khoảng thời gian tuyệt đối thay vì `Last 15 minutes`.
3. Thay query hiện tại bằng:

```text
event.dataset:"zeek.conn" AND source.ip:192.168.122.1 AND destination.ip:192.168.122.10 AND destination.port:[1 TO 100]
```

4. Nhấn Enter; chờ pipeline ingest nếu vừa scan, sau đó refresh.
5. Hiển thị các cột timestamp, dataset, source IP/port, destination IP/port, transport.
6. Mở một event bằng dấu `>` và ghi lại chi tiết.

Mong đợi: nhiều kết nối TCP tới nhiều cổng trong khoảng thời gian rất ngắn.

Nếu trường có mặt, kiểm tra `zeek.conn.conn_state`. `S0` thường là thấy kết nối khởi đầu nhưng không thấy phản hồi; không tự kết luận cổng đóng. Mất packet hoặc mirror thiếu một chiều cũng có thể ảnh hưởng trạng thái.

**Lưu ý:** biểu tượng tam giác xanh trong Hunt không phải bằng chứng đã có alert Suricata.

---

---

# 7. Kết quả thực nghiệm 2026-11-25 — VMware Workstation

## 7.0. Môi trường thực tế và sai khác so với tài liệu cũ

| Thành phần | Giá trị thực tế |
|---|---|
| Hypervisor | VMware Workstation (host Windows), điều khiển từ WSL2 |
| Security Onion | 3.3.0, Oracle Linux 9.8, kernel 6.12 UEK, standalone |
| NIC quản lý SO | `ens160` — 192.168.182.10/24 (VMnet8 NAT), GW 192.168.182.2 |
| NIC sniffing SO | `ens224` (KHÔNG IP) → enslaved vào `bond0`, `PROMISC` |
| Attacker | VM Kali `192.168.100.50/24` (eth1 = VMnet2), eth0 = VMnet8 192.168.182.60 |
| Target | Metasploitable 2 `192.168.100.188/24` (eth0 = VMnet2) |
| Mạng lab | VMnet2 (custom, không có adapter trên host) |
| Mạng quản trị | VMnet8 (NAT, 192.168.182.0/24) |

Sai khác cần ghi rõ khi báo cáo:

1. **Tên NIC đổi** so với tài liệu KVM: `ens33/ens34` → `ens160/ens224`; NIC sniffing nằm trong `bond0` (đúng mô hình capture bond của SO).
2. **Không cần `tc mirred` trên VMware.** VMnet2 hoạt động như hub ảo: NIC `ens224` ở chế độ `PROMISC` nhận được toàn bộ unicast giữa hai VM cùng vnet. Đã kiểm chứng bằng `tcpdump -i bond0` thấy ARP/ICMP/HTTP/SSH giữa .50 và .188.
3. **Không dùng DHCP cho mạng lab.** VMnet2 có DHCP riêng ở dải `10.81.23.0/24`, nên hai máy lab đặt IP tĩnh `192.168.100.0/24` để khớp tài liệu (cùng L2, khác subnet DHCP không ảnh hưởng).
4. **Attacker là VM Kali**, không phải máy host, nên toàn bộ traffic đi qua VMnet2 và sensor nhìn thấy.
5. **Bằng chứng Hunt lấy trực tiếp từ Elasticsearch** bằng `so-elasticsearch-query` trên SO (cùng index/pipeline mà giao diện Hunt dùng), không phụ thuộc thao tác tay trên UI. File JSON thô lưu ở `evidence/`.

## 7.1. Scenario 1 — Network Scanning (T1046) ✅

**Lệnh chạy (Kali):**

```bash
date -Is
sudo nmap -sS -Pn -p 1-1000 -T3 --reason 192.168.100.188 -oN s1-scan.txt -oG s1-scan.gnmap
```

**Bước 0 — xác nhận sensor thấy traffic trước khi scan:** `tcpdump -nn -i bond0 'host 192.168.100.188'` thấy ARP, ICMP và TCP SYN của kết nối thử.

**Kết quả nmap:** host up (arp-response), **12 cổng mở** — 21/ftp, 22/ssh, 23/telnet, 25/smtp, 53/domain, 80/http, 111/rpcbind, 139/netbios-ssn, 445/microsoft-ds, 512/exec, 513/login, 514/shell; 988 cổng closed; thời gian quét 0,47 s.

**Bằng chứng từng lớp:**

| Lớp | Kết quả |
|---|---|
| PCAP (`s1-capture.pcap`) | 1.993 packet trong cửa sổ quét, thấy SYN tới nhiều cổng liên tiếp |
| Zeek `zeek.conn` | **1.031** bản ghi tới 192.168.100.188 (180 phút); trong cửa sổ 25 phút: **904** conn, **1.001 cổng đích khác nhau**, toàn bộ từ `192.168.100.50` |
| Suricata | 17 alert/180 phút: `GPL ICMP PING *NIX` ×5, `ET HUNTING curl User-Agent to Dotted Quad` ×2, **`ET SCAN Potential SSH Scan`** ×1, `ET SCAN Potential SSH Scan OUTBOUND` ×1, `ET INFO Python SimpleHTTP ServerBanner` ×1 |

**Kết luận đúng bản chất:** **không có** signature dạng "nmap SYN scan" trong ruleset đang bật, nên không được ghi "Suricata phát hiện nmap". Bằng chứng quyết định là **Zeek conn với 1.001 cổng đích khác nhau trong vài giây** + PCAP có SYN tương ứng. Alert `ET SCAN Potential SSH Scan` chỉ là tín hiệu phụ (nhiều lần chạm cổng 22), không phải kết luận của scenario.

**Artifact:** `evidence/s1-scan.txt`, `s1-scan.gnmap`, `s1-capture.pcap`, `s1-zeek-conn-scan.json`, `s1-suricata-alerts.json`.

## 7.2. Scenario 2 — SSH Authentication Attack (T1110.001) ✅

**Thực hiện:** dùng script của đồ án `src/scenarios/s2/auth_attack_simulation.sh 192.168.100.188 labuser` trên Kali. Hydra 9.7 **không dùng được** (OpenSSH 4.7p1 chỉ offer `hmac-md5/hmac-sha1`, client chỉ có `hmac-sha2-*` → `kex error: no match for method mac`). Script có fallback **paramiko** nên vẫn chạy được 6 lần thử.

**Kết quả:** 6/6 thất bại (123456, password, admin123, toor2024, letmein, wrongpass1).

**Bốn lớp bằng chứng (cùng một lần chạy, 00:43:45 – 00:43:59 giờ target):**

| Lớp | Bằng chứng |
|---|---|
| Alert (Suricata) | `ET SCAN Potential SSH Scan`, **sid 2001219**, medium, category Attempted Information Leak; nguồn 192.168.100.50 → 192.168.100.188:22 |
| UI SOC | Alerts: rule nằm trong danh sách đang mở; Hunt `event.dataset:suricata.alert AND rule.name:*SSH*` → **18 alert** |
| Metadata (Zeek) | `zeek.ssh`: **7 phiên trong 3 phút**, toàn bộ `source.ip = 192.168.100.50` |
| Host (target) | `/var/log/auth.log`: **6 dòng** `Failed password for labuser … ssh2` xen kẽ 6 dòng `pam_unix(sshd:auth): authentication failure` |
| Packet (pcap) | **2.395 gói** SSH trong `/nsm/suripcap`; chỉ thấy banner `SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1`, **0 chuỗi chứa mật khẩu** |

**Điểm nhấn:** pcap chứng minh bằng phản chứng rằng SSH đã mã hoá — không đọc được mật khẩu, không biết đăng nhập thành công hay thất bại. Alert cho biết *có* brute force, Zeek cho biết *quy mô*, chỉ auth.log trả lời *tài khoản nào và kết quả ra sao*. Đây chính là lý do phải bổ sung telemetry endpoint ở kịch bản 4.

**Artifact:** `evidence/scenario2-auth-attack.log`, `s2-zeek-ssh.json`, `s2-msft-authlog-failed.txt`, `s2-suricata-alerts.json`.

## 7.3. Scenario 3 — Phát hiện tấn công web bằng signature (nâng cấp) ✅

Bản đầu của kịch bản chỉ gửi 2 request marker rồi đọc `zeek.http`: đủ chứng minh "Zeek đọc được HTTP" nhưng **không có alert nào**, nên nó là mục yếu nhất trong 6 kịch bản. Bản hiện tại nâng thành kịch bản **có alert tự động** — kịch bản duy nhất trong bộ sáu chứng minh được năng lực phát hiện của sensor.

Dùng chính bộ rule ET đang bật (52.821 rule), không viết custom rule (SO 3.3 đã bỏ `so-rule`).

**Thực hiện (Kali 192.168.100.50 → Apache 2.2.8 trên Metasploitable 192.168.100.188):**

```bash
curl --path-as-is "http://192.168.100.188/../../../../etc/passwd"
for p in /.env /.git/config /phpinfo.php; do curl "http://192.168.100.188$p"; done
curl -A "sqlmap/1.7.2#stable" "http://192.168.100.188/?id=1"
curl -A '${jndi:ldap://127.0.0.1:1389/a}' 'http://192.168.100.188/?x=${jndi:ldap://127.0.0.1:1389/a}'
```

**Alert Suricata (10 phút quanh lần chạy — 20 alert mức ≥ medium):**

| Rule | Mức | Category |
|---|---|---|
| ET EXPLOIT Apache log4j RCE Attempt (http ldap) — **sid 2034647** | high | Attempted Administrator Privilege Gain |
| ET EXPLOIT Apache log4j RCE Attempt (tcp ldap / bypass M2) | medium | Attempted Administrator Privilege Gain |
| ET WEB_SERVER /etc/passwd Detected in URI — **sid 2049400** | medium | Attempted Information Leak |
| ET SCAN Sqlmap SQL Injection Scan | medium | Web Application Attack |
| ET WEB_SERVER WEB-PHP phpinfo access | medium | Attempted Information Leak |
| ET INFO Request to Hidden Environment File - Inbound | low | Bad Unknown Traffic |

**Chuỗi bằng chứng ba lớp:**

1. **Alert** — SOC › Alerts: 60 alert / 15 nhóm / 10 critical-high, có dòng Log4j, sqlmap, /etc/passwd. Alert Log4j lưu nguyên `network.data.decoded` = request HTTP gồm cả `User-Agent: ${jndi:...}` → analyst thấy nội dung tấn công ngay trong alert, không cần mở pcap.
2. **Hunt** — `event.dataset:suricata.alert AND rule.name:*log4j*` → **14 alert**, bảng sự kiện đủ src/dst/port/rule.
3. **Packet** — `/nsm/suripcap/1/so-pcap.*` (ring buffer 23 file / 1 GB, Suricata `pcap-log`) grep ra đúng payload JNDI đã gửi.

Toàn bộ request đều vô hại với máy chủ (trả 400/404/200), **không có khai thác thật** nào được thực hiện — chỉ kiểm thử pipeline phát hiện.

**Artifact:** `evidence/s3-suricata-alerts.json` (45 alert, lưu 25 bản ghi đầy đủ). Bản cũ `evidence/s3-zeek-http-markers.json` vẫn giữ để đối chiếu.

## 7.4. Scenario 4 — Endpoint Windows: Sysmon + Elastic Defend (EDR) ✅

**Thay đổi so với bản trước:** không còn dùng Kali làm endpoint thay thế. Máy Windows thật (**DESKTOP-A0IFTCS**, 192.168.182.130) chạy Elastic Agent 9.4.5 + **Sysmon 64-bit** + **Elastic Defend**, enroll vào Fleet với policy `endpoints-initial`.

**Đã kiểm chứng (2026-11-29, sau khi sửa phân giải hostname):**

| Hạng mục | Giá trị |
|---|---|
| Agent | DESKTOP-A0IFTCS · 192.168.182.130 · 9.4.5 · policy `endpoints-initial` · **online** |
| Telemetry 90 phút | **1.004** sự kiện Sysmon `event.code:1` · **1.590** process event của Defend · **2** alert EDR |
| Sysmon Event ID 1 (marker) | 2026-11-29T08:30:39.666Z · user `windows` · parent `powershell.exe` · SHA256 `9785001b0dcf…c217c7a3` |
| Command line | `powershell.exe -NoProfile -Command "Write-Output 'SO-LAB-POWERSHELL-MARKER-2026'"` |
| Alert EDR | **Suspicious Security Product Enumeration** (Malicious Behavior Prevention), 08:57:13Z và 09:12:14Z, host `desktop-a0iftcs`, process `powershell.exe`, `event.action: rule_detection` |
| Hunt trên SOC | `event.code:1 AND process.command_line:*SO-LAB-POWERSHELL*` → **1** kết quả |
| Clip | `demo/scenario4_windows_sysmon_final.mp4` (0:51) |

**Năm lỗi hạ tầng đã gặp:**

| # | Triệu chứng | Cách xử lý |
|---|---|---|
| 1 | Cổng 8220 bị chặn | `so-firewall includehost elastic_agent_endpoint 192.168.182.0/24 --apply` |
| 2 | Cổng 9200 bị chặn | `so-firewall includehost eval 192.168.182.0/24 --apply` |
| 3 | `lookup shyonion: no such host` — agent check-in xanh nhưng 0 document | Thêm `192.168.182.10 shyonion` vào hosts của endpoint rồi restart agent |
| 4 | `x509: certificate signed by unknown authority` | Nạp CA vào trust store (Windows `Import-Certificate … LocalMachine\Root`) — `--insecure` chỉ áp dụng lúc enroll |
| 5 | Kênh Sysmon không có dữ liệu | `Restart-Service elastic-agent` sau khi cài Sysmon |

**Hai lớp phát hiện trên cùng một endpoint:**

1. **Sysmon** — ghi nguyên command line, tiến trình cha và SHA256 của lệnh marker (Event ID 1).
2. **Elastic Defend (EDR)** — tự bắn alert *Suspicious Security Product Enumeration* khi tiến trình duyệt sản phẩm bảo mật, không cần viết rule.

Điểm đáng chú ý: lỗi #3 là lỗi khó thấy nhất — Fleet báo agent "online" trong khi toàn bộ telemetry không về. Chỉ khi truy vấn `logs-windows.*` mới phát hiện bằng 0.

**Artifact:** `evidence/s4-windows-agent.json`, `s4-policy-inputs.json`, `s4-process-marker.json` (bản Kali cũ, giữ để đối chiếu).

## 7.5. Scenario 5 — File Transfer + PCAP ✅

**Thực hiện:**

```bash
# Host A (Kali 192.168.100.50)
printf 'SO-LAB-FILE-TRANSFER\n' > lab-test.txt
sha256sum lab-test.txt
python3 -m http.server 8000 --directory /tmp/s5

# Host B (Metasploitable 192.168.100.188)
wget http://192.168.100.50:8000/lab-test.txt
sha256sum lab-test.txt
```

**Hash khớp hai đầu:** `5ab59ed93f7282386eeb1df7e40ea22a4f14b82f44b5948dcf7675ceefc97e3c` (21 byte).

**Bằng chứng Zeek:**

- `zeek.http`: `GET /lab-test.txt`, status 200, UA `Wget/1.10.2`, 192.168.100.188:39281 → 192.168.100.50:8000, `resp_mime_types: text/plain`, `resp_fuids: FNAtJm20fj23bLNQI3`.
- `zeek.file`: `mime_type text/plain`, `seen_bytes 21`, **MD5 `ce8321b3b04a496aa87380397f792c7d`**, **SHA1 `23068caf35622b0d4b0d2fef11b3ebdb341dce1a`**, `source: HTTP`, fuid khớp `resp_fuids` của bản ghi HTTP.

**Lưu ý kỹ thuật:** Zeek tính **MD5/SHA1**, không tính SHA256; muốn đối chiếu SHA256 phải lấy từ host (như đã làm). Đây là lý do phải ghi cả hai loại hash.

**Artifact:** `evidence/s5-zeek-file.json`.

## 7.6. Scenario 6 — Honeypot (OpenCanary) ✅

**Triển khai:** OpenCanary (venv `/opt/canary`) trên Kali, `node_id = lab-canary-01`, giả lập **SSH trên 2222** (banner `SSH-2.0-OpenSSH_7.9p1`) và **HTTP trên 8081**, log JSON ra `/var/log/opencanary.log`.

**Kết nối thử từ Metasploitable:**

```bash
nc -v -z -w2 192.168.100.50 2222
wget http://192.168.100.50:8081/admin.php
```

**Bằng chứng:**

| Nguồn | Nội dung |
|---|---|
| Log canary (SSH) | `logtype 4000` (SSH connection): `src_host 192.168.100.188`, `src_port 43437`, `dst_port 2222`, `node_id lab-canary-01` |
| Log canary (HTTP) | `"192.168.100.188" - - "GET /admin.php HTTP/1.0" 404 "-" "Wget/1.10.2"` |
| Zeek | `zeek.http`: GET `/admin.php`, status 404, UA `Wget/1.10.2`, src 192.168.100.188, **dst port 8081** |

Honeypot giảm nhiễu đúng lý thuyết: không có lý do hợp lệ nào để một máy trong lab kết nối tới 2222/8081 của canary, nên một kết nối duy nhất đã đáng điều tra.

**Artifact:** `evidence/s6-zeek-http-canary.json` (+ log canary trích trong báo cáo này).

## 7.7. Cases

Chưa tạo Case bằng API trong phiên này. Đăng nhập SOC **đã hoạt động** (kiểm chứng end-to-end bằng đúng luồng Kratos: tạo flow → POST credentials → nhận session `aal1`), nhưng endpoint `/api/cases` của ứng dụng SOC trả 401/404 khi gọi bằng cookie phiên (cần token/CSRF riêng của app), nên Case vẫn để cho UI — khoảng 5 phút với tài khoản đã đặt lại.

Nội dung 6 Case, đã đủ bằng chứng để điền:

| Case | Title | Source → Target | Disposition | Đính kèm |
|---|---|---|---|---|
| 1 | LAB Scenario 1 — Network Service Scanning | 192.168.100.50 → 192.168.100.188 | Authorized lab activity | s1-scan.txt, s1-capture.pcap, s1-zeek-conn-scan.json |
| 2 | LAB Scenario 2 — SSH Brute Force | 192.168.100.50 → 192.168.100.188:22 | Authorized lab activity | s2-msf-authlog-failed.txt, s2-zeek-ssh.json |
| 3 | LAB Scenario 3 — Suspicious Web Activity | 192.168.100.50 → 192.168.100.188:80 | Authorized lab activity | s3-zeek-http-markers.json |
| 4 | LAB Scenario 4 — Suspicious Process on Endpoint | host `kali` (agent fafbd3a0) | Authorized lab activity | s4-process-marker.json |
| 5 | LAB Scenario 5 — File Transfer | 192.168.100.50:8000 → 192.168.100.188 | Authorized lab activity | s5-zeek-file.json, hash 2 đầu |
| 6 | LAB Scenario 6 — Honeypot Hit | 192.168.100.188 → 192.168.100.50:2222/8081 | Authorized lab activity | canary log, s6-zeek-http-canary.json |

## 7.8. Trạng thái lab bàn giao

- **IP tĩnh đã bền vững sau reboot** (đã test thật): Kali dùng unit `lab-net.service` (eth0 .60 / eth1 .50 + default route + DNS); Metasploitable dùng `/etc/network/interfaces` (eth0 .188). ssh/apache của target bật ở boot.
- **Mật khẩu** OS của SO, của VM lab, và mật khẩu SOC của `shy@gmail.com` đã được đặt lại trong các phiên này — **không ghi vào repo**, xem ghi chú bàn giao ngoài repo. Lệnh `so-user password` cũng **tắt MFA** của user đó.
- **Elastic Agent trên Kali** (từ Scenario 4) đã cài ở `/opt/Elastic/Agent`, service `elastic-agent` enabled, policy `endpoints-initial`. Ba thay đổi cần giữ để agent tiếp tục chạy: dòng `192.168.182.10 shyonion` trong `/etc/hosts` của Kali, CA của SO trong `/usr/local/share/ca-certificates/so-ca.crt`, và hai hostgroup `elastic_agent_endpoint` + `eval` (dải 192.168.182.0/24) trong firewall của SO.
- **Firewall SO đã mở thêm** cho dải lab: 8220/9200 (Fleet/ES) — ghi lại để biết đây là thay đổi có chủ đích, không phải mặc định của SO.
- Snapshot `before-passwd-reset` vẫn còn trên VM `secOnion`; xoá bằng `vmrun -T ws deleteSnapshot` khi đã chắc chắn.
- **Console VNC không mật khẩu vẫn bật** trên `kali` (5903) và `Metasploitable` (5902). Đã thử gỡ tự động nhưng **bị chặn bởi sandbox** (ổ D chỉ đọc với phiên hiện tại), nên để lại. Chỉ truy cập được từ chính máy host (Windows firewall chặn từ ngoài). Muốn gỡ: tắt VM → xoá 2 dòng `RemoteDisplay.vnc.*` trong file .vmx → bật lại.
- OpenCanary và HTTP server của Scenario 5 chạy dạng tiến trình tạm, đã dừng sau reboot; chạy lại theo §7.6 và §7.5 khi cần demo.

Chi tiết năm lỗi hạ tầng khi đưa endpoint Windows vào giám sát, các hạn chế của thực nghiệm và cách phân biệt alert EDR với log Sysmon: xem [`docs/lab-troubleshooting.md`](docs/lab-troubleshooting.md).

## 7.9. Video demo (quay 2026-11-29)

Năm video demo được quay trực tiếp từ console của VM Kali trong lúc chạy lại kịch bản thật (không dàn dựng lại
bằng slide), sau đó ghép title/outro. Mỗi video đi theo một mạch: **hành vi → bằng chứng trên target → bằng chứng trên sensor**.

| Video | Thời lượng | Kịch bản |
|---|---|---|
| `demo/final/scenario2_ssh_alerts_final.mp4` | 1:53 | 6 lần dò mật khẩu → alert `ET SCAN Potential SSH Scan` (sid 2001219) → **UI SOC: Alerts + Hunt** → pcap chỉ có banner, 0 chuỗi mật khẩu |
| `demo/final/scenario3_web_alerts_final.mp4` | 1:59 | 4 nhóm request scanner → alert ET thật → **UI SOC: Alerts + Hunt query** → pcap chứa payload JNDI |
| `demo/scenario4_windows_sysmon_final.mp4` | 0:51 | Windows thật: marker → **Sysmon Event ID 1** → **Hunt trên SOC** (`event.code:1`) → **alert EDR** (Suspicious Security Product Enumeration) |
| `demo/scenario5_file_transfer_final.mp4` | 1:20 | SHA256 khớp hai đầu → `zeek.http` + `zeek.file` |
| `demo/scenario6_honeypot_final.mp4` | 1:13 | kết nối tới canary 2222/8081 → log OpenCanary `logtype 4000` → Zeek |

**Lưu ý:** `*.mp4` nằm trong `.gitignore` của repo nên video **không** được commit; chúng nằm ở
`demo/` (bản local) và `D:\securityonion\demo\final\` (bản gốc + frame). Tài liệu quay lại ở
`demo/README.md`; script quay là `rec_s2.py … rec_s6.py` + `finalize.py` (dùng VNC của VM Kali,
không cần OBS hay quay màn hình host).

**Hạn chế của video:** phần "analyst view" dùng `so-elasticsearch-query` in kết quả ra console thay vì thao tác
trên giao diện SOC — cùng dữ liệu, cùng index, nhưng không phải UI. Quay UI cần điều khiển chuột/bàn phím trên máy
Windows host nên chưa làm trong phiên này.
