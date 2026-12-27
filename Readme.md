# Security Onion 

> Nhan_laptop
> Lvy-H
> Supershy

## Security Onion là gì ? 

Security Onion hiện được mô tả chính thức là một nền tảng mở dành cho:
- network visibility.
- host visibility
- intrusion detection honeypots
- log management
- case management

![alt text](assets/Security_onion.png)

Nó kết hợp các nguồn telemetry rồi đưa chúng vào Elasticsearch (là một công cụ tìm kiếm và phân tích dữ liệu phân tán mã nguồn mở dựa trên nền tảng Apache Lucene) và cung cấp các giao diện phục vụ detection, dashboards, threat hunting và investigation.

Security Onion có thể thực hiện nhiều chức năng SIEM (Security Information and Event Management là giải pháp công nghệ quản lý thông tin và sự kiện bảo mật, giúp doanh nghiệp thu thập, phân tích dữ liệu và phát hiện các mối đe dọa an ninh mạng), nhưng về bản chất nó mạnh đặc biệt ở network security monitoring + investigation hơn là một SIEM tổng quát cho mọi loại nghiệp vụ doanh nghiệp.

## Motivation 
Một mạng doanh nghiệp nhỏ có thể nhìn như sau:

![alt text](assets/SEM.png)

Vấn đề là mỗi thiết bị tạo dữ liệu ở nơi khác nhau.

| Pain point                       | Vấn đề thực tế                                                |
| -------------------------------- | ------------------------------------------------------------- |
| Log phân tán                     | Firewall, Windows, Linux, IDS mỗi nơi một log                 |
| Alert thiếu context              | IDS nói “suspicious traffic” nhưng chưa biết host đang làm gì |
| Traffic mã hóa                   | Network sensor có thể không nhìn thấy nội dung                |
| Alert fatigue                    | Quá nhiều detection, khó biết cái nào quan trọng              |
| Không có packet evidence         | Có alert nhưng khó chứng minh chuyện gì đã xảy ra             |
| Không phát hiện được hành vi mới | Signature-only không đủ                                       |
| Không có investigation workflow  | Analyst phát hiện nhưng không có nơi quản lý case             |


Security Onion giải quyết bằng cách kết hợp network telemetry, endpoint telemetry, PCAP, detections và case management.

## Technology stack 
![alt text](assets/technology_stack.png)

Các thành phần được dùng trong bảy scenario đã thực hiện (chi tiết theo từng kịch bản ở mục [Scenarios -usecase](#scenarios--usecase)):

| Technology                        | Vai trò               | Bạn sẽ chứng minh gì?                |
| --------------------------------- | --------------------- | ------------------------------------ |
| **Security Onion**                | Nền tảng trung tâm    | Unified security monitoring          |
| **Suricata**                      | NIDS + detection      | Signature-based detection            |
| **Zeek**                          | Network telemetry     | Connection/DNS/HTTP/SSH metadata     |
| **Suricata PCAP**                 | Full packet capture   | Forensic evidence                    |
| **Elasticsearch**                 | Storage/search/index  | SIEM data layer                      |
| **Elastic Agent / Fleet**         | Endpoint telemetry    | Host visibility                      |
| **SOC**                           | Main UI               | Alerts/Dashboards/Hunt/Cases/PCAP    |
| **Kibana**                        | Fleet UI              | Quản lý và theo dõi agent            |
| **Docker containers**             | Lab nhẹ               | attacker / web / db / dns / sshhost  |
| **Linux bridge + tc**             | Đường đi inline       | SO nằm trong đường đi của traffic    |

Endpoint visibility dùng Elastic Agent + Elastic Fleet.

## Kiến trúc hoạt động 

![Kiến trúc hoạt động của Security Onion: nguồn telemetry, sensor, lưu trữ, SOC](assets/architecture-overview.png)

*Nguồn telemetry gồm traffic mạng (qua SPAN/TAP hoặc inline) và endpoint (qua Elastic Agent). Security Onion gom về Elasticsearch, analyst làm việc trên SOC Console. Nguồn: [`assets/architecture-overview.drawio`](assets/architecture-overview.drawio).*

Security Onion yêu cầu interface dùng để sniff traffic phải dành riêng cho sniffing và không có IP address; management interface mới là interface có IP.

## Inline vs Out-of-band

| Tiêu chí | Out-of-band (SPAN / TAP / mirror) | Inline (in-path) |
| --- | --- | --- |
| Vị trí sensor | Nhận **bản copy** của traffic | Nằm **trên đường đi** của traffic |
| Nếu sensor chết | Mạng vẫn chạy, chỉ mất khả năng quan sát | Mạng đứt (fail-closed) trừ khi có bypass |
| Sensor thấy gì | Những gì switch/hypervisor copy sang | Mọi frame **đi qua** sensor; muốn thấy traffic giữa hai host thì mỗi host phải có cổng riêng trên sensor |
| Rủi ro | Mirror thiếu một chiều, mất packet khi quá tải | Thêm độ trễ, là single point of failure |
| Trong đồ án này | Scenario 1 (`tc mirror` ở host) | Scenario 5 và 6 |

![Mô hình out-of-band của Scenario 1](src/scenarios/s1/s1-topology.png)

*Out-of-band (Scenario 1): sensor chỉ nhận bản sao traffic của máy mục tiêu.*

![Mô hình inline của Scenario 5](src/scenarios/s5/s5-topology.svg)

*Inline (Scenario 5 và 6): mọi gói giữa các container đều đi xuyên qua Security Onion.*

> **Lưu ý về phạm vi "inline":** Security Onion được thiết kế cho giám sát thụ động (interface sniffing không có IP, Suricata đọc từ `bond0`). Theo các thảo luận cộng đồng, Security Onion không có chế độ IPS/drop chính thức; cần đối chiếu lại với tài liệu 3.x trước khi khẳng định trong báo cáo. Vì vậy "inline" ở đây nghĩa là **in-path**: traffic bắt buộc đi xuyên qua VM Security Onion qua một L2 bridge, nhưng việc phát hiện vẫn là IDS (alert, không drop).

## Sơ đồ kiến trúc hệ thống lab

Các sơ đồ trong Readme này vẽ bằng draw.io từ topology thật trong `src/scenarios/` (script `lab-host.sh`, `lab-so.sh`, `lab-agent.sh` và readme từng scenario). Mỗi sơ đồ có file nguồn `.drawio` để sửa và bản PNG để nhúng:

| Sơ đồ | Phạm vi | File nguồn | Ảnh |
|---|---|---|---|
| Inline với container | Scenario 5 và 6 | [`assets/architecture-inline.drawio`](assets/architecture-inline.drawio) | [`assets/architecture-inline.png`](assets/architecture-inline.png) |
| Out-of-band với `tc mirred` | Scenario 1 | [`assets/architecture-outofband.drawio`](assets/architecture-outofband.drawio) | [`assets/architecture-outofband.png`](assets/architecture-outofband.png) |
| SSH Attack (VMnet2 PROMISC) | Scenario 2 | [`assets/architecture-s2-ssh.drawio`](assets/architecture-s2-ssh.drawio) | [`assets/architecture-s2-ssh.png`](assets/architecture-s2-ssh.png) |
| Web Attack (VMnet2 PROMISC) | Scenario 3 | [`assets/architecture-s3-web.drawio`](assets/architecture-s3-web.drawio) | [`assets/architecture-s3-web.png`](assets/architecture-s3-web.png) |
| Windows Endpoint (Sysmon + EDR) | Scenario 4 | [`assets/architecture-s4-endpoint.drawio`](assets/architecture-s4-endpoint.drawio) | [`assets/architecture-s4-endpoint.png`](assets/architecture-s4-endpoint.png) |
| Tổng quan Security Onion | Mọi scenario | [`assets/architecture-overview.drawio`](assets/architecture-overview.drawio) | [`assets/architecture-overview.png`](assets/architecture-overview.png) |
| Mạng doanh nghiệp tham chiếu (SPAN/TAP) | Lý thuyết | [`assets/architecture-enterprise.drawio`](assets/architecture-enterprise.drawio) | [`assets/architecture-enterprise.png`](assets/architecture-enterprise.png) |
| Ánh xạ tap Scenario 1 | Phụ lục A | [`assets/architecture-s1-taps.drawio`](assets/architecture-s1-taps.drawio) | [`assets/architecture-s1-taps.png`](assets/architecture-s1-taps.png) |
| Lab VMware (S2–S4) | Scenario 2, 3, 4 | — (vẽ bằng script, không có .drawio) | [`assets/lab-vmware-s2-s4.png`](assets/lab-vmware-s2-s4.png) |
| Threat Hunting workflow | Quy trình điều tra | [`assets/threat-hunting-workflow.drawio`](assets/threat-hunting-workflow.drawio) | [`assets/threat-hunting-workflow.png`](assets/threat-hunting-workflow.png) |

Các PNG được xuất kèm XML nhúng, nên có thể mở thẳng trong [draw.io](https://app.diagrams.net) để chỉnh. Icon công nghệ (Ubuntu, QEMU, Docker, Nginx, Alpine, Elasticsearch, Kibana, Logstash, Wireshark, Metasploit) lấy từ bộ [Simple Icons](https://simpleicons.org); icon switch và laptop lấy từ thư viện shape có sẵn của draw.io.

### Inline với container (Scenario 5 và 6)

![Kiến trúc inline: container, bridge host, br-inline trong Security Onion, tc mirred sang bond0](assets/architecture-inline.png)

*Chỉ Security Onion là VM. Mỗi container có một bridge `br-<tên>` không IP và một NIC riêng trên VM; trong VM các NIC gom vào `br-inline`, `tc mirred` ở ingress sao chép frame sang `tap-s0` ⇄ `tap-s1` rồi vào `bond0` cho Suricata, Zeek và PCAP. Đường quản lý (`virbr0`) tách khỏi đường dữ liệu.*

### Out-of-band với `tc mirred` (Scenario 1)

![Kiến trúc out-of-band: host quét Metasploitable trên lab-net, tc mirred sao chép sang NIC sniff của Security Onion](assets/architecture-outofband.png)

*Host quét Metasploitable 2 qua `lab-net`. Traffic không đi xuyên qua Security Onion; `tc mirred` chỉ sao chép frame từ `vnet2` (tap của Metasploitable) sang `vnet1` (NIC sniff của VM `rocky9`). Analyst vào SOC qua NIC quản lý `vnet0` trên mạng `default`.*

### Lab VMware cho Scenario 2–4 và 7 (out-of-band, không cần mirror)

![Kiến trúc lab VMware: hai dải mạng, sensor đọc trực tiếp VMnet2](assets/lab-vmware-s2-s4.png)

*Kali (192.168.100.50) và Metasploitable 2 (192.168.100.188) nằm trên **VMnet2** — mạng kiểu hub của VMware Workstation nên mọi frame đều tới mọi máy cùng mạng. Security Onion 3.3.0 dùng hai NIC: **ens224** (không IP, PROMISC) trên VMnet2 để bắt gói và **ens160** (192.168.182.10) trên **VMnet8** để quản lý. Windows 10 (192.168.182.130) cũng ở VMnet8, chạy Elastic Agent gửi telemetry về Fleet :8220 và Elasticsearch :9200.*

Vì VMnet2 hoạt động như một hub ảo, `không cần tc mirred/SPAN` như lab KVM: chỉ cần đặt NIC của sensor vào cùng mạng là thấy traffic. Đánh đổi: chỉ quan sát được traffic trong dải đó, không có cơ chế fail-closed như kiến trúc inline của S5/S6, và telemetry của endpoint đi đường VMnet8 nên **không** đi qua sensor.

| | Scenario 2 | Scenario 3 | Scenario 4 |
|---|---|---|---|
| Máy tham gia | Kali → Metasploitable (SSH) | Kali → Metasploitable (HTTP) | Windows 10 + Elastic Agent |
| Dải dữ liệu | VMnet2 `192.168.100.0/24` | VMnet2 | VMnet8 `192.168.182.0/24` |
| Sensor thấy gì | `zeek.ssh`, PCAP | `zeek.http`, alert ET, PCAP | không thấy — telemetry do agent gửi |
| Bằng chứng chính | auth.log + alert + pcap | alert + request gốc + pcap | Sysmon Event ID 1 + alert EDR |

### So sánh topology giữa các scenario

| | Scenario 1 | Scenario 5 | Scenario 6 |
|---|---|---|---|
| Kiểu giám sát | Out-of-band (mirror) | Inline (in-path) | Inline (in-path) + host |
| Security Onion | 3.3.0, VM `rocky9` | 3.4.0, VM `securityonion` | 3.4.0, VM `securityonion` |
| Máy trong lab | Host (`192.168.100.1`), Metasploitable 2 (`192.168.100.188`, VM) | 4 container: `attacker`, `web`, `db`, `dns` | Như S5, thêm container `sshhost` |
| Mạng dữ liệu | `lab-net` `192.168.100.0/24` | `10.10.0.0/24`, mỗi container một `br-<tên>` | `10.10.0.0/24`, thêm `br-sshhost` |
| Số NIC sniff / data trên VM | 1 (`enp7s0` ← `vnet1`) | 4 (gom vào `br-inline`) | 5 (thêm `sshhost`) |
| Cách sensor thấy traffic | `tc mirred` từ `vnet2` sang `vnet1` | `tc mirred` ingress mọi NIC → `tap-s0`/`tap-s1` → `bond0` | Như S5 |
| Mạng quản lý | `default` `192.168.122.0/24`, NIC `vnet0`/`enp1s0` | `virbr0` `192.168.122.0/24`, `enp1s0` `192.168.122.10` | Như S5; `sshhost` có thêm `eth2` `192.168.122.30` cho Elastic Agent → Fleet `:8220` / Logstash `:5055` |
| Nếu sensor tắt | Mạng lab vẫn chạy, chỉ mất quan sát | Mạng đứt (fail-closed) | Mạng đứt (fail-closed) |

Bảng này chỉ so sánh ba topology **KVM**. Topology của lab VMware (Scenario 2–4) nằm ở mục [Lab VMware cho Scenario 2–4](#lab-vmware-cho-scenario-24-out-of-band-không-cần-mirror) ngay trên.

## Architecture dành cho project (inline + containers)

Lab dựng bằng container để nhẹ; chỉ có Security Onion là VM. Thiết kế dùng Security Onion như **một cái switch**: mỗi container cắm vào một cổng riêng của VM, nên mọi gói giữa hai container bất kỳ đều đi xuyên qua sensor.

![Kiến trúc inline của lab: container, bridge host, br-inline và tc mirred trong Security Onion](assets/architecture-inline.png)

*Sơ đồ đầy đủ của lab inline (Scenario 5 và 6); cùng một hình với mục [Sơ đồ kiến trúc hệ thống lab](#sơ-đồ-kiến-trúc-hệ-thống-lab) ở trên. Nguồn: [`assets/architecture-inline.drawio`](assets/architecture-inline.drawio).*


Mỗi `br-<tên>` là một bridge của host, **không có IP**, chỉ có hai cổng: veth của container và một NIC của VM. Bên trong VM, mọi NIC nằm chung `br-inline`, nên vẫn là một subnet `10.10.0.0/24`, không cần định tuyến.

| Thành phần | Địa chỉ | Vai trò |
|---|---|---|
| `attacker` (container) | `10.10.0.10/24` | Sinh traffic: curl, ssh, dig, ping, nmap |
| `web` (container nginx) | `10.10.0.20/24` | Mục tiêu web (Scenario 5; đối chứng HTTP ở Scenario 6) |
| `db` (container, listener cổng 3306 giả) | `10.10.0.21/24` | Đối tác đông-tây của `web` (Scenario 5) |
| `dns` (container dnsmasq) | `10.10.0.53/24` | Phân giải tên nội bộ, sinh `zeek.dns` (Scenario 5) |
| `sshhost` (container, cổng riêng, thêm ở Scenario 6) | `10.10.0.30/24` + `192.168.122.30/24` | Mục tiêu SSH + Elastic Agent (Scenario 6) |
| Security Onion management | `192.168.122.10` | SOC, Fleet, tách khỏi đường dữ liệu |

Mỗi container thêm một cổng nghĩa là thêm một NIC cho VM. Nhóm bốn container của Scenario 5 dùng bốn NIC; `sshhost` chỉ được cắm thêm (NIC thứ năm) khi chạy Scenario 6, để không vượt quá số slot PCI của VM.

Mặt phẳng quản lý (management) tách khỏi đường dữ liệu: `sshhost` có hai card, `eth1` là đường dữ liệu đi xuyên sensor, `eth2` (`192.168.122.30`, mạng `virbr0`) chỉ để Elastic Agent về được Fleet (`192.168.122.10:8220`) mà không đi qua sensor. Mọi container còn lại dùng `--network none` để không có đường vòng qua Docker bridge và bỏ qua sensor.

## Architecture tham chiếu (out-of-band, SPAN/TAP) 


![Kiến trúc tham chiếu: mạng doanh nghiệp với Security Onion out-of-band qua SPAN/TAP](assets/architecture-enterprise.png)

*Mô hình doanh nghiệp tham chiếu: core switch mirror traffic sang Security Onion, sensor không nằm trên đường đi. Đây là mô hình lý thuyết; lab của đồ án mô phỏng bằng `tc mirred` (xem Scenario 1). Nguồn: [`assets/architecture-enterprise.drawio`](assets/architecture-enterprise.drawio).*


## Scenarios -usecase 

**Bảy** scenario đã thực hiện và xác minh: **1, 2, 3, 4** và **7** (out-of-band, lab VMware Workstation) cùng **5, 6** (inline với container, KVM/libvirt). Mỗi scenario có thư mục riêng trong `src/scenarios/`. S1/S5/S6 chạy trên hạ tầng KVM của nhóm; S2–S4 và S7 chạy trên lab VMware (Kali + Metasploitable + Windows 10; S7 dùng WSL2 thay Kali và HFS) nên **không** dùng chung `lab-*.sh`.

### Scenario 1 — Network Service Scanning (out-of-band)

![Scenario 1: mô hình triển khai](src/scenarios/s1/s1-topology.png)

![Scenario 1: các thành phần](src/scenarios/s1/s1-components.png)

```
Host (nmap)
 │
 │ SYN scan cổng 1-1000
 ▼
Metasploitable 2 (lab-net, 192.168.100.188)
 │  tc mirred: vnet2 ─► vnet1
 ▼
Security Onion
 ├── Zeek: conn.log
 └── PCAP
```

Mục tiêu: chứng minh Security Onion ghi nhận hành vi quét cổng (reconnaissance) và analyst trả lời được *ai quét, máy nào, cổng nào, khi nào* từ Hunt (`zeek.conn`).

Kết quả đã xác minh (Security Onion 3.3.0): `nmap -sS -Pn -p 1-1000` tìm thấy 12 cổng mở; Hunt `event.dataset:"zeek.conn" AND destination.ip:"192.168.100.188"` cho đúng 1.000 sự kiện (mỗi cổng một kết nối, cổng đóng có `conn_state: REJ`). Chưa xác minh: cảnh báo Suricata cho lần quét này, pivot sang PCAP và Case trong SOC.

ATT&CK: **T1046 — Network Service Scanning**. Chi tiết: [`src/scenarios/s1/readme.md`](src/scenarios/s1/readme.md).

### Scenario 2 — SSH Authentication Attack (out-of-band, VMware)

![Scenario 2: mô hình triển khai](assets/architecture-s2-ssh.png)

```
Kali 192.168.100.50 ── 6 lần thử mật khẩu SSH ──► Metasploitable 192.168.100.188:22
        │                                                  │
        └── VMnet2 ──► ens224 (PROMISC) ──► Zeek / Suricata / PCAP
                                              auth.log ◄── trên máy đích
```

Mục tiêu: mô phỏng dò mật khẩu SSH và chứng minh bốn lớp bằng chứng cùng mô tả một lần chạy — alert, metadata phiên, nhật ký trên máy đích, và gói tin.

Kết quả đã xác minh (Security Onion 3.3.0, 29/11/2026): `auth.log` ghi **6 dòng** `Failed password` xen kẽ 6 dòng `pam_unix(sshd:auth): authentication failure` trong 15 giây; Suricata bắn `ET SCAN Potential SSH Scan` (**sid 2001219**, medium); `zeek.ssh` có 7 phiên trong 3 phút; PCAP 2.395 gói chỉ lộ banner OpenSSH và **0** chuỗi mật khẩu (phiên đã mã hoá). Chưa xác minh: Case trong SOC.

ATT&CK: **T1110.001 — Password Guessing**. Chi tiết, script và bằng chứng: [src/scenarios/s2/readme.md](src/scenarios/s2/readme.md), bản nháp Word [doc-4.4.md](src/scenarios/s2/doc-4.4.md).

### Scenario 3 — Web Attack Detection bằng signature (out-of-band, VMware)

![Scenario 3: mô hình triển khai](assets/architecture-s3-web.png)

```
Kali 192.168.100.50 ── 4 nhóm request dò quét ──► Apache 2.2.8 trên 192.168.100.188:80
        │                                                  │
        └── VMnet2 ──► ens224 (PROMISC) ──► Suricata (rule ET) ──► alert + request gốc
                                              └── PCAP ring buffer
```

Mục tiêu: kiểm chứng chuỗi **alert → Hunt → gói tin gốc** với bộ rule Emerging Threats đang bật, không cần viết custom rule.

Kết quả đã xác minh (29/11/2026): bốn nhóm request (path traversal, file nhạy cảm, User-Agent sqlmap, payload JNDI Log4j) đều vô hại với máy chủ nhưng khớp rule — **20 alert** mức medium trở lên, trong đó Log4j (**sid 2034647**) ở mức high và `/etc/passwd` (**sid 2049400**) ở mức medium. Alert lưu nguyên `network.data.decoded` nên đọc được request ngay trong alert; Hunt `rule.name:*log4j*` trả về 14 alert; payload JNDI vẫn còn trong bộ đệm PCAP của Suricata.

ATT&CK: **T1595.002 — Active Scanning** và **T1190 — Exploit Public-Facing Application**. Chi tiết: [src/scenarios/s3/readme.md](src/scenarios/s3/readme.md), bản nháp Word [doc-4.5.md](src/scenarios/s3/doc-4.5.md).

### Scenario 4 — Endpoint Windows: Sysmon + Elastic Defend (VMware)

![Scenario 4: mô hình triển khai](assets/architecture-s4-endpoint.png)

```
Windows 10 (DESKTOP-A0IFTCS, 192.168.182.130)
  ├── Sysmon 64-bit ───► logs-windows.sysmon_operational ─┐
  ├── Elastic Defend ──► logs-endpoint.events.* + alerts  ├─► Elasticsearch :9200 ◄─ SOC (Hunt, Alerts)
  └── Elastic Agent 9.4.5 ──► output :9200; check-in Fleet :8220 (control plane)
```

Mục tiêu: bổ sung lớp telemetry mà cảm biến mạng không có — tiến trình nào chạy, command line gì, ai chạy, và hành vi có bị EDR bắt hay không.

Kết quả đã xác minh (đo 01/12/2026, 06:41Z): agent `online` với policy `endpoints-initial` (6 kênh winlog, có `sysmon_operational`); trong 24 giờ có **818** sự kiện Sysmon `event.code:1` và **812** process event của Defend; **8 alert** EDR / 7 ngày (toàn bộ *Suspicious Security Product Enumeration*, `event.action: rule_detection`). Lệnh marker: 3 bản ghi, SHA256 `9785001b0dcf…c217c7a3`; Hunt `event.code:1 AND process.command_line:*SO-LAB-POWERSHELL*` → 1 kết quả. NIC VMnet2 của endpoint không nhận DHCP → cảm biến chỉ thấy **434 khung L2** (DHCP/ARP/ICMPv6), **0** phiên ứng dụng, **0** IPv4 trên VMnet2. Chưa xác minh: Case trong SOC.

Lưu ý khi điều tra: lệnh gõ trong cửa sổ PowerShell đang mở **không** sinh Sysmon Event ID 1 (không có tiến trình mới); nội dung lệnh nằm ở kênh PowerShell `event.code:4104`, còn phán quyết của EDR nằm ở `logs-endpoint.alerts`.

ATT&CK: **T1059.001 (PowerShell)** và **T1518.001 (Security Software Discovery)**; T1140/T1027 mới ở mức mô phỏng (payload Base64), chưa xác nhận qua kênh 4104. Chi tiết, script chuẩn bị endpoint và bằng chứng: [src/scenarios/s4/readme.md](src/scenarios/s4/readme.md), bản nháp Word [doc-4.6.md](src/scenarios/s4/doc-4.6.md).

### Scenario 5 — Network Visibility (inline, containers)

![Scenario 5: mô hình triển khai](src/scenarios/s5/s5-topology.svg)

![Scenario 5: các thành phần](src/scenarios/s5/s5-components.svg)

```
attacker ─ br-attacker ─┐                          ┌─ br-web ─ web
                        │                          │
db ─────── br-db ───────┤   Security Onion (inline)├─ br-dns ─ dns
                        │   br-inline = switch     │
                        └──────────────────────────┘
                              ├── Zeek: conn / dns / http
                              ├── Suricata: alert
                              └── PCAP
```

Mục tiêu: cho các container **ping và nói chuyện lẫn nhau**, và chứng minh Security Onion nằm inline nhìn thấy từng sự kiện giữa mọi cặp container.

Vì mỗi container có cổng riêng trên sensor, không còn khoảng "mù" giữa hai container như khi chúng dùng chung một segment.

| Hành vi | Ví dụ | Security Onion thấy gì |
|---|---|---|
| Ping chéo | `web` ping `db`, `db` ping `dns` | `zeek.conn` giao thức `icmp`, cả hai chiều |
| TCP đông-tây | `web` kết nối `db:3306` | `zeek.conn` (cổng, byte, thời lượng) |
| DNS | `web` hỏi `db.lab` tới `dns` | `zeek.dns` (tên truy vấn, kết quả) |
| HTTP | `attacker` curl `web` | `zeek.http` (method, URI, User-Agent, status) và PCAP |
| Phát hiện | Luật ICMP/TCP/HTTP tự viết có marker `SO-LAB` | Suricata alert |
| Fail-closed | Tắt `br-inline` | Mọi cặp container mất kết nối với nhau |

Mức nhìn thấy khác nhau theo giao thức: metadata và nội dung với ICMP, DNS, HTTP không mã hóa; chỉ metadata với traffic đã mã hóa (SSH, TLS).

Đối chứng: cắm hai container vào **cùng một** `br-<tên>`. Traffic giữa chúng không đi qua sensor, nên không xuất hiện trong Hunt. Đây là bằng chứng rằng "thấy được" phụ thuộc vào việc traffic có đi qua sensor hay không.

Chuỗi điều tra: `Hunt (zeek.conn / zeek.dns / zeek.http) → Alerts → PCAP → Case`.

Đã xác minh trên Security Onion 3.4.0 (16/11/2026): `zeek.conn`, `zeek.dns`, `zeek.http`, Suricata alert (luật có sẵn và ba luật `SO-LAB`), PCAP, Case, fail-closed và đối chứng cùng cổng. Chi tiết, bằng chứng, cách tái hiện: [`src/scenarios/s5/readme.md`](src/scenarios/s5/readme.md).

### Scenario 6 — Host Visibility (containers + Elastic Agent)

![Scenario 6: dữ liệu qua sensor, log qua Fleet](src/scenarios/s6/evidence/s6-01-topology.png)

![Scenario 6: cùng một phiên SSH, hai lớp quan sát](src/scenarios/s6/evidence/s6-02-two-views.png)

```
attacker ── SSH hợp lệ (khóa công khai) ──► sshhost (container)
                                              │
              eth1 (dữ liệu, qua sensor) ─────┤──► Zeek / PCAP     = NETWORK VIEW
              eth2 (quản lý, virbr0)          │
                                              └── Elastic Agent ──► Fleet ──► SOC (system.auth) = HOST VIEW
```

Mục tiêu: chỉ ra thông tin mà network sensor **không thể** có. Một chuỗi bí mật `SO-LAB-S6-SECRET-42` được ghi vào máy đích qua một phiên SSH hợp lệ: máy đích nhận nguyên vẹn, nhưng bắt gói trên đường truyền thì không tìm thấy chuỗi đó vì đã mã hóa. Zeek chỉ thấy kết nối tới cổng 22 và banner; Elastic Agent trên máy cho biết user nào đăng nhập, từ IP nào, bằng gì, có thành công không.

Khác Scenario 5: ở đây có thêm lớp **host**. Hai lớp nối với nhau bằng `source.ip`, `source.port` và thời điểm.

Giới hạn: container dùng chung kernel với host nên chỉ dùng System integration của Elastic Agent; không thay thế Elastic Defend trên máy thật. Chưa xác minh `system.process` và Case.

Đã dựng và xác minh trên Security Onion 3.4.0 (lần chạy mới nhất 23/11/2026; thí nghiệm dừng agent thì mất `system.auth` ở lần 18/11/2026): network view (`zeek.conn`, `zeek.ssh` không có user), host view (`system.auth`: `user.name`, `source.ip`, `ssh_login`, `success`, `publickey`), PCAP mã hóa (`grep` chuỗi bí mật = 0) và đối chứng HTTP (chuỗi đọc được trên dây). ATT&CK minh họa: **T1078 — Valid Accounts**. Chi tiết, bằng chứng, cách tái hiện và slide: [`src/scenarios/s6/`](src/scenarios/s6/readme.md); bản gọn để thuyết trình: [`src/scenarios/s6/simple.md`](src/scenarios/s6/simple.md).

### Scenario 7 — Web exploitation HFS → BYOSI (Bun) → C2 Havoc (VMware)

Mục tiêu: một chuỗi xâm nhập hoàn chỉnh **từ dữ liệu mạng** — khai thác web (HFS 2.3m, CVE-2024-23692), nạp payload bằng runtime có chữ ký (Bun — BYOSI), mở C2 Havoc mã hoá — rồi hunt từ SOC. Kẻ tấn công là **WSL2 trên máy host** (không phải Kali); trên VMnet2 lưu lượng xuất hiện với source `192.168.100.1` (host adapter + portproxy 443/8080), nạn nhân `192.168.100.130`.

Kết quả (cửa sổ 12:20–12:55 UTC, 27/12/2026): Suricata **193 alert** — 22 `ET WEB_SPECIFIC_APPS Rejetto HFS Template Injection (CVE-2024-23692)`, 3 `ET ATTACK_RESPONSE Havoc/Sliver Framework TLS Certificate Observed`; Zeek 74 `zeek.http`, 74 `zeek.file`, 54 kết nối .130→.100.1 (52×8080, 2×443), 3 `zeek.ssl`; Sysmon 138 process create; Elastic Defend 7 alert/5 rule; Havoc nhận **3 session** `bun.exe`. C2: `192.168.100.130:53370 → 192.168.100.1:443 ESTABLISHED`. Deno (lần thử trước) chạy 7 lần lúc 11:28Z → 7 alert `Suspicious JavaScript Execution via Deno` → đổi sang Bun. Discovery/exfil chưa chạy.

ATT&CK: **T1190**, **T1059.007 (JavaScript/Bun)**, **T1105**, **T1071.001**, **T1573**. Chi tiết + bằng chứng: [src/scenarios/s7/readme.md](src/scenarios/s7/readme.md), bản nháp Word [doc-4.7.md](src/scenarios/s7/doc-4.7.md); số liệu [evidence/s7-findings.md](src/scenarios/s7/evidence/s7-findings.md); quá trình né rule Elastic [evidence/s7-elastic-evasion.md](src/scenarios/s7/evidence/s7-elastic-evasion.md).

### Threat Hunting workflow
Official Security Onion mô tả Hunt là interface được thiết kế riêng cho threat hunting, với query mặc định tập trung hơn vào các hoạt động cần điều tra.

![Threat Hunting workflow: từ Alert tới Case](assets/threat-hunting-workflow.png)

*Chuỗi điều tra: Alert → Analyst → (Hunt, Correlate) → PCAP → Evidence → Case. Nguồn: [`assets/threat-hunting-workflow.drawio`](assets/threat-hunting-workflow.drawio).*

DS tells us that something suspicious happened. Threat hunting helps us determine whether the event is isolated, what else happened around it, and whether the same behavior exists elsewhere.

### Case Management

Cases cho phép analyst lấy dữ liệu từ Alerts, Dashboards và Hunt rồi chuyển thành investigation case, assign analyst, thêm comments, attachments và observables. Trong đồ án, Scenario 5 có một case mẫu:

```
CASE: LAB Scenario 5 - Network Visibility (inline)
Nguồn: attacker 10.10.0.10, web 10.10.0.20
Đích:  db 10.10.0.21, dns 10.10.0.53
Disposition: Authorized lab activity
```
Mỗi case gồm:

```
Title
Severity
Affected Host
Source IP
Destination IP
Timestamp
Detection
Evidence
PCAP
Investigation
Conclusion
```

## Combine 
| Scenario | Attack Technique | MITRE ATT&CK ID | Security Onion Data Source | Primary Detection / Artifact |
| :--- | :--- | :--- | :--- | :--- |
| **1. Reconnaissance** | Network Service Scanning | `T1046` | Zeek (`conn.log`) | 1.000 sự kiện `zeek.conn` từ một nguồn tới 1.000 cổng; cổng đóng `REJ` |
| **2. SSH Authentication Attack** | Brute Force: Password Guessing | `T1110.001` | Zeek (`conn`, `ssh`), Suricata, PCAP; `auth.log` (6 `Failed password`) | 18 alert SSH; PCAP 2.395 gói chỉ có banner, 0 chuỗi mật khẩu |
| **3. Web Attack Detection** | Active Scanning / Exploit Public-Facing | `T1595.002`, `T1190` | Suricata ET rules | 20 alert: Log4j (sid 2034647, high), `/etc/passwd` (sid 2049400, medium) |
| **4. Endpoint Windows** | Command & Scripting / Security Software Discovery | `T1059.001`, `T1518.001` | Sysmon (`event.code:1`), Elastic Defend | 818 Sysmon/24h, 812 Defend/24h, 8 alert; VMnet2: 0 phiên, 434 khung L2 |
| **5. Network Visibility** | Baseline telemetry (không phải kỹ thuật tấn công) | `N/A` | Zeek (`conn`, `dns`, `http`), Suricata, PCAP qua đường inline | Zeek event giữa mọi cặp container + PCAP; traffic cùng cổng không xuất hiện |
| **6. Host Visibility** | Valid Accounts (minh họa) | `T1078` | Elastic Agent (`system.auth`) + Zeek (`conn`, `ssh`) + PCAP | Host: `user.name`, `source.ip:port`, `publickey`, `success`. Mạng: chỉ kết nối và banner, không user, không nội dung |
| **7. Web Exploitation → BYOSI → C2** | Exploit Public-Facing / JavaScript / Ingress / C2 / Encrypted Channel | `T1190`, `T1059.007`, `T1105`, `T1071.001`, `T1573` | Suricata ET (CVE-2024-23692, Havoc TLS), Zeek (`http`, `file`, `conn`, `ssl`), PCAP | 22 alert CVE, 3 Havoc TLS, 22 request exploit, 3 session C2; EDR 7 alert (không né được memory signature) |


## Tài liệu và script theo scenario

| Scenario | Tài liệu chi tiết | Script / bằng chứng | Hạ tầng |
|---|---|---|---|
| 1. Network Scanning | [`src/scenarios/s1/readme.md`](src/scenarios/s1/readme.md) | `scenario1-metasploitable-scan.txt`, `evidence/` | KVM (out-of-band, `tc mirred`) |
| 2. SSH Authentication Attack | [`src/scenarios/s2/readme.md`](src/scenarios/s2/readme.md), [`doc-4.4.md`](src/scenarios/s2/doc-4.4.md) | `auth_attack_simulation.sh`, `s2-queries.sh`, `evidence/` | VMware (VMnet2) |
| 3. Web Attack Detection | [`src/scenarios/s3/readme.md`](src/scenarios/s3/readme.md), [`doc-4.5.md`](src/scenarios/s3/doc-4.5.md) | `s3-requests.sh`, `s3-queries.sh`, `evidence/` | VMware (VMnet2) |
| 4. Endpoint Windows (Sysmon + EDR) | [`src/scenarios/s4/readme.md`](src/scenarios/s4/readme.md), [`doc-4.6.md`](src/scenarios/s4/doc-4.6.md) | `fix-s4.ps1`, `markers.ps1`, `s4-queries.sh`, `sysmonconfig.xml`, `evidence/` | VMware (VMnet8) |
| 5. Network Visibility | [`src/scenarios/s5/readme.md`](src/scenarios/s5/readme.md) | `lab-host.sh`, `lab-so.sh`, `generate-traffic.sh`, `local.rules`, `video/` | KVM (inline, container) |
| 6. Host Visibility | [`src/scenarios/s6/readme.md`](src/scenarios/s6/readme.md), [`simple.md`](src/scenarios/s6/simple.md) | `lab-host.sh`, `lab-agent.sh`, `simulate-session.sh`, `evidence/` | KVM (inline + agent) |
| 7. Web Exploitation → BYOSI → C2 | [`src/scenarios/s7/readme.md`](src/scenarios/s7/readme.md), [`doc-4.7.md`](src/scenarios/s7/doc-4.7.md) | `scripts/`, `evidence/` | VMware (VMnet2 + WSL2) |

Scenario 1 và 5–6 chạy trên **KVM/libvirt** (S1 out-of-band với `tc mirred`, S5–S6 inline bằng container). Scenario 2–4 và 7 chạy trên **lab VMware Workstation** (Kali + Metasploitable + Windows 10, dải `192.168.100.0/24` và `192.168.182.0/24`; S7 dùng WSL2 thay Kali + HFS) nên **không** dùng chung `lab-*.sh`. Số mục Word: 4.1 (S1), 4.2 (S5), 4.3 (S6), 4.4 (S2), 4.5 (S3), 4.6 (S4), 4.7 (S7) — đánh lại nếu báo cáo xếp theo thứ tự 1→7.

## Hiện thực

### Hiện thực chính: inline với containers

Thứ tự dựng (lệnh đầy đủ trong [`src/scenarios/s5/readme.md`](src/scenarios/s5/readme.md)):

1. **Host:** với mỗi container tạo một bridge không IP `br-<tên>` (`br-attacker`, `br-web`, `br-db`, `br-dns`); mở `DOCKER-USER` để frame trong từng bridge không bị chặn.
2. **VM Security Onion:** gắn mỗi bridge một NIC virtio, ví dụ `enp8s0` … `enp11s0`.
3. **Trong VM:** gộp mọi NIC vào `br-inline` (L2 bridge, không IP), rồi dùng `tc mirred` ở **ingress** của từng NIC sang cặp `veth` `tap-s0`/`tap-s1`; `tap-s1` được thêm vào `bond0` làm interface sniffing. Chỉ mirror ingress để mỗi gói được bắt đúng một lần.
4. **Containers:** chạy với `--network none`, nối mỗi container vào `br-<tên>` của nó, cùng subnet `10.10.0.0/24`.
5. **Kiểm tra:** `ping` từ `web` tới `db` phải thông, `tcpdump -i br-inline` trong VM phải thấy ICMP, và `tcpdump -i bond0` phải thấy cùng traffic đó.

> Đã xác minh trên Security Onion 3.4.0 (16/11/2026): `bond0` nhận `tap-s1` làm slave, mỗi gói được mirror đúng một lần, libvirt, Docker và iptables của VM không chặn frame. Cần tắt checksum offload trên `eth1` của từng container, nếu không Zeek bỏ qua nội dung DNS/HTTP (xem `src/scenarios/s5/readme.md`).

### Phụ lục A — Scenario 1: out-of-band (Metasploitable VM + tc mirror) 

1. Tạo VM từ `metasploitable2.qcow2`.
2. Metasploitable 2 cũ không boot được khi disk dùng VirtIO; VM rơi vào `(initramfs)` và chỉ thấy `lo`.
3. Đổi disk bus sang **SATA/IDE**.
4. Đổi NIC sang **e1000**.
5. Nối NIC duy nhất vào **`lab-net`**, không nối `default`/bridged.

#### Trên máy host 
Trên host:

```bash
sudo virsh net-dhcp-leases lab-net
```

Kết quả thực tế:

```text
MAC 52:54:00:ef:1e:15
IP  192.168.100.188/24
```

Kiểm tra target sống:

```bash
ping -c 3 192.168.100.188
```

![Ánh xạ tap của hai VM và đường mirror của Scenario 1](assets/architecture-s1-taps.png)

*Tap của từng VM, mạng libvirt mà chúng nối vào và đường `tc mirred` từ `vnet2` sang `vnet1`. Nguồn: [`assets/architecture-s1-taps.drawio`](assets/architecture-s1-taps.drawio).*

#### Xác định tap 

xem interface của meta: 
```
(base) ┌──(nhanlaptop㉿nhanlaptop)-[~/UIT/NT204/Security-Onion]
└─$    sudo virsh domiflist linux2024
 Interface   Type      Source    Model   MAC
------------------------------------------------------------
 vnet2       network   lab-net   e1000   52:54:00:ef:1e:15

Metasploitable tap = vnet2
```
của Security: 
```
(base) ┌──(nhanlaptop㉿nhanlaptop)-[~/UIT/NT204/Security-Onion]
└─$ sudo virsh domiflist rocky9
 Interface   Type      Source    Model    MAC
-------------------------------------------------------------
 vnet0       network   default   virtio   52:54:00:0d:bf:fa
 vnet1       network   lab-net   virtio   52:54:00:bb:47:60
```

Nên:

```text
   Security Onion sniffing tap = vnet1
```

 - vnet0 → management, mạng default.
 - vnet1 → sniffing, mạng lab-net.


Trong VM Security Onion chạy:

 ```bash
   ip -br addr
 ```
 ![alt text](image.png)


#### Dùng tap để mirror

Sau khi xác định:

```text
  Target tap: vnet2
  SO sniffing tap: vnet1
```

Mirror traffic:

```bash
  sudo tc qdisc add dev vnet2 clsact
```

```bash
   sudo tc filter add dev vnet2 ingress pref 49151 matchall action mirred egress mirror dev vnet1
```

```bash
   sudo tc filter add dev vnet2 egress pref 49151 matchall action mirred egress mirror dev vnet1
```


Kiểm tra:

```bash
  sudo tc -s filter show dev vnet2 ingress
  sudo tc -s filter show dev vnet2 egress
```

```
filter protocol all pref 49151 matchall chain 0
filter protocol all pref 49151 matchall chain 0 handle 0x1
  not_in_hw (rule hit 0)
        action order 1: mirred (Egress Mirror to device vnet1) pipe
        index 1 ref 1 bind 1 installed 32 sec used 32 sec
        Action statistics:
        Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)
        backlog 0b 0p requeues 0

filter protocol all pref 49151 matchall chain 0
filter protocol all pref 49151 matchall chain 0 handle 0x1
  not_in_hw (rule hit 14)
        action order 1: mirred (Egress Mirror to device vnet1) pipe
        index 2 ref 1 bind 1 installed 28 sec used 1 sec firstused 27 sec
        Action statistics:
        Sent 728 bytes 14 pkt (dropped 0, overlimits 0 requeues 0)
        backlog 0b 0p requeues 0

```

Kết quả thực tế:

```text
linux2024: vnet2 → lab-net → 52:54:00:ef:1e:15
rocky9:     vnet1 → lab-net → Security Onion sniffing NIC
```

## References 



- https://docs.securityonion.net/en/3/main/introduction
- https://viblo.asia/p/elasticsearch-la-gi-1Je5E8RmlnL
- https://aws.amazon.com/vi/what-is/elasticsearch/
- https://www.viettelidc.com.vn/tin-tuc/siem-la-gi
- https://thietbimanggiare.com/tin-tuc/mo-hinh-mang-cho-doanh-nghiep.html
