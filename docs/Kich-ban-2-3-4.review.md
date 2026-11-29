## PHỤ LỤC A — KẾT QUẢ THỰC NGHIỆM KỊCH BẢN 2, 3, 4

Phụ lục này ghi lại kết quả chạy thực tế ba kịch bản 2, 3 và 4 trên lab ảo hoá VMware Workstation. Toàn bộ số liệu, câu lệnh và hình ảnh đều lấy từ các lần chạy ngày 28–29/11/2026, không phải số liệu mô phỏng. Số hiệu Bảng/Hình trong phụ lục được đánh lại từ 1; khi ghép vào báo cáo chính chỉ cần đổi lại cho liên tục.

Bằng chứng thô (ảnh chụp màn hình, log, kết quả truy vấn) được lưu cùng bộ tài liệu này; mọi hình dưới đây đều là ảnh chụp trực tiếp console của máy trong lab, không qua chỉnh sửa.

## A.0. Môi trường và mốc thời gian thực hiện

Bảng 1. Môi trường thực nghiệm dùng chung

Thành phần | Giá trị
Hypervisor | VMware Workstation (host Windows)
Security Onion | 3.3.0 — Oracle Linux 9.8 — standalone
NIC quản lý của sensor | ens160 — 192.168.182.10/24 (VMnet8)
NIC bắt gói của sensor | ens224 (không IP) → bond0, chế độ PROMISC
Máy tấn công | Kali — 192.168.100.50/24 (VMnet2)
Máy tấn công (NIC quản trị) | Kali — 192.168.182.60/24 (VMnet8), dùng để enroll Fleet và SSH vào sensor
Máy mục tiêu | Metasploitable 2 — 192.168.100.188/24 (VMnet2)
Endpoint ở kịch bản 4 | chính máy Kali (đóng thêm vai trò endpoint được giám sát)
Công cụ truy vấn | so-elasticsearch-query — cùng index và pipeline với giao diện Hunt



Bảng 2. Mốc thời gian của từng lần chạy

Kịch bản | Thời điểm chạy (UTC) | Ghi chú
2 — SSH brute force | 29/11/2026, 05:06 | 6 lần thử, cách nhau khoảng 3 giây
3 — Web đáng ngờ | 29/11/2026, 04:59:52 và 05:00:11 | hai request, cách nhau 19 giây
4 — Endpoint | 29/11/2026, 04:56 – 05:10 | agent enroll ngày 28/11, telemetry chạy liên tục



Ghi chú về đồng hồ: máy mục tiêu Metasploitable ghi log theo giờ địa phương (UTC−5) và không đồng bộ NTP, trong khi Zeek và Elasticsearch ghi theo UTC. Ngoài chênh lệch 5 giờ do múi giờ, đồng hồ của Metasploitable còn nhanh khoảng 9 phút so với sensor (quan sát được khi so mốc thời gian của script và của auth.log trong cùng một lần chạy). Vì vậy khi đối chiếu phải quy đổi múi giờ và chấp nhận sai số vài phút. Đây là hạn chế của lab, không phải sai lệch dữ liệu.

## A.1. Kịch bản 2 — Mô phỏng tấn công xác thực SSH

## A.1.1. Mục tiêu

Mô phỏng dò mật khẩu SSH vào máy chủ Metasploitable 2 và kiểm chứng ba lớp bằng chứng: alert của Suricata, metadata mạng của Zeek và nhật ký xác thực trên chính máy mục tiêu.

Kỹ thuật ATT&CK: T1110 — Brute Force, kỹ thuật con T1110.001 — Password Guessing.

Khác bản đầu (chỉ có auth.log và zeek.ssh), lần chạy này còn sinh alert tự động: rule ET SCAN Potential SSH Scan (sid 2001219, mức medium) bắn khi một nguồn mở nhiều phiên SSH liên tiếp.

## A.1.2. Các bước thực hiện

1.  Bật dịch vụ SSH trên máy mục tiêu và tạo tài khoản kiểm thử labuser:

/etc/init.d/ssh start

useradd -m -s /bin/bash labuser

echo "labuser:Lab@123456" | chpasswd

2.  Trên Kali, chạy script dò 6 mật khẩu sai liên tiếp, mỗi lần cách nhau khoảng 3 giây:

./auth_attack_simulation.sh 192.168.100.188 labuser

Script là lớp bao quanh thư viện paramiko. Hydra và OpenSSH hiện đại không dùng được với OpenSSH 4.7p1 trên Metasploitable 2 vì hai bên không thoả thuận được thuật toán MAC (Hydra báo: kex error - no match for method mac algo client->server) và KEX; paramiko chấp nhận được bộ thuật toán cũ.

3.  Đọc nhật ký xác thực trên máy mục tiêu (chạy từ Kali qua một phiên SSH, nên lệnh xuất hiện trong Hình 1):

grep -E "Failed password|authentication failure" /var/log/auth.log | tail -12

4.  Trên SOC, xem alert mới và hunt theo rule SSH:

event.dataset:suricata.alert AND rule.name:*SSH*

5.  Lấy lại gói tin SSH trong bộ đệm pcap và kiểm tra xem pcap có đọc được mật khẩu hay không:

F=$(ls -t /nsm/suripcap/1/* | head -1)

tcpdump -nn -r $F -A 'tcp port 22 and host 192.168.100.188' | grep -a 'SSH-'

tcpdump -nn -r $F -A 'tcp port 22 and host 192.168.100.188' | grep -ci password

## A.1.3. Kết quả và bằng chứng

Cả 6 lần đăng nhập đều thất bại. Bốn nguồn dưới đây mô tả cùng một lần chạy, nên số liệu đối chiếu được với nhau về thời gian và cổng nguồn.

Bảng 3. Bốn lớp bằng chứng của kịch bản 2

Nguồn bằng chứng | Nội dung ghi nhận được
Máy mục tiêu (/var/log/auth.log) | 6 dòng Failed password for labuser from 192.168.100.50 port … ssh2, xen kẽ 6 dòng pam_unix(sshd:auth): authentication failure, lúc 00:43:45 – 00:43:59 theo giờ máy mục tiêu (UTC−5)
Sensor — alert Suricata | ET SCAN Potential SSH Scan, sid 2001219, mức medium, category Attempted Information Leak; nguồn 192.168.100.50 → đích 192.168.100.188:22
Sensor — Zeek (zeek.ssh) | 7 phiên SSH trong cửa sổ 3 phút, toàn bộ source.ip = 192.168.100.50. Zeek ghi theo phiên ở tầng giao thức nên số bản ghi có thể lớn hơn số lần đăng nhập; con số chính xác về số lần thử là 6, từ auth.log
Sensor — pcap (Suricata) | 2.395 gói của phiên SSH; chỉ thấy banner SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1, đếm được 0 chuỗi chứa mật khẩu — toàn bộ nội dung sau trao đổi khoá đã bị mã hoá



Hình 1. Sáu lần dò mật khẩu thất bại và 12 dòng nhật ký tương ứng trên máy mục tiêu

Hình 2. Giao diện Alerts của SOC: ET SCAN Potential SSH Scan nằm trong danh sách alert đang mở

Hình 3. Hunt với rule.name:*SSH* trả về 18 alert, bảng sự kiện có nguồn, đích và cổng 22

Hình 4. Truy vấn metadata zeek.ssh trên sensor: 7 phiên SSH trong 3 phút, toàn bộ từ 192.168.100.50

Hình 5. pcap của phiên SSH: chỉ lộ banner, 0 chuỗi mật khẩu — lý do phải có auth.log

## A.1.4. Kết luận

Ba lớp bằng chứng bổ sung cho nhau. Alert giúp phát hiện sớm (một dòng ET SCAN, không cần đọc log), metadata Zeek cho biết ai kết nối bao nhiêu lần trong bao lâu, còn auth.log quyết định tài khoản nào bị dò và kết quả ra sao. Bản thân pcap không trả lời được câu hỏi đó: sau khi trao đổi khoá, toàn bộ phiên SSH đã mã hoá, nên pcap chỉ còn banner — đây chính là lý do phải bổ sung telemetry endpoint ở kịch bản 4.

## A.2. Kịch bản 3 — Phát hiện tấn công web bằng signature

## A.2.1. Mục tiêu

Chứng minh chuỗi phát hiện đầy đủ đối với tấn công web: hành vi dò quét/khai thác đi qua sensor, Suricata khớp rule của bộ Emerging Threats và bắn alert, analyst dùng Hunt để lọc alert rồi lấy lại gói tin gốc trong bộ đệm PCAP của Suricata.

Kỹ thuật ATT&CK: T1595.002 — Active Scanning: Vulnerability Scanning; T1190 — Exploit Public-Facing Application (thử khai thác Log4j, CVE-2021-44228).

Đây là kịch bản duy nhất trong bộ sáu kịch bản có alert tự động, vì vậy nó là bằng chứng cho phần "detection" của báo cáo, không chỉ là hunting thủ công.

## A.2.2. Các bước thực hiện

1.  Gửi nhóm request dò đường dẫn và file nhạy cảm (đều vô hại với máy chủ, chỉ để khớp signature):

curl -s -o /dev/null -w '%{http_code}' --path-as-is 'http://192.168.100.188/../../../../etc/passwd'

for p in /.env /.git/config /phpinfo.php; do curl -s -o /dev/null http://192.168.100.188$p; done

2.  Gửi request mang User-Agent của sqlmap:

curl -s -o /dev/null -A 'sqlmap/1.7.2#stable' 'http://192.168.100.188/?id=1'

3.  Gửi payload JNDI của Log4j trong cả User-Agent lẫn URI:

curl -s -o /dev/null -A '${jndi:ldap://127.0.0.1:1389/a}' \

'http://192.168.100.188/?x=${jndi:ldap://127.0.0.1:1389/a}'

4.  Trên SOC, mở Alerts để xem alert mới, sau đó dùng Hunt lọc theo đích:

event.dataset:"suricata.alert" AND destination.ip:192.168.100.188

event.dataset:suricata.alert AND rule.name:*log4j*

5.  Lấy lại gói tin gốc: tìm pcap mới nhất trong bộ đệm của Suricata và lọc payload:

F=$(ls -t /nsm/suripcap/1/* | head -1)

tcpdump -nn -r $F -A 'tcp port 80 and host 192.168.100.188' | grep -A4 jndi

## A.2.3. Kết quả và bằng chứng

Các request không khai thác được gì (máy chủ trả 404/400/200), nhưng đều khớp rule nên Suricata bắn alert thật. Trong 10 phút quanh lần chạy, SOC ghi nhận 20 alert mức medium trở lên cho đích 192.168.100.188.

Bảng 4. Các alert Suricata bắn cho chuỗi request dò quét

Rule (Emerging Threats) | Mức | Category | Số alert
ET EXPLOIT Apache log4j RCE Attempt (http ldap) — CVE-2021-44228 | high | Attempted Administrator Privilege Gain | 1
ET EXPLOIT Apache log4j RCE Attempt (tcp ldap) — CVE-2021-44228 | medium | Attempted Administrator Privilege Gain | 1
ET EXPLOIT Apache log4j RCE Attempt — lower/upper TCP Bypass M2 | medium | Attempted Administrator Privilege Gain | 1
ET WEB_SERVER /etc/passwd Detected in URI (sid 2049400) | medium | Attempted Information Leak | 2
ET SCAN Sqlmap SQL Injection Scan | medium | Web Application Attack | 2
ET WEB_SERVER WEB-PHP phpinfo access | medium | Attempted Information Leak | 1
ET INFO Request to Hidden Environment File - Inbound | low | Bad Unknown Traffic | 1



Alert Log4j có sid 2034647 và severity high; trường network.data.decoded trong alert lưu nguyên request HTTP, gồm cả User-Agent chứa payload JNDI — tức analyst thấy được nội dung tấn công ngay trong bản ghi alert, không cần mở file pcap.

Hình 6. Bốn nhóm request dò quét gửi từ Kali; máy chủ trả 400/404/200 nhưng đủ để khớp signature

Hình 7. Giao diện Alerts của SOC: 60 alert, 15 nhóm, trong đó có Log4j, sqlmap và /etc/passwd

Hình 8. Hunt với query event.dataset:suricata.alert AND rule.name:*log4j* trả về 14 alert và bảng sự kiện

Hình 9. Truy vấn alert trên sensor: tên rule, mức severity, category và request HTTP gốc của alert Log4j

Hình 10. Lấy lại gói tin: pcap mới nhất của Suricata chứa đúng payload JNDI đã gửi

## A.2.4. Kết luận

Chuỗi bằng chứng khép kín ở ba lớp: alert (rule, sid, severity, category) → Hunt (lọc và đếm theo rule) → packet (payload gốc trong pcap). So với hai request marker ở bản trước, kịch bản này chứng minh được năng lực phát hiện của sensor chứ không chỉ khả năng đọc metadata HTTP. Toàn bộ request đều vô hại với máy chủ, không có khai thác thật nào được thực hiện.

## A.3. Kịch bản 4 — Triển khai endpoint Windows (Sysmon + Elastic Defend)

## A.3.1. Mục tiêu

Đưa một máy Windows thật vào giám sát: cài Elastic Agent, cài Sysmon, đăng ký kênh Microsoft-Windows-Sysmon/Operational vào policy để telemetry tiến trình (Event ID 1) chảy về SOC.

Kỹ thuật ATT&CK: T1059.001 — Command and Scripting Interpreter: PowerShell; T1140 — Deobfuscate/Decode Files or Information; T1027 — Obfuscated Files or Information; T1082 — System Information Discovery.

Khác bản trước (dùng Kali làm endpoint thay thế vì chưa có quyền cài Sysmon trên Windows), kịch bản này chạy đúng thiết kế ban đầu của đề cương: endpoint Windows + Sysmon.

## A.3.2. Các bước triển khai

1.  Trên endpoint Windows, thêm bản ghi phân giải cho hostname nội bộ mà policy dùng để đẩy dữ liệu, và nạp CA tự ký của Security Onion vào Root store:

# C:\Windows\System32\drivers\etc\hosts

192.168.182.10    shyonion

iwr http://192.168.182.60:8080/so-ca.crt -OutFile C:\so-ca.crt

Import-Certificate -FilePath C:\so-ca.crt -CertStoreLocation Cert:\LocalMachine\Root

2.  Cài Elastic Agent 9.4.5 và enroll vào Fleet Server của Security Onion:

.\elastic-agent.exe install --url=https://192.168.182.10:8220 `

--enrollment-token <token> --insecure --non-interactive

3.  Cài Sysmon với cấu hình ghi toàn bộ sự kiện (để chắc chắn có Event ID 1 cho tiến trình):

iwr https://download.sysinternals.com/files/Sysmon.zip -OutFile C:\Sysmon.zip

Expand-Archive C:\Sysmon.zip C:\Sysmon -Force

& C:\Sysmon\Sysmon64.exe -accepteula -i C:\Sysmon\sysmonconfig.xml

4.  Khởi động lại agent để nó mở lại kênh Sysmon vừa được tạo:

Restart-Service elastic-agent

5.  Kiểm tra trên SOC: agent đã enroll, policy đã bật kênh sysmon_operational:

so-elasticsearch-query '.fleet-agents/_search' -d '{"size":20}'

so-elasticsearch-query '.fleet-policies/_search' -d '{"size":1}'

6.  Tạo hành vi đáng ngờ trên endpoint và hunt trên SOC:

powershell.exe -NoProfile -Command "Write-Output 'SO-LAB-POWERSHELL-MARKER-2026'"

powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand <base64>

event.code:1 AND process.command_line:*SO-LAB-POWERSHELL*

## A.3.3. Trạng thái triển khai

Bảng 5. Cấu hình endpoint Windows sau khi enroll

Hạng mục | Giá trị
Agent / Policy | DESKTOP-A0IFTCS — 192.168.182.130 — Elastic Agent 9.4.5 — policy endpoints-initial
Trạng thái | online, các component HEALTHY sau khi sửa phân giải hostname
Kênh winlog | sysmon_operational, powershell_operational, security, system, application, forwarded
Telemetry đã nhận (90 phút) | 1.004 sự kiện Sysmon event.code:1; 1.590 process event của Elastic Defend; 2 alert EDR
Output | https://shyonion:9200 — cần bản ghi hosts 192.168.182.10 shyonion trên endpoint



Hình 11. Fleet: agent DESKTOP-A0IFTCS đã enroll, policy bật 6 kênh winlog trong đó có sysmon_operational

## A.3.4. Kết quả và bằng chứng trên endpoint

Sau khi cài Sysmon và khởi động lại agent, máy Windows ghi được sự kiện tiến trình cho đúng lệnh marker. Hai hình dưới trích từ bản ghi màn hình của chính máy endpoint (không qua SOC), nên chứng minh được cả phần cài đặt lẫn phần dữ liệu sinh ra.

Bảng 6. Trường dữ liệu của Sysmon Event ID 1 cho lệnh marker

Trường trong Sysmon Event ID 1 | Giá trị ghi nhận
Event ID | 1 — Process Create
UtcTime | 2026-11-29 08:31:20.398 (và 08:31:20.359 cho tiến trình cha)
Computer / User | DESKTOP-A0IFTCS — DESKTOP-A0IFTCS\windows
Image | C:\Windows\System32\conhost.exe; C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
ParentImage | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe (cha của conhost)
Hashes | SHA256=B02EE54FB2EC6967338611... (conhost), SHA256=9785001B0DCF755... (powershell)
Lệnh đã chạy | powershell.exe -NoProfile -Command "Write-Output 'SO-LAB-POWERSHELL-MARKER-2026'"



Hình 12. Endpoint Windows: hostname, whoami và lệnh marker chạy trong PowerShell

Hình 13. Sysmon Event ID 1 (Process Create) ghi nhận lệnh marker: thời gian UTC, user, tiến trình cha và hash SHA256

Hình 14. Hunt trên SOC: event.code:1 AND process.command_line:*SO-LAB-POWERSHELL* trả về đúng 1 sự kiện của DESKTOP-A0IFTCS

## A.3.5. Phát hiện của Elastic Defend (EDR)

Ngoài Sysmon, cùng máy đó còn chạy Elastic Defend. Trong lúc kiểm tra AntiVirusProduct được cài trên máy bằng command: (Get-CimInstance –Namespace “root\SecurityCenter2” –ClassName AntiVirusProduct).

Hình 15. Lệnh được gõ trên máy Windows 10, có cài Elastic Agent và đầy đủ tính năng của Elastic EDR (trial 30 ngày).

Hình 16. Elastic Security hiện alert, thể hiện rằng hành vi trên đã khớp với rules detection của Elastic.

Thì Elastic Security tự bắn alert Malicious Behavior Prevention với rule Suspicious Security Product Enumeration — không cần cấu hình thêm rule nào. Đây là bằng chứng EDR thật của kịch bản.

Bảng 7. Alert do Elastic Defend sinh ra trên endpoint Windows

Trường | Giá trị
Rule | Suspicious Security Product Enumeration
Message | Malicious Behavior Prevention Alert: Suspicious Security Product Enumeration
Thời điểm | 2026-11-29T08:57:13Z và 2026-11-29T09:12:14Z
Host / User | desktop-a0iftcs — windows
Process / Action | powershell.exe — rule_detection



Hình 17. Hai alert EDR và sự kiện Sysmon của lệnh marker, truy vấn trực tiếp trên sensor

## A.3.6. Bài học từ kịch bản

Fleet chỉ kiểm tra được việc agent còn sống, không kiểm tra được việc agent có gửi được dữ liệu hay không. Vì vậy khi một endpoint đã enroll mà SOC không thấy log, phải kiểm tra ngay output (hostname, CA, cổng) chứ không dựa vào trạng thái xanh của Fleet. Đây cũng là lỗi khó thấy nhất trong các lỗi triển khai đã gặp.

## A.3.7. Phụ lục — kết quả đã kiểm chứng trên endpoint Linux

Trước khi có quyền cài Sysmon trên máy Windows, kịch bản được chạy thay thế trên Kali với Elastic Defend. Số liệu dưới đây là thật và đã kiểm chứng, giữ lại để đối chiếu cơ chế ghi nhận command line giữa hai nền tảng.

Bảng 8. Ba dòng lệnh đáng ngờ ghi nhận bởi Elastic Defend trên Kali

Tiến trình | Command line | User | Tiến trình cha
base64 | base64 -d | kali | bash
bash | bash -c echo ZWNobyBTTy1MQUItQkFTRTY0LURFQ09ERUQ= | base64 -d | bash | kali | bash
bash | bash -c echo SO-LAB-POWERSHELL-MARKER-2026 | kali | zsh



Trường process.hash.sha256 của sự kiện marker: a3240e3ca305f1482afce389898daece2551098b9862d6d540dcf5fa1822482f.

Hình 18. Ba lệnh đáng ngờ chạy trên endpoint Linux (marker, payload Base64, thu thập thông tin hệ thống)

Hình 19. Telemetry tiến trình của Elastic Defend: 1.375 sự kiện và các dòng lệnh đáng ngờ

Hình 20. Trường chi tiết: uname -a cho T1082, và user/tiến trình cha/hash của một sự kiện marker