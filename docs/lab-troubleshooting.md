# Ghi chú hạ tầng lab (KHÔNG đưa vào báo cáo đồ án)

File này giữ lại các lỗi vận hành và hạn chế của môi trường lab. Báo cáo đồ án
(`docs/Kich-ban-2-3-4.docx`) chỉ giữ kết quả và bằng chứng; phần setup nằm ở đây.

## 1. Năm lỗi khi đưa endpoint Windows vào giám sát

| # | Triệu chứng | Nguyên nhân | Cách xử lý |
|---|---|---|---|
| 1 | Không kết nối được cổng 8220 | DOCKER-USER của SO chỉ mở 80/443 cho nhóm analyst; 8220 thuộc nhóm elastic_agent_endpoint | `so-firewall includehost elastic_agent_endpoint 192.168.182.0/24 --apply` |
| 2 | Cổng 9200 đóng từ endpoint | Output của agent đi thẳng Elasticsearch:9200, chỉ mở cho nhóm eval | `so-firewall includehost eval 192.168.182.0/24 --apply` |
| 3 | `lookup shyonion: no such host` — agent check-in xanh nhưng 0 document | Policy đẩy dữ liệu tới `https://shyonion:9200`; endpoint không có DNS nội bộ, Fleet dùng IP nên che mất lỗi | Thêm `192.168.182.10 shyonion` vào hosts của endpoint rồi restart agent |
| 4 | `x509: certificate signed by unknown authority` | CA tự ký của SO chưa có trong trust store; `--insecure` chỉ áp dụng lúc enroll | Linux: `/usr/local/share/ca-certificates` + `update-ca-certificates`; Windows: `Import-Certificate` vào LocalMachine Root |
| 5 | Kênh Sysmon không có dữ liệu dù Sysmon đã chạy | Agent khởi động trước khi Sysmon tạo kênh Operational | `Restart-Service elastic-agent` sau khi cài Sysmon |

## 2. Hạn chế của thực nghiệm

- Chỉ kịch bản 3 có alert tự động từ Suricata (rule ET); kịch bản 2 và 4 là hunting thủ công vì hành vi không khớp signature mặc định.
- Máy tấn công Kali đồng thời là endpoint được giám sát ở kịch bản 4 — giảm số máy ảo nhưng không phản ánh mô hình doanh nghiệp.
- Firewall của SO mở cho cả dải `192.168.182.0/24` (8220 và 9200). Môi trường thật chỉ nên mở `/32` cho đúng endpoint.
- Hình trong phụ lục là ảnh chụp console của máy trong lab (script truy vấn in ra), cùng index và câu truy vấn với Hunt nhưng không phải ảnh giao diện SOC.
- Đồng hồ Metasploitable không đồng bộ NTP với sensor: auth.log ghi UTC−5, Zeek ghi UTC, lệch thêm khoảng 9 phút.

## 3. Vì sao alert EDR không thấy trong log

Cùng một hành vi nằm ở ba nơi khác nhau tuỳ cách nó được thực thi:

| Nơi lưu | Chứa gì | Điều kiện xuất hiện |
|---|---|---|
| `logs-windows.sysmon_operational` | `event.code:1` — tiến trình mới | Chỉ khi có process mới; gõ lệnh trong cửa sổ PowerShell đang mở thì không có |
| `logs-windows.powershell_operational` | `event.code:4104` — nội dung script block | Script Block Logging bật (máy này đang bật: 204 event 4104) |
| `logs-endpoint.alerts` | Alert EDR của Defend (`event.action: rule_detection`) | Khi hành vi khớp rule của Elastic Defend |

Truy vấn tương ứng:

```
event.dataset:"endpoint.alerts"
event.code:4104 and powershell.file.script_block_text:*Product*
event.code:1 and process.name:"powershell.exe"
```

Ghi nhận thực tế trên `desktop-a0iftcs`: lệnh duyệt AV bằng `Get-CimInstance Win32_Product`
sinh 0 event Sysmon (không có tiến trình mới), 200 event 4104 chứa module `CimCmdlets`,
và 2 alert EDR — đúng như bảng trên.

## 4. Việc còn treo

- 6 case trong SOC (UI) chưa tạo; API `/api/cases` trả 401/404 nên phải làm bằng tay.
- Console VNC không mật khẩu vẫn bật trên `kali` (5903) và `Metasploitable` (5902) — xem §7.8 của `scenarios_report.md`.
