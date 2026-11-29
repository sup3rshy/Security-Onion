# Video demo các kịch bản (2026-11-29)

Quay trực tiếp console của VM Kali (`tty3`, font Terminus 20x10, 1280x800) trong lúc chạy lại kịch bản thật,
sau đó cắt ghép title/outro. Mỗi video đi theo một mạch: **hành vi → bằng chứng trên target → bằng chứng trên sensor**.

| Video | Thời lượng | Nội dung |
|---|---|---|
| `scenario2_ssh_alerts_final.mp4` | 1:53 | 6 lần dò mật khẩu SSH → `Failed password` trong auth.log → alert `ET SCAN Potential SSH Scan` → **giao diện SOC: Alerts + Hunt** → pcap chỉ thấy banner (0 chuỗi mật khẩu) |
| `scenario3_web_alerts_final.mp4` | 1:59 | 4 nhóm request scanner (path traversal, `.env`, sqlmap, Log4j JNDI) → alert ET thật → **giao diện SOC: Alerts + Hunt** → pcap chứa payload |
| `scenario4_windows_sysmon_final.mp4` | 0:51 | quay trên máy Windows thật: marker → **Sysmon Event ID 1** → thẻ phân biệt hai hành vi → **alert EDR** (Get-CimInstance AntiVirusProduct) → **Hunt trên SOC** (`event.code:1`) |
| `scenario5_file_transfer_final.mp4` | 1:20 | SHA256 khớp hai đầu, rồi `zeek.http` + `zeek.file` |
| `scenario6_honeypot_final.mp4` | 1:13 | kết nối tới canary 2222/8081, log OpenCanary `logtype 4000`, rồi Zeek |

Bản thô (không title) và frame nằm ở `D:\securityonion\demo\`.

Kịch bản 2 và 3 có thêm đoạn quay **giao diện SOC** (`ui_s3.mp4`, thu qua Chrome DevTools Protocol),
ghép vào giữa clip console: công cụ `htools/cdp_demo.py` (Windows Python + Chrome headless, cookie Kratos
nạp sẵn) điều khiển `Alerts` → `Hunt` và ghi screencast.

## Cách quay lại

Cần: VM Kali bật VNC (`RemoteDisplay.vnc.port = 5903`), console `tty3` đã đăng nhập, và các script
`~/demo/s2.sh .. s6.sh` trên Security Onion (đã có sẵn trong `~/demo/` của user `sup3rshy`).

```bash
python3 rec_s2.py      # quay + encode, xuất ra /mnt/d/securityonion/demo/*.mp4
python3 finalize.py    # ghép title/outro tiếng Việt -> demo/final/*_final.mp4
```

Cơ chế: `rec.py` (chạy bằng Python trên Windows, nối VNC loopback) vừa gõ phím theo lịch vừa chụp khung hình;
`mklib.py` sinh lịch gõ và gọi ffmpeg để encode.
