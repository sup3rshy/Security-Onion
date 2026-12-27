# SSH Authentication Attack

Một máy dò mật khẩu SSH vào tài khoản người dùng trên máy chủ Linux.

- Kỹ thuật ATT&CK: **T1110.001 — Password Guessing**.
- Câu hỏi cần trả lời: *Ai dò? Dò tài khoản nào? Bao nhiêu lần? Trong bao lâu? Có bằng chứng ở đâu?*
- Không khai thác lỗ hổng; chỉ quan sát hành vi dò mật khẩu.

## Môi trường

Kịch bản chạy trên lab VMware Workstation (khác với S1/S5/S6 dùng KVM/libvirt):

```text
Kali 192.168.100.50  ──SSH──▶  Metasploitable 192.168.100.188:22
        │
        └── VMnet2 ──▶ Security Onion ens224 (PROMISC) → bond0
```

## Chạy kịch bản

```bash
# trên Metasploitable
/etc/init.d/ssh start
useradd -m -s /bin/bash labuser
echo "labuser:Lab@123456" | chpasswd

# trên Kali: 6 mật khẩu sai, cách nhau ~3 giây
~/auth_attack_simulation.sh 192.168.100.188 labuser
```

Hydra 9.7 không dùng được với OpenSSH 4.7p1 của Metasploitable (lỗi `kex error: no match for method mac`); script tự chuyển sang paramiko.

## Sơ đồ kiến trúc

![Kiến trúc lab Scenario 2: sensor thụ động trên VMnet2](../../../assets/lab-vmware-s2-architecture.png)

*Sensor chỉ nhận bản sao frame qua `ens224` (PROMISC), không nằm trên đường đi của gói tin; traffic quản lý và telemetry đi đường `VMnet8`.*

## Bằng chứng

| Nguồn | Nội dung | Trạng thái |
|---|---|---|
| `/var/log/auth.log` trên target | 6 dòng `Failed password` + 6 dòng `pam_unix(sshd:auth): authentication failure`, 00:43:45–00:43:59 | đã kiểm chứng |
| Suricata | `ET SCAN Potential SSH Scan`, sid **2001219**, medium | đã kiểm chứng |
| Zeek `zeek.ssh` | 7 phiên / 3 phút từ 192.168.100.50 | đã kiểm chứng |
| PCAP | 2.395 gói, chỉ thấy banner `SSH-2.0-OpenSSH_4.7p1`, **0** chuỗi mật khẩu | đã kiểm chứng |
| SOC UI | Alerts + Hunt `rule.name:*SSH*` → 18 alert | đã kiểm chứng |

Ảnh: `evidence/s2-01..05`. Tài liệu Word: `doc-4.4.md`.

## Truy vấn dùng lại

```text
event.dataset:suricata.alert AND rule.name:*SSH*
event.dataset:"zeek.ssh" AND destination.ip:192.168.100.188
event.code:4104            # nếu cần xem lệnh PowerShell trên Windows, không áp dụng cho kịch bản này
```

## Điểm rút ra

Pcap chứng minh bằng phản chứng rằng SSH đã mã hoá: không đọc được mật khẩu, không biết đăng nhập thành công hay thất bại. Alert cho biết *có* brute force, Zeek cho biết *quy mô*, chỉ `auth.log` trả lời *tài khoản nào và kết quả ra sao* — lý do phải bổ sung telemetry endpoint ở Kịch bản 4.
