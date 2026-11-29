import os, subprocess, sys
from PIL import Image, ImageDraw, ImageFont
import imageio_ffmpeg

FF = imageio_ffmpeg.get_ffmpeg_exe()
BASE = "/mnt/d/securityonion/demo"
OUT = os.path.join(BASE, "final")
os.makedirs(OUT, exist_ok=True)
FONT_B = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
FONT_R = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"

SCEN = [
    ("scenario2_ssh_bruteforce", "KỊCH BẢN 2 — SSH BRUTE FORCE",
     "T1110.001 Password Guessing", "Kali 192.168.100.50  →  Metasploitable 192.168.100.188", "§7.2"),
    ("scenario3_suspicious_web", "KỊCH BẢN 3 — HOẠT ĐỘNG WEB ĐÁNG NGỜ",
     "HTTP marker → Zeek HTTP metadata", "Kali 192.168.100.50  →  Apache 192.168.100.188:80", "§7.3"),
    ("scenario4_endpoint_detection", "KỊCH BẢN 4 — PHÁT HIỆN TRÊN ENDPOINT",
     "Elastic Agent + Elastic Defend (process telemetry)", "host kali  →  Fleet 192.168.182.10:8220", "§7.4"),
    ("scenario5_file_transfer", "KỊCH BẢN 5 — TRUYỀN FILE + HASH",
     "SHA256 khớp hai đầu · Zeek http + file", "Kali:8000  →  Metasploitable 192.168.100.188", "§7.5"),
    ("scenario6_honeypot", "KỊCH BẢN 6 — HONEYPOT (OPENCANARY)",
     "Mọi kết nối tới 2222/8081 đều đáng điều tra", "Metasploitable 192.168.100.188  →  canary 192.168.100.50", "§7.6"),
]


def card(title, sub, tech, footer, path, accent=(90, 200, 255)):
    img = Image.new("RGB", (1280, 800), (10, 14, 26))
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, 1280, 8], fill=accent)
    d.rectangle([0, 792, 1280, 800], fill=accent)
    f1 = ImageFont.truetype(FONT_B, 54)
    f2 = ImageFont.truetype(FONT_R, 30)
    f3 = ImageFont.truetype(FONT_R, 24)
    # wrap title
    words = title.split()
    lines, cur = [], ""
    for w in words:
        test = (cur + " " + w).strip()
        if d.textlength(test, font=f1) < 1120:
            cur = test
        else:
            lines.append(cur); cur = w
    lines.append(cur)
    y = 250
    for ln in lines:
        d.text((80, y), ln, font=f1, fill=(255, 255, 255)); y += 70
    y += 20
    d.text((80, y), sub, font=f2, fill=accent); y += 50
    d.text((80, y), tech, font=f3, fill=(170, 180, 200)); y += 40
    d.text((80, y), footer, font=f3, fill=(140, 150, 170))
    d.text((80, 700), "Security Onion 3.3.0  ·  lab VMware Workstation", font=f3, fill=(110, 120, 140))
    img.save(path)


def clip(png, dur, out):
    subprocess.run([FF, "-y", "-loop", "1", "-i", png, "-t", str(dur), "-r", "12",
                    "-vf", "scale=1280:800", "-c:v", "libx264", "-preset", "veryfast",
                    "-crf", "24", "-pix_fmt", "yuv420p", out], capture_output=True)


def finish(name, title, tech, hosts, sec):
    src = os.path.join(BASE, name + ".mp4")
    if not os.path.exists(src):
        print("MISSING", src); return
    t = os.path.join(OUT, name + "_title.png")
    o = os.path.join(OUT, name + "_outro.png")
    card(title, tech, hosts, "Bằng chứng: scenarios_report.md " + sec + "  ·  evidence/", t)
    card("CẢM ƠN — DEMO HOÀN TẤT", "Kết luận & bằng chứng trong báo cáo",
         "scenarios_report.md " + sec + "  ·  evidence/", name + ".mp4", o, accent=(120, 230, 160))
    tc = os.path.join(OUT, name + "_t.mp4"); oc = os.path.join(OUT, name + "_o.mp4")
    clip(t, 3.0, tc); clip(o, 2.5, oc)
    lst = os.path.join(OUT, name + "_list.txt")
    open(lst, "w").write("\n".join(["file '%s'" % p for p in (tc, src, oc)]) + "\n")
    final = os.path.join(OUT, name + "_final.mp4")
    r = subprocess.run([FF, "-y", "-f", "concat", "-safe", "0", "-i", lst,
                        "-c:v", "libx264", "-preset", "veryfast", "-crf", "25",
                        "-pix_fmt", "yuv420p", "-r", "12", "-movflags", "+faststart", final],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print("FAIL", name, r.stderr[-300:])
    else:
        print("OK", os.path.basename(final), os.path.getsize(final) // 1024, "KB")


for name, title, tech, hosts, sec in SCEN:
    finish(name, title, tech, hosts, sec)
