import json, os, subprocess, sys, shutil, time

PYW = "/mnt/c/Users/Nhan/AppData/Local/Programs/Python/Python311/python.exe"
REC = r"D:\securityonion\htools\rec.py"
FFMPEG = __import__("imageio_ffmpeg").get_ffmpeg_exe()
BASE = "/mnt/d/securityonion/demo"


def type_text(acts, t, text, cps=10.0):
    dt = 1.0 / cps
    for ch in text:
        acts.append({"at": round(t, 3), "do": "char", "value": ch})
        t += dt
    return t


def key(acts, t, name):
    acts.append({"at": round(t, 3), "do": "key", "value": name})
    return t


def line(acts, t, text, cps=10.0, enter_pause=0.25):
    t = type_text(acts, t, text, cps)
    t = key(acts, t + 0.05, "return")
    return t + enter_pause


def run(port, acts, name, fps=6.0, tail=2.0):
    if acts:
        acts.append({"at": round(max(a["at"] for a in acts) + tail, 3), "do": "none", "value": ""})
    acts.sort(key=lambda a: a["at"])
    outdir = os.path.join(BASE, name)
    if os.path.isdir(outdir):
        shutil.rmtree(outdir)
    os.makedirs(outdir)
    ap = os.path.join(BASE, name + ".json")
    json.dump(acts, open(ap, "w"))
    cmd = [PYW, REC, str(port), ap.replace("/mnt/d/", "D:/").replace("/", "\\"), outdir.replace("/mnt/d/", "D:\\").replace("/", "\\"), str(fps)]
    print("recording:", " ".join(cmd[:3]), "...")
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    print((r.stdout or "").strip()[-300:])
    if r.stderr.strip():
        print("STDERR:", r.stderr.strip()[-300:])
    lst = os.path.join(outdir, "list.txt")
    if os.path.exists(lst):
        txt = open(lst).read().replace("D:/securityonion/demo", "/mnt/d/securityonion/demo")
        open(lst, "w").write(txt)
    if not os.path.exists(lst):
        raise SystemExit("no frames recorded")
    mp4 = os.path.join(BASE, name + ".mp4")
    enc = [FFMPEG, "-y", "-f", "concat", "-safe", "0", "-i", lst,
           "-c:v", "libx264", "-preset", "veryfast", "-crf", "26",
           "-pix_fmt", "yuv420p", "-movflags", "+faststart", mp4]
    r2 = subprocess.run(enc, capture_output=True, text=True, timeout=900)
    if r2.returncode != 0:
        print("ENCODE FAIL", r2.stderr[-500:])
    else:
        print("video:", mp4, os.path.getsize(mp4) // 1024, "KB")
    return mp4