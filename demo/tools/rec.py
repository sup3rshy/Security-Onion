import sys, os, json, time, socket, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vnc
from PIL import Image


def pump(c, buf, w, h, timeout=0.04):
    """Read any pending framebuffer updates and blit into buf (BGRX)."""
    s = c.s
    s.settimeout(timeout)
    got = False
    stride = w * 4
    try:
        while True:
            mtype = vnc.recvn(s, 1)[0]
            if mtype == 0:
                vnc.recvn(s, 1)
                nrects = struct.unpack(">H", vnc.recvn(s, 2))[0]
                for _ in range(nrects):
                    x, y, rw, rh, enc = struct.unpack(">HHHHi", vnc.recvn(s, 12))
                    data = vnc.recvn(s, rw * rh * 4)
                    row = rw * 4
                    for r in range(rh):
                        off = (y + r) * stride + x * 4
                        buf[off:off + row] = data[r * row:(r + 1) * row]
                    got = True
            elif mtype == 1:
                vnc.recvn(s, 1); n = struct.unpack(">H", vnc.recvn(s, 2))[0]; vnc.recvn(s, 6 * n)
            elif mtype == 2:
                pass
            elif mtype == 3:
                vnc.recvn(s, 3); ln = struct.unpack(">I", vnc.recvn(s, 4))[0]; vnc.recvn(s, ln)
            else:
                break
    except (socket.timeout, TimeoutError):
        pass
    finally:
        s.settimeout(15)
    return got


def main():
    port = int(sys.argv[1]); apath = sys.argv[2]; outdir = sys.argv[3]; fps = float(sys.argv[4])
    vnc.PORT = port
    actions = json.load(open(apath))
    os.makedirs(outdir, exist_ok=True)
    c = vnc.Client()
    w, h = c.w, c.h
    buf = bytearray(w * h * 4)
    # prime with a full update
    c.s.sendall(struct.pack(">BBHHHH", 3, 0, 0, 0, w, h))
    for _ in range(40):
        if pump(c, buf, w, h, timeout=0.2):
            break
    print("connected %dx%d" % (w, h), flush=True)
    t0 = time.time(); idx = 0; n = 0; cap_times = []
    end_time = max([a["at"] for a in actions] + [0]) + 1.2
    next_cap = 0.0
    req = struct.pack(">BBHHHH", 3, 1, 0, 0, w, h)  # incremental full screen
    while True:
        now = time.time() - t0
        while idx < len(actions) and actions[idx]["at"] <= now:
            a = actions[idx]; idx += 1
            try:
                if a["do"] == "char":
                    ch = a["value"]
                    if ch in vnc.SHIFTED:
                        c.key(vnc.SPECIAL["shift"], True)
                        c.tap(ord(vnc.SHIFTED[ch]), delay=0.004)
                        c.key(vnc.SPECIAL["shift"], False)
                    else:
                        c.tap(ord(ch), delay=0.004)
                elif a["do"] == "key":
                    vnc.send_one(c, a["value"])
            except Exception as e:
                print("key err", repr(e)[:80], flush=True)
        if now >= next_cap:
            try:
                c.s.sendall(req)
                pump(c, buf, w, h, timeout=0.06)
                img = Image.frombytes("RGB", (w, h), bytes(buf), "raw", "BGRX")
                img.save(os.path.join(outdir, "f%05d.jpg" % n), quality=80)
                cap_times.append(time.time() - t0)
                n += 1
                next_cap += 1.0 / fps
                if next_cap < now:
                    next_cap = now + 1.0 / fps
            except Exception as e:
                print("cap err", repr(e)[:100], flush=True)
                time.sleep(0.1)
        if idx >= len(actions) and now >= end_time:
            break
        time.sleep(0.005)
    c.close()
    lines = []
    for i in range(n):
        dur = (cap_times[i + 1] - cap_times[i]) if i + 1 < n else 0.6
        lines.append("file '%s'" % os.path.join(outdir, "f%05d.jpg" % i).replace("\\", "/"))
        lines.append("duration %.3f" % max(dur, 0.02))
    lines.append("file '%s'" % os.path.join(outdir, "f%05d.jpg" % (n - 1)).replace("\\", "/"))
    open(os.path.join(outdir, "list.txt"), "w").write(chr(10).join(lines) + chr(10))
    print("frames: %d  duration: %.1fs" % (n, cap_times[-1] if n else 0), flush=True)


main()