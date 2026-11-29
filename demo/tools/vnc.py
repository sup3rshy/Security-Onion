import sys, socket, struct, zlib, time, os

HOST = os.environ.get("VNC_HOST", "127.0.0.1")
PORT = int(os.environ.get("VNC_PORT", "5901"))

def recvn(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise EOFError("socket closed (%d/%d)" % (len(b), n))
        b += c
    return b

class Client:
    def __init__(self):
        self.s = socket.create_connection((HOST, PORT), timeout=15)
        self.s.settimeout(15)
        self._handshake()

    def _handshake(self):
        s = self.s
        ver = recvn(s, 12).decode()
        if ver.startswith("RFB 003."):
            minor = int(ver[8:11])
        else:
            raise RuntimeError("bad version %r" % ver)
        s.sendall(b"RFB 003.008\n" if minor >= 8 else b"RFB 003.003\n")
        if minor >= 7:
            n = recvn(s, 1)[0]
            types = list(recvn(s, n))
            if 1 in types:
                chosen = 1  # None
            elif 2 in types:
                raise RuntimeError("server wants VNC auth (password) - types=%s" % types)
            else:
                raise RuntimeError("no supported auth, types=%s" % types)
            s.sendall(bytes([chosen]))
        else:
            sectype = struct.unpack(">I", recvn(s, 4))[0]
            if sectype != 1:
                raise RuntimeError("unsupported security type %d" % sectype)
        if minor >= 8:
            res = struct.unpack(">I", recvn(s, 4))[0]
            if res != 0:
                raise RuntimeError("security result failed %d" % res)
        s.sendall(b"\x01")  # shared
        w, h, pfb = struct.unpack(">HH", recvn(s, 4)) + (None,)
        self.w, self.h = w, h
        # pixel format (16 bytes)
        self.pf = recvn(s, 16)
        namelen = struct.unpack(">I", recvn(s, 4))[0]
        self.name = recvn(s, namelen).decode(errors="replace")
        # set explicit 32bpp truecolour, little endian, BGRX
        pf = struct.pack(">BBBBHHHBBBxxx", 32, 24, 0, 1, 255, 255, 255, 16, 8, 0)
        s.sendall(b"\x00\x00\x00\x00" + pf)
        # encodings: Raw only
        s.sendall(struct.pack(">BBH", 2, 0, 1) + struct.pack(">i", 0))

    def request(self, incremental=0, box=None):
        x = y = 0
        w, h = self.w, self.h
        if box:
            x, y, w, h = box
        self.s.sendall(struct.pack(">BBHHHH", 3, incremental, x, y, w, h))

    def read_rects(self, timeout=6.0):
        """Collect one full framebuffer, returns (w, h, BGRX bytes)."""
        s = self.s
        buf = bytearray(self.w * self.h * 4)
        got = 0
        deadline = time.time() + timeout
        while True:
            try:
                mtype = recvn(s, 1)[0]
            except (socket.timeout, EOFError):
                break
            if mtype == 0:
                recvn(s, 1)
                nrects = struct.unpack(">H", recvn(s, 2))[0]
                for _ in range(nrects):
                    x, y, w, h, enc = struct.unpack(">HHHHi", recvn(s, 12))
                    if enc != 0:
                        raise RuntimeError("unexpected encoding %d" % enc)
                    data = recvn(s, w * h * 4)
                    # blit into buffer (stride = self.w)
                    row = w * 4
                    dst_stride = self.w * 4
                    for r in range(h):
                        off = (y + r) * dst_stride + x * 4
                        buf[off:off + row] = data[r * row:(r + 1) * row]
                    got += 1
                if got:
                    return self.w, self.h, bytes(buf)
            elif mtype == 1:
                recvn(s, 1); n = struct.unpack(">H", recvn(s, 2))[0]
                recvn(s, 6 * n)
            elif mtype == 2:
                pass
            elif mtype == 3:
                recvn(s, 3); ln = struct.unpack(">I", recvn(s, 4))[0]; recvn(s, ln)
            else:
                raise RuntimeError("unknown server message %d" % mtype)
            if got:
                return self.w, self.h, bytes(buf)
            if time.time() > deadline:
                break
        raise RuntimeError("no framebuffer update received")

    def key(self, keysym, down):
        self.s.sendall(struct.pack(">BBHI", 4, 1 if down else 0, 0, keysym))

    def tap(self, keysym, delay=0.06):
        self.key(keysym, True); time.sleep(delay)
        self.key(keysym, False); time.sleep(delay)

    def close(self):
        try:
            self.s.close()
        except Exception:
            pass


SPECIAL = {
    "return": 0xFF0D, "enter": 0xFF0D, "escape": 0xFF1B, "esc": 0xFF1B,
    "tab": 0xFF09, "backspace": 0xFF08, "space": 0x20,
    "up": 0xFF52, "down": 0xFF54, "left": 0xFF51, "right": 0xFF53,
    "home": 0xFF50, "end": 0xFF57, "pageup": 0xFF55, "pagedown": 0xFF56,
    "insert": 0xFF63, "delete": 0xFFFF,
    "ctrl": 0xFFE3, "shift": 0xFFE1, "alt": 0xFFE9, "super": 0xFFEB,
    "f1": 0xFFBE, "f2": 0xFFBF, "f3": 0xFFC0, "f4": 0xFFC1,
    "f5": 0xFFC2, "f6": 0xFFC3, "f7": 0xFFC4, "f8": 0xFFC5,
    "f10": 0xFFC7, "f11": 0xFFC8, "f12": 0xFFC9,
}

def ks(tok):
    t = tok.lower()
    if t in SPECIAL:
        return SPECIAL[t]
    if len(tok) == 1:
        o = ord(tok)
        return o
    raise ValueError("unknown key token %r" % tok)

def write_png(path, w, h, bgrx):
    rows = bytearray()
    for y in range(h):
        rows.append(0)
        base = y * w * 4
        for x in range(w):
            i = base + x * 4
            rows.append(bgrx[i + 2])
            rows.append(bgrx[i + 1])
            rows.append(bgrx[i])
    comp = zlib.compress(bytes(rows), 6)
    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", comp) + chunk(b"IEND", b"")
    with open(path, "wb") as f:
        f.write(png)

def grab(c, attempts=3, timeout=8.0):
    last = None
    for _ in range(attempts):
        try:
            c.request(0)
            return c.read_rects(timeout=timeout)
        except RuntimeError as e:
            last = e
            time.sleep(0.6)
    raise last


SHIFTED = {ch.upper(): ch for ch in "abcdefghijklmnopqrstuvwxyz"}
SHIFTED.update({'!': '1', '@': '2', '#': '3', '$': '4', '%': '5', '^': '6', '&': '7',
                '*': '8', '(': '9', ')': '0', '_': '-', '+': '=', '{': '[', '}': ']',
                '|': chr(92), ':': ';', '"': chr(39), '<': ',', '>': '.', '?': '/',
                '~': chr(96)})


def type_char(c, ch):
    if ch in SHIFTED:
        c.key(SPECIAL["shift"], True)
        time.sleep(0.03)
        c.tap(ord(SHIFTED[ch]), delay=0.05)
        c.key(SPECIAL["shift"], False)
        time.sleep(0.03)
    else:
        c.tap(ord(ch), delay=0.14)


def send_one(c, tok):
    if "+" in tok[1:] and len(tok) > 1 and tok[0].isalpha():
        parts = tok.split("+")
        for p in parts[:-1]:
            c.key(ks(p), True)
        c.tap(ks(parts[-1]))
        for p in reversed(parts[:-1]):
            c.key(ks(p), False)
    else:
        c.tap(ks(tok))


def main():
    args = sys.argv[1:]
    global PORT
    if args and args[0].isdigit():
        PORT = int(args.pop(0))
    if not args:
        print("usage: vnc.py shot <png> | keyshot <png> <tok,...> | keys <tok...> | type <text> | info")
        return 2
    cmd = args[0]

    if cmd == "keyshot":
        png = args[1]
        toks = []
        for a in args[2:]:
            toks.extend([t for t in a.split(",") if t])
        i = 0
        for attempt in range(1, 10):
            try:
                c = Client()
            except Exception as e:
                print("connect retry %d: %r" % (attempt, e))
                time.sleep(0.8)
                continue
            try:
                while i < len(toks):
                    send_one(c, toks[i])
                    i += 1
                time.sleep(0.35)
                w, h, buf = grab(c)
                write_png(png, w, h, buf)
                print("keyshot ok attempt=%d %dx%d -> %s (toks=%d)" % (attempt, w, h, png, len(toks)))
                return 0
            except Exception as e:
                print("mid-retry %d at tok %d/%d: %r" % (attempt, i, len(toks), e))
                time.sleep(0.8)
            finally:
                c.close()
        print("keyshot FAILED")
        return 1

    c = Client()
    try:
        if cmd == "info":
            print("server=%r size=%dx%d" % (c.name, c.w, c.h))
        elif cmd == "shot":
            w, h, buf = grab(c)
            write_png(args[1], w, h, buf)
            print("shot %dx%d -> %s" % (w, h, args[1]))
        elif cmd == "keys":
            for tok in args[1:]:
                send_one(c, tok)
            print("sent %d tokens" % (len(args) - 1))
        elif cmd == "type":
            for ch in args[1]:
                type_char(c, ch)
            print("typed %d chars" % len(args[1]))
        else:
            print("unknown cmd")
            return 2
    finally:
        c.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
