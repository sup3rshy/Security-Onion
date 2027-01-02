#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""XOR shellcode (BYOSI loader) de khong con bytes plaintext tren HTTP/dinh dang.

Dung:
  python3 xor_pack.py <in.bin> [out]
  -> out mac dinh: <in>.xor
Key phai khop XOR_KEY trong bun_loader.js / deno_loader.js ("S7K3y-2026").
"""
import sys

KEY = b"S7K3y-2026"


def xor(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    src = sys.argv[1]
    dst = sys.argv[2] if len(sys.argv) > 2 else src + ".xor"
    data = open(src, "rb").read()
    out = xor(data, KEY)
    open(dst, "wb").write(out)
    print(f"{src} ({len(data)} B) -> {dst} ({len(out)} B), key={KEY!r}")
    # roundtrip check
    assert xor(out, KEY) == data
    return 0


if __name__ == "__main__":
    sys.exit(main())
