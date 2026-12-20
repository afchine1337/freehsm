#!/usr/bin/env python3
# ===========================================================================
# Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
# SPDX-License-Identifier: Apache-2.0
# ===========================================================================
"""HSS/LMS verification vectors for tests/test_hss_kat.c and test_hss_backends.c.

Two sources:

  rfc8554-tc1, rfc8554-tc2
      RFC 8554 Appendix F, read from the RFC's text: two levels, SHA-256.
  sha256-192-*, shake256-*, shake256-192-*, sha256-w1, three-levels
      the SP 800-208 parameter sets, which RFC 8554 does not cover, signed
      here by a small deterministic signer (keys from RFC 8554 Appendix A,
      every seed and randomiser derived from the vector's name). The
      signer is the reference below, which verifies both RFC vectors before
      anything is written; the C test then checks the module agrees, and
      test_hss_backends checks OpenSSL's LMS agrees where it is built.

Each valid signature is followed by altered copies the reference rejects:
a changed message, C, y, path or signed public key, a wrong Nspk, q or
LM-OTS type, one byte short and one byte long. The script stops if the
reference does not give the verdict it writes.

One vector per line, fields separated by single spaces, `-` for an empty
message:

  V <name> <message> <public key> <signature> <1 accepted|0 rejected> <kind>

Usage:

  curl -fsSO https://www.rfc-editor.org/rfc/rfc8554.txt
  python3 scripts/gen_hss_vectors.py rfc8554.txt > tests/vectors/hss_kat.txt
"""
from __future__ import annotations

import hashlib
import re
import struct
import sys

D_PBLC, D_MESG, D_LEAF, D_INTR = 0x8080, 0x8181, 0x8282, 0x8383

# LM-OTS: type -> (hash, n, w, p, ls)
OTS = {}
def _ots(base, h, n, table):
    for i, (w, p, ls) in enumerate(table):
        OTS[base + i] = (h, n, w, p, ls)
_ots(1, "sha256", 32, [(1, 265, 7), (2, 133, 6), (4, 67, 4), (8, 34, 0)])
_ots(5, "sha256", 24, [(1, 200, 8), (2, 101, 6), (4, 51, 4), (8, 26, 0)])
_ots(9, "shake", 32, [(1, 265, 7), (2, 133, 6), (4, 67, 4), (8, 34, 0)])
_ots(13, "shake", 24, [(1, 200, 8), (2, 101, 6), (4, 51, 4), (8, 26, 0)])

# LMS: type -> (hash, m, h)
LMS = {}
for base, hname, m in ((5, "sha256", 32), (10, "sha256", 24), (15, "shake", 32), (20, "shake", 24)):
    for i, h in enumerate((5, 10, 15, 20, 25)):
        LMS[base + i] = (hname, m, h)


def H(hname, n, data):
    if hname == "sha256":
        return hashlib.sha256(data).digest()[:n]
    return hashlib.shake_256(data).digest(n)


def u32(x): return struct.pack(">I", x)
def u16(x): return struct.pack(">H", x)
def u8(x): return struct.pack(">B", x)


def coef(S, i, w):
    return ((1 << w) - 1) & (S[(i * w) // 8] >> (8 - (w * (i % (8 // w)) + w)))


def cksm(S, n, w, ls):
    s = 0
    for i in range((n * 8) // w):
        s += (1 << w) - 1 - coef(S, i, w)
    return u16((s << ls) & 0xFFFF)


def ots_sig_len(t):
    _, n, _, p, _ = OTS[t]
    return 4 + n + p * n


def lms_sig_len(lt, ot):
    _, m, h = LMS[lt]
    return 4 + ots_sig_len(ot) + 4 + h * m


def lms_pub_len(lt):
    return 4 + 4 + 16 + LMS[lt][1]


def ots_kc(I, q, otype, sig, msg):
    hname, n, w, p, ls = OTS[otype]
    if len(sig) != ots_sig_len(otype) or struct.unpack(">I", sig[:4])[0] != otype:
        return None
    C = sig[4:4 + n]
    y = sig[4 + n:]
    Q = H(hname, n, I + u32(q) + u16(D_MESG) + C + msg)
    QC = Q + cksm(Q, n, w, ls)
    z = b""
    for i in range(p):
        a = coef(QC, i, w)
        tmp = y[i * n:(i + 1) * n]
        for j in range(a, (1 << w) - 1):
            tmp = H(hname, n, I + u32(q) + u16(i) + u8(j) + tmp)
        z += tmp
    return H(hname, n, I + u32(q) + u16(D_PBLC) + z)


def lms_verify(pub, msg, sig):
    if len(pub) < 8:
        return False
    lt, ot = struct.unpack(">II", pub[:8])
    if lt not in LMS or ot not in OTS:
        return False
    hname, m, h = LMS[lt]
    if OTS[ot][0] != hname or OTS[ot][1] != m:
        return False
    if len(pub) != lms_pub_len(lt):
        return False
    I, T1 = pub[8:24], pub[24:]
    if len(sig) < 8:
        return False
    q = struct.unpack(">I", sig[:4])[0]
    sot = struct.unpack(">I", sig[4:8])[0]
    if sot != ot or len(sig) != lms_sig_len(lt, ot):
        return False
    osig = sig[4:4 + ots_sig_len(ot)]
    rest = sig[4 + ots_sig_len(ot):]
    if struct.unpack(">I", rest[:4])[0] != lt:
        return False
    if q >= (1 << h):
        return False
    path = rest[4:]
    Kc = ots_kc(I, q, ot, osig, msg)
    if Kc is None:
        return False
    node = (1 << h) + q
    tmp = H(hname, m, I + u32(node) + u16(D_LEAF) + Kc)
    i = 0
    while node > 1:
        pi = path[i * m:(i + 1) * m]
        if node & 1:
            tmp = H(hname, m, I + u32(node // 2) + u16(D_INTR) + pi + tmp)
        else:
            tmp = H(hname, m, I + u32(node // 2) + u16(D_INTR) + tmp + pi)
        node //= 2
        i += 1
    return tmp == T1


def hss_verify(pub, msg, sig):
    if len(pub) < 4 or len(sig) < 4:
        return False
    L = struct.unpack(">I", pub[:4])[0]
    if L < 1 or L > 8:
        return False
    nspk = struct.unpack(">I", sig[:4])[0]
    if nspk + 1 != L:
        return False
    key = pub[4:]
    off = 4
    for _ in range(nspk):
        if off + 8 > len(sig):
            return False
        ot = struct.unpack(">I", sig[off + 4:off + 8])[0]
        if ot not in OTS:
            return False
        lt_off = off + 4 + ots_sig_len(ot)
        if lt_off + 4 > len(sig):
            return False
        lt = struct.unpack(">I", sig[lt_off:lt_off + 4])[0]
        if lt not in LMS:
            return False
        sl = lms_sig_len(lt, ot)
        s = sig[off:off + sl]
        off += sl
        if off + 4 > len(sig):
            return False
        plt = struct.unpack(">I", sig[off:off + 4])[0]
        if plt not in LMS:
            return False
        pl = lms_pub_len(plt)
        p = sig[off:off + pl]
        off += pl
        if len(p) != pl or not lms_verify(key, p, s):
            return False
        key = p
    return lms_verify(key, msg, sig[off:])


# ---- deterministic signer (RFC 8554 Appendix A) ----------------------------
class LmsKey:
    def __init__(self, lt, ot, I, seed):
        self.lt, self.ot, self.I, self.seed = lt, ot, I, seed
        hname, m, h = LMS[lt]
        self.hname, self.m, self.h = hname, m, h
        self.q = 0
        leaves = [self._leaf(q) for q in range(1 << h)]
        self.nodes = {}
        for q in range(1 << h):
            self.nodes[(1 << h) + q] = H(hname, m, I + u32((1 << h) + q) + u16(D_LEAF) + leaves[q])
        for r in range((1 << h) - 1, 0, -1):
            self.nodes[r] = H(hname, m, I + u32(r) + u16(D_INTR) + self.nodes[2 * r] + self.nodes[2 * r + 1])

    def _x(self, q, i):
        hname, n = OTS[self.ot][0], OTS[self.ot][1]
        return H(hname, n, self.I + u32(q) + u16(i) + b"\xff" + self.seed)

    def _leaf(self, q):
        hname, n, w, p, ls = OTS[self.ot]
        z = b""
        for i in range(p):
            tmp = self._x(q, i)
            for j in range((1 << w) - 1):
                tmp = H(hname, n, self.I + u32(q) + u16(i) + u8(j) + tmp)
            z += tmp
        return H(hname, n, self.I + u32(q) + u16(D_PBLC) + z)

    def pub(self):
        return u32(self.lt) + u32(self.ot) + self.I + self.nodes[1]

    def sign(self, msg, C):
        hname, n, w, p, ls = OTS[self.ot]
        q = self.q
        self.q += 1
        Q = H(hname, n, self.I + u32(q) + u16(D_MESG) + C + msg)
        QC = Q + cksm(Q, n, w, ls)
        y = b""
        for i in range(p):
            a = coef(QC, i, w)
            tmp = self._x(q, i)
            for j in range(a):
                tmp = H(hname, n, self.I + u32(q) + u16(i) + u8(j) + tmp)
            y += tmp
        path = b""
        node = (1 << self.h) + q
        while node > 1:
            path += self.nodes[node ^ 1]
            node //= 2
        return u32(q) + u32(self.ot) + C + y + u32(self.lt) + path


# ---- RFC 8554 Appendix F parsing -------------------------------------------
def rfc_hex(text, start, end):
    s = text.index(start)
    e = text.index(end, s)
    out = []
    for line in text[s:e].splitlines():
        if line.startswith("RFC 8554") or line.startswith("McGrew"):
            continue
        line = re.sub(r"\|.*\|", "", line)
        line = line.split("#")[0]
        for tok in line.split():
            if re.fullmatch(r"[0-9a-f]{2,}", tok) and len(tok) % 2 == 0:
                out.append(tok)
    return bytes.fromhex("".join(out))


def rfc_cases(path):
    text = open(path, encoding="ascii").read()
    t1 = (rfc_hex(text, "Test Case 1 Public Key", "Test Case 1 Message"),
          rfc_hex(text, "Test Case 1 Message", "Test Case 1 Signature"),
          rfc_hex(text, "Test Case 1 Signature", "Test Case 2 Private Key"))
    t2 = (rfc_hex(text, "Test Case 2 Public Key", "Test Case 2 Message"),
          rfc_hex(text, "Test Case 2 Message", "Test Case 2 Signature"),
          rfc_hex(text, "Test Case 2 Signature", "Acknowledgements"))
    return t1, t2




def hss_sign(keys, msg, name):
    """L = len(keys) levels; each signs the next level's public key."""
    out = u32(len(keys) - 1)
    for i in range(len(keys) - 1):
        C = H("sha256", 32, b"C" + name.encode() + u8(i))[:OTS[keys[i].ot][1]]
        out += keys[i].sign(keys[i + 1].pub(), C) + keys[i + 1].pub()
    last = keys[-1]
    C = H("sha256", 32, b"C" + name.encode() + b"last")[:OTS[last.ot][1]]
    return out + last.sign(msg, C)


def make_keys(name, types, skip=0):
    keys = []
    for lvl, (lt, ot) in enumerate(types):
        seed = H("sha256", 32, b"seed" + name.encode() + u8(lvl))[:OTS[ot][1]]
        I = H("sha256", 32, b"I" + name.encode() + u8(lvl))[:16]
        keys.append(LmsKey(lt, ot, I, seed))
    keys[-1].q = skip  # a leaf other than the first
    return keys


def last_lms_offset(sig):
    """Offset of the bottom LMS signature in an HSS signature."""
    nspk = struct.unpack(">I", sig[:4])[0]
    off = 4
    for _ in range(nspk):
        ot = struct.unpack(">I", sig[off + 4:off + 8])[0]
        lt = struct.unpack(">I", sig[off + 4 + ots_sig_len(ot):off + 8 + ots_sig_len(ot)])[0]
        off += lms_sig_len(lt, ot)
        plt = struct.unpack(">I", sig[off:off + 4])[0]
        off += lms_pub_len(plt)
    return off, nspk


def flip(b, i):
    b = bytearray(b)
    b[i] ^= 0x01
    return bytes(b)


def variants(pub, msg, sig):
    off, nspk = last_lms_offset(sig)
    ot = struct.unpack(">I", sig[off + 4:off + 8])[0]
    n = OTS[ot][1]
    yield "modified-message", (flip(msg, len(msg) - 1) if msg else b"\x00"), sig
    yield "modified-C", msg, flip(sig, off + 8)
    yield "modified-y", msg, flip(sig, off + 8 + n + 3)
    yield "modified-path", msg, flip(sig, len(sig) - 1)
    if nspk:
        # the T[1] of the second level's public key, inside the signature
        lt0 = struct.unpack(">I", sig[8 + ots_sig_len(struct.unpack(">I", sig[8:12])[0]):][:4])[0]
        p1 = 4 + lms_sig_len(lt0, struct.unpack(">I", sig[8:12])[0])
        yield "modified-signed-key", msg, flip(sig, p1 + 30)
    yield "wrong-nspk", msg, u32(nspk + 1) + sig[4:]
    lt = struct.unpack(">I", sig[off + 4 + ots_sig_len(ot):off + 8 + ots_sig_len(ot)])[0]
    yield "q-out-of-range", msg, sig[:off] + u32(1 << LMS[lt][2]) + sig[off + 4:]
    other = ot + 1 if (ot % 4) else ot - 1  # same hash and n, other w
    yield "wrong-ots-type", msg, sig[:off + 4] + u32(other) + sig[off + 8:]
    yield "too-small", msg, sig[:-1]
    yield "too-large", msg, sig + b"\x00"


SETS = [
    # name, [(lms type, ots type) per level, top first], leaf, message
    ("sha256-192-h5-w8", [(10, 8)], 2, b"SP 800-208 SHA-256/192, one level"),
    ("shake256-h5-w4", [(15, 11)], 0, b""),
    ("shake256-192-h5-w2", [(20, 14)], 7, b"SP 800-208 SHAKE256/192, one level"),
    ("sha256-h5-w1", [(5, 1)], 31, b"RFC 8554 LMOTS_SHA256_N32_W1, last leaf"),
    ("three-levels", [(5, 2), (20, 15), (10, 8)], 1, b"three levels, three parameter sets"),
]


def line(name, msg, pub, sig, ok, kind):
    if hss_verify(pub, msg, sig) != ok:
        sys.exit(f"reference disagrees on {name} {kind}")
    m = msg.hex() if msg else "-"
    return f"V {name} {m} {pub.hex()} {sig.hex()} {1 if ok else 0} {kind}"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    cases = []
    for i, (pub, msg, sig) in enumerate(rfc_cases(sys.argv[1]), 1):
        if not hss_verify(pub, msg, sig):
            sys.exit(f"RFC 8554 test case {i} does not verify: the reference is wrong")
        cases.append((f"rfc8554-tc{i}", pub, msg, sig))
    for name, types, skip, msg in SETS:
        keys = make_keys(name, types, skip)
        pub = u32(len(keys)) + keys[0].pub()
        cases.append((name, pub, msg, hss_sign(keys, msg, name)))
    out = ["# HSS/LMS verification vectors, generated by scripts/gen_hss_vectors.py:",
           "# RFC 8554 Appendix F test cases 1 and 2, and the SP 800-208 parameter",
           "# sets signed by the script's reference signer. Format: see the script."]
    for name, pub, msg, sig in cases:
        out.append(line(name, msg, pub, sig, True, "valid"))
        for kind, m2, s2 in variants(pub, msg, sig):
            out.append(line(name, m2, pub, s2, False, kind))
    print("\n".join(out))


if __name__ == "__main__":
    main()
