#!/usr/bin/env python3
"""Print an AmneziaWG decoy (I1) that looks like a real DNS query or QUIC v1 Initial.

AmneziaWG clients can send up to five unencrypted packets (I1-I5) before the
WireGuard handshake so the start of a UDP flow resembles a permitted protocol.
Every client should receive its own value because a static value shared across
all clients creates a fingerprint.

Modes:
    dns  (default)  Real UDP DNS query with CPS <r 2> random transaction ID.
    quic            RFC 9001 QUIC v1 Initial packet carrying a TLS 1.3
                    ClientHello with an unblocked SNI (standard library only).

Usage:
    awg-decoy.py                          one random DNS decoy
    awg-decoy.py --mode quic              one random QUIC v1 Initial decoy
    awg-decoy.py --domain example.com     fixed domain
    awg-decoy.py --list                   show the domain pool
    awg-decoy.py --selftest               verify DNS and QUIC round-trip decode
"""
import argparse
import hashlib
import hmac
import random
import re
import struct
import sys

# High-traffic public domains suitable as plausible decoys.
DNS_POOL = [
    "ya.ru", "yandex.ru", "dzen.ru", "vk.com", "ok.ru", "mail.ru",
    "gosuslugi.ru", "sberbank.ru", "avito.ru", "ozon.ru", "wildberries.ru",
    "rbc.ru", "kinopoisk.ru", "hh.ru", "2gis.ru", "mos.ru",
]
QUIC_POOL = [
    "ya.ru", "yandex.ru", "vk.com", "ozon.ru", "avito.ru", "dzen.ru",
    "7-zip.org", "www.wikipedia.org",
]
QTYPES = {"A": 1, "AAAA": 28}

# RFC 9001 section 5.2 - QUIC v1 initial salt
QUIC_V1_INITIAL_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")


# ============================================================================
# DNS DECOY BUILDER & DECODER
# ============================================================================

def qname(domain):
    out = b""
    for label in domain.strip(".").split("."):
        raw = label.encode("ascii")
        if not 0 < len(raw) < 64:
            raise ValueError("bad DNS label: %r" % label)
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(domain, qtype="A", edns=False):
    """DNS message without the 2-byte transaction id (flags onward)."""
    msg = struct.pack(">HHHHH", 0x0100, 1, 0, 0, 1 if edns else 0)
    msg += qname(domain) + struct.pack(">HH", QTYPES[qtype], 1)
    if edns:
        # OPT pseudo-record: root name, TYPE 41, UDP payload size 1232, TTL 0
        msg += b"\x00" + struct.pack(">HHIH", 41, 1232, 0, 0)
    return msg


def cps_dns(domain, qtype="A", edns=False):
    return "<r 2><b 0x%s>" % build_query(domain, qtype, edns).hex()


def parse_cps_dns(value):
    """Rebuild the DNS datagram from our CPS string (transaction id = 0)."""
    m = re.fullmatch(r"<r 2><b 0x([0-9a-f]+)>", value)
    if not m:
        raise ValueError("unexpected DNS CPS shape")
    return b"\x00\x00" + bytes.fromhex(m.group(1))


def decode_dns(datagram):
    """Minimal DNS query decoder, independent of the builder."""
    txid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", datagram[:12])
    pos, labels = 12, []
    while datagram[pos]:
        n = datagram[pos]
        labels.append(datagram[pos + 1:pos + 1 + n].decode("ascii"))
        pos += 1 + n
    pos += 1
    qtype, qclass = struct.unpack(">HH", datagram[pos:pos + 4])
    pos += 4
    return {
        "txid": txid, "flags": flags, "qd": qd, "an": an, "ns": ns, "ar": ar,
        "name": ".".join(labels), "qtype": qtype, "qclass": qclass,
        "tail": datagram[pos:],
    }


# ============================================================================
# PURE-PYTHON AES-128 + GCM + HKDF-SHA256 FOR RFC 9001 QUIC V1 INITIAL
# ============================================================================

_SBOX = (
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
)
_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36)


def _xtime(a):
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else (a << 1)


def _aes128_expand_key(key):
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(w[i - 1])
        if i % 4 == 0:
            temp = [_SBOX[b] for b in temp[1:] + temp[:1]]
            temp[0] ^= _RCON[i // 4]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    return [bytes(sum(w[r:r + 4], [])) for r in range(0, 44, 4)]


def _aes128_encrypt_block(rk, block):
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for r in range(1, 11):
        s = [_SBOX[b] for b in s]
        # ShiftRows (column-major state)
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if r < 10:
            ns = [0] * 16
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                ns[c] = a0 ^ t ^ _xtime(a0 ^ a1)
                ns[c + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
                ns[c + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
                ns[c + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
            s = ns
        k = rk[r]
        s = [s[i] ^ k[i] for i in range(16)]
    return bytes(s)


def _gf128_mul(x, y):
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        lsb = v & 1
        v >>= 1
        if lsb:
            v ^= 0xe1000000000000000000000000000000
    return z


def _ghash(h_int, aad, ct):
    y = 0
    for data in (aad, ct):
        rem = len(data) % 16
        padded = data + (b"\x00" * (16 - rem) if rem else b"")
        for i in range(0, len(padded), 16):
            y = _gf128_mul(y ^ int.from_bytes(padded[i:i + 16], "big"), h_int)
    lengths = struct.pack(">QQ", len(aad) * 8, len(ct) * 8)
    y = _gf128_mul(y ^ int.from_bytes(lengths, "big"), h_int)
    return y.to_bytes(16, "big")


def _aes128_gcm_crypt(key, iv, data, aad, encrypt=True):
    rk = _aes128_expand_key(key)
    h_int = int.from_bytes(_aes128_encrypt_block(rk, b"\x00" * 16), "big")
    j0 = iv + b"\x00\x00\x00\x01"
    ctr = int.from_bytes(j0, "big")
    out = bytearray()
    for i in range(0, len(data), 16):
        ctr = (ctr & ~0xffffffff) | (((ctr & 0xffffffff) + 1) & 0xffffffff)
        ks = _aes128_encrypt_block(rk, ctr.to_bytes(16, "big"))
        chunk = data[i:i + 16]
        out.extend(a ^ b for a, b in zip(chunk, ks))
    ct = bytes(out) if encrypt else data
    tag_mask = _aes128_encrypt_block(rk, j0)
    tag = bytes(a ^ b for a, b in zip(_ghash(h_int, aad, ct), tag_mask))
    return bytes(out), tag


def _hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand_label(secret, label, length):
    full_label = b"tls13 " + label
    hkdf_label = struct.pack(">HB", length, len(full_label)) + full_label + b"\x00"
    out = b""
    prev = b""
    counter = 1
    while len(out) < length:
        prev = hmac.new(secret, prev + hkdf_label + bytes([counter]), hashlib.sha256).digest()
        out += prev
        counter += 1
    return out[:length]


def _quic_initial_keys(dcid):
    initial_secret = _hkdf_extract(QUIC_V1_INITIAL_SALT, dcid)
    client_secret = _hkdf_expand_label(initial_secret, b"client in", 32)
    key = _hkdf_expand_label(client_secret, b"quic key", 16)
    iv = _hkdf_expand_label(client_secret, b"quic iv", 12)
    hp = _hkdf_expand_label(client_secret, b"quic hp", 16)
    return key, iv, hp


def _quic_varint(n):
    if n < 64:
        return struct.pack(">B", n)
    if n < 16384:
        return struct.pack(">H", 0x4000 | n)
    raise ValueError("varint too large: %d" % n)


def _build_tls13_client_hello(domain, rng):
    sni_bytes = domain.encode("ascii")
    sni_entry = b"\x00" + struct.pack(">H", len(sni_bytes)) + sni_bytes
    sni_ext_data = struct.pack(">H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack(">HH", 0x0000, len(sni_ext_data)) + sni_ext_data

    # supported_versions = TLS 1.3 (0x0304)
    ext_ver = struct.pack(">HHBH", 0x002b, 3, 2, 0x0304)
    # ALPN = h3
    alpn_list = b"\x02h3"
    ext_alpn = struct.pack(">HHH", 0x0010, len(alpn_list) + 2, len(alpn_list)) + alpn_list
    # supported_groups = x25519 (0x001d)
    ext_groups = struct.pack(">HHHH", 0x000a, 4, 2, 0x001d)
    # key_share = 32 random bytes for x25519
    pub_share = bytes(rng.getrandbits(8) for _ in range(32))
    ks_entry = struct.pack(">HH", 0x001d, 32) + pub_share
    ext_ks = struct.pack(">HHH", 0x0033, len(ks_entry) + 2, len(ks_entry)) + ks_entry
    # signature_algorithms
    sig_algs = struct.pack(">HHH", 0x0403, 0x0804, 0x0401)
    ext_sig = struct.pack(">HHH", 0x000d, len(sig_algs) + 2, len(sig_algs)) + sig_algs
    # quic_transport_parameters (0x0039) minimal valid params
    qtp = b"\x01\x04\x80\x00\x75\x30\x04\x04\x80\x10\x00\x00"
    ext_qtp = struct.pack(">HH", 0x0039, len(qtp)) + qtp

    exts = ext_sni + ext_ver + ext_alpn + ext_groups + ext_sig + ext_ks + ext_qtp
    client_random = bytes(rng.getrandbits(8) for _ in range(32))
    ciphers = struct.pack(">HHH", 0x1301, 0x1302, 0x1303)
    body = (
        b"\x03\x03"
        + client_random
        + b"\x00"  # empty legacy session_id (QUIC TLS 1.3)
        + struct.pack(">H", len(ciphers)) + ciphers
        + b"\x01\x00"  # compression_methods = null
        + struct.pack(">H", len(exts)) + exts
    )
    return b"\x01" + len(body).to_bytes(3, "big") + body


def build_quic_initial(domain, rng, target_len=1200):
    """Build a valid RFC 9001 QUIC v1 Initial packet with the given SNI."""
    dcid = bytes(rng.getrandbits(8) for _ in range(8))
    scid = bytes(rng.getrandbits(8) for _ in range(8))
    ch = _build_tls13_client_hello(domain, rng)
    # CRYPTO frame: type=0x06, offset=0, length=varint, data=ch
    crypto_frame = b"\x06\x00" + _quic_varint(len(ch)) + ch

    # Header before Length: first_byte(1) + version(4) + dcid_len(1)+8 + scid_len(1)+8 + token_len(1)
    # Packet Number is 2 bytes (pn=0) -> first byte low 2 bits = 0x01
    first_byte = 0xc1  # Long Header (1), Fixed Bit (1), Initial (00), Reserved (00), PN len 2 (01)
    hdr_prefix = (
        bytes([first_byte])
        + struct.pack(">I", 0x00000001)
        + bytes([len(dcid)]) + dcid
        + bytes([len(scid)]) + scid
        + b"\x00"  # token length = 0
    )
    pn_bytes = b"\x00\x00"
    # Pad plaintext with PADDING frames (0x00) to reach RFC 9000 min 1200-byte datagram
    payload_len = max(len(crypto_frame), target_len - len(hdr_prefix) - 2 - len(pn_bytes) - 16)
    plaintext = crypto_frame + b"\x00" * (payload_len - len(crypto_frame))
    length_field = _quic_varint(len(pn_bytes) + len(plaintext) + 16)
    aad = hdr_prefix + length_field + pn_bytes

    key, iv, hp = _quic_initial_keys(dcid)
    ct, tag = _aes128_gcm_crypt(key, iv, plaintext, aad, encrypt=True)
    enc_payload = ct + tag

    # Header protection (RFC 9001 section 5.4.1): sample starts 4 bytes after PN start
    sample = (pn_bytes + enc_payload)[4:20]
    hp_rk = _aes128_expand_key(hp)
    mask = _aes128_encrypt_block(hp_rk, sample)
    prot_first = first_byte ^ (mask[0] & 0x0f)
    prot_pn = bytes(pn_bytes[i] ^ mask[1 + i] for i in range(2))

    return bytes([prot_first]) + hdr_prefix[1:] + length_field + prot_pn + enc_payload


def decode_quic_initial(pkt):
    """Decrypt a QUIC v1 Initial packet and extract the TLS 1.3 SNI."""
    if len(pkt) < 1200:
        raise ValueError("QUIC Initial shorter than 1200 bytes: %d" % len(pkt))
    version = struct.unpack(">I", pkt[1:5])[0]
    if version != 1:
        raise ValueError("unexpected QUIC version: %#x" % version)
    dcid_len = pkt[5]
    dcid = pkt[6:6 + dcid_len]
    pos = 6 + dcid_len
    scid_len = pkt[pos]
    pos += 1 + scid_len
    tok_len = pkt[pos]
    pos += 1 + tok_len
    # 2-byte varint length
    if pkt[pos] & 0xc0 == 0x40:
        pkt_len = struct.unpack(">H", pkt[pos:pos + 2])[0] & 0x3fff
        pos += 2
    else:
        pkt_len = pkt[pos]
        pos += 1

    key, iv, hp = _quic_initial_keys(dcid)
    sample = pkt[pos + 4:pos + 20]
    mask = _aes128_encrypt_block(_aes128_expand_key(hp), sample)
    first_byte = pkt[0] ^ (mask[0] & 0x0f)
    pn_len = (first_byte & 0x03) + 1
    pn_bytes = bytes(pkt[pos + i] ^ mask[1 + i] for i in range(pn_len))
    aad = bytes([first_byte]) + pkt[1:pos] + pn_bytes
    ct_and_tag = pkt[pos + pn_len:pos + pkt_len]
    ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]

    pn_val = int.from_bytes(pn_bytes, "big")
    nonce = bytes(iv[i] ^ (pn_val.to_bytes(12, "big")[i]) for i in range(12))
    pt, calc_tag = _aes128_gcm_crypt(key, nonce, ct, aad, encrypt=False)
    if calc_tag != tag:
        raise ValueError("QUIC Initial AEAD tag mismatch")

    # Parse CRYPTO frame (0x06, offset 0x00, varint len) -> TLS ClientHello -> SNI
    if pt[0] != 0x06 or pt[1] != 0x00:
        raise ValueError("missing CRYPTO frame")
    fpos = 2
    if pt[fpos] & 0xc0 == 0x40:
        flen = struct.unpack(">H", pt[fpos:fpos + 2])[0] & 0x3fff
        fpos += 2
    else:
        flen = pt[fpos]
        fpos += 1
    ch = pt[fpos:fpos + flen]
    if ch[0] != 0x01:
        raise ValueError("not a TLS ClientHello")
    cpos = 4 + 2 + 32  # handshake hdr + legacy_version + random
    sid_len = ch[cpos]
    cpos += 1 + sid_len
    cs_len = struct.unpack(">H", ch[cpos:cpos + 2])[0]
    cpos += 2 + cs_len
    cm_len = ch[cpos]
    cpos += 1 + cm_len
    ext_end = cpos + 2 + struct.unpack(">H", ch[cpos:cpos + 2])[0]
    cpos += 2
    sni = None
    while cpos < ext_end:
        etype, elen = struct.unpack(">HH", ch[cpos:cpos + 4])
        cpos += 4
        if etype == 0x0000:
            nlen = struct.unpack(">H", ch[cpos + 3:cpos + 5])[0]
            sni = ch[cpos + 5:cpos + 5 + nlen].decode("ascii")
            break
        cpos += elen
    return {"version": version, "length": len(pkt), "sni": sni}


def cps_quic(domain, rng):
    return "<b 0x%s>" % build_quic_initial(domain, rng).hex()


# ============================================================================
# SELFTEST & CLI
# ============================================================================

def selftest():
    for domain in DNS_POOL:
        for qt in QTYPES:
            for edns in (False, True):
                d = decode_dns(parse_cps_dns(cps_dns(domain, qt, edns)))
                assert d["name"] == domain and d["qtype"] == QTYPES[qt] and d["qclass"] == 1, d
                assert d["flags"] == 0x0100 and d["qd"] == 1 and d["an"] == d["ns"] == 0, d
                assert d["ar"] == (1 if edns else 0), d
                assert d["tail"] == (b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00" if edns else b""), d
    rng = random.Random(42)
    for domain in QUIC_POOL:
        pkt = build_quic_initial(domain, rng)
        info = decode_quic_initial(pkt)
        assert info["version"] == 1 and info["length"] == 1200 and info["sni"] == domain, info
    print(
        "selftest ok: %d DNS domains x %d qtypes x 2 styles + %d QUIC v1 Initial domains"
        % (len(DNS_POOL), len(QTYPES), len(QUIC_POOL))
    )


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--mode", choices=("dns", "quic"), default="dns", help="decoy protocol (default: dns)")
    p.add_argument("--domain", help="fixed domain instead of a random pool entry")
    p.add_argument("--qtype", choices=sorted(QTYPES), help="DNS only: default random A (80%%) or AAAA")
    p.add_argument("--style", choices=("plain", "edns"), help="DNS only: default random")
    p.add_argument("--seed", type=int, help="make the random choices repeatable")
    p.add_argument("--list", action="store_true", help="print the domain pool for the selected mode")
    p.add_argument("--selftest", action="store_true")
    a = p.parse_args()
    if a.list:
        print("\n".join(QUIC_POOL if a.mode == "quic" else DNS_POOL))
        return 0
    if a.selftest:
        selftest()
        return 0
    rng = random.Random(a.seed) if a.seed is not None else random.SystemRandom()
    if a.mode == "quic":
        domain = a.domain or rng.choice(QUIC_POOL)
        print(cps_quic(domain, rng))
        return 0
    domain = a.domain or rng.choice(DNS_POOL)
    qtype = a.qtype or ("A" if rng.random() < 0.8 else "AAAA")
    edns = (a.style == "edns") if a.style else rng.random() < 0.5
    print(cps_dns(domain, qtype, edns))
    return 0


if __name__ == "__main__":
    sys.exit(main())
