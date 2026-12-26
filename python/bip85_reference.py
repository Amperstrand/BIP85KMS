#!/usr/bin/env python3
"""
Independent Python reference of what bip85kms derives — STANDARD LIBRARY ONLY.

This is NOT a port of the TypeScript code and it shares nothing with it. It is
written from the standards themselves (BIP-39, BIP-32, BIP-85, NIP-06, NIP-19,
RFC 7748, RFC 8032, the OpenSSH key format, the age specification) with only
`hashlib` and `hmac` for cryptography, so that agreement between the two is
real evidence and not a shared bug. test_reference.py runs it against the same
committed vectors:

    python3 python/test_reference.py            (npm run test:reference)

It can also check a conwrt client — or anything else that claims to implement
`conwrt-bip85-v1` — against the golden file:

    python3 python/bip85_reference.py --selftest

The project's own CONVENTIONS implemented here (index rule, purpose table,
key-type mappings) are specified in docs/SCHEME.md; the standards are cited in
comments next to each function.

Never feed this a real mnemonic on a real command line: process arguments are
visible to other users. It exists to check published test vectors.
"""

import base64

import hashlib
import hmac
import json
import os
import re
import sys
import unicodedata

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTOR_DIR = os.path.join(ROOT, "test", "vectors")
GOLDEN_FILE = os.path.join(ROOT, "test", "goldens", "fleet-conwrt-bip85-v1.json")

# ---------------------------------------------------------------------------
# BIP-39  (https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
# ---------------------------------------------------------------------------

BIP39_WORD_COUNTS = (12, 15, 18, 21, 24)


def nfkd(text):
    return unicodedata.normalize("NFKD", text)


def load_wordlist(path):
    """The official English wordlist: 2048 distinct words, one per line."""
    with open(path, encoding="utf-8") as handle:
        words = [line.strip() for line in handle if line.strip()]
    if len(words) != 2048 or len(set(words)) != 2048:
        raise ValueError("a BIP-39 wordlist has 2048 distinct words")
    return words


_WORDLIST = {"english": None}


def set_wordlist(path):
    _WORDLIST["english"] = load_wordlist(path)


def english():
    if _WORDLIST["english"] is None:
        set_wordlist(os.path.join(VECTOR_DIR, "bip-0039-english.txt"))
    return _WORDLIST["english"]


def mnemonic_to_entropy(mnemonic, wordlist=None):
    """Mnemonic -> entropy, verifying every word and the checksum. Refuses the rest."""
    index = {word: i for i, word in enumerate(wordlist or english())}
    words = nfkd(mnemonic).split()
    if len(words) not in BIP39_WORD_COUNTS:
        raise ValueError("BIP-39 defines exactly 12, 15, 18, 21 or 24 words")
    try:
        bits = "".join(format(index[word], "011b") for word in words)
    except KeyError:
        raise ValueError("word outside the wordlist") from None
    checksum_bits = len(bits) // 33
    entropy = int(bits[: -checksum_bits], 2).to_bytes(len(bits) * 4 // 33, "big")
    # the checksum: the first checksum_bits bits of SHA-256(entropy)
    expected = bin(int.from_bytes(hashlib.sha256(entropy).digest()[:1], "big")).lstrip("0b").zfill(8)[:checksum_bits]
    if bits[-checksum_bits:] != expected:
        raise ValueError("checksum mismatch")
    return entropy


def entropy_to_mnemonic(entropy, wordlist=None):
    """Entropy -> mnemonic: entropy bits + first len/32 bits of SHA-256(entropy), 11 bits per word."""
    wordlist = wordlist or english()
    checksum_bits = len(entropy) * 8 // 32
    bits = bin(int.from_bytes(entropy, "big")).lstrip("0b").zfill(len(entropy) * 8)
    bits += bin(int.from_bytes(hashlib.sha256(entropy).digest()[:1], "big")).lstrip("0b").zfill(8)[:checksum_bits]
    return " ".join(wordlist[int(bits[i : i + 11], 2)] for i in range(0, len(bits), 11))


def mnemonic_to_seed(mnemonic, passphrase=""):
    """PBKDF2-HMAC-SHA512(NFKD(mnemonic), NFKD('mnemonic' + passphrase), 2048, 64)."""
    return hashlib.pbkdf2_hmac(
        "sha512",
        nfkd(mnemonic).encode("utf-8"),
        nfkd("mnemonic" + passphrase).encode("utf-8"),
        2048,
        dklen=64,
    )


# ---------------------------------------------------------------------------
# secp256k1 arithmetic (SEC 2) — Jacobian coordinates, affine result.
# ---------------------------------------------------------------------------

SECP_P = 2**256 - 2**32 - 977
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
# The generator must be on the curve y^2 = x^3 + 7: a typo in either constant fails here.
assert (SECP_GY * SECP_GY - SECP_GX**3 - 7) % SECP_P == 0, "secp256k1 generator is not on the curve"
INFINITY = (1, 1, 0)


def _jac_double(point):
    # dbl-2009-l (Explicit-Formulas Database), for a = 0
    x1, y1, z1 = point
    if y1 == 0 or z1 == 0:
        return INFINITY
    a = x1 * x1 % SECP_P
    b = y1 * y1 % SECP_P
    c = b * b % SECP_P
    d = 2 * ((x1 + b) * (x1 + b) - a - c) % SECP_P
    e = 3 * a
    f = e * e % SECP_P
    x3 = (f - 2 * d) % SECP_P
    y3 = (e * (d - x3) - 8 * c) % SECP_P
    z3 = 2 * y1 * z1 % SECP_P
    return (x3, y3, z3)


def _jac_add(p, q):
    # add-2007-bl (Explicit-Formulas Database)
    x1, y1, z1 = p
    x2, y2, z2 = q
    if z1 == 0:
        return q
    if z2 == 0:
        return p
    z1z1 = z1 * z1 % SECP_P
    z2z2 = z2 * z2 % SECP_P
    u1 = x1 * z2z2 % SECP_P
    u2 = x2 * z1z1 % SECP_P
    s1 = y1 * z2 * z2z2 % SECP_P
    s2 = y2 * z1 * z1z1 % SECP_P
    if u1 == u2:
        return INFINITY if s1 != s2 else _jac_double(p)
    h = (u2 - u1) % SECP_P
    i = 4 * h * h % SECP_P
    j = h * i % SECP_P
    r = 2 * (s2 - s1) % SECP_P
    v = u1 * i % SECP_P
    x3 = (r * r - j - 2 * v) % SECP_P
    y3 = (r * (v - x3) - 2 * s1 * j) % SECP_P
    z3 = ((z1 + z2) * (z1 + z2) - z1z1 - z2z2) * h % SECP_P
    return (x3, y3, z3)


def _affine(point):
    """(X, Y, Z) -> (X/Z^2 mod p, Y/Z^3 mod p)."""
    x, y, z = point
    if z == 0:
        raise ValueError("point at infinity")
    zi = pow(z, SECP_P - 2, SECP_P)
    zi2 = zi * zi % SECP_P
    return (x * zi2 % SECP_P, y * zi2 % SECP_P * zi % SECP_P)


def secp256k1_public(secret):
    """[secret]G as an affine point."""
    if not 0 < secret < SECP_N:
        raise ValueError("not a valid secp256k1 secret key")
    result, addend = INFINITY, (SECP_GX, SECP_GY, 1)
    while secret:
        if secret & 1:
            result = _jac_add(result, addend)
        addend = _jac_double(addend)
        secret >>= 1
    return _affine(result)


def secp256k1_public_compressed(secret):
    """33 bytes: 02/03 | x. This is what the BIP-32 non-hardened CKD hashes."""
    x, y = secp256k1_public(secret)
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


# ---------------------------------------------------------------------------
# BIP-32  (https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki)
# ---------------------------------------------------------------------------


def master_key(seed):
    """I = HMAC-SHA512(key='Bitcoin seed', msg=seed); the key is I_L, the chain code I_R."""
    digest = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    secret = int.from_bytes(digest[:32], "big")
    if not 0 < secret < SECP_N:
        raise ValueError("invalid master key")
    return secret, digest[32:]


def ckd_private(secret, chain_code, index):
    """CKDpriv((k_par, c_par), i): hardened for i >= 2^31, normal otherwise."""
    if index >= 1 << 31:
        payload = b"\x00" + secret.to_bytes(32, "big") + index.to_bytes(4, "big")
    else:
        payload = secp256k1_public_compressed(secret) + index.to_bytes(4, "big")
    digest = hmac.new(chain_code, payload, hashlib.sha512).digest()
    child = (int.from_bytes(digest[:32], "big") + secret) % SECP_N
    if child == 0:
        raise ValueError("BIP-32: the child key is zero; proceed with the next index")
    return child, digest[32:]


def derive_path(master, path):
    """Derives a 'm/44'/1237'/0'/0/0'-style path. A trailing ' or h means hardened."""
    if not path.startswith("m"):
        raise ValueError("a BIP-32 path starts with m")
    key = master
    for segment in path[1:].split("/"):
        if not segment:
            continue
        hardened = segment[-1] in "'hH"
        number = int(segment[:-1] if hardened else segment)
        key = ckd_private(key[0], key[1], number + (1 << 31 if hardened else 0))
    return key


def xprv_encode(version, depth, fingerprint, child, chain_code, secret):
    """version | depth | parent fingerprint | child number | chain code | 0x00 | key."""
    return base58check_encode(
        version.to_bytes(4, "big")
        + bytes([depth])
        + fingerprint.to_bytes(4, "big")
        + child.to_bytes(4, "big")
        + chain_code
        + b"\x00"
        + secret.to_bytes(32, "big")
    )


def xprv_decode(text):
    raw = base58check_decode(text)
    # version(4) depth(1) fingerprint(4) child(4) chain code(32) 0x00 key(32)
    if len(raw) != 78 or raw[45] != 0:
        raise ValueError("not an extended private key")
    return {
        "version": int.from_bytes(raw[0:4], "big"),
        "depth": raw[4],
        "chain_code": raw[13:45],
        "secret": int.from_bytes(raw[46:78], "big"),
    }


# RIPEMD-160 (Dobbertin, Bosselaers, Preneel 1996), written out: an OpenSSL 3
# build has no "ripemd160" in hashlib unless the legacy provider is loaded,
# and this reference must not depend on one. The tables are the
# specification's. test_reference.py checks the result against the published
# test strings and, where OpenSSL has the digest, against hashlib itself.
_RMD_RL = (
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
)
_RMD_RR = (
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
)
_RMD_SL = (
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
)
_RMD_SR = (
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
)
_RMD_KL = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
# The right line has its OWN additive constants — not the left ones reversed.
_RMD_KR = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)


def _rmd_f(j, x, y, z):
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | (~x & z)
    if j < 48:
        return (x | ~y) ^ z
    if j < 64:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def _rmd_rol(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def ripemd160(message):
    """The RIPEMD-160 digest of `message` (little-endian Merkle-Damgard, two parallel lines)."""
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    padded = message + b"\x80" + b"\x00" * ((55 - len(message)) % 64) + (8 * len(message)).to_bytes(8, "little")
    for off in range(0, len(padded), 64):
        block = padded[off : off + 64]
        x = [int.from_bytes(block[4 * i : 4 * i + 4], "little") for i in range(16)]
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            # Specification, step j (left line; the right line mirrors it):
            #   T := rol_s(j)(A + f(j; B, C, D) + X[r(j)] + K(j)) + E
            #   A := E;  E := D;  D := rol_10(C);  C := B;  B := T
            t = (al + _rmd_f(j, bl, cl, dl) + x[_RMD_RL[j]] + _RMD_KL[j // 16]) & 0xFFFFFFFF
            t = (_rmd_rol(t, _RMD_SL[j]) + el) & 0xFFFFFFFF
            al, bl, cl, dl, el = el, t, bl, _rmd_rol(cl, 10), dl
            t = (ar + _rmd_f(79 - j, br, cr, dr) + x[_RMD_RR[j]] + _RMD_KR[j // 16]) & 0xFFFFFFFF
            t = (_rmd_rol(t, _RMD_SR[j]) + er) & 0xFFFFFFFF
            ar, br, cr, dr, er = er, t, br, _rmd_rol(cr, 10), dr
        # Combination, as the specification gives it:
        #   T := h1 + C + D';  h1 := h2 + D + E';  h2 := h3 + E + A';
        #   h3 := h4 + A + B'; h4 := h0 + B + C';  h0 := T
        t = (h[1] + cl + dr) & 0xFFFFFFFF
        h = [
            t,
            (h[2] + dl + er) & 0xFFFFFFFF,
            (h[3] + el + ar) & 0xFFFFFFFF,
            (h[4] + al + br) & 0xFFFFFFFF,
            (h[0] + bl + cr) & 0xFFFFFFFF,
        ]
    return b"".join(word.to_bytes(4, "little") for word in h)


def hash160(data):
    """RIPEMD-160(SHA-256(data)) — the HASH160 of a bitcoin public key (BIP-13 / BIP-32)."""
    return ripemd160(hashlib.sha256(data).digest())


def master_fingerprint(master):
    """
    The BIP-32 master fingerprint of a key: the first four bytes of HASH160 of
    its COMPRESSED public key, as 8 lower-case hex digits. BIP-32 §"Serialization":
    an extended key records its PARENT's fingerprint in bytes 5..8, which is
    how test_reference.py anchors this to the spec's own test vector.
    Public information: it identifies a key and derives nothing from it.
    """
    return hash160(secp256k1_public_compressed(master[0]))[:4].hex()


# ---------------------------------------------------------------------------
# base58check (the serialization of BIP-32 keys and WIFs) and Bech32 (BIP-173)
# ---------------------------------------------------------------------------

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58check_encode(payload):
    """base58(payload || SHA256(SHA256(payload))[:4])."""
    data = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    number = int.from_bytes(data, "big")
    text = ""
    while number:
        number, remainder = divmod(number, 58)
        text = B58_ALPHABET[remainder] + text
    return "1" * (len(data) - len(data.lstrip(b"\x00"))) + text


def base58check_decode(text):
    number = 0
    for character in text:
        number = number * 58 + B58_ALPHABET.index(character)
    body = number.to_bytes((number.bit_length() + 7) // 8, "big")
    raw = b"\x00" * (len(text) - len(text.lstrip("1"))) + body
    payload, checksum = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != checksum:
        raise ValueError("base58check checksum mismatch")
    return payload


BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values):
    generator = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for value in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ value
        for i in range(5):
            chk ^= generator[i] if ((top >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convertbits(data, frombits, tobits, pad):
    """Regroup a bit string. Padding up is zero-fill; padding down must be short and zero (BIP-173)."""
    acc, bits, out, maximum, mask = 0, 0, [], (1 << tobits) - 1, (1 << frombits) - 1
    for value in data:
        if value < 0 or value & ~mask:
            raise ValueError("invalid value for the source bit width")
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maximum)
    if pad:
        if bits:
            out.append((acc << (tobits - bits)) & maximum)
    elif bits >= frombits or acc & ((1 << bits) - 1):
        raise ValueError("non-zero padding in a %d-to-%d regrouping" % (frombits, tobits))
    return out


def bech32_encode(hrp, data):
    """Bech32 (BIP-173, the original 1 checksum constant): hrp + '1' + data + checksum."""
    hrp = hrp.lower()
    words = _convertbits(data, 8, 5, pad=True)
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + words + [0] * 6) ^ 1
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in words + [(polymod >> 5 * (5 - i)) & 31 for i in range(6)])


def bech32_decode(text):
    """-> (hrp, bytes). For whole-string upper or lower case only, as BIP-173 requires."""
    if text != text.lower() and text != text.upper():
        raise ValueError("mixed case bech32")
    text = text.lower()
    hrp, separator, data = text.rpartition("1")
    if not separator or not hrp:
        raise ValueError("no separator")
    try:
        words = [BECH32_CHARSET.index(c) for c in data]
    except ValueError:
        raise ValueError("character outside the bech32 alphabet") from None
    if _bech32_polymod(_bech32_hrp_expand(hrp) + words) != 1:
        raise ValueError("bech32 checksum mismatch")
    return hrp, bytes(_convertbits(words[:-6], 5, 8, pad=False))


# ---------------------------------------------------------------------------
# BIP-85  (https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki)
# ---------------------------------------------------------------------------

BIP85_PURPOSE = 83696968
BIP85_MAX_INDEX = 2**31 - 1

#: The application table, transcribed from the spec's "Applications" section:
#: number -> (name, [(parameter, min, max, one_of)], implemented)
BIP85_APPLICATIONS = {
    39: ("BIP39", (("language", 0, 9, None), ("words", 12, 24, (12, 15, 18, 21, 24)), ("index", 0, BIP85_MAX_INDEX, None)), True),
    2: ("HD-Seed WIF", (("index", 0, BIP85_MAX_INDEX, None),), True),
    32: ("BIP32 XPRV", (("index", 0, BIP85_MAX_INDEX, None),), True),
    128169: ("HEX", (("num_bytes", 16, 64, None), ("index", 0, BIP85_MAX_INDEX, None)), True),
    707764: (("PWD BASE64"), (("pwd_len", 20, 86, None), ("index", 0, BIP85_MAX_INDEX, None)), True),
    707785: ("PWD BASE85", (("pwd_len", 10, 80, None), ("index", 0, BIP85_MAX_INDEX, None)), True),
    828365: ("RSA / RSA-GPG", (("key_bits", 1, BIP85_MAX_INDEX, None), ("key_index", 0, BIP85_MAX_INDEX, None)), False),
    89101: ("DICE", (("sides", 2, BIP85_MAX_INDEX, None), ("rolls", 1, BIP85_MAX_INDEX, None), ("index", 0, BIP85_MAX_INDEX, None)), True),
    128002: ("Nostr", (("identity", 1, BIP85_MAX_INDEX, None), ("account_index", 1, BIP85_MAX_INDEX, None)), True),
}


def bip85_resolve(app, params):
    """Validates an application number and its parameters; -> the hardened path segments."""
    if app not in BIP85_APPLICATIONS:
        raise ValueError("BIP-85 application %r is not registered in the spec" % (app,))
    name, rules, implemented = BIP85_APPLICATIONS[app]
    optional = 1 if app == 828365 else 0  # the GPG sub_key
    if not len(rules) <= len(params) <= len(rules) + optional:
        raise ValueError("%s takes %d path parameter(s), got %d" % (name, len(rules), len(params)))
    for value, (parameter, low, high, one_of) in zip(params, rules):
        if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high or (one_of and value not in one_of):
            raise ValueError("%s: %s out of range (%r)" % (name, parameter, value))
    if not implemented:
        raise NotImplementedError("RSA is registered in the spec but has no interoperable output")
    return [BIP85_PURPOSE, app] + list(params)


def path_string(segments):
    return "m/" + "/".join("%d'" % segment for segment in segments)


def bip85_key(master, segments):
    """The private key k at a fully hardened path, from the BIP-32 master key."""
    return derive_path(master, path_string(segments))[0].to_bytes(32, "big")


def bip85_entropy_of(key):
    """entropy = HMAC-SHA512(key="bip-entropy-from-k", msg=k): 64 bytes."""
    return hmac.new(b"bip-entropy-from-k", key, hashlib.sha512).digest()


def bip85_entropy(master, app, params):
    """-> (64 bytes of entropy, path) for a REGISTERED application."""
    segments = bip85_resolve(app, params)
    return bip85_entropy_of(bip85_key(master, segments)), path_string(segments)


def bip85_drng(entropy):
    """BIP85-DRNG-SHAKE256 over exactly 64 bytes; -> read(n)."""
    if len(entropy) != 64:
        raise ValueError("BIP85-DRNG must be seeded with exactly 64 bytes")
    state = {"produced": 0}

    def read(count):
        end = state["produced"] + count
        out = hashlib.shake_256(entropy).digest(end)[state["produced"] : end]
        state["produced"] = end
        return out

    return read


def bip85_output(app, params, entropy):
    """The application output the spec defines for 64 bytes of entropy."""
    if app == 39:  # the leading words*4/3 bytes are the new mnemonic's entropy
        return {"entropy": entropy[: params[1] * 4 // 3], "mnemonic": entropy_to_mnemonic(entropy[: params[1] * 4 // 3])}
    if app == 2:  # most significant 256 bits as the secret exponent, compressed WIF
        return {"entropy": entropy[:32], "wif": base58check_encode(b"\x80" + entropy[:32] + b"\x01")}
    if app == 32:  # chain code first, then the key; depth, child number and fingerprint zero
        return {"xprv": xprv_encode(0x0488ADE4, 0, 0, 0, entropy[:32], int.from_bytes(entropy[32:], "big"))}
    if app == 128169:  # the leading num_bytes
        return {"entropy": entropy[: params[0]]}
    if app == 707764:  # base64 of all 64 bytes, first pwd_len characters
        return {"password": base64.b64encode(entropy).decode("ascii")[: params[0]]}
    if app == 707785:  # RFC 1924 base85 of all 64 bytes (= Python's base64.b85encode), first pwd_len characters
        return {"password": base64.b85encode(entropy).decode("ascii")[: params[0]]}
    if app == 89101:  # rolls from the DRNG; bits_per_roll = ceil(log2(sides)), most significant bits
        sides, rolls = params[0], params[1]
        bits = (sides - 1).bit_length()
        read = bip85_drng(entropy)
        result = []
        while len(result) < rolls:
            trial = int.from_bytes(read(-(-bits // 8)), "big") >> (-(-bits // 8) * 8 - bits)
            if trial < sides:
                result.append(trial)
        return {"rolls": ",".join(str(roll) for roll in result)}
    if app == 128002:  # first 32 bytes as a secp256k1 key, Bech32 with the nsec HRP (NIP-19)
        return {"entropy": entropy[:32], "nsec": bech32_encode("nsec", entropy[:32])}
    raise NotImplementedError("no output defined for application %r" % (app,))


# ---------------------------------------------------------------------------
# NIP-06 / NIP-19  (https://github.com/nostr-protocol/nips/blob/master/06.md)
# ---------------------------------------------------------------------------


def nip06_path(account):
    return "m/44'/1237'/%d'/0/0" % account


def nip06(master, account):
    """-> (32-byte secret key, nsec, npub) of m/44'/1237'/<account>'/0/0."""
    secret = derive_path(master, nip06_path(account))[0]
    x, _ = secp256k1_public(secret)
    key = secret.to_bytes(32, "big")
    return key, bech32_encode("nsec", key), bech32_encode("npub", x.to_bytes(32, "big"))


# ---------------------------------------------------------------------------
# X25519 (RFC 7748, sections 5 and 6.1) and Ed25519 (RFC 8032, section 5.1)
# ---------------------------------------------------------------------------

X25519_P = 2**255 - 19
#: The base point u = 9, little-endian (RFC 7748 section 6.1).
X25519_BASEPOINT = b"\x09" + bytes(31)


def clamp(scalar):
    """RFC 7748 section 5: clear the 3 low bits of byte 0, the top bit of byte 31, set its next bit."""
    out = bytearray(scalar)
    out[0] &= 248
    out[31] &= 127
    out[31] |= 64
    return bytes(out)


def x25519(scalar, u_coordinate):
    """The X25519 function. Clamps the scalar, as the function itself does."""
    k = int.from_bytes(clamp(scalar), "little")
    x1 = int.from_bytes(u_coordinate, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a = (x2 + z2) % X25519_P
        aa = a * a % X25519_P
        b = (x2 - z2) % X25519_P
        bb = b * b % X25519_P
        e = (aa - bb) % X25519_P
        c = (x3 + z3) % X25519_P
        d = (x3 - z3) % X25519_P
        da = d * a % X25519_P
        cb = c * b % X25519_P
        x3 = (da + cb) % X25519_P
        x3 = x3 * x3 % X25519_P
        z3 = (da - cb) % X25519_P
        z3 = z3 * z3 % X25519_P
        z3 = z3 * x1 % X25519_P
        x2 = aa * bb % X25519_P
        z2 = e * (aa + 121665 * e) % X25519_P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return ((x2 * pow(z2, X25519_P - 2, X25519_P)) % X25519_P).to_bytes(32, "little")


def x25519_public(scalar):
    return x25519(scalar, X25519_BASEPOINT)


ED_P = 2**255 - 19
ED_D = (-121665 * pow(121666, ED_P - 2, ED_P)) % ED_P


def _ed_base():
    """The base point from its definition: y = 4/5 and x the EVEN root of x^2 = (y^2 - 1)/(d y^2 + 1)."""
    y = 4 * pow(5, ED_P - 2, ED_P) % ED_P
    u = (y * y - 1) % ED_P
    v = (ED_D * y * y + 1) % ED_P
    x = pow(u * pow(v, ED_P - 2, ED_P) % ED_P, (ED_P + 3) // 8, ED_P)
    if v * x * x % ED_P != u:
        x = x * pow(2, (ED_P - 1) // 4, ED_P) % ED_P
    if v * x * x % ED_P != u:
        raise AssertionError("could not derive the Ed25519 base point")
    x = x if x % 2 == 0 else ED_P - x  # the encoded sign bit of the base point is 0
    return (x, y, 1, x * y % ED_P)


ED_G = _ed_base()


def _ed_add(p, q):
    # add-2008-hwcd-3 (extended coordinates)
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % ED_P
    b = (y1 + x1) * (y2 + x2) % ED_P
    c = 2 * t1 * t2 * ED_D % ED_P
    d = 2 * z1 * z2 % ED_P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % ED_P, g * h % ED_P, f * g % ED_P, e * h % ED_P)


def ed25519_public(seed):
    """The 32-byte public key of a 32-byte seed: the scalar is the clamped SHA-512(seed)[:32]."""
    a = int.from_bytes(hashlib.sha512(seed).digest()[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    result, addend = (0, 1, 1, 0), ED_G
    while a:
        if a & 1:
            result = _ed_add(result, addend)
        addend = _ed_add(addend, addend)
        a >>= 1
    x, y, z, _ = result
    zi = pow(z, ED_P - 2, ED_P)
    x, y = x * zi % ED_P, y * zi % ED_P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


# ---------------------------------------------------------------------------
# Key containers: the OpenSSH private key format (PROTOCOL.key) and age
# ---------------------------------------------------------------------------


def _ssh_string(data):
    return len(data).to_bytes(4, "big") + data


def openssh_ed25519(seed, comment=""):
    """-> (authorized_keys line, private key file text); cipher "none", KDF "none".

    ssh-keygen fills the two checkint values randomly. A deterministic KMS
    cannot, so they are the first 32 bits of SHA-256(publicKeyBlob) — this is
    a project convention (docs/SCHEME.md), not part of the OpenSSH format.
    """
    public = ed25519_public(seed)
    blob = _ssh_string(b"ssh-ed25519") + _ssh_string(public)
    checkint = hashlib.sha256(blob).digest()[:4]
    section = (
        checkint
        + checkint
        + _ssh_string(b"ssh-ed25519")
        + _ssh_string(public)
        + _ssh_string(seed + public)
        + _ssh_string(comment.encode("utf-8"))
    )
    section += bytes(range(1, (8 - len(section) % 8) % 8 + 1))  # padding 01..k to a multiple of 8
    file = (
        b"openssh-key-v1\x00"
        + _ssh_string(b"none")
        + _ssh_string(b"none")
        + _ssh_string(b"")
        + (1).to_bytes(4, "big")
        + _ssh_string(blob)
        + _ssh_string(section)
    )
    body = base64.b64encode(file).decode("ascii")
    lines = [body[i : i + 70] for i in range(0, len(body), 70)]
    line = "ssh-ed25519 " + base64.b64encode(blob).decode("ascii") + ((" " + comment) if comment else "")
    return line, "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END OPENSSH PRIVATE KEY-----\n"


def age_x25519(identity):
    """-> (AGE-SECRET-KEY-1…, age1…). The identity IS the 32 bytes; the recipient is X25519(identity, 9)."""
    return bech32_encode("AGE-SECRET-KEY-", identity).upper(), bech32_encode("age", x25519_public(identity))


# ---------------------------------------------------------------------------
# The conwrt fleet scheme `conwrt-bip85-v1` (docs/SCHEME.md) — this project's CONVENTION
# ---------------------------------------------------------------------------

SCHEME = "conwrt-bip85-v1"
HEX_APP, HEX_BYTES = 128169, 32
PWD_APP, ROOT_PW_LEN = 707764, 20
FIXED_PURPOSES = ("root_pw", "ssh_hostkey", "wg", "wg_psk", "nostr", "provision_key", "age")
#: Grammar of the scheme (docs/SCHEME.md): purposes and identifiers.
WIFI_PURPOSE = re.compile(r"^wifi:[a-z0-9_-]{1,16}$")
IDENTIFIER = re.compile(r"^mac:[0-9a-f]{12}(?:#[1-9][0-9]*)?$")


def check_purpose(purpose):
    if purpose not in FIXED_PURPOSES and not WIFI_PURPOSE.match(purpose):
        raise ValueError("not a purpose of %s: %r" % (SCHEME, purpose))


def check_identifier(identifier):
    if not IDENTIFIER.match(identifier):
        raise ValueError("not an identifier of %s: %r" % (SCHEME, identifier))


def fleet_index(purpose, identifier):
    """BE32(SHA-256("conwrt-bip85/index/v1" || purpose || 0x00 || id))[0..4] & 0x7FFFFFFF."""
    check_purpose(purpose)
    check_identifier(identifier)
    digest = hashlib.sha256(b"conwrt-bip85/index/v1" + purpose.encode("ascii") + b"\x00" + identifier.encode("ascii")).digest()
    return int.from_bytes(digest[:4], "big") & 0x7FFFFFFF


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def fleet_derive(master, purpose, index):
    """One purpose: -> {app, path, value, public, key_hex} (key_hex = what the key type is made of)."""
    if purpose == "root_pw":
        entropy, path = bip85_entropy(master, PWD_APP, [ROOT_PW_LEN, index])
        return {"app": PWD_APP, "path": path, "value": _b64(entropy)[:ROOT_PW_LEN], "public": None, "key_hex": entropy.hex()}
    if purpose == "nostr":
        secret, nsec, npub = nip06(master, index)
        return {"app": None, "path": nip06_path(index), "value": nsec, "public": npub, "key_hex": secret.hex()}
    check_purpose(purpose)
    family = "wifi" if purpose.startswith("wifi:") else purpose
    entropy, path = bip85_entropy(master, HEX_APP, [HEX_BYTES, index])
    raw = entropy[:HEX_BYTES]
    out = {"app": HEX_APP, "path": path, "public": None, "key_hex": entropy.hex()}
    if family in ("wifi", "provision_key"):
        out["value"] = raw.hex()
    elif purpose == "wg":  # the CLAMPED scalar; public = base64(X25519(scalar, 9))
        out["value"], out["public"] = _b64(clamp(raw)), _b64(x25519_public(raw))
    elif purpose == "wg_psk":  # 32 raw bytes, no clamping
        out["value"] = _b64(raw)
    elif purpose == "ssh_hostkey":  # the 32 bytes are the Ed25519 seed
        out["public"], out["value"] = openssh_ed25519(raw)
    elif purpose == "age":  # the 32 bytes are the identity
        out["value"], out["public"] = age_x25519(raw)
    return out


def fleet_request(mnemonic, request):
    """-> (response, trace) for one request, from the mnemonic (the empty BIP-39 passphrase)."""
    master = master_key(mnemonic_to_seed(mnemonic))
    values, trace = {}, {}
    for purpose in request["purposes"]:
        index = fleet_index(purpose, request["id"])
        derived = fleet_derive(master, purpose, index)
        trace[purpose] = {"index": index, "path": derived["path"], "app": derived["app"], "keyHex": derived["key_hex"]}
        entry = {"app": derived["app"], "path": derived["path"]}
        if not request["public_only"]:
            entry["value"] = derived["value"]
        entry["public"] = derived["public"]
        values[purpose] = entry
    return {"scheme": SCHEME, "values": values}, trace


# ---------------------------------------------------------------------------
# Self-checks against the committed vectors. Each raises AssertionError on any
# difference and returns the number of vectors it checked.
# ---------------------------------------------------------------------------


def _load(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def check_bip85(path=None):
    """Every official BIP-85 vector, from the spec's master xprv. Every published field."""
    data = _load(path or os.path.join(VECTOR_DIR, "bip-0085-test-vectors.json"))
    decoded = xprv_decode(data["master_xprv"])
    master = (decoded["secret"], decoded["chain_code"])
    assert decoded["depth"] == 0 and decoded["version"] == 0x0488ADE4
    for vector in data["vectors"]:
        name, app, params = vector["name"], vector["app"], vector["params"]
        # k, straight from the published PATH — independently of the table below.
        key = bip85_key(master, [int(s[:-1]) for s in vector["path"][2:].split("/")])
        if "derived_key" in vector:  # printed for the raw test cases and the DRNG vector only
            assert key.hex() == vector["derived_key"], (name, "derived key")
        entropy = bip85_entropy_of(key)
        if app == 0:
            # The spec's own raw test cases (m/83696968'/0'/{index}'): not an application.
            assert vector["path"] in ("m/83696968'/0'/0'", "m/83696968'/0'/1'"), name
            shown = entropy
        else:
            # The same bytes through the registered-application API.
            through_api, path = bip85_entropy(master, app, params)
            assert through_api == entropy and path == vector["path"], (name, "path")
            out = bip85_output(app, params, entropy)
            for field, published in (
                ("mnemonic", "bip39_mnemonic"),
                ("wif", "wif"),
                ("xprv", "xprv"),
                ("password", "pwd"),
                ("rolls", "rolls"),
                ("nsec", "nsec"),
            ):
                if field in out:
                    assert out[field] == vector[published], (name, field)
            # "DERIVED ENTROPY" is printed truncated for BIP39 and HD-Seed WIF, as the
            # key half only for XPRV, and in full (64 bytes) for every other application.
            if app in (39, 2):
                shown = out["entropy"]
            else:
                shown = entropy[32:] if app == 32 else entropy
        assert shown.hex() == vector["derived_entropy"], (name, "derived entropy")
        if "drng_80_bytes" in vector:
            read = bip85_drng(entropy)
            assert read(30).hex() + read(50).hex() == vector["drng_80_bytes"], "DRNG"
    assert len(data["vectors"]) == 15
    # The table holds exactly the applications the official vectors exercise — 0 is the
    # spec's raw test path, not an application — plus RSA, which publishes no vectors.
    assert 0 not in BIP85_APPLICATIONS
    assert sorted(BIP85_APPLICATIONS) == sorted(({v["app"] for v in data["vectors"]} - {0}) | {828365})
    for unregistered in (0, 1, 67797668, 83696968):
        try:
            bip85_entropy(master, unregistered, [0])
            raise AssertionError("unregistered application %r accepted" % (unregistered,))
        except ValueError:
            pass
    return len(data["vectors"])


def check_bip39(path=None, wordlist_path=None):
    """The 24 official BIP-39 vectors (passphrase TREZOR): checksum, seed, master xprv."""
    if wordlist_path:
        set_wordlist(wordlist_path)
    data = _load(path or os.path.join(VECTOR_DIR, "bip-0039-english.json"))
    for vector in data["vectors"]:
        entropy = mnemonic_to_entropy(vector["mnemonic"])
        assert entropy.hex() == vector["entropy"], "entropy"
        assert entropy_to_mnemonic(entropy) == vector["mnemonic"], "mnemonic"
        seed = mnemonic_to_seed(vector["mnemonic"], data["passphrase"])
        assert seed.hex() == vector["seed"], "seed"
        secret, chain_code = master_key(seed)
        assert xprv_encode(0x0488ADE4, 0, 0, 0, chain_code, secret) == vector["xprv"], "xprv"
    return len(data["vectors"])


def check_goldens(path=None):
    """Every fleet golden vector — response AND trace — from the published 12-word test mnemonic."""
    data = _load(path or GOLDEN_FILE)
    words = len(data["seed"]["mnemonic"].split())
    assert words == 12, "the goldens must come from the published 12-word test mnemonic"
    for vector in data["vectors"]:
        response, trace = fleet_request(data["seed"]["mnemonic"], vector["request"])
        assert response == vector["response"], vector["name"]
        assert trace == vector["trace"], vector["name"]
        assert json.dumps(response, separators=(",", ":"), ensure_ascii=False) == json.dumps(
            vector["response"], separators=(",", ":"), ensure_ascii=False
        ), vector["name"]
    return len(data["vectors"])


def selftest():
    """Runs every check; -> (ran: {name: count}, failed: [name])."""
    ran, failed = {}, []
    for name, check in (("BIP-39", check_bip39), ("BIP-85", check_bip85), ("fleet goldens", check_goldens)):
        try:
            ran[name] = check()
        except Exception as error:  # reported, not hidden: the caller decides
            failed.append("%s: %s: %s" % (name, type(error).__name__, error))
    return ran, failed


def main(argv):
    if "--help" in argv or "-h" in argv:
        print("usage: python3 python/bip85_reference.py --selftest")
        return 0
    if argv not in ([], ["--selftest"]):
        print("usage: python3 python/bip85_reference.py --selftest", file=sys.stderr)
        return 2
    ran, failed = selftest()
    for name, count in ran.items():
        print("reference OK: %s — %d vectors reproduced" % (name, count))
    for line in failed:
        print("reference FAILED: " + line, file=sys.stderr)
    return 1 if failed or len(ran) != 3 else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
