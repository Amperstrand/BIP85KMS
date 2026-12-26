#!/usr/bin/env python3
"""
Tests of the stdlib-only Python reference against the committed vectors.

    python3 python/test_reference.py            (or: npm run test:reference)

Every vector is its own subTest, so a failure names the vector and the field.
The reference is checked against the SAME files the TypeScript suite uses, so
agreement between the two implementations is established independently on
both sides. Python 3.9+; nothing outside the standard library.
"""

import base64
import hashlib
import json
import os
import re
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import bip85_reference as ref  # noqa: E402  (the import path has to be set first)


def load(name):
    with open(os.path.join(ref.VECTOR_DIR, name), encoding="utf-8") as handle:
        return json.load(handle)


BIP85_VECTORS = load("bip-0085-test-vectors.json")
BIP39_VECTORS = load("bip-0039-english.json")

TEST_MNEMONIC_12 = " ".join(["abandon"] * 11 + ["about"])
BIP86_ROOT_XPRV = (
    "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu"
)

# Published outside the BIPs: RFC 7748 section 6.1 (Alice's key pair) ...
RFC7748_ALICE = (
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
)
# ... and the two NIP-06 test vectors (12 and 24 words): mnemonic, secret key, nsec, npub.
NIP06_VECTORS = (
    (
        "leader monkey parrot ring guide accident before fence cannon height naive bean",
        "7f7ff03d123792d6ac594bfa67bf6d0c0ab55b6b1fdb6249303fe861f1ccba9a",
        "nsec10allq0gjx7fddtzef0ax00mdps9t2kmtrldkyjfs8l5xruwvh2dq0lhhkp",
        "npub1zutzeysacnf9rru6zqwmxd54mud0k44tst6l70ja5mhv8jjumytsd2x7nu",
    ),
    (
        "what bleak badge arrange retreat wolf trade produce cricket blur garlic valid proud rude strong choose busy staff weather area salt hollow arm fade",
        "c15d739894c81a2fcfd3a2df85a0d2c0dbc47a280d092799f144d73d7ae78add",
        "nsec1c9wh8xy5eqdzln7n5t0ctgxjcrdug73gp5yj0x03gntn67h83twssdfhel",
        "npub16sdj9zv4f8sl85e45vgq9n7nsgt5qphpvmf7vk8r5hhvmdjxx4es8rq74h",
    ),
)


class Bip39Vectors(unittest.TestCase):
    def test_every_official_vector(self):
        self.assertEqual(len(BIP39_VECTORS["vectors"]), 24)
        for number, vector in enumerate(BIP39_VECTORS["vectors"]):
            with self.subTest(vector=number, words=len(vector["mnemonic"].split())):
                entropy = ref.mnemonic_to_entropy(vector["mnemonic"])
                self.assertEqual(entropy.hex(), vector["entropy"], "entropy")
                self.assertEqual(ref.entropy_to_mnemonic(entropy), vector["mnemonic"], "mnemonic")
                seed = ref.mnemonic_to_seed(vector["mnemonic"], BIP39_VECTORS["passphrase"])
                self.assertEqual(seed.hex(), vector["seed"], "seed")
                secret, chain_code = ref.master_key(seed)
                self.assertEqual(ref.xprv_encode(0x0488ADE4, 0, 0, 0, chain_code, secret), vector["xprv"], "master xprv")

    def test_wordlist_is_the_official_english_list(self):
        with open(os.path.join(ref.VECTOR_DIR, "bip-0039-english.txt"), "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
        self.assertEqual(digest, "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda")

    def test_lengths_twelve_to_twenty_four_and_nothing_else(self):
        for words in (12, 15, 18, 21, 24):
            with self.subTest(words=words):
                mnemonic = ref.entropy_to_mnemonic(bytes([0x80]) * ((words * 4) // 3))
                self.assertEqual(len(mnemonic.split()), words)
                self.assertEqual(len(ref.mnemonic_to_entropy(mnemonic)), (words * 4) // 3)
        for words in (0, 1, 11, 13, 14, 16, 17, 19, 20, 22, 23, 25, 27):
            with self.subTest(words=words), self.assertRaises(ValueError):
                ref.mnemonic_to_entropy(" ".join(["abandon"] * words))

    def test_checksum_and_wordlist_are_enforced(self):
        for text, fragment in (
            (" ".join(["abandon"] * 12), "checksum"),  # 12 words, wrong checksum
            (" ".join(["abandon"] * 23 + ["about"]), "checksum"),  # 24 words, wrong checksum
            (" ".join(["abandon"] * 11 + ["notaword"]), "wordlist"),
            (" ".join(["abandon"] * 11 + ["abandonar"]), "wordlist"),  # Spanish wordlist
        ):
            with self.subTest(mnemonic=text[-12:]), self.assertRaisesRegex(ValueError, fragment):
                ref.mnemonic_to_entropy(text)


class Bip85Vectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        decoded = ref.xprv_decode(BIP85_VECTORS["master_xprv"])
        cls.master = (decoded["secret"], decoded["chain_code"])

    def test_master_key_is_the_published_xprv(self):
        self.assertEqual(ref.xprv_encode(0x0488ADE4, 0, 0, 0, self.master[1], self.master[0]), BIP85_VECTORS["master_xprv"])

    def test_every_official_vector(self):
        self.assertEqual(len(BIP85_VECTORS["vectors"]), 15)
        for vector in BIP85_VECTORS["vectors"]:
            with self.subTest(vector="%s — %s" % (vector["application"], vector["name"])):
                key = ref.bip85_key(self.master, [int(s[:-1]) for s in vector["path"][2:].split("/")])
                if "derived_key" in vector:
                    self.assertEqual(key.hex(), vector["derived_key"], "derived key")
                entropy = ref.bip85_entropy_of(key)
                if vector["app"] == 0:
                    # The spec's own raw test cases: not an application.
                    self.assertIn(vector["path"], ("m/83696968'/0'/0'", "m/83696968'/0'/1'"))
                    shown = entropy
                else:
                    through_api, path = ref.bip85_entropy(self.master, vector["app"], vector["params"])
                    self.assertEqual((through_api, path), (entropy, vector["path"]), "path / entropy via the table")
                    out = ref.bip85_output(vector["app"], vector["params"], entropy)
                    for field, published in (
                        ("mnemonic", "bip39_mnemonic"),
                        ("wif", "wif"),
                        ("xprv", "xprv"),
                        ("password", "pwd"),
                        ("rolls", "rolls"),
                        ("nsec", "nsec"),
                    ):
                        if field in out:
                            self.assertEqual(out[field], vector[published], field)
                    # DERIVED ENTROPY is printed truncated for BIP39 and HD-Seed WIF, as the
                    # key half only for XPRV, and in full for every other application.
                    if vector["app"] in (39, 2):
                        shown = out["entropy"]
                    else:
                        shown = entropy[32:] if vector["app"] == 32 else entropy
                self.assertEqual(shown.hex(), vector["derived_entropy"], "derived entropy")
                if "drng_80_bytes" in vector:
                    self.assertEqual(ref.bip85_drng(entropy)(80).hex(), vector["drng_80_bytes"], "DRNG(80)")
                    read = ref.bip85_drng(entropy)
                    self.assertEqual(read(30).hex() + read(50).hex(), vector["drng_80_bytes"], "DRNG, chunked")

    def test_registered_applications_only(self):
        self.assertEqual(sorted(ref.BIP85_APPLICATIONS), [2, 32, 39, 89101, 128002, 128169, 707764, 707785, 828365])
        for app in (0, 1, 3, 31, 33, 40, 128, 128168, 128170, 67797668, 83696968, -1, 2**31, 1.5, None):
            with self.subTest(app=app), self.assertRaises(ValueError):
                ref.bip85_entropy(self.master, app, [0])
        # RSA is registered, but says so instead of pretending.
        with self.assertRaises(NotImplementedError):
            ref.bip85_entropy(self.master, 828365, [4096, 0])
        # The two-level legacy path m/83696968'/{index}' is not expressible.
        for app in (2, 32, 39, 128169, 707764, 707785, 89101, 128002):
            with self.subTest(app=app), self.assertRaises(ValueError):
                ref.bip85_entropy(self.master, app, [])
        # Ranges exactly as the spec states them, and the reserved Nostr indexes.
        for app, params in (
            (128169, [15, 0]),
            (128169, [65, 0]),
            (707764, [19, 0]),
            (707764, [87, 0]),
            (707785, [9, 0]),
            (707785, [81, 0]),
            (39, [10, 12, 0]),
            (39, [0, 13, 0]),
            (89101, [1, 1, 0]),
            (89101, [2, 0, 0]),
            (128002, [0, 1]),
            (128002, [1, 0]),
            (2, [2**31]),
        ):
            with self.subTest(app=app, params=params), self.assertRaises(ValueError):
                ref.bip85_entropy(self.master, app, params)


class FleetGoldens(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(ref.GOLDEN_FILE, encoding="utf-8") as handle:
            cls.goldens = json.load(handle)
        cls.full = next(v for v in cls.goldens["vectors"] if v["name"] == "device-a-all-purposes")

    def test_one_published_twelve_word_test_mnemonic(self):
        mnemonic = self.goldens["seed"]["mnemonic"]
        self.assertEqual(mnemonic, TEST_MNEMONIC_12)
        # Its root key is the one BIP-86 publishes: nothing about this seed is private.
        secret, chain_code = ref.master_key(ref.mnemonic_to_seed(mnemonic))
        self.assertEqual(ref.xprv_encode(0x0488ADE4, 0, 0, 0, chain_code, secret), BIP86_ROOT_XPRV)

    def test_every_golden_vector_response_and_trace(self):
        self.assertEqual(len(self.goldens["vectors"]), 4)
        for vector in self.goldens["vectors"]:
            with self.subTest(vector=vector["name"]):
                response, trace = ref.fleet_request(self.goldens["seed"]["mnemonic"], vector["request"])
                self.assertEqual(json.dumps(response, separators=(",", ":")), json.dumps(vector["response"], separators=(",", ":")))
                self.assertEqual(json.dumps(trace, separators=(",", ":")), json.dumps(vector["trace"], separators=(",", ":")))

    def test_every_purpose_is_covered_and_public_only_has_no_value(self):
        purposes = set()
        for vector in self.goldens["vectors"]:
            purposes.update(vector["request"]["purposes"])
            if vector["request"]["public_only"]:
                for entry in vector["response"]["values"].values():
                    self.assertEqual(sorted(entry), ["app", "path", "public"])
        self.assertEqual(
            sorted(purposes),
            ["age", "nostr", "provision_key", "root_pw", "ssh_hostkey", "wg", "wg_psk", "wifi:fleet", "wifi:guest"],
        )

    def test_values_are_the_bytes_the_trace_names(self):
        values, trace = self.full["response"]["values"], self.full["trace"]
        # PWD BASE64: base64 of the 64 bytes, first 20 characters — and shell-safe.
        password = base64.b64encode(bytes.fromhex(trace["root_pw"]["keyHex"])).decode("ascii")[:20]
        self.assertEqual(values["root_pw"]["value"], password)
        for forbidden in "'\"`$\\|;&<>":
            self.assertNotIn(forbidden, password)
        # HEX purposes: the first 32 of the 64 bytes.
        raw = bytes.fromhex(trace["wg"]["keyHex"])[:32]
        self.assertEqual(values["wifi:fleet"]["value"], bytes.fromhex(trace["wifi:fleet"]["keyHex"])[:32].hex())
        self.assertEqual(values["provision_key"]["value"], bytes.fromhex(trace["provision_key"]["keyHex"])[:32].hex())
        self.assertEqual(values["wg_psk"]["value"], base64.b64encode(bytes.fromhex(trace["wg_psk"]["keyHex"])[:32]).decode("ascii"))
        clamped = bytearray(raw)
        clamped[0] &= 248
        clamped[31] &= 127
        clamped[31] |= 64
        self.assertEqual(values["wg"]["value"], base64.b64encode(bytes(clamped)).decode("ascii"))
        # The SSH public line is the key blob inside the private key file.
        body = "".join(line for line in values["ssh_hostkey"]["value"].split("\n") if not line.startswith("-----"))
        self.assertIn(base64.b64decode(values["ssh_hostkey"]["public"].split()[1]), base64.b64decode(body))
        # The age identity is the raw 32 bytes of its own entropy (unclamped, as age defines it).
        hrp, identity = ref.bech32_decode(values["age"]["value"])
        self.assertEqual((hrp, identity.hex()), ("age-secret-key-", bytes.fromhex(trace["age"]["keyHex"])[:32].hex()))

    def test_index_rule(self):
        for purpose, identifier, expected in (
            ("root_pw", "mac:020000000002", 1779196156),
            ("wg", "mac:020000000001", 2003710288),
            ("nostr", "mac:020000000001", 240637678),
        ):
            with self.subTest(purpose=purpose, identifier=identifier):
                digest = hashlib.sha256(b"conwrt-bip85/index/v1" + purpose.encode() + b"\x00" + identifier.encode()).digest()
                self.assertEqual(struct.unpack(">I", digest[:4])[0] & 0x7FFFFFFF, expected)
                self.assertEqual(ref.fleet_index(purpose, identifier), expected)


class KeyAdapters(unittest.TestCase):
    def test_x25519_matches_rfc_7748_section_6_1(self):
        self.assertEqual(ref.x25519(bytes.fromhex(RFC7748_ALICE[0]), ref.X25519_BASEPOINT).hex(), RFC7748_ALICE[1])
        # Clamping is idempotent, and a scalar and its clamped form share one public key.
        scalar = bytes(range(1, 33))
        self.assertEqual(ref.clamp(ref.clamp(scalar)), ref.clamp(scalar))
        self.assertEqual(ref.x25519_public(scalar), ref.x25519_public(ref.clamp(scalar)))

    def test_nip06_official_vectors(self):
        for mnemonic, secret, nsec, npub in NIP06_VECTORS:
            with self.subTest(words=len(mnemonic.split())):
                got = ref.nip06(ref.master_key(ref.mnemonic_to_seed(mnemonic)), 0)
                self.assertEqual((got[0].hex(), got[1], got[2]), (secret, nsec, npub))

    def test_refuses_unknown_purposes(self):
        master = ref.master_key(ref.mnemonic_to_seed(TEST_MNEMONIC_12))
        for purpose in ("age:", "root_password", "", "wifi:", "WIFI:fleet", "wifi:" + "x" * 17, "wifi:GUEST"):
            with self.subTest(purpose=purpose), self.assertRaises(ValueError):
                ref.fleet_derive(master, purpose, 0)
        for identifier in ("mac:00112233445", "mac:001122334455#0", "mac:001122334455#01", "MAC:001122334455", "serial:1", ""):
            with self.subTest(identifier=identifier), self.assertRaises(ValueError):
                ref.fleet_index("wg", identifier)
        self.assertEqual(ref.fleet_index("wg", "mac:001122334455#1"), ref.fleet_index("wg", "mac:001122334455#1"))


class Selftest(unittest.TestCase):
    def test_the_reference_imports_the_standard_library_only(self):
        if not hasattr(sys, "stdlib_module_names"):  # Python < 3.10
            self.skipTest("sys.stdlib_module_names needs Python 3.10+")
        with open(os.path.join(os.path.dirname(os.path.abspath(ref.__file__)), "bip85_reference.py"), encoding="utf-8") as handle:
            source = handle.read()
        imported = sorted({name.split(".")[0] for name in re.findall(r"^(?:import|from)\s+([A-Za-z_][\w.]*)", source, re.M)})
        self.assertEqual(imported, ["base64", "hashlib", "hmac", "json", "os", "re", "sys", "unicodedata"])
        for name in imported:
            self.assertIn(name, sys.stdlib_module_names)

    def test_selftest_runs_all_three_checks_cleanly(self):
        ran, failed = ref.selftest()
        self.assertEqual(failed, [])
        self.assertEqual(ran, {"BIP-39": 24, "BIP-85": 15, "fleet goldens": 4})


if __name__ == "__main__":
    unittest.main(verbosity=2)
