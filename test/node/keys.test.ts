/**
 * Key adapters: the places where 32 bytes become a key of a specific type.
 * Each test states the standard (or the project convention) it checks.
 *
 *   NIP-06 + NIP-19   STANDARD  Nostr keys from the BIP-32 root of the mnemonic
 *   X25519            RFC 7748 clamping rule (WireGuard, age)
 *   OpenSSH Ed25519   PROTOCOL.key container (SSH host keys)
 *   age               age specification, X25519 recipient type
 */
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { bech32 } from "bech32";
import { describe, expect, it } from "vitest";
import { bytesToHex, hexToBytes, sha256 } from "../../src/bip85";
import { ageIdentityFromBytes } from "../../src/keys/age";
import { opensshEd25519FromSeed } from "../../src/keys/ed25519-openssh";
import { deriveNip06, nip06Path } from "../../src/keys/nip06";
import { npubFromXOnlyPublicKey, nsecFromSecretKey } from "../../src/keys/nip19";
import { secp256k1SecretKeyIsValid } from "../../src/keys/secp256k1";
import { clampX25519Scalar, x25519PublicKey } from "../../src/keys/x25519";
import { masterFromMnemonic } from "../../src/master";
import { NIP06_TEST_VECTOR_12, NIP06_TEST_VECTOR_24 } from "./helpers";

// ssh-keygen exits non-zero on usage errors, so only a missing binary counts as absent.
const sshKeygenError = spawnSync("ssh-keygen", ["-h"], { stdio: "ignore" }).error as NodeJS.ErrnoException | undefined;
const hasSshKeygen = sshKeygenError?.code !== "ENOENT";

// ---------------------------------------------------------------------------
// NIP-06 — official test vectors.
//
// Source: test/vectors/nip-06.md, a snapshot of
// https://github.com/nostr-protocol/nips/blob/master/06.md at commit
// 5491bd5c6311456964e1126d66d28b73d6f1781a (retrieved 2026-12-25); provenance
// in test/vectors/README.md.
// ---------------------------------------------------------------------------
const NIP06_VECTORS = [NIP06_TEST_VECTOR_12, NIP06_TEST_VECTOR_24];
const NIP06_SNAPSHOT_URL = new URL("../vectors/nip-06.md", import.meta.url);
/** sha256 of the NIP-06 snapshot at the commit above. */
const NIP06_SNAPSHOT_SHA256 = "a7d86f43c3723b7a67765e81910a2478007d4655024e2899a163a09e2c834b3a";

describe("NIP-06: m/44'/1237'/<account>'/0/0 from the BIP-32 root key (official vectors)", () => {
	it("the snapshot is pinned by sha256 and carries the two vectors asserted below", () => {
		const snapshot = readFileSync(NIP06_SNAPSHOT_URL);
		expect(createHash("sha256").update(snapshot).digest("hex")).toBe(NIP06_SNAPSHOT_SHA256);
		const text = snapshot.toString("utf8");
		for (const vector of NIP06_VECTORS) {
			// The snapshot breaks each mnemonic line with a trailing backslash.
			expect(text).toContain(`${vector.mnemonic}\\`);
			expect(text).toContain(vector.secretKey);
			expect(text).toContain(vector.nsec);
			expect(text).toContain(vector.publicKey);
			expect(text).toContain(vector.npub);
		}
		expect(text).toContain("`m/44'/1237'/<account>'/0/0`");
	});

	it.each(NIP06_VECTORS)("official NIP-06 test vector %#", (vector) => {
		const master = masterFromMnemonic(vector.mnemonic);
		const key = deriveNip06(master, 0);
		expect(key.path).toBe("m/44'/1237'/0'/0/0");
		expect(bytesToHex(key.secretKey)).toBe(vector.secretKey);
		expect(key.nsec).toBe(vector.nsec);
		expect(key.npub).toBe(vector.npub);
	});

	it("the account is the hardened third segment; other accounts give other keys on the same branch", () => {
		expect(nip06Path(0)).toBe("m/44'/1237'/0'/0/0");
		expect(nip06Path(2 ** 31 - 1)).toBe(`m/44'/1237'/${2 ** 31 - 1}'/0/0`);
		const master = masterFromMnemonic(NIP06_VECTORS[0].mnemonic);
		const keys = [0, 1, 2, 12345].map((account) => deriveNip06(master, account));
		expect(new Set(keys.map((k) => k.nsec)).size).toBe(4);
		for (const key of keys) expect(key.path).toMatch(/^m\/44'\/1237'\/\d+'\/0\/0$/);
	});

	it.each([-1, 1.5, 2 ** 31, NaN])("refuses account %s", (account) => {
		expect(() => nip06Path(account)).toThrow(/account/);
	});
});

describe("NIP-19: nsec and npub are Bech32 over the raw 32 bytes (examples from the NIP text)", () => {
	it("npub10elfcs4… <-> 7e7e9c42…, nsec1vl029m… <-> 67dea2ed…", () => {
		expect(npubFromXOnlyPublicKey(hexToBytes("7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e"))).toBe(
			"npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg",
		);
		expect(nsecFromSecretKey(hexToBytes("67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa"))).toBe(
			"nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5",
		);
	});
});

describe("X25519 (WireGuard, age): RFC 7748 clamping", () => {
	const rfcScalar = hexToBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
	const rfcPublic = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";

	it("matches the public key of RFC 7748 section 6.1", () => {
		expect(bytesToHex(x25519PublicKey(rfcScalar))).toBe(rfcPublic);
	});

	it("clamps exactly the RFC 7748 section 5 bits: k[0] &= 248, k[31] &= 127, k[31] |= 64", () => {
		for (let i = 0; i < 64; i++) {
			const scalar = sha256(Uint8Array.of(i));
			const before = Uint8Array.from(scalar);
			const clamped = clampX25519Scalar(scalar);
			expect(clamped[0] & 7).toBe(0);
			expect(clamped[31] & 128).toBe(0);
			expect(clamped[31] & 64).toBe(64);
			// Only those five bits ever change ...
			for (let b = 1; b < 31; b++) expect(clamped[b]).toBe(scalar[b]);
			// ... clamping is idempotent, and it returns a copy (input untouched).
			expect(clampX25519Scalar(clamped)).toEqual(clamped);
			expect(scalar).toEqual(before);
		}
	});

	it("a scalar and its clamped form have the SAME public key", () => {
		for (let i = 0; i < 64; i++) {
			const scalar = sha256(Uint8Array.of(i));
			expect(bytesToHex(x25519PublicKey(clampX25519Scalar(scalar)))).toBe(bytesToHex(x25519PublicKey(scalar)));
		}
	});

	it("refuses anything that is not 32 bytes", () => {
		expect(() => clampX25519Scalar(new Uint8Array(31))).toThrow(/32 bytes/);
		expect(() => x25519PublicKey(new Uint8Array(33))).toThrow(/32 bytes/);
	});
});

describe("secp256k1 scalar validation (reject, never reduce)", () => {
	it("accepts 1 and n-1, rejects 0 and n", () => {
		const n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
		const of = (k: bigint) => Uint8Array.from(k.toString(16).padStart(64, "0").match(/../g)!.map((b) => parseInt(b, 16)));
		expect(secp256k1SecretKeyIsValid(of(1n))).toBe(true);
		expect(secp256k1SecretKeyIsValid(of(n - 1n))).toBe(true);
		expect(secp256k1SecretKeyIsValid(of(0n))).toBe(false);
		expect(secp256k1SecretKeyIsValid(of(n))).toBe(false);
	});
});

describe("age X25519 identity (age specification, X25519 recipient type)", () => {
	it("round-trips the identity <-> recipient pair printed in the age specification", () => {
		// "An X25519 identity is generated as identity = read(CSPRNG, 32) ... The
		// corresponding recipient is X25519(identity, basepoint)."
		const specIdentity = "AGE-SECRET-KEY-1GFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPQ4EGAEX";
		const specRecipient = "age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj";
		const decoded = bech32.decode(specIdentity.toLowerCase(), 1023);
		const identity = Uint8Array.from(bech32.fromWords(decoded.words));
		const age = ageIdentityFromBytes(identity);
		expect(age.secretKey).toBe(specIdentity);
		expect(age.recipient).toBe(specRecipient);
	});

	it("stores the raw 32 bytes unclamped", () => {
		const identity = sha256(Uint8Array.of(1, 2, 3));
		const age = ageIdentityFromBytes(identity);
		const decoded = Uint8Array.from(bech32.fromWords(bech32.decode(age.secretKey.toLowerCase(), 1023).words));
		expect(decoded).toEqual(identity);
	});
});

// --- OpenSSH ---------------------------------------------------------------

/** Minimal reader for the container opensshEd25519FromSeed() writes. */
function parseOpenSshPrivateKeyFile(text: string) {
	const body = text
		.split("\n")
		.filter((line) => !line.startsWith("-----"))
		.join("");
	const blob = Uint8Array.from(atob(body), (c) => c.charCodeAt(0));
	const view = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
	let at = 0;
	const take = (n: number) => {
		const out = blob.subarray(at, at + n);
		at += n;
		return out;
	};
	const u32 = () => {
		const value = view.getUint32(at, false);
		at += 4;
		return value;
	};
	const string = () => {
		const length = u32();
		return take(length);
	};
	const magic = take(15);
	const cipher = string();
	const kdf = string();
	const kdfOptions = string();
	const nkeys = u32();
	const pub = string();
	const priv = string();
	return { magic, cipher, kdf, kdfOptions, nkeys, pub, priv, rest: take(blob.length - at) };
}

describe("OpenSSH Ed25519 private key file (PROTOCOL.key, unencrypted)", () => {
	const seed = sha256(Uint8Array.of(42));
	const key = opensshEd25519FromSeed(seed);

	it("is deterministic and carries the seed and its public key", () => {
		expect(opensshEd25519FromSeed(seed).privateKeyFile).toBe(key.privateKeyFile);
		const parsed = parseOpenSshPrivateKeyFile(key.privateKeyFile);
		expect(new TextDecoder().decode(parsed.magic)).toBe("openssh-key-v1\0");
		expect(new TextDecoder().decode(parsed.cipher)).toBe("none");
		expect(new TextDecoder().decode(parsed.kdf)).toBe("none");
		expect(parsed.nkeys).toBe(1);
		expect(Buffer.from(parsed.pub)).toEqual(Buffer.from(key.publicKeyLine.split(" ")[1], "base64"));
		// private section: checkint x2 | "ssh-ed25519" | pub | seed ++ pub | comment | padding
		const sec = parsed.priv;
		expect(sec.subarray(0, 4)).toEqual(sec.subarray(4, 8));
		expect(sec.subarray(0, 4)).toEqual(sha256(parsed.pub).subarray(0, 4));
		expect(sec.subarray(8, 23)).toEqual(Uint8Array.from([0, 0, 0, 11, ...new TextEncoder().encode("ssh-ed25519")]));
		const pub = sec.subarray(27, 59);
		expect(sec.subarray(23, 27)).toEqual(Uint8Array.from([0, 0, 0, 32]));
		expect(sec.subarray(59, 63)).toEqual(Uint8Array.from([0, 0, 0, 64]));
		expect(sec.subarray(63, 95)).toEqual(seed);
		expect(sec.subarray(95, 127)).toEqual(pub);
		expect(sec.subarray(127, 131)).toEqual(Uint8Array.from([0, 0, 0, 0])); // empty comment
		expect([...sec.subarray(131)]).toEqual([1, 2, 3, 4, 5]);
		expect(parsed.rest).toHaveLength(0);
	});

	it("pads the private section with 01..k to a multiple of 8 — and not at all when already aligned (as ssh-keygen does)", () => {
		const lengths = [0, 1, 2, 3, 4, 5, 6, 7, 8].map((n) => {
			const parsed = parseOpenSshPrivateKeyFile(opensshEd25519FromSeed(seed, "x".repeat(n)).privateKeyFile);
			const sec = parsed.priv;
			expect(sec.length % 8).toBe(0);
			const pad = sec.subarray(131 + n);
			expect([...pad]).toEqual(Array.from({ length: pad.length }, (_, i) => i + 1));
			return sec.length;
		});
		expect(lengths).toEqual([136, 136, 136, 136, 136, 136, 144, 144, 144]);
	});

	it("starts and ends with the armor lines and wraps base64 at 70 columns", () => {
		const lines = key.privateKeyFile.split("\n");
		expect(lines[0]).toBe("-----BEGIN OPENSSH PRIVATE KEY-----");
		expect(lines.at(-2)).toBe("-----END OPENSSH PRIVATE KEY-----");
		expect(lines.at(-1)).toBe("");
		expect(key.privateKeyFile.endsWith("\n")).toBe(true);
		for (const line of lines.slice(1, -2)) expect(line.length).toBeLessThanOrEqual(70);
	});

	it("the public line is an authorized_keys line and leaks no private bytes", () => {
		expect(key.publicKeyLine).toMatch(/^ssh-ed25519 [A-Za-z0-9+/=]+$/);
		expect(key.publicKeyLine).not.toContain(bytesToHex(seed));
		expect(opensshEd25519FromSeed(seed, "root@router").publicKeyLine).toMatch(/^ssh-ed25519 [A-Za-z0-9+/=]+ root@router$/);
	});

	it("refuses anything that is not a 32-byte seed", () => {
		expect(() => opensshEd25519FromSeed(new Uint8Array(16))).toThrow(/32 bytes/);
	});

	describe.skipIf(!hasSshKeygen)("verified with the real ssh-keygen", () => {
		it("ssh-keygen -y reads the file and prints exactly our public line", () => {
			// The files hold private keys (of the published test seed). This directory is removed
			// again whatever happens below: it used to be left behind once per test run.
			const dir = mkdtempSync(join(tmpdir(), "bip85kms-ossh-"));
			try {
				for (const comment of ["", "host", "a-longer-comment"]) {
					const file = join(dir, `key_${comment.length}`);
					const k = opensshEd25519FromSeed(seed, comment);
					writeFileSync(file, k.privateKeyFile, { mode: 0o600 });
					chmodSync(file, 0o600);
					const printed = execFileSync("ssh-keygen", ["-y", "-f", file], { encoding: "utf8" }).trim();
					expect(printed).toBe(k.publicKeyLine);
				}
			} finally {
				rmSync(dir, { recursive: true, force: true });
			}
		});
	});
});
