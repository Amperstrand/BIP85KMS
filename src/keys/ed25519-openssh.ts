/**
 * Ed25519 SSH host keys from 32 bytes of entropy, in the OpenSSH private key
 * file format ("authorized key format", unencrypted).
 *
 * Byte mapping and clamping rule: RFC 8032 §5.1.5 defines an Ed25519 key by a
 * 32-byte SEED. The seed is hashed (SHA-512) internally to obtain the scalar,
 * and the clamping happens on bits of that hash — so the stored bytes are the
 * raw seed, never clamped. The public key is derived from the seed.
 *
 * OpenSSH wire format (PROTOCOL.key), cipher "none", KDF "none":
 *
 *   "openssh-key-v1\0" | string cipher | string kdf | string kdfopts | uint32 1
 *   | string publicKey | string privateSection
 *
 * publicKey    = string "ssh-ed25519" | string <32-byte public key>
 * privateSection (padded with bytes 01..k to a multiple of 8; k = 0 when
 * already aligned — the behaviour of ssh-keygen, verified against its output):
 *   uint32 checkint | uint32 checkint | string "ssh-ed25519" | string publicKey
 *   | string <seed ++ publicKey (64 bytes)> | string comment
 *
 * The two checkint values are random in ssh-keygen. A deterministic KMS must
 * not use randomness, so they are the first 32 bits of SHA-256(publicKey),
 * which still gives a tamper check and binds them to this key.
 */

import { ed25519 } from "@noble/curves/ed25519";
import { sha256 } from "@noble/hashes/sha256";
import { concatBytes } from "@noble/hashes/utils";
import { base64Encode } from "../bip85/encoding";

const KEY_TYPE = "ssh-ed25519";
/** Cipher block size of "none", which the private section is padded to. */
const BLOCK_SIZE = 8;
/** Line width ssh-keygen uses for the base64 body. */
const BASE64_LINE_WIDTH = 70;

export interface OpenSshEd25519Key {
	/** `authorized_keys` line: `ssh-ed25519 <base64> <comment>`. */
	readonly publicKeyLine: string;
	/** Contents of the private key file (ends with a newline). */
	readonly privateKeyFile: string;
}

function u32be(value: number): Uint8Array {
	const bytes = new Uint8Array(4);
	new DataView(bytes.buffer).setUint32(0, value >>> 0, false);
	return bytes;
}

function sshString(bytes: Uint8Array): Uint8Array {
	return concatBytes(u32be(bytes.length), bytes);
}

export function opensshEd25519FromSeed(seed: Uint8Array, comment = ""): OpenSshEd25519Key {
	if (!(seed instanceof Uint8Array) || seed.length !== 32) {
		throw new Error("an Ed25519 seed is exactly 32 bytes");
	}
	const commentBytes = new TextEncoder().encode(comment);
	const publicKey = ed25519.getPublicKey(seed);
	const publicKeyBlob = concatBytes(sshString(new TextEncoder().encode(KEY_TYPE)), sshString(publicKey));

	const checkint = sha256(publicKeyBlob).slice(0, 4);
	const privateSection: Uint8Array[] = [
		checkint,
		checkint,
		sshString(new TextEncoder().encode(KEY_TYPE)),
		sshString(publicKey),
		sshString(concatBytes(seed, publicKey)),
		sshString(commentBytes),
	];
	const unpaddedLength = privateSection.reduce((sum, part) => sum + part.length, 0);
	const paddingLength = (BLOCK_SIZE - (unpaddedLength % BLOCK_SIZE)) % BLOCK_SIZE;
	privateSection.push(Uint8Array.from({ length: paddingLength }, (_, i) => i + 1));
	const padded = concatBytes(...privateSection);

	const file = concatBytes(
		new TextEncoder().encode("openssh-key-v1\0"),
		sshString(new TextEncoder().encode("none")),
		sshString(new TextEncoder().encode("none")),
		sshString(new Uint8Array(0)),
		u32be(1),
		sshString(publicKeyBlob),
		sshString(padded),
	);
	const body = base64Encode(file);
	const lines: string[] = [];
	for (let i = 0; i < body.length; i += BASE64_LINE_WIDTH) {
		lines.push(body.slice(i, i + BASE64_LINE_WIDTH));
	}
	return {
		publicKeyLine: `${KEY_TYPE} ${base64Encode(publicKeyBlob)}${comment ? ` ${comment}` : ""}`,
		privateKeyFile: `-----BEGIN OPENSSH PRIVATE KEY-----\n${lines.join("\n")}\n-----END OPENSSH PRIVATE KEY-----\n`,
	};
}
