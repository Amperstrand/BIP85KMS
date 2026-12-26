/**
 * Shared test constants: PUBLISHED test data only — never a real seed.
 */

/** RFC 4648 §4 base64 alphabet (the alphabet of BIP-85 PWD BASE64). */
export const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** Matches a string made only of base64 alphabet characters (no padding). */
export const BASE64_ALPHABET_RE = /^[A-Za-z0-9+/]+$/;

/** Characters that must never appear in a value a shell will handle unquoted. */
export const FORBIDDEN_SHELL_CHARACTERS = [..."'\"`$\\|;&<>"] as const;

/** The RFC 1924 alphabet of BIP-85 PWD BASE85 — NOT shell-safe (listed to prove the contrast). */
export const BASE85_RFC1924_ALPHABET =
	"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";

/**
 * BIP-39 zero-entropy test vector, 128 bits: `abandon ×11 + about`.
 * Published in BIP-84 and BIP-86 (test vector 1), 12 words. THE mnemonic of
 * every golden vector in this repository.
 */
export const TEST_MNEMONIC_12 = Array(11).fill("abandon").concat("about").join(" ");

/** BIP-39 zero-entropy test vector, 256 bits: `abandon ×23 + art`. Published in BIP-84 / BIP-32, 24 words. */
export const TEST_MNEMONIC_24 = Array(23).fill("abandon").concat("art").join(" ");

/**
 * NIP-06 test vector 2 (24 words): "what bleak badge … arm fade", with the
 * published private key / nsec / npub of account 0.
 */
export const NIP06_TEST_VECTOR_24 = {
	mnemonic:
		"what bleak badge arrange retreat wolf trade produce cricket blur garlic valid proud rude strong choose busy staff weather area salt hollow arm fade",
	secretKey: "c15d739894c81a2fcfd3a2df85a0d2c0dbc47a280d092799f144d73d7ae78add",
	nsec: "nsec1c9wh8xy5eqdzln7n5t0ctgxjcrdug73gp5yj0x03gntn67h83twssdfhel",
	publicKey: "d41b22899549e1f3d335a31002cfd382174006e166d3e658e3a5eecdb6463573",
	npub: "npub16sdj9zv4f8sl85e45vgq9n7nsgt5qphpvmf7vk8r5hhvmdjxx4es8rq74h",
} as const;

/** NIP-06 test vector 1 (12 words): "leader monkey … naive bean". */
export const NIP06_TEST_VECTOR_12 = {
	mnemonic: "leader monkey parrot ring guide accident before fence cannon height naive bean",
	secretKey: "7f7ff03d123792d6ac594bfa67bf6d0c0ab55b6b1fdb6249303fe861f1ccba9a",
	nsec: "nsec10allq0gjx7fddtzef0ax00mdps9t2kmtrldkyjfs8l5xruwvh2dq0lhhkp",
	publicKey: "17162c921dc4d2518f9a101db33695df1afb56ab82f5ff3e5da6eec3ca5cd917",
	npub: "npub1zutzeysacnf9rru6zqwmxd54mud0k44tst6l70ja5mhv8jjumytsd2x7nu",
} as const;

/**
 * Root key of TEST_MNEMONIC_12 as published in BIP-86 (test vector 1) — the
 * pin for mnemonic -> master key.
 */
export const BIP86_PUBLISHED_ROOT_XPRV =
	"xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu";

/**
 * BIP-32 test vector 1 (bitcoin/bips bip-0032.mediawiki): its seed and the
 * extended key the spec publishes for m/0'. A serialized key records its
 * PARENT's fingerprint in bytes 5..8, so that xprv states the MASTER's
 * fingerprint in the spec's own text — the anchor for computing one.
 */
export const BIP32_TEST_VECTOR_1 = {
	seed: "000102030405060708090a0b0c0d0e0f",
	masterFingerprint: "3442193e",
	m0HardenedXprv: "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
} as const;

/**
 * The BIP-32 master fingerprint of TEST_MNEMONIC_12: the first four bytes of
 * HASH160 of its master public key. Computed independently of this code by
 * the Python reference (python/test_reference.py, MasterFingerprint: the
 * curve arithmetic and RIPEMD-160 are written out there and share nothing
 * with @scure/@noble) and pinned on both sides, so agreement is
 * cross-language evidence. Public information: it identifies a seed and
 * derives nothing.
 */
export const TEST_ROOT_12 = "73c5da0a";

/** The BIP-32 master fingerprint of TEST_MNEMONIC_24 (another seed, another root). */
export const TEST_ROOT_24 = "5436d724";
