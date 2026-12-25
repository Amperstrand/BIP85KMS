/**
 * BIP-85 application registry — the APPLICATION TABLE.
 *
 * Source of truth: the "Applications" section of BIP-85 "Deterministic Entropy
 * From BIP32 Keychains", version 2.1.1 (2026-12-05), at bitcoin/bips commit
 * 8a959f1c18583398b56f5e727c26ce2d2619020e. An unmodified snapshot of the spec
 * is committed at test/vectors/bip-0085.mediawiki; its test vectors are
 * transcribed by scripts/extract-bip85-vectors.mjs into
 * test/vectors/bip-0085-test-vectors.json, and every one of them is enforced
 * against this code in test/node/bip85.vectors.test.ts.
 *
 * What the spec fixes (STANDARD, not this project's choice):
 *   - every path starts m/83696968' and EVERY segment is hardened;
 *   - entropy = HMAC-SHA512(key="bip-entropy-from-k", msg=k) where k is the
 *     private key at the path; 64 bytes, truncated by each application;
 *   - which application numbers exist and what each one's path looks like.
 *
 * The spec's one-line summary reads `m/83696968'/{app_no}'/{index}'`, but each
 * application section refines it: several take extra hardened parameters
 * BEFORE the index (HEX: num_bytes, PWD: pwd_len, BIP39: language + words,
 * DICE: sides + rolls) and the Nostr application has no trailing index at all
 * (identity + account_index). The table records each application exactly as
 * its own section defines it.
 *
 * Application numbers NOT in this table are rejected. That includes 0': the
 * spec uses m/83696968'/0'/{index}' for its own raw test cases, but 0 is not
 * listed under Applications (see bip85SpecTestEntropy in ./entropy.ts for the
 * one place it is reachable), and the retired private numbers of the old
 * implementation (the two-level m/83696968'/{index}', the "semantic" base
 * 67797668').
 */

/** BIP-85 purpose constant: the first, hardened segment of every BIP-85 path. */
export const BIP85_PURPOSE = 83696968;

/** A hardened BIP-32 child index is `2^31 + i`, so i itself is at most 2^31 - 1. */
export const BIP85_MAX_INDEX = 2 ** 31 - 1;

export type Bip85ErrorCode =
	| "UNREGISTERED_APPLICATION"
	| "BAD_PARAMS"
	| "NOT_IMPLEMENTED"
	| "NO_PRIVATE_KEY"
	| "RESERVED_INDEX";

export class Bip85Error extends Error {
	readonly code: Bip85ErrorCode;
	constructor(code: Bip85ErrorCode, message: string) {
		super(message);
		this.name = "Bip85Error";
		this.code = code;
	}
}

/** One hardened path segment after the application number. */
export interface Bip85ParamRule {
	/** Name as the spec writes it in the path format, e.g. `num_bytes`. */
	readonly name: string;
	readonly min: number;
	readonly max: number;
	/** When set, only these values are allowed. */
	readonly oneOf?: readonly number[];
}

/** An application as registered in the spec. */
export interface Bip85Application {
	/** Application number — the segment right after 83696968'. */
	readonly number: number;
	/** Heading of the application's spec section. */
	readonly name: string;
	/** Path format exactly as the spec prints it. */
	readonly pathFormat: string;
	/** Hardened segments after the application number, in order. */
	readonly params: readonly Bip85ParamRule[];
	/** Extra optional hardened segments the spec allows after `params`. */
	readonly optionalParams?: number;
	/** Output encoding, as the spec defines it. */
	readonly output: string;
	/** False when the application is registered but this library does not implement it. */
	readonly implemented: boolean;
	readonly note?: string;
}

const INDEX: Bip85ParamRule = { name: "index", min: 0, max: BIP85_MAX_INDEX };

const param = (name: string, min: number, max: number, oneOf?: readonly number[]): Bip85ParamRule => ({
	name,
	min,
	max,
	...(oneOf ? { oneOf } : {}),
});

/**
 * The registered applications, in the order the spec lists them.
 * These numbers were read from the spec itself; never from a secondary source.
 */
export const BIP85_APPLICATIONS: readonly Bip85Application[] = Object.freeze([
	{
		number: 39,
		name: "BIP39",
		pathFormat: "m/83696968'/39'/{language}'/{words}'/{index}'",
		params: [param("language", 0, 9), param("words", 12, 24, [12, 15, 18, 21, 24]), INDEX],
		output: "BIP-39 mnemonic: 128/160/192/224/256 bits of entropy (most-significant bytes) for 12/15/18/21/24 words",
		implemented: true,
		note: "Language codes 0..9: English, Japanese, Korean, Spanish, Chinese (Simplified), Chinese (Traditional), French, Italian, Czech, Portuguese.",
	},
	{
		number: 2,
		name: "HD-Seed WIF",
		pathFormat: "m/83696968'/2'/{index}'",
		params: [INDEX],
		output: "Most significant 256 bits as a secp256k1 secret exponent, compressed WIF (Bitcoin Core hdseed)",
		implemented: true,
	},
	{
		number: 32,
		name: "BIP32 XPRV",
		pathFormat: "m/83696968'/32'/{index}'",
		params: [INDEX],
		output: "Bytes 0-31 = chain code, bytes 32-63 = private key (the REVERSE of BIP-32 order); depth, child number and parent fingerprint zero",
		implemented: true,
	},
	{
		number: 128169,
		name: "HEX",
		pathFormat: "m/83696968'/128169'/{num_bytes}'/{index}'",
		params: [param("num_bytes", 16, 64), INDEX],
		output: "First num_bytes (16..64) of entropy as lowercase hex",
		implemented: true,
	},
	{
		number: 707764,
		name: "PWD BASE64",
		pathFormat: "m/83696968'/707764'/{pwd_len}'/{index}'",
		params: [param("pwd_len", 20, 86), INDEX],
		output: "RFC 4648 base64 of all 64 bytes, sliced to pwd_len (20..86) characters — no padding can appear",
		implemented: true,
	},
	{
		number: 707785,
		name: "PWD BASE85",
		pathFormat: "m/83696968'/707785'/{pwd_len}'/{index}'",
		params: [param("pwd_len", 10, 80), INDEX],
		output: "RFC 1924 Base85 of all 64 bytes, sliced to pwd_len (10..80) characters",
		implemented: true,
		note: "The RFC 1924 alphabet contains backtick, $, |, {, } and ~ — not shell-safe. No fleet purpose uses this application.",
	},
	{
		number: 828365,
		name: "RSA / RSA-GPG",
		pathFormat: "m/83696968'/828365'/{key_bits}'/{key_index}'[/{sub_key}']",
		params: [param("key_bits", 1, BIP85_MAX_INDEX), param("key_index", 0, BIP85_MAX_INDEX)],
		optionalParams: 1,
		output: "RSA key generated from a BIP85-DRNG-SHAKE256 stream seeded with the entropy (GPG: sub_key 0' = encryption, 1' = authentication, 2' = signature)",
		implemented: false,
		note: "Registered, but the spec leaves the RSA key generation to the implementation and publishes no test vectors, so no interoperable output exists to implement.",
	},
	{
		number: 89101,
		name: "DICE",
		pathFormat: "m/83696968'/89101'/{sides}'/{rolls}'/{index}'",
		params: [param("sides", 2, BIP85_MAX_INDEX), param("rolls", 1, BIP85_MAX_INDEX), INDEX],
		output: "Comma-separated zero-indexed rolls from a BIP85-DRNG-SHAKE256 stream (bits_per_roll = ceil(log2(sides)) most-significant bits per trial, trials >= sides skipped)",
		implemented: true,
		note: "The spec quotes 2^32-1 as the upper bound for sides and rolls, but a hardened BIP-32 segment cannot exceed 2^31-1, which is the range this library accepts.",
	},
	{
		number: 128002,
		name: "Nostr",
		pathFormat: "m/83696968'/128002'/{identity}'/{account_index}'",
		params: [param("identity", 1, BIP85_MAX_INDEX), param("account_index", 1, BIP85_MAX_INDEX)],
		output: "Most significant 256 bits as a secp256k1 secret key, Bech32-encoded with the nsec human-readable part (NIP-19)",
		implemented: true,
		note: "Registered since BIP-85 v2.1.0 (2026-08-02). Identity 0' and account_index 0' are reserved by the spec and MUST be rejected (v2.1.1).",
	},
]);

const BY_NUMBER: ReadonlyMap<number, Bip85Application> = new Map(
	BIP85_APPLICATIONS.map((application) => [application.number, application] as const),
);

const REGISTERED_LIST = BIP85_APPLICATIONS.map((a) => `${a.number} (${a.name})`).join(", ");

/** True when `number` is an application number registered in the BIP-85 spec's Applications table. */
export function isRegisteredBip85Application(number: unknown): boolean {
	return typeof number === "number" && Number.isInteger(number) && BY_NUMBER.has(number);
}

/** The registered application with this number; throws for any unregistered number. */
export function getBip85Application(number: number): Bip85Application {
	const application = typeof number === "number" && Number.isInteger(number) ? BY_NUMBER.get(number) : undefined;
	if (!application) {
		const why =
			number === 0
				? "0 is the path of the spec's own raw test cases (m/83696968'/0'/{index}'), not an application."
				: "Any other number is a private invention, not BIP-85.";
		throw new Bip85Error(
			"UNREGISTERED_APPLICATION",
			`BIP-85 application ${String(number)} is not registered in the spec. ${why} Registered application numbers: ${REGISTERED_LIST}.`,
		);
	}
	return application;
}

function isNonNegativeInteger(value: unknown): value is number {
	return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

/**
 * Resolves an application's full hardened path to its segment numbers
 * `[83696968, app, ...params]`, refusing anything the spec does not define.
 */
export function resolveBip85Path(app: number, params: readonly number[]): number[] {
	const application = getBip85Application(app);
	if (!Array.isArray(params)) {
		throw new Bip85Error("BAD_PARAMS", `BIP-85 application ${app} (${application.name}): params must be an array of integers.`);
	}
	const maxParams = application.params.length + (application.optionalParams ?? 0);
	if (params.length < application.params.length || params.length > maxParams) {
		throw new Bip85Error(
			"BAD_PARAMS",
			`BIP-85 application ${app} (${application.name}) takes ${application.params.length} path parameter(s) after the application number — ${application.pathFormat} — got ${params.length}.`,
		);
	}
	params.forEach((value, i) => {
		const rule = application.params[i];
		if (rule) {
			// v2.1.1: "Identity index 0' and account index 0' are reserved for future
			// key-management use ... Implementations should throw an error if a
			// reserved index is provided as input."
			if (app === 128002 && i < 2 && value === 0) {
				throw new Bip85Error(
					"RESERVED_INDEX",
					`BIP-85 Nostr application: ${rule.name} 0' is reserved by the spec and must not be derived (use 1' or higher).`,
				);
			}
			if (!isNonNegativeInteger(value)) {
				throw new Bip85Error("BAD_PARAMS", `BIP-85 application ${app} (${application.name}): ${rule.name} must be a non-negative integer.`);
			}
			if (value < rule.min || value > rule.max || (rule.oneOf && !rule.oneOf.includes(value))) {
				const range = rule.oneOf ? `one of ${rule.oneOf.join(", ")}` : `between ${rule.min} and ${rule.max}`;
				throw new Bip85Error(
					"BAD_PARAMS",
					`BIP-85 application ${app} (${application.name}): ${rule.name} must be ${range}, got ${value}.`,
				);
			}
		} else if (!isNonNegativeInteger(value) || value > BIP85_MAX_INDEX) {
			// The GPG sub_key: 0' (encryption), 1' (authentication), 2' (signature) in practice.
			throw new Bip85Error("BAD_PARAMS", `BIP-85 application ${app} (${application.name}): sub_key must be between 0 and ${BIP85_MAX_INDEX}.`);
		}
	});
	return [BIP85_PURPOSE, app, ...params];
}

/** Renders hardened segments as a BIP-32 path string: `m/83696968'/128169'/32'/0'`. */
export function hardenedPathString(segments: readonly number[]): string {
	return `m/${segments.map((s) => `${s}'`).join("/")}`;
}

/**
 * Parses a BIP-85 path string back into `{ app, params }`. Accepts only fully
 * hardened paths under m/83696968' — never a normal (unhardened) segment —
 * and only for a REGISTERED application.
 */
export function parseBip85Path(path: string): { app: number; params: number[] } {
	// The purpose AND every following segment must carry the hardened marker.
	const match = /^m\/(\d+)'((?:\/\d+')+)$/.exec(path);
	if (!match || match[1] !== String(BIP85_PURPOSE)) {
		throw new Bip85Error(
			"BAD_PARAMS",
			`not a fully hardened BIP-85 path under m/${BIP85_PURPOSE}' (every segment hardened): ${path}`,
		);
	}
	const [app, ...params] = match[2]
		.slice(1)
		.split("/")
		.map((segment) => Number(segment.slice(0, -1)));
	resolveBip85Path(app, params);
	return { app, params };
}
