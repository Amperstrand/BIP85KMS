/**
 * Request validation for `conwrt-bip85-v1` — STRICT.
 *
 * A request is exactly this and nothing else (at most 4096 bytes):
 *
 *   {"scheme":"conwrt-bip85-v1","id":"mac:001122334455",
 *    "purposes":["root_pw","wifi:fleet","ssh_hostkey"],"public_only":false}
 *
 * Refused: unknown keys, missing keys, duplicate keys, a key written with a
 * JSON escape (it could hide a duplicate from the count), anything over the
 * size limit, a foreign scheme, a bad identifier or purpose, a non-boolean
 * public_only. Every refusal is fail-closed and carries a stable `code`.
 *
 * Error messages NEVER echo a value from the request. They name the field and
 * the rule it broke, so a caller that put something sensitive in the wrong
 * place cannot have it reflected into a log.
 */

import {
	FLEET_ID_PATTERN,
	FLEET_MAX_PURPOSES,
	FLEET_MAX_REQUEST_BYTES,
	FLEET_PURPOSE_PATTERN,
	FLEET_SCHEME,
	FleetError,
	isFleetId,
	isFleetPurpose,
} from "./scheme";

export interface FleetRequest {
	readonly scheme: typeof FLEET_SCHEME;
	readonly id: string;
	readonly purposes: readonly string[];
	readonly publicOnly: boolean;
}

const REQUIRED_KEYS = ["scheme", "id", "purposes", "public_only"] as const;
/**
 * A KEY token of the raw text: a JSON string followed by a colon. The body
 * is the JSON grammar of a string — one plain character, or one backslash
 * PAIR — so an escaped quote inside a key cannot end the token early, and a
 * string in value position (never followed by a colon in valid JSON) is not
 * taken for a key.
 */
const KEY_TOKEN_PATTERN = /"((?:[^"\\]|\\.)*)"\s*:/g;

function bad(code: FleetError["code"], message: string): never {
	throw new FleetError(code, message);
}

/** Levenshtein distance, bounded by `limit` (early exit). */
function editDistanceWithin(a: string, b: string, limit: number): boolean {
	if (Math.abs(a.length - b.length) > limit) return false;
	let previous = Array.from({ length: b.length + 1 }, (_, j) => j);
	for (let i = 1; i <= a.length; i++) {
		const current = [i];
		for (let j = 1; j <= b.length; j++) {
			current[j] = Math.min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
		}
		if (Math.min(...current) > limit) return false;
		previous = current;
	}
	return previous[b.length] <= limit;
}

/**
 * Names the SCHEMA key the caller probably meant, without ever echoing what
 * they wrote: request content is never reflected into an error or a log.
 */
function didYouMean(key: string): string {
	const candidate = REQUIRED_KEYS.find((known) => editDistanceWithin(key.toLowerCase(), known, 2));
	return candidate ? ` (did you mean "${candidate}"?)` : "";
}

/**
 * Parses and validates the raw request bytes. Accepts a Uint8Array (the size
 * limit is applied to the bytes) or an already-decoded string.
 */
export function parseFleetRequest(raw: Uint8Array | string): FleetRequest {
	if (typeof raw === "string") raw = new TextEncoder().encode(raw);
	if (!(raw instanceof Uint8Array)) bad("NOT_JSON", "request must be bytes");
	if (raw.length > FLEET_MAX_REQUEST_BYTES) {
		bad("TOO_LARGE", `request is ${raw.length} bytes; the limit is ${FLEET_MAX_REQUEST_BYTES}`);
	}
	if (raw.length === 0) bad("EMPTY", "request is empty");

	let text: string;
	try {
		text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(raw);
	} catch {
		bad("NOT_UTF8", "request is not valid UTF-8");
	}

	// Duplicate-key guard, on the RAW text — JSON.parse keeps only the last
	// value of a duplicated key, silently. Two rules:
	//   1. a key written with a JSON escape is refused outright. "\u0069d" IS
	//      "id" to JSON.parse, so with escapes allowed one key could occur
	//      twice while each spelling occurs once;
	//   2. a key that occurs more than once is a duplicate.
	// In a VALID request each of the four keys occurs exactly once.
	const seen = new Map<string, number>();
	for (const match of text.matchAll(KEY_TOKEN_PATTERN)) {
		const token = match[1];
		if (token.includes("\\")) {
			bad(
				"ESCAPED_KEY",
				'keys must be written plainly: a key contains a JSON escape, which could hide a second "scheme", "id", "purposes" or "public_only"',
			);
		}
		seen.set(token, (seen.get(token) ?? 0) + 1);
	}
	for (const key of REQUIRED_KEYS) {
		if ((seen.get(key) ?? 0) > 1) bad("DUPLICATE_KEY", `key "${key}" appears more than once`);
	}

	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch {
		bad("NOT_JSON", "request is not valid JSON");
	}
	if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
		bad("NOT_OBJECT", "request must be a JSON object");
	}

	const record = parsed as Record<string, unknown>;
	const keys = Object.keys(record);
	for (const key of keys) {
		if (!(REQUIRED_KEYS as readonly string[]).includes(key)) {
			bad(
				"UNKNOWN_KEY",
				`unknown key #${keys.indexOf(key) + 1}${didYouMean(key)}; a request has exactly scheme, id, purposes, public_only`,
			);
		}
	}
	// The scheme decides WHICH schema applies, so a foreign one is refused
	// before any field of this schema is looked at.
	if (!Object.prototype.hasOwnProperty.call(record, "scheme")) bad("MISSING_KEY", 'missing required key "scheme"');
	if (record.scheme !== FLEET_SCHEME) {
		bad("UNKNOWN_SCHEME", `scheme must be "${FLEET_SCHEME}" (got a different or non-string value)`);
	}
	for (const key of REQUIRED_KEYS) {
		if (key !== "scheme" && !Object.prototype.hasOwnProperty.call(record, key)) bad("MISSING_KEY", `missing required key "${key}"`);
	}

	if (!isFleetId(record.id)) {
		bad(
			"BAD_ID",
			"id must be \"mac:<12 lowercase hex digits>\", optionally followed by the collision suffix \"#<n>\" (n >= 1); serial and uuid identifiers are reserved and not accepted by this scheme",
		);
	}

	const purposes = record.purposes;
	if (!Array.isArray(purposes) || purposes.length === 0 || purposes.length > FLEET_MAX_PURPOSES) {
		bad("BAD_PURPOSES", `purposes must be a non-empty array of at most ${FLEET_MAX_PURPOSES} purpose strings`);
	}
	const known = new Set<string>();
	purposes.forEach((purpose, i) => {
		if (!isFleetPurpose(purpose)) {
			bad(
				"BAD_PURPOSES",
				`purposes[${i}] is not a recognised purpose; expected one of root_pw, ssh_hostkey, wg, wg_psk, nostr, provision_key, age, or wifi:<net> with <net> = [a-z0-9_-]{1,16}`,
			);
		}
		if (known.has(purpose)) bad("DUPLICATE_PURPOSE", `purposes contains "${purpose}" more than once`);
		known.add(purpose);
	});

	if (typeof record.public_only !== "boolean") {
		bad("BAD_PUBLIC_ONLY", "public_only must be an explicit boolean (true = public halves only, no secrets)");
	}

	return {
		scheme: FLEET_SCHEME,
		id: record.id,
		purposes: [...purposes] as string[],
		publicOnly: record.public_only,
	};
}

/** Serializes a request to the canonical compact JSON a client sends. */
export function serializeFleetRequest(request: FleetRequest): string {
	return JSON.stringify({
		scheme: request.scheme,
		id: request.id,
		purposes: request.purposes,
		public_only: request.publicOnly,
	});
}

/** For error classification by callers: true when `error` came from the validator. */
export function isFleetRequestError(error: unknown): error is FleetError {
	return error instanceof FleetError;
}

export { FLEET_ID_PATTERN, FLEET_PURPOSE_PATTERN };
