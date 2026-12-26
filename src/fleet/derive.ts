/**
 * Stateless derivation of a validated request.
 *
 *   purpose + identifier ──► index ──► path ──► key
 *
 * Nothing is stored: the same (mnemonic, request) always yields the same
 * response, and the response is the only place a derived value ever exists.
 *
 * This function owns no secret. It asks a KeySource (src/fleet/source.ts) for
 * the bytes of each purpose and maps them to a key type — so a signer-backed
 * source can replace the seed file without a change here.
 *
 * Response (scheme `conwrt-bip85-v1`):
 *
 *   {"scheme":"conwrt-bip85-v1",
 *    "values":{"<purpose>":{"app":<n|null>,"path":"m/…","value":"…","public":"…"}}}
 *
 *   app    BIP-85 application number, or null when the purpose follows NIP-06
 *   path   the derivation path (reveals only the index, which is unkeyed)
 *   value  the secret; OMITTED entirely when public_only is true
 *   public the public half, or null when the purpose has none
 *
 * The return value is this response and nothing else. The derivation facts
 * used by the golden vectors (the trace, with the hex of the key source's
 * raw bytes) are returned only to a caller that asks for them explicitly —
 * see DeriveOptions.
 */

import type { KeySource } from "./source";
import { BIP85_ENTROPY_BYTES } from "../bip85/entropy";
import { bytesToHex } from "../bip85/encoding";
import { FLEET_SCHEME, FleetError, fleetIndex } from "./scheme";
import { purposeDefinition } from "./purposes";
import type { FleetRequest } from "./request";

export interface FleetValue {
	readonly app: number | null;
	readonly path: string;
	readonly value?: string;
	readonly public?: string | null;
}

export interface FleetResponse {
	readonly scheme: typeof FLEET_SCHEME;
	readonly values: Record<string, FleetValue>;
}

/**
 * What derivation returns in production: the response, and nothing beside
 * it. `serve` and `fleet derive` hold exactly this — so the raw bytes a key
 * source handed over are never sitting in a production return value, waiting
 * to be logged by accident.
 */
export interface FleetDerivation {
	readonly response: FleetResponse;
}

/**
 * Per-purpose derivation facts — DEBUG AND TESTS ONLY (the golden vectors).
 * `keyHex` is RAW key material: the 64 bytes of BIP-85 entropy, or the
 * 32-byte NIP-06 secret key. The response carries only each purpose's
 * finished value; the trace carries more than that.
 */
export interface FleetTraceEntry {
	readonly index: number;
	readonly path: string;
	readonly app: number | null;
	/** Hex of the bytes the source handed over (64 bytes of BIP-85 entropy, or the 32-byte NIP-06 key). */
	readonly keyHex: string;
}

/** Returned ONLY by a caller that asked for the trace explicitly. */
export interface FleetDerivationWithTrace extends FleetDerivation {
	readonly trace: Readonly<Record<string, FleetTraceEntry>>;
}

export interface DeriveOptions {
	/**
	 * DEBUG / TESTS ONLY. Also return the trace — including `keyHex`, raw key
	 * material (see FleetTraceEntry). The hex is not even computed unless
	 * this is true. Nothing in production passes it.
	 */
	readonly trace?: boolean;
}

/**
 * The key source is a trust boundary (a later one talks to hardware or a
 * network service), so what it returns is checked before it is used.
 */
function checkedBytes(bytes: unknown, expectedLength: number, purpose: string): Uint8Array {
	if (!(bytes instanceof Uint8Array) || bytes.length !== expectedLength) {
		throw new FleetError(
			"BAD_SOURCE",
			`key source returned ${bytes instanceof Uint8Array ? `${bytes.length} bytes` : typeof bytes} for purpose ${purpose}; expected ${expectedLength}`,
		);
	}
	return bytes;
}

/**
 * Derives every purpose of a VALIDATED request. The caller owns `source` (and closes it).
 *
 * Returns the response alone. The trace exists only in the overload that
 * asks for it — so a production caller cannot reach it, even by type.
 */
export async function deriveFleet(source: KeySource, request: FleetRequest, options?: { readonly trace?: false }): Promise<FleetDerivation>;
export async function deriveFleet(
	source: KeySource,
	request: FleetRequest,
	options: { readonly trace: true },
): Promise<FleetDerivationWithTrace>;
export async function deriveFleet(
	source: KeySource,
	request: FleetRequest,
	options: DeriveOptions = {},
): Promise<FleetDerivation | FleetDerivationWithTrace> {
	const values: Record<string, FleetValue> = {};
	// Null unless the caller asked for the trace: the source's raw bytes are
	// not turned into a string that then sits in a return value.
	const trace: Record<string, FleetTraceEntry> | null = options.trace === true ? {} : null;

	for (const purpose of request.purposes) {
		const definition = purposeDefinition(purpose);
		const index = fleetIndex(purpose, request.id);
		const path = definition.path(index);
		const bytes = checkedBytes(
			await definition.material(source, index),
			definition.app === null ? 32 : BIP85_ENTROPY_BYTES,
			purpose,
		);
		const key = definition.adapt(bytes);
		// `public` is always present (null when the purpose has no public half),
		// so consumers read one stable shape in both modes; `value` exists only
		// when secrets were asked for.
		values[purpose] = request.publicOnly
			? { app: definition.app, path, public: key.public }
			: { app: definition.app, path, value: key.value, public: key.public };
		if (trace) trace[purpose] = { index, path, app: definition.app, keyHex: bytesToHex(bytes) };
	}

	const response: FleetResponse = { scheme: FLEET_SCHEME, values };
	return trace === null ? { response } : { response, trace };
}

/** Compact single-line JSON for stdout. */
export function serializeFleetResponse(response: FleetResponse): string {
	return JSON.stringify(response);
}
