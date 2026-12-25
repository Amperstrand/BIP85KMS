/**
 * The purpose table of `conwrt-bip85-v1` — this project's CONVENTION.
 *
 * A purpose says which STANDARD supplies the key material and how those bytes
 * become a key of the right type. The standards themselves live elsewhere
 * (src/bip85, src/keys/nip06.ts); only the mapping is decided here.
 *
 *   purpose        standard   path (idx = fleet index)                      value
 *   -------------- ---------- --------------------------------------------- --------------------------
 *   root_pw        BIP-85     m/83696968'/707764'/20'/{idx}'   PWD BASE64    20-char password
 *   wifi:<net>     BIP-85     m/83696968'/128169'/32'/{idx}'   HEX           64 hex chars (WPA PSK)
 *   provision_key  BIP-85     m/83696968'/128169'/32'/{idx}'   HEX           64 hex chars
 *   wg             BIP-85     m/83696968'/128169'/32'/{idx}'   HEX -> X25519  base64, clamped scalar   | public: base64
 *   wg_psk         BIP-85     m/83696968'/128169'/32'/{idx}'   HEX           base64 (raw 32 bytes)
 *   ssh_hostkey    BIP-85     m/83696968'/128169'/32'/{idx}'   HEX -> Ed25519 OpenSSH private key file | public: ssh-ed25519 line
 *   age            BIP-85     m/83696968'/128169'/32'/{idx}'   HEX -> X25519  AGE-SECRET-KEY-1…       | public: age1…
 *   nostr          NIP-06     m/44'/1237'/{idx}'/0/0           NIP-06        nsec                    | public: npub
 */

import { HDKey } from "@scure/bip32";
import { deriveBip85PasswordBase64, deriveBip85Hex } from "../bip85/derive";
import { base64Encode, bytesToHex } from "../bip85/encoding";
import { ageIdentityFromBytes } from "../keys/age";
import { opensshEd25519FromSeed } from "../keys/ed25519-openssh";
import { deriveNip06 } from "../keys/nip06";
import { clampX25519Scalar, x25519PublicKey } from "../keys/x25519";
import { FLEET_WIFI_PURPOSE_PATTERN, purposeFamily } from "./scheme";

export const BIP85_APP_HEX = 128169;
export const BIP85_APP_PWD_BASE64 = 707764;

/** Bytes of BIP-85 HEX entropy every HEX purpose consumes. */
export const FLEET_HEX_BYTES = 32;

/** Length of the root password: the spec's minimum pwd_len, 120 bits. */
export const FLEET_ROOT_PW_LENGTH = 20;

export type FleetPurposeName =
	| "root_pw"
	| "wifi"
	| "wg"
	| "wg_psk"
	| "nostr"
	| "provision_key"
	| "ssh_hostkey"
	| "age";

export interface DerivedPurpose {
	/** BIP-85 application number, or null when the purpose follows NIP-06. */
	readonly app: number | null;
	readonly path: string;
	readonly value: string;
	readonly public: string | null;
	/** Hex of the bytes fed to the key adapter, where there are any. */
	readonly entropyHex: string | null;
}

export interface PurposeDefinition {
	readonly name: FleetPurposeName;
	readonly standard: "BIP-85" | "NIP-06";
	readonly application: string;
	readonly app: number | null;
	/** Bytes of BIP-85 entropy consumed (null for NIP-06). */
	readonly entropyBytes: number | null;
	readonly hasPublicHalf: boolean;
	readonly what: string;
	/** Path shape with the index left open: purposes with the same shape share one index space. */
	readonly space: string;
	readonly path: (index: number) => string;
	readonly derive: (master: HDKey, index: number) => DerivedPurpose;
}

const HEX_SPACE = `m/83696968'/${BIP85_APP_HEX}'/${FLEET_HEX_BYTES}'/{idx}'`;
const ROOT_PW_SPACE = `m/83696968'/${BIP85_APP_PWD_BASE64}'/${FLEET_ROOT_PW_LENGTH}'/{idx}'`;
const NOSTR_SPACE = "m/44'/1237'/{idx}'/0/0";

const hexPath = (index: number) => HEX_SPACE.replace("{idx}", String(index));

/** A purpose on the BIP-85 HEX application: 32 bytes, then the adapter decides the key type. */
function hexPurpose(
	name: FleetPurposeName,
	what: string,
	hasPublicHalf: boolean,
	adapt: (entropy: Uint8Array) => { value: string; public: string | null },
): PurposeDefinition {
	return {
		name,
		standard: "BIP-85",
		application: "HEX",
		app: BIP85_APP_HEX,
		entropyBytes: FLEET_HEX_BYTES,
		hasPublicHalf,
		what,
		space: HEX_SPACE,
		path: hexPath,
		derive: (master, index) => {
			const result = deriveBip85Hex(master, FLEET_HEX_BYTES, index);
			const entropy = result.entropy.subarray(0, FLEET_HEX_BYTES);
			return { app: BIP85_APP_HEX, path: result.path, entropyHex: bytesToHex(entropy), ...adapt(entropy) };
		},
	};
}

const asHex = (entropy: Uint8Array) => ({ value: bytesToHex(entropy), public: null });

export const FLEET_PURPOSES: readonly PurposeDefinition[] = [
	{
		name: "root_pw",
		standard: "BIP-85",
		application: "PWD BASE64",
		app: BIP85_APP_PWD_BASE64,
		entropyBytes: 64,
		hasPublicHalf: false,
		what: "device root password",
		space: ROOT_PW_SPACE,
		path: (index) => ROOT_PW_SPACE.replace("{idx}", String(index)),
		derive: (master, index) => {
			const result = deriveBip85PasswordBase64(master, FLEET_ROOT_PW_LENGTH, index);
			return {
				app: BIP85_APP_PWD_BASE64,
				path: result.path,
				value: result.password,
				public: null,
				entropyHex: bytesToHex(result.entropy),
			};
		},
	},
	hexPurpose("wifi", "WPA pre-shared key (64 hex = 256-bit PSK)", false, asHex),
	hexPurpose("provision_key", "device provisioning key (hex)", false, asHex),
	{
		...hexPurpose("wg", "WireGuard interface private key (X25519)", true, (entropy) => {
			const scalar = clampX25519Scalar(entropy);
			return { value: base64Encode(scalar), public: base64Encode(x25519PublicKey(scalar)) };
		}),
	},
	// A WireGuard preshared key is 32 bytes of SYMMETRIC material, not an
	// X25519 scalar: it is used exactly as derived (like `wg genpsk` output),
	// with no clamping and no public half.
	hexPurpose("wg_psk", "WireGuard preshared key (raw 32 bytes, base64)", false, (entropy) => ({
		value: base64Encode(entropy),
		public: null,
	})),
	{
		...hexPurpose("ssh_hostkey", "SSH host key (Ed25519, OpenSSH private key file)", true, (seed) => {
			const key = opensshEd25519FromSeed(seed);
			return { value: key.privateKeyFile, public: key.publicKeyLine };
		}),
	},
	{
		...hexPurpose("age", "age identity (X25519, AGE-SECRET-KEY-)", true, (identity) => {
			const age = ageIdentityFromBytes(identity);
			return { value: age.secretKey, public: age.recipient };
		}),
	},
	{
		name: "nostr",
		standard: "NIP-06",
		application: "NIP-06",
		app: null,
		entropyBytes: null,
		hasPublicHalf: true,
		what: "Nostr key (NIP-06 account = fleet index, NIP-19 nsec)",
		space: NOSTR_SPACE,
		path: (index) => NOSTR_SPACE.replace("{idx}", String(index)),
		derive: (master, index) => {
			const key = deriveNip06(master, index);
			return {
				app: null,
				path: key.path,
				value: key.nsec,
				public: key.npub,
				entropyHex: null,
			};
		},
	},
];

const BY_FAMILY: ReadonlyMap<string, PurposeDefinition> = new Map(
	FLEET_PURPOSES.map((definition) => [definition.name, definition] as const),
);

/**
 * The definition of a purpose string (validated against the grammar first).
 * Every `wifi:<net>` purpose shares the `wifi` definition.
 */
export function purposeDefinition(purpose: string): PurposeDefinition {
	const wifi = FLEET_WIFI_PURPOSE_PATTERN.exec(purpose);
	if (wifi) return BY_FAMILY.get("wifi") as PurposeDefinition;
	const definition = BY_FAMILY.get(purposeFamily(purpose));
	if (!definition) throw new Error(`no such purpose: ${purpose}`); // grammar already checked by callers
	return definition;
}
