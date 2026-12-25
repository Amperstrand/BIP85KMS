/**
 * Public API of the standards-aligned core.
 *
 *   src/master.ts        BIP-39 mnemonic -> BIP-32 master key          (BIP-39 / BIP-32)
 *   src/bip85/           deterministic entropy from the master key       (BIP-85)
 *   src/keys/nip06.ts    Nostr keys from the master key                  (NIP-06 + NIP-19)
 *
 * Everything else under src/keys/ (X25519, Ed25519/OpenSSH, age) maps
 * BIP-85 entropy to a key TYPE; those byte mappings are this project's
 * convention and are documented in each adapter.
 *
 * Nothing in this directory tree imports a Node module: the core is
 * runtime-agnostic, and it never reads a secret itself — it is handed a
 * BIP-32 master key (see src/fleet/source.ts for the seed-source boundary).
 */

export { HDKey, MnemonicError, masterFromMnemonic, normalizeMnemonic, SEED_WORD_COUNTS } from "../master";
export {
	BIP85_APPLICATIONS,
	BIP85_MAX_INDEX,
	BIP85_PURPOSE,
	Bip85Error,
	getBip85Application,
	hardenedPathString,
	isRegisteredBip85Application,
	parseBip85Path,
	resolveBip85Path,
} from "./applications";
export type { Bip85Application, Bip85ErrorCode, Bip85ParamRule } from "./applications";
export { BIP85_ENTROPY_BYTES, BIP85_HMAC_KEY, bip85Entropy, bip85SpecTestEntropy } from "./entropy";
export type { Bip85Entropy } from "./entropy";
export { Bip85Drng } from "./drng";
export { BASE85_RFC1924_ALPHABET, base64Encode, base85Rfc1924Encode, bytesToHex } from "./encoding";
export { hexToBytes, utf8ToBytes } from "@noble/hashes/utils";
export { sha256 } from "@noble/hashes/sha256";
export {
	BIP39_WORDLISTS,
	deriveBip85Application,
	deriveBip85Dice,
	deriveBip85Hex,
	deriveBip85Mnemonic,
	deriveBip85Nostr,
	deriveBip85PasswordBase64,
	deriveBip85PasswordBase85,
	deriveBip85Wif,
	deriveBip85Xprv,
} from "./derive";
export type {
	Bip39WordCount,
	Bip85Dice,
	Bip85Hex,
	Bip85Mnemonic,
	Bip85Nostr,
	Bip85PasswordBase64,
	Bip85PasswordBase85,
	Bip85Result,
	Bip85Wif,
	Bip85Xprv,
} from "./derive";
export { deriveNip06, NIP06_COIN_TYPE, NIP06_MAX_ACCOUNT, NIP06_PURPOSE, nip06Path } from "../keys/nip06";
export type { Nip06Key } from "../keys/nip06";
