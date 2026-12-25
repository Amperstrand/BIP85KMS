/** Shared test constants: published alphabets and the shell-safety set. */

/** RFC 4648 §4 base64 alphabet (the alphabet of BIP-85 PWD BASE64). */
export const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** Matches a string made only of base64 alphabet characters (no padding). */
export const BASE64_ALPHABET_RE = /^[A-Za-z0-9+/]+$/;

/** Characters that must never appear in a value a shell will handle unquoted. */
export const FORBIDDEN_SHELL_CHARACTERS = [..."'\"`$\\|;&<>"] as const;

/** The RFC 1924 alphabet of BIP-85 PWD BASE85 — NOT shell-safe (listed to prove the contrast). */
export const BASE85_RFC1924_ALPHABET =
	"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";

export const TEST_MNEMONIC_12 = Array(11).fill("abandon").concat("about").join(" ");
export const TEST_MNEMONIC_24 = Array(23).fill("abandon").concat("art").join(" ");
