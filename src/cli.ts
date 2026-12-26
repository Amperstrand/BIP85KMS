#!/usr/bin/env node
/**
 * bip85kms — command-line interface (Node only).
 *
 *   bip85kms fleet index  --purpose <purpose> --id <id> [--json]
 *   bip85kms fleet check  --ids <file|-> [--wifi-net <name>]... [--json]
 *   bip85kms fleet root   [--seed-file <path>] [--expect-root <8 hex>] [--json]
 *   bip85kms fleet derive --seed-file <path> --request <file|->
 *                          [--allow-insecure-seed-file] [--expect-root <8 hex>]
 *   bip85kms fleet serve  [--seed-file <path>] [--allow-insecure-seed-file]
 *                          [--audit-file <path>] [--expect-root <8 hex>]
 *
 * Exit codes: 0 success · 1 refused or failed · 2 usage error.
 * `--expect-root` pins the fleet seed by its BIP-32 master fingerprint
 * (public information): a seed file with another fingerprint derives nothing.
 * Nothing here talks to the network, and nothing prompts.
 */

import { closeSync, openSync, readSync } from "node:fs";
import { pathToFileURL } from "node:url";
import type { Readable } from "node:stream";
import {
	checkFleetIds,
	defaultCheckPurposes,
	EXPECTED_ROOT_PATTERN,
	FLEET_FIXED_PURPOSES,
	FLEET_MAX_REQUEST_BYTES,
	FLEET_SCHEME,
	FLEET_WIFI_NAME_PATTERN,
	FLEET_SEED_WORD_COUNTS,
	FleetError,
	fleetIndex,
	normalizeRoot,
	parseFleetRequest,
	purposeFamilyLabel,
	serializeFleetResponse,
	validateCheckPurposes,
	validateFleetIdRecord,
} from "./fleet";
import { checkedRoot } from "./fleet/root";
import { deriveFleet } from "./fleet/derive";
import { purposeDefinition } from "./fleet/purposes";
import { isFleetId, isFleetPurpose } from "./fleet/scheme";
import { MAX_SEED_FILE_BYTES, openSeedFileSource } from "./fleet/node/seed-file-source";
import { DEFAULT_SEED_FILE, DEFAULT_STDIN_TIMEOUT_MS, isDevNull, nonTerminalCharacterDevice, readAllInput, serve, type ServeOptions } from "./fleet/node/serve";

export const EXIT_OK = 0;
export const EXIT_FAILED = 1;
export const EXIT_USAGE = 2;

const WORD_COUNTS = `${FLEET_SEED_WORD_COUNTS.slice(0, -1).join(", ")} or ${FLEET_SEED_WORD_COUNTS.at(-1)}`;

export const PURPOSE_TABLE = [
	["root_pw", "BIP-85 PWD BASE64", "m/83696968'/707764'/20'/{idx}'", "20-char password (120 bit)"],
	["wifi:<net>", "BIP-85 HEX", "m/83696968'/128169'/32'/{idx}'", "64 hex chars (WPA PSK)"],
	["provision_key", "BIP-85 HEX", "m/83696968'/128169'/32'/{idx}'", "64 hex chars"],
	["wg", "BIP-85 HEX -> X25519", "m/83696968'/128169'/32'/{idx}'", "base64 private key (clamped) · public: base64"],
	["wg_psk", "BIP-85 HEX", "m/83696968'/128169'/32'/{idx}'", "base64 preshared key (raw 32 bytes)"],
	["ssh_hostkey", "BIP-85 HEX -> Ed25519", "m/83696968'/128169'/32'/{idx}'", "OpenSSH private key file · public: ssh-ed25519 line"],
	["age", "BIP-85 HEX -> X25519", "m/83696968'/128169'/32'/{idx}'", "AGE-SECRET-KEY-1… · public: age1…"],
	["nostr", "NIP-06", "m/44'/1237'/{idx}'/0/0", "nsec · public: npub"],
] as const;

const STANDARD_AND_CONVENTION = `
STANDARDS (what the key material follows)
  BIP-39 mnemonic (${WORD_COUNTS} words, checksum) -> BIP-32 master key
  Entropy ONLY via BIP-85: m/83696968'/{app}'/..., every segment hardened,
  REGISTERED application numbers only (anything else is refused)
  Nostr keys via NIP-06: m/44'/1237'/{account}'/0/0 from the same master key
  X25519 keys (WireGuard, age) and Ed25519 keys (SSH) from BIP-85 HEX entropy,
  each with its documented byte mapping and clamping rule

THIS PROJECT'S CONVENTION (not a standard)
  which BIP-85 application a purpose uses, how an identifier becomes an
  index (the account index for Nostr), and how entropy becomes a key type

NO DATABASE OF KEYS
  purpose + identifier -> index -> path -> key.  Nothing derived is ever
  stored; any key is recomputed from the mnemonic plus purpose and id.
  The seed-file source is the only one today; the derivation asks a key
  source for bytes and never owns the secret, so a signer-backed source
  can be added without touching it.`;

export const HELP = `bip85kms — stateless deterministic key derivation

Usage:
  bip85kms fleet index  --purpose <purpose> --id <id> [--json]
  bip85kms fleet check  --ids <file|-> [--wifi-net <name>]... [--json]
  bip85kms fleet root   [--seed-file <path>] [--expect-root <8 hex>] [--json]
  bip85kms fleet derive --seed-file <path> --request <file|-> [--expect-root <8 hex>]
                         [--allow-insecure-seed-file]
  bip85kms fleet serve  [--seed-file <path>] [--audit-file <path>] [--expect-root <8 hex>]
                         [--allow-insecure-seed-file]
  bip85kms help [fleet <command>]

Scheme ${FLEET_SCHEME}
  identifier  mac:<12 lowercase hex>  (optionally with the collision suffix #<n>)
  index rule  idx = BE32(SHA-256("conwrt-bip85/index/v1" || purpose || 0x00 || id))[0..4] & 0x7FFFFFFF
              unkeyed: needs NO seed, so anyone can compute it
${STANDARD_AND_CONVENTION}

Purposes (idx = the index of the purpose and identifier)
${PURPOSE_TABLE.map(([name, standard, path, output]) => `  ${name.padEnd(14)} ${standard.padEnd(22)} ${path.padEnd(34)} ${output}`).join("\n")}

The seed is pinned by its BIP-32 master fingerprint (public information, 8 hex;
"bip85kms fleet root" prints it): with --expect-root, a seed file with another
fingerprint derives nothing.

Exit codes: 0 success, 1 refused or failed, 2 usage error.`;

const HELP_INDEX = `bip85kms fleet index — compute the index of a purpose and an identifier

Usage:
  bip85kms fleet index --purpose <purpose> --id <id> [--json]

Prints the index (decimal). --json also prints the standard, application
number and path. Needs NO seed and contacts nothing: the index rule is unkeyed,
so a consumer can plan and record indices without ever asking the KMS.
${STANDARD_AND_CONVENTION}`;

const HELP_CHECK = `bip85kms fleet check — collision test over IDENTIFIERS ONLY

Usage:
  bip85kms fleet check --ids <file|-> [--wifi-net <name>]... [--json]

  --ids FILE|-        JSON Lines, one identifier per line, in registry order:
                         {"id": "mac:001122334455", "idx_bump": 1}
                       idx_bump is optional (0 or absent = no collision suffix).
                       Other keys in a line are ignored. "-" reads stdin.
  --wifi-net NAME     a Wi-Fi network name to check as wifi:<net>
                       (repeatable, or comma-separated; name each network
                       ONCE — a network named twice is a usage error)
  --json              machine-readable summary on stdout

Fails closed (exit 1, naming both identifiers and the purpose) when any two
entries would derive the same PATH, i.e. the same secret: the same purpose for
two identifiers, or two purposes that share a path shape (the HEX family:
wifi, provision_key, wg, wg_psk, ssh_hostkey, age). For each collision it
prints the first free suffix for the NEWER identifier (record it as idx_bump).

It ALSO exits 1 — it never passes on a check it could not perform — when
  - the registry holds no identifier (an empty or failed export), or
  - a purpose family went unchecked: without --wifi-net every wifi:<net>
    purpose of every identifier is unchecked. The summary then carries
    "unchecked": ["wifi"] and ok=false.
That matters because the index rule is UNKEYED: anyone who can get an
identifier of their choosing into the registry can force a collision with a
device. This check is the only defence, so it has to cover the WHOLE
registry: run it, with every Wi-Fi network named, before any identifier is
registered, and register nothing unless it exits 0.

This is a consumer-side safety net, NOT part of derivation: derivation is
stateless and never consults a registry. It reads identifiers only — no seed,
no secrets — and the collision arithmetic for the 31-bit index space is:

    P(any collision) ~ n(n-1) / 2^32      n=100: 2.3e-6   n=1000: 2.3e-4
${STANDARD_AND_CONVENTION}`;

const HELP_DERIVE = `bip85kms fleet derive — derive values for one request (offline)

Usage:
  bip85kms fleet derive --seed-file <path> --request <file|-> [--expect-root <8 hex>]
                         [--allow-insecure-seed-file]

  --seed-file PATH    the BIP-39 mnemonic (${WORD_COUNTS} English words,
                       checksum): a regular file owned by the current uid,
                       mode 0400, at most ${MAX_SEED_FILE_BYTES} bytes.
                       24 words (256 bits) is what a fleet seed should be.
  --request FILE|-    one JSON request (${FLEET_MAX_REQUEST_BYTES} bytes at most) from a file or stdin:
                         {"scheme":"${FLEET_SCHEME}","id":"mac:001122334455",
                          "purposes":["root_pw","wifi:fleet"],"public_only":false}
  --expect-root 8HEX  the BIP-32 master fingerprint of the fleet seed, as
                        "bip85kms fleet root" prints it (public, not secret).
                        A seed with another fingerprint is refused (exit 1)
                        before the request is read: nothing is derived.
  --allow-insecure-seed-file
                       tests only: relaxes the seed file checks, with a warning

The request schema is STRICT: exactly scheme, id, purposes, public_only.
Unknown or missing keys, a foreign scheme, a bad purpose or identifier, and
oversized input are all refused, and error messages never echo the request.
With public_only=true the response carries only the public halves (no value).
The seed is never read from an environment variable.
${STANDARD_AND_CONVENTION}`;

const HELP_SERVE = `bip85kms fleet serve — forced-command mode (one request per process)

Usage:
  bip85kms fleet serve [--seed-file <path>] [--audit-file <path>] [--expect-root <8 hex>]
                       [--allow-insecure-seed-file]

  --seed-file PATH    default ${DEFAULT_SEED_FILE}
  --audit-file PATH   append the audit line to this file instead of stderr
                       (opened before the request is read; a target that would
                       not keep the line is refused; a line a full disk cut
                       short is given its line end first)
  --expect-root 8HEX  the BIP-32 master fingerprint of the fleet seed, as
                        "bip85kms fleet root" prints it (public, not secret).
                        A seed with another fingerprint is refused (exit 1)
                        before stdin is read: nothing is derived.

Reads exactly ONE request (at most ${FLEET_MAX_REQUEST_BYTES} bytes) from stdin,
writes ONE audit line (UTC time, caller key fingerprint, client address,
the seed's master fingerprint, id, purposes, public_only — never a value),
writes the response JSON to stdout — ONLY once that audit line is written.
If it cannot be written (stderr failed, the audit file is full or read-only),
there is NO response: exit 1, one line on the stream that still works. stderr
on /dev/null is refused too: it would discard the line. So is stderr on any
other character device that is not a terminal, as with 2>/dev/zero: none of
them is known to keep the line. A pipe, a file and a terminal are.
No prompts, no network, no state.

authorized_keys line (sshd is the authenticator and the revocation point):

  restrict,command="/usr/local/bin/bip85kms fleet serve --expect-root <fingerprint>" ssh-ed25519 <client key>

The ABSOLUTE path matters: sshd runs a forced command with ITS OWN PATH, which
need not hold /usr/local/bin (where the README installs the wrapper). A wrong
path fails closed — "command not found", exit 127 — but confusingly.

sshd forwards this command's stderr to the CLIENT, so an audit line on
stderr is not kept on the server: pass --audit-file for a server-side trail.
The caller's key fingerprint needs "ExposeAuthInfo yes" in sshd_config.
Threat model: whoever holds that client key can pull ANY identifier's secrets.
${STANDARD_AND_CONVENTION}`;

const HELP_ROOT = `bip85kms fleet root — the BIP-32 master fingerprint of the seed file

Usage:
  bip85kms fleet root [--seed-file <path>] [--allow-insecure-seed-file]
                       [--expect-root <8 hex>] [--json]

  --seed-file PATH    default ${DEFAULT_SEED_FILE}
  --expect-root 8HEX  refuse (exit 1) unless the seed's fingerprint is this one
  --json              {"scheme":…,"root":…,"words":…} instead of the bare fingerprint

Prints the first four bytes of HASH160 of the seed's BIP-32 master PUBLIC key.
It identifies the seed and derives nothing, so it is safe to record. Note it
when the fleet seed is created (in the private registry, next to the paper
backup) and pin it everywhere the seed is used:

  bip85kms fleet root   --seed-file <seed> --expect-root <fingerprint>   # restore drill
  bip85kms fleet derive --seed-file <seed> --expect-root <fingerprint> …
  bip85kms fleet serve  --seed-file <seed> --expect-root <fingerprint>   # forced command

Why: a BIP-39 checksum proves a seed is WELL-FORMED, not that it is the right
one. A wrong-but-valid seed file (another file; a mistyped word — 1 in 16 for
12 words, 1 in 256 for 24) derives a whole different key set with no symptom,
and every device would get passwords nobody can reproduce from the backup.

Derives nothing and reads no stdin; the seed file is read under the same
rules as the other commands.
${STANDARD_AND_CONVENTION}`;

const HELP_BY_COMMAND: Record<string, string> = {
	index: HELP_INDEX,
	check: HELP_CHECK,
	root: HELP_ROOT,
	derive: HELP_DERIVE,
	serve: HELP_SERVE,
};

// --- I/O -------------------------------------------------------------------

export interface CliIo {
	readonly stdin: Readable | null;
	readonly stdinIsTTY: boolean;
	readonly stdout: { write(chunk: string): unknown };
	readonly stderr: { write(chunk: string): unknown };
	readonly env: Readonly<Record<string, string | undefined>>;
	readonly now?: () => Date;
	/** True when the real stderr is /dev/null (serve.ts, isDevNull): `fleet serve` refuses without --audit-file then. */
	readonly stderrIsDevNull?: boolean;
	/** The character device the real stderr is on when it is not a terminal (serve.ts, nonTerminalCharacterDevice): `fleet serve` refuses without --audit-file then too. */
	readonly stderrCharacterDevice?: string;
}

class UsageError extends Error {}

/** A registry export is small; refuse anything absurd before parsing it. */
const MAX_IDS_BYTES = 16 * 1024 * 1024;

/** Reads at most `maxBytes` + 1 bytes of a file: enough to detect overflow. */
export function readBoundedFile(path: string, maxBytes: number): Uint8Array {
	let fd: number;
	try {
		fd = openSync(path, "r");
	} catch (error) {
		throw new Error(`cannot read ${JSON.stringify(path)} (${(error as NodeJS.ErrnoException).code ?? "error"})`);
	}
	try {
		const buffer = Buffer.alloc(maxBytes + 1);
		let total = 0;
		for (;;) {
			const n = readSync(fd, buffer, total, buffer.length - total, null);
			if (n === 0) break;
			total += n;
			if (total > maxBytes) throw new Error(`${JSON.stringify(path)} is larger than ${maxBytes} bytes`);
		}
		return new Uint8Array(buffer.subarray(0, total));
	} finally {
		closeSync(fd);
	}
}

async function readBoundedStdin(io: CliIo, maxBytes: number): Promise<Uint8Array> {
	if (!io.stdin || io.stdinIsTTY) {
		throw new UsageError("stdin is a terminal or closed; pipe the input or pass a file path");
	}
	return readAllInput(io.stdin, { maxBytes, timeoutMs: DEFAULT_STDIN_TIMEOUT_MS });
}

function oneLine(message: string): string {
	return message.replace(/[\r\n\t]+/g, " ").trim();
}

// --- argument parsing --------------------------------------------------------

type FlagSpec = { kind: "value" | "boolean"; repeatable?: boolean };

function parseFlags(
	args: readonly string[],
	spec: Readonly<Record<string, FlagSpec>>,
): { values: Map<string, string[] | true>; help: boolean } {
	const values = new Map<string, string[] | true>();
	let help = false;
	for (let i = 0; i < args.length; i++) {
		const arg = args[i];
		if (arg === "--help" || arg === "-h") {
			help = true;
			continue;
		}
		const eq = arg.indexOf("=");
		const name = arg.startsWith("--") ? arg.slice(2, eq === -1 ? undefined : eq) : "";
		const flag = name ? spec[name] : undefined;
		if (!arg.startsWith("--") || !flag) throw new UsageError(`unknown argument ${JSON.stringify(arg)}`);
		if (flag.kind === "boolean") {
			if (eq !== -1) throw new UsageError(`--${name} takes no value`);
			if (values.has(name)) throw new UsageError(`--${name} given twice`);
			values.set(name, true);
			continue;
		}
		const value = eq !== -1 ? arg.slice(eq + 1) : args[++i];
		if (value === undefined || (eq === -1 && value.startsWith("--"))) {
			throw new UsageError(`--${name} needs a value`);
		}
		const existing = values.get(name);
		if (existing !== undefined && !flag.repeatable) throw new UsageError(`--${name} given twice`);
		values.set(name, [...(Array.isArray(existing) ? existing : []), value]);
	}
	return { values, help };
}

function one(values: Map<string, string[] | true>, name: string): string | undefined {
	const value = values.get(name);
	return Array.isArray(value) ? value[0] : undefined;
}

function many(values: Map<string, string[] | true>, name: string): string[] {
	const value = values.get(name);
	return Array.isArray(value) ? value.flatMap((entry) => entry.split(",")).map((entry) => entry.trim()).filter(Boolean) : [];
}

/**
 * The `--wifi-net` values: each a network name, each given ONCE. The list
 * is explicit by design. A network named twice — `--wifi-net fleet
 * --wifi-net fleet`, or `fleet,guest` and `guest` — is the same
 * `wifi:<net>` purpose twice, and the collision test would pair every
 * identifier WITH ITSELF and advise a suffix for each: advice that,
 * followed, renames identifiers and moves every key of every device. So it
 * is a usage error, settled before anything is read.
 */
function wifiNetsOption(values: Map<string, string[] | true>): string[] {
	const nets = many(values, "wifi-net");
	const seen = new Set<string>();
	for (const net of nets) {
		if (!FLEET_WIFI_NAME_PATTERN.test(net)) throw new UsageError(`--wifi-net ${JSON.stringify(net)}: a network name is [a-z0-9_-]{1,16}`);
		if (seen.has(net)) throw new UsageError(`--wifi-net names ${JSON.stringify(net)} twice: name every Wi-Fi network once`);
		seen.add(net);
	}
	return nets;
}

/**
 * `--expect-root`: the pinned fleet seed, as the BIP-32 master fingerprint
 * `fleet root` prints it. Exactly 8 hex digits in either case; returned in
 * the lower-case form the key sources report. Anything else is a usage error:
 * a pin that is not well-formed must not silently match or miss.
 */
function expectRootOption(values: Map<string, string[] | true>): string | undefined {
	const value = one(values, "expect-root");
	if (value === undefined) return undefined;
	if (!EXPECTED_ROOT_PATTERN.test(value)) {
		throw new UsageError('--expect-root must be exactly 8 hex digits: the BIP-32 master fingerprint of the fleet seed, as "bip85kms fleet root" prints it');
	}
	return normalizeRoot(value);
}

// --- commands ----------------------------------------------------------------

function cmdFleetIndex(args: readonly string[], io: CliIo): number {
	const { values, help } = parseFlags(args, { purpose: { kind: "value" }, id: { kind: "value" }, json: { kind: "boolean" } });
	if (help) {
		io.stdout.write(`${HELP_INDEX}\n`);
		return EXIT_OK;
	}
	const purpose = one(values, "purpose");
	const id = one(values, "id");
	if (purpose === undefined) throw new UsageError("--purpose is required");
	if (id === undefined) throw new UsageError("--id is required");
	if (!isFleetPurpose(purpose)) {
		io.stderr.write(
			`bip85kms: error: --purpose is not a recognised purpose (${FLEET_FIXED_PURPOSES.join(", ")}, or wifi:<net> with <net> = [a-z0-9_-]{1,16})\n`,
		);
		return EXIT_USAGE;
	}
	if (!isFleetId(id)) {
		io.stderr.write(
			`bip85kms: error: --id must be "mac:<12 lowercase hex digits>", optionally followed by "#<n>" (n >= 1); serial and uuid identifiers are reserved and not accepted by this scheme\n`,
		);
		return EXIT_USAGE;
	}
	const index = fleetIndex(purpose, id);
	const definition = purposeDefinition(purpose);
	if (values.has("json")) {
		io.stdout.write(
			`${JSON.stringify({
				scheme: FLEET_SCHEME,
				purpose,
				id,
				index,
				standard: definition.standard,
				app: definition.app,
				path: definition.path(index),
			})}\n`,
		);
	} else {
		io.stdout.write(`${index}\n`);
	}
	return EXIT_OK;
}

function cmdFleetCheck(args: readonly string[], io: CliIo): Promise<number> {
	const { values, help } = parseFlags(args, { ids: { kind: "value" }, "wifi-net": { kind: "value", repeatable: true }, json: { kind: "boolean" } });
	if (help) {
		io.stdout.write(`${HELP_CHECK}\n`);
		return Promise.resolve(EXIT_OK);
	}
	const ids = one(values, "ids");
	if (ids === undefined) throw new UsageError("--ids is required (a JSON Lines file, or - for stdin)");
	const wifiNets = wifiNetsOption(values);

	const run = (text: string): number => {
		const entries = [];
		const lines = text.split("\n");
		for (let i = 0; i < lines.length; i++) {
			if (lines[i].trim() === "") continue;
			let record: unknown;
			try {
				record = JSON.parse(lines[i]);
			} catch {
				throw new Error(`ids line ${i + 1}: not valid JSON`);
			}
			entries.push(validateFleetIdRecord(record, i + 1));
		}
		const purposes = defaultCheckPurposes(wifiNets);
		validateCheckPurposes(purposes);
		const result = checkFleetIds(entries, purposes);
		// Collisions first (the verdict), then what could not be checked, then the summary.
		for (const collision of result.collisions) {
			const kind = collision.samePurpose ? `purpose ${collision.older.purpose}` : "a shared path";
			const suggestion = collision.suggestion
				? `fix: move the newer identifier to ${collision.suggestion.id}#${collision.suggestion.idxBump} (record idx_bump: ${collision.suggestion.idxBump})`
				: "fix: no free suffix found";
			io.stderr.write(
				`collision on ${kind}: ${collision.older.id} (line ${collision.older.line}, ${collision.older.purpose}) and ${collision.newer.id} (line ${collision.newer.line}, ${collision.newer.purpose}) both derive ${collision.path} — ${suggestion}\n`,
			);
		}
		// A purpose family that went unchecked is a refusal, not a note: the
		// index rule is unkeyed, so a collision can be forced, and this check
		// passing is what lets an identifier be registered.
		if (result.unchecked.length > 0) {
			const notChecked = result.unchecked
				.map((family) => `${purposeFamilyLabel(family)} (${family === "wifi" && wifiNets.length === 0 ? "no --wifi-net was given" : "not in the purpose set"})`)
				.join(", ");
			io.stderr.write(
				`bip85kms: error: fleet check cannot pass — NOT checked: ${notChecked}; the collision test covered ${purposes.join(", ")} only. Name every Wi-Fi network the fleet uses with --wifi-net <name> (repeatable), and register an identifier only on a fleet check that exits 0\n`,
			);
		}
		if (values.has("json")) io.stdout.write(`${JSON.stringify(result)}\n`);
		else {
			io.stdout.write(
				`${JSON.stringify({ ok: result.ok, identifiers: result.identifiers, entries: result.entries, purposes_checked: purposes.length, unchecked: result.unchecked, collisions: result.collisions.length, collision_probability: result.collisionProbability })}\n`,
			);
		}
		return result.ok ? EXIT_OK : EXIT_FAILED;
	};

	if (ids === "-") {
		return readBoundedStdin(io, MAX_IDS_BYTES).then((bytes) => run(new TextDecoder("utf-8", { fatal: true }).decode(bytes)));
	}
	return Promise.resolve(run(new TextDecoder("utf-8", { fatal: true }).decode(readBoundedFile(ids, MAX_IDS_BYTES))));
}

/** `fleet root`: print the seed's master fingerprint; derive nothing. Honours the pin. */
function cmdFleetRoot(args: readonly string[], io: CliIo): number {
	const { values, help } = parseFlags(args, {
		"seed-file": { kind: "value" },
		"allow-insecure-seed-file": { kind: "boolean" },
		"expect-root": { kind: "value" },
		json: { kind: "boolean" },
	});
	if (help) {
		io.stdout.write(`${HELP_ROOT}\n`);
		return EXIT_OK;
	}
	const expectRoot = expectRootOption(values);
	const seedFile = one(values, "seed-file") ?? DEFAULT_SEED_FILE;
	const warn = (message: string): void => void io.stderr.write(`${oneLine(message)}\n`);
	const source = openSeedFileSource(seedFile, { allowInsecure: values.has("allow-insecure-seed-file"), warn });
	try {
		// Throws ROOT_MISMATCH (exit 1) when the seed is not the pinned one.
		const root = checkedRoot(source, expectRoot);
		io.stdout.write(values.has("json") ? `${JSON.stringify({ scheme: FLEET_SCHEME, root, words: source.wordCount })}\n` : `${root}\n`);
		return EXIT_OK;
	} finally {
		source.close();
	}
}

async function cmdFleetDerive(args: readonly string[], io: CliIo): Promise<number> {
	const { values, help } = parseFlags(args, {
		"seed-file": { kind: "value" },
		request: { kind: "value" },
		"expect-root": { kind: "value" },
		"allow-insecure-seed-file": { kind: "boolean" },
	});
	if (help) {
		io.stdout.write(`${HELP_DERIVE}\n`);
		return EXIT_OK;
	}
	const seedFile = one(values, "seed-file");
	const request = one(values, "request");
	if (seedFile === undefined) throw new UsageError("--seed-file is required");
	if (request === undefined) throw new UsageError("--request is required (a file, or - for stdin)");
	const expectRoot = expectRootOption(values);

	const warn = (message: string): void => void io.stderr.write(`${oneLine(message)}\n`);
	// The seed source is opened first (a misconfigured seed is the operator's
	// problem), closed last, and is the only thing that ever reads the seed.
	const source = openSeedFileSource(seedFile, { allowInsecure: values.has("allow-insecure-seed-file"), warn });
	try {
		// Its identity comes next, before the request is even read: a seed that
		// is not the pinned fleet seed derives nothing.
		checkedRoot(source, expectRoot);
		const bytes = request === "-" ? await readBoundedStdin(io, FLEET_MAX_REQUEST_BYTES) : readBoundedFile(request, FLEET_MAX_REQUEST_BYTES);
		const parsed = parseFleetRequest(bytes);
		const { response } = await deriveFleet(source, parsed);
		io.stdout.write(`${serializeFleetResponse(response)}\n`);
		return EXIT_OK;
	} finally {
		source.close();
	}
}

const SERVE_FLAGS: Readonly<Record<string, FlagSpec>> = {
	"seed-file": { kind: "value" },
	"allow-insecure-seed-file": { kind: "boolean" },
	"audit-file": { kind: "value" },
	"expect-root": { kind: "value" },
};

async function cmdFleetServe(args: readonly string[], io: CliIo): Promise<number> {
	const { values, help } = parseFlags(args, SERVE_FLAGS);
	if (help) {
		io.stdout.write(`${HELP_SERVE}\n`);
		return EXIT_OK;
	}
	const seedFile = one(values, "seed-file") ?? DEFAULT_SEED_FILE;
	const auditFile = one(values, "audit-file");
	const expectRoot = expectRootOption(values);
	const allowInsecure = values.has("allow-insecure-seed-file");
	const options: ServeOptions = {
		...(auditFile === undefined ? {} : { auditFile }),
		...(expectRoot === undefined ? {} : { expectRoot }),
	};
	// The seed's warnings go to stderr THROUGH serve(): it watches every line
	// this run writes there, the audit line included.
	return (await serve((warn) => openSeedFileSource(seedFile, { allowInsecure, warn }), { ...io, timeoutMs: DEFAULT_STDIN_TIMEOUT_MS }, options)).exitCode;
}

/**
 * True for an invocation of the one command that handles its own streams:
 * `fleet serve` WITHOUT `--help`/`-h`. serve.ts awaits every write that
 * matters and reports a failed one as a refusal — so a watcher that answers a
 * failed stderr write with a line on stdout would be in its way: without
 * --audit-file stderr carries the audit line, and stdout must carry the
 * response or a refusal, never a report.
 *
 * `--help` never reaches serve(), so with it on the command line serve is
 * treated like every other command. Whether it was asked for is read from
 * the PARSED arguments, not from argv: `--seed-file -h` names a file called
 * "-h" and asks for nothing.
 */
export function handlesOwnStreams(argv: readonly string[]): boolean {
	if (argv[0] !== "fleet" || argv[1] !== "serve") return false;
	try {
		return !parseFlags(argv.slice(2), SERVE_FLAGS).help;
	} catch {
		return false; // a malformed argument: main() reports it like every other error
	}
}

/**
 * Watches the two output streams of the process. A failed write — EPIPE,
 * ENOSPC — is an asynchronous `error` event on the stream, i.e. without a
 * listener an uncaught exception: a stack trace and exit 1 by crash. Here
 * `onFailed` runs (the exit code becomes 1), also for a write that fails
 * after the command returned its own code: a failed write outlives the
 * verdict.
 *
 * With `report`, the failure is also said in ONE line on the other stream,
 * where that cannot spoil data: never on stdout unless stdout is a terminal
 * (see below). A command that reports its own refusals — `fleet serve` — passes
 * false: its stdout carries the response or one refusal, never a report.
 *
 * Returns which stream failed first ("stdout", "stderr", or null).
 */
export function watchStreams(
	stdout: NodeJS.WriteStream,
	stderr: NodeJS.WriteStream,
	onFailed: () => void,
	report: boolean,
): () => "stdout" | "stderr" | null {
	let failed: "stdout" | "stderr" | null = null;
	const watch = (stream: NodeJS.WriteStream, name: "stdout" | "stderr", other: NodeJS.WriteStream): void => {
		stream.on("error", (error: NodeJS.ErrnoException) => {
			if (failed !== null) return; // already reported — possibly INTO this stream
			failed = name;
			onFailed();
			// A failed write to stderr is reported on stdout only when stdout is
			// a TERMINAL. Else stdout is the command's data stream — a
			// fingerprint, a response, a JSON summary — and a diagnostic line
			// in it would be read as data. Then exit 1 says it, and nothing
			// else does.
			if (report && (name === "stdout" || other.isTTY)) {
				other.write(`bip85kms: error: cannot write to ${name} (${oneLine(String(error.code ?? error.name))}); the output is incomplete\n`);
			}
		});
	};
	watch(stdout, "stdout", stderr);
	watch(stderr, "stderr", stdout);
	return () => failed;
}

/** The CLI, with its I/O injected for tests. Returns the process exit code. */
export async function main(argv: readonly string[], io: CliIo): Promise<number> {
	try {
		if (argv.length === 0) {
			io.stderr.write(`${HELP}\n`);
			return EXIT_USAGE;
		}
		const [command, subcommand, ...rest] = argv;
		if (command === "help" || command === "--help" || command === "-h") {
			const topic = command === "help" ? subcommand : undefined;
			const topic2 = command === "help" ? rest[0] : undefined;
			if (topic === "fleet" && topic2 && HELP_BY_COMMAND[topic2]) io.stdout.write(`${HELP_BY_COMMAND[topic2]}\n`);
			else io.stdout.write(`${HELP}\n`);
			return EXIT_OK;
		}
		if (command === "fleet" && subcommand === undefined) {
			io.stderr.write(`${HELP}\n`);
			return EXIT_USAGE;
		}
		if (command === "fleet" && subcommand && subcommand in HELP_BY_COMMAND) {
			switch (subcommand) {
				case "index":
					return cmdFleetIndex(rest, io);
				case "check":
					return await cmdFleetCheck(rest, io);
				case "root":
					return cmdFleetRoot(rest, io);
				case "derive":
					return await cmdFleetDerive(rest, io);
				case "serve":
					return await cmdFleetServe(rest, io);
			}
		}
		if (command === "fleet" && (subcommand === "--help" || subcommand === "help")) {
			// `bip85kms fleet help <command>` / `bip85kms fleet --help <command>`
			const topic = rest[0];
			io.stdout.write(topic && HELP_BY_COMMAND[topic] ? `${HELP_BY_COMMAND[topic]}\n` : `${HELP}\n`);
			return EXIT_OK;
		}
		throw new UsageError(`unknown command ${JSON.stringify(argv.join(" "))}; run "bip85kms help"`);
	} catch (error) {
		const usage = error instanceof UsageError;
		const message = error instanceof Error ? oneLine(error.message) : "unexpected error";
		io.stderr.write(`bip85kms: ${usage ? "usage error" : "error"}: ${message}\n`);
		if (usage) io.stderr.write(`run "bip85kms help" for usage\n`);
		return usage ? EXIT_USAGE : EXIT_FAILED;
	}
}

// Run only when executed directly (tests and the bundle both import main()).
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
	const argv = process.argv.slice(2);
	// A failed write to stdout OR stderr (EPIPE, ENOSPC) is an ASYNC `error`
	// event on the stream — an uncaught exception, i.e. a stack trace and
	// exit 1 by crash — unless someone listens. `fleet serve` (without
	// --help) reports its own (serve.ts): it awaits the audit line and the
	// response, and a failed write is a refusal. Its watcher stays silent —
	// a usage error's message can still fail BEFORE serve() runs, and that
	// must cost exit 1, never a stack trace. Every other invocation is told
	// in ONE line where that cannot spoil data, and exits 1.
	const failed = watchStreams(
		process.stdout,
		process.stderr,
		() => {
			process.exitCode = EXIT_FAILED;
		},
		!handlesOwnStreams(argv),
	);
	const io: CliIo = {
		stdin: process.stdin,
		stdinIsTTY: Boolean(process.stdin.isTTY),
		stdout: process.stdout,
		stderr: process.stderr,
		env: process.env,
		stderrIsDevNull: isDevNull(process.stderr.fd),
		stderrCharacterDevice: nonTerminalCharacterDevice(process.stderr.fd) ?? undefined,
	};
	main(argv, io).then(
		(code) => {
			// A failed write outlives the command's own verdict.
			process.exitCode = failed() === null ? code : EXIT_FAILED;
			// Do not linger on a stdin that was never closed.
			process.stdin.pause();
		},
		(error) => {
			process.stderr.write(`bip85kms: error: ${oneLine(String(error))}\n`);
			process.exitCode = EXIT_FAILED;
		},
	);
}
