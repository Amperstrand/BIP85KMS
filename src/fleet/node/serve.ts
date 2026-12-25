/**
 * `bip85kms fleet serve` — the forced-command mode (Node only).
 *
 * One process serves ONE request:
 *
 *   stdin  ── exactly one request, at most 4 KiB, then EOF
 *   stderr ── exactly ONE audit line (UTC time, caller key fingerprint if the
 *             environment provides SSH_KEY_FINGERPRINT, id, purposes,
 *             public_only — NEVER a derived value)
 *   stdout ── the response JSON, one line
 *   exit  ── 0 on success; non-zero with a one-line message on stderr otherwise
 *
 * No prompts, no network, no state. It sits behind SSH's forced command
 * mechanism, where sshd is the network-facing authenticator:
 *
 *   restrict,command="bip85kms fleet serve" ssh-ed25519 <client key>
 *
 * The index and the path are public information (unkeyed), so they may appear
 * in the response; a `value` is written to stdout only, never to stderr.
 */

import type { Readable } from "node:stream";
import { HDKey } from "@scure/bip32";
import { concatBytes } from "@noble/hashes/utils";
import { FLEET_MAX_REQUEST_BYTES, FleetError, isFleetId, isFleetPurpose } from "../scheme";
import { deriveFleet, serializeFleetResponse } from "../derive";
import { fleetMasterFromMnemonicText, isPublishedTestMnemonic } from "../mnemonic";
import { parseFleetRequest } from "../request";
import { readSeedFile } from "./seed-file";

/** Default location of the fleet seed on a KMS host (root-owned, mode 0400). */
export const DEFAULT_SEED_FILE = "/etc/conwrt-fleet/master.seed";

/** A request whose stdin does not reach EOF within this time is refused. */
export const DEFAULT_STDIN_TIMEOUT_MS = 10_000;

/** ssh-keygen -l style fingerprints (`SHA256:` + base64) and MD5 hex (`aa:bb:…`). */
const FINGERPRINT_PATTERN = /^[A-Za-z0-9+/.=:_-]{1,80}$/;
const AUDIT_PREFIX = "bip85kms-fleet-audit";

export type ServeErrorCode = "STDIN_UNAVAILABLE" | "STDIN_TIMEOUT" | "STDIN_ERROR" | "BAD_REQUEST" | "BAD_SEED";

export class ServeError extends Error {
	readonly code: ServeErrorCode;
	/** Stable, log-safe reason for the audit line. */
	readonly reason: string;
	constructor(code: ServeErrorCode, reason: string, message: string) {
		super(message);
		this.name = "ServeError";
		this.code = code;
		this.reason = reason;
	}
}

export interface ServeIo {
	readonly stdin: Readable | null;
	/** True when stdin is a terminal: refused, there are no interactive prompts. */
	readonly stdinIsTTY: boolean;
	readonly stdout: { write(chunk: string): unknown };
	readonly stderr: { write(chunk: string): unknown };
	readonly env: Readonly<Record<string, string | undefined>>;
	readonly now?: () => Date;
	readonly timeoutMs?: number;
}

export interface ServeResult {
	readonly exitCode: number;
	/** The audit line that was written to stderr. */
	readonly auditLine: string;
}

/** Reads the whole input, refusing anything over `maxBytes` or stalling past `timeoutMs`. */
export function readAllInput(
	stream: Readable,
	{ maxBytes, timeoutMs }: { maxBytes: number; timeoutMs: number },
): Promise<Uint8Array> {
	return new Promise((resolve, reject) => {
		const chunks: Uint8Array[] = [];
		let total = 0;
		let settled = false;
		const finish = (outcome: () => void): void => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			stream.off("data", onData);
			stream.off("end", onEnd);
			stream.off("error", onError);
			outcome();
		};
		const timer = setTimeout(
			() =>
				finish(() =>
					reject(
						new ServeError(
							"STDIN_TIMEOUT",
							"stdin-timeout",
							`stdin did not reach EOF within ${timeoutMs < 1000 ? `${timeoutMs}ms` : `${Math.round(timeoutMs / 1000)}s`}; send exactly one request and close stdin`,
						),
					),
				),
			timeoutMs,
		);
		const onData = (chunk: Buffer | string): void => {
			const bytes = typeof chunk === "string" ? Buffer.from(chunk) : new Uint8Array(chunk);
			total += bytes.length;
			if (total > maxBytes) {
				finish(() =>
					reject(new ServeError("BAD_REQUEST", "too-large", `request is larger than ${maxBytes} bytes`)),
				);
				return;
			}
			chunks.push(bytes);
		};
		const onEnd = (): void => finish(() => resolve(concatBytes(...chunks)));
		const onError = (error: NodeJS.ErrnoException): void =>
			finish(() =>
				reject(new ServeError("STDIN_ERROR", "stdin-error", `cannot read stdin (${error.code ?? "error"})`)),
			);
		stream.on("data", onData);
		stream.once("end", onEnd);
		stream.once("error", onError);
	});
}

/** The caller's key fingerprint, or `-` when sshd did not supply a well-formed one. */
export function callerFingerprint(env: Readonly<Record<string, string | undefined>>): string {
	const value = env.SSH_KEY_FINGERPRINT;
	if (value === undefined) return "-";
	return FINGERPRINT_PATTERN.test(value) ? value : "-invalid-";
}

/** Audit reasons are lower-case kebab-case whatever their source. */
function reasonOf(code: string): string {
	return code.toLowerCase().replace(/_/g, "-");
}

function oneLine(message: string): string {
	return message.replace(/[\r\n\t]+/g, " ").trim();
}

/** Request fields that are safe to log: only ones that individually validate. */
function safeRequestFields(raw: Uint8Array): { id: string; purposes: string; publicOnly: string } {
	const unknown = { id: "-", purposes: "-", publicOnly: "-" };
	let probed: Record<string, unknown>;
	try {
		const parsed: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
		if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return unknown;
		probed = parsed as Record<string, unknown>;
	} catch {
		return unknown;
	}
	const purposes = probed.purposes;
	return {
		id: isFleetId(probed.id) ? probed.id : "-",
		purposes:
			Array.isArray(purposes) && purposes.length <= FLEET_MAX_REQUEST_BYTES && purposes.every(isFleetPurpose)
				? purposes.join(",")
				: "-",
		publicOnly: typeof probed.public_only === "boolean" ? String(probed.public_only) : "-",
	};
}

/**
 * Everything `fleet serve` does, with its I/O injected so it can be tested
 * in-process. Returns the exit code; the caller owns process.exit.
 */
export async function serve(
	seedFile: string,
	io: ServeIo,
	options: { allowInsecure?: boolean } = {},
): Promise<ServeResult> {
	const warn = (message: string): void => void io.stderr.write(`${oneLine(message)}\n`);
	const ts = (io.now ?? (() => new Date()))().toISOString();
	const key = callerFingerprint(io.env);

	/** Writes exactly one audit line; values are grammar-validated strings. */
	const audit = (fields: readonly (readonly [string, string])[]): string => {
		const line = `${AUDIT_PREFIX} v=1 ts=${ts} key=${key} ${fields.map(([n, v]) => `${n}=${v}`).join(" ")}`;
		io.stderr.write(`${line}\n`);
		return line;
	};
	const refused = (reason: string, message: string, safe?: { id: string; purposes: string; publicOnly: string }): ServeResult => {
		const fields: readonly (readonly [string, string])[] = [
			["event", "derive"],
			["result", "refused"],
			["reason", reason],
		];
		const requestFields: readonly (readonly [string, string])[] = safe
			? [["id", safe.id], ["purposes", safe.purposes], ["public_only", safe.publicOnly]]
			: [];
		audit([...fields, ...requestFields]);
		io.stderr.write(`bip85kms: error: ${oneLine(message)}\n`);
		return { exitCode: 1, auditLine: "" };
	};

	if (!io.stdin || io.stdinIsTTY) {
		return refused("stdin-unavailable", "stdin is a terminal or closed; pipe exactly one JSON request");
	}

	// The seed first: a misconfigured KMS refuses before waiting on a client.
	let master: HDKey;
	try {
		const seedText = readSeedFile(seedFile, { allowInsecure: options.allowInsecure, warn });
		if (isPublishedTestMnemonic(seedText)) {
			warn(
				"warning: the seed is a PUBLISHED BIP-39 test mnemonic — every value derived from it is public. Never use it for real devices.",
			);
		}
		master = fleetMasterFromMnemonicText(seedText);
	} catch (error) {
		return refused("seed", (error as Error).message);
	}

	let bytes: Uint8Array;
	try {
		bytes = await readAllInput(io.stdin, {
			maxBytes: FLEET_MAX_REQUEST_BYTES,
			timeoutMs: io.timeoutMs ?? DEFAULT_STDIN_TIMEOUT_MS,
		});
	} catch (error) {
		if (error instanceof ServeError) return refused(error.reason, error.message);
		throw error;
	}

	let request;
	try {
		request = parseFleetRequest(bytes);
	} catch (error) {
		if (error instanceof FleetError) return refused(reasonOf(error.code), error.message, safeRequestFields(bytes));
		throw error;
	}

	const derivation = deriveFleet(master, request);
	const auditLine = audit([
		["event", "derive"],
		["result", "ok"],
		["id", request.id],
		["purposes", request.purposes.join(",")],
		["public_only", String(request.publicOnly)],
	]);
	io.stdout.write(`${serializeFleetResponse(derivation.response)}\n`);
	return { exitCode: 0, auditLine };
}
