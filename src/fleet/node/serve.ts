/**
 * `bip85kms fleet serve` — the forced-command mode (Node only).
 *
 * One process serves ONE request:
 *
 *   stdin  ── exactly one request, at most 4 KiB, then EOF
 *   audit  ── exactly ONE audit line: to stderr by default, or appended to
 *             the file given with --audit-file (UTC time, caller key
 *             fingerprint, client address, the SEED's master fingerprint,
 *             id, purposes, public_only — NEVER a derived value)
 *   stdout ── the response JSON, one line
 *   exit   ── 0 on success; 1 with a one-line message on stderr otherwise
 *
 * No prompts, no network, no state. It sits behind SSH's forced command
 * mechanism, where sshd is the network-facing authenticator:
 *
 *   restrict,command="/usr/local/bin/bip85kms fleet serve --expect-root <fingerprint>" ssh-ed25519 <client key>
 *
 * (sshd runs the command with ITS OWN PATH, which need not hold
 * /usr/local/bin — hence the absolute path. A wrong path fails closed:
 * "command not found", exit 127.)
 *
 * The seed is pinned. `--expect-root <8 hex>` is the BIP-32 master
 * fingerprint of the fleet seed (public information; `fleet root` prints
 * it). A seed file with another fingerprint — another file, a mistyped
 * word that still passes its checksum — is refused before stdin is read
 * and before anything is derived. Without the flag the seed is still
 * identified in the audit line by `root=<fingerprint>`, which is `-`
 * exactly when no key source could be opened (so nothing was derived).
 *
 * What sshd tells the command about the caller (both optional):
 *   SSH_CONNECTION   "clientaddr clientport serveraddr serverport" — set by
 *                    sshd for every session.
 *   SSH_USER_AUTH    path of a file naming the keys that authenticated; only
 *                    with `ExposeAuthInfo yes` in sshd_config. Without it the
 *                    audit line says key=- (sshd's own log still records the
 *                    fingerprint of every accepted key at LogLevel VERBOSE).
 *
 *                    Its lines are `method[/submethod] SP key-type SP base64-key`
 *                    — the key itself, not a fingerprint (OpenSSH session.c and
 *                    auth2.c, `auth2_update_session_info`) — so the fingerprint
 *                    is computed here, in the form `ssh-keygen -l` prints it.
 *
 * Where stderr goes: sshd forwards the forced command's stderr TO THE CLIENT,
 * so an audit line on stderr is seen by the caller, not kept by the server.
 * A deployment that needs a server-side audit trail passes --audit-file (or
 * wraps the command); if that file cannot be opened, serving is refused —
 * never unaudited.
 *
 * The index and the path are public information (unkeyed), so they may appear
 * in the response; a `value` is written to stdout only, never to the audit
 * line or stderr.
 *
 * The response is written AFTER its audit line, and a release is thereby
 * recorded before it is attempted — a crash can never leave a release
 * unrecorded. If stdout then refuses it (EPIPE, ENOSPC — an asynchronous
 * stream error), that is ONE line on stderr and exit 1: never a stack trace,
 * never a second audit line (see deliver()).
 */

import { closeSync, constants as fsConstants, fstatSync, openSync, readSync, writeSync } from "node:fs";
import { createHash } from "node:crypto";
import type { Readable } from "node:stream";
import { concatBytes } from "@noble/hashes/utils";
import { deriveFleet, serializeFleetResponse } from "../derive";
import { parseFleetRequest } from "../request";
import { checkedRoot, ROOT_PATTERN } from "../root";
import { FLEET_MAX_REQUEST_BYTES, FLEET_MAX_PURPOSES, FleetError, isFleetId, isFleetPurpose } from "../scheme";
import type { KeySource } from "../source";

/** Default location of the fleet seed on a KMS host (root-owned, mode 0400). */
export const DEFAULT_SEED_FILE = "/etc/conwrt-fleet/master.seed";

/** A request whose stdin does not reach EOF within this time is refused. */
export const DEFAULT_STDIN_TIMEOUT_MS = 10_000;

export const AUDIT_PREFIX = "bip85kms-fleet-audit";

/** An ssh-keygen -l style fingerprint, should a line carry one explicitly: `SHA256:` + base64, or MD5 hex. */
const FINGERPRINT_PATTERN = /(?:SHA256:[A-Za-z0-9+/]{43}|MD5:[0-9a-f]{2}(?::[0-9a-f]{2}){15})/i;
/** The key type of an authorized_keys line, e.g. `ssh-ed25519` or `ecdsa-sha2-nistp256@openssh.com`. */
const KEY_TYPE_PATTERN = /^[a-z0-9@.-]{1,64}$/;
/** Strict base64 of the public key blob (what `ssh-keygen -l` hashes). */
const KEY_BLOB_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;
/** An IP literal as sshd prints it in SSH_CONNECTION (IPv6 is unbracketed; a zone id may follow %). */
const ADDRESS_PATTERN = /^[A-Za-z0-9._:%-]{1,64}$/;
const PORT_PATTERN = /^[0-9]{1,5}$/;
/** A KeySource kind, as it may appear in the audit line. */
const SOURCE_KIND_PATTERN = /^[a-z0-9_-]{1,32}$/;
/** The auth-info file of a public-key login is a few lines; never read more. */
const MAX_AUTH_INFO_BYTES = 4096;

export type ServeErrorCode = "STDIN_UNAVAILABLE" | "STDIN_TIMEOUT" | "STDIN_ERROR" | "BAD_REQUEST";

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
	readonly stdout: ServeStdout;
	readonly stderr: { write(chunk: string): unknown };
	readonly env: Readonly<Record<string, string | undefined>>;
	readonly now?: () => Date;
	/** stdin timeout; defaults to DEFAULT_STDIN_TIMEOUT_MS. */
	readonly timeoutMs?: number;
}

/**
 * stdout as `serve` needs it. A plain `write(chunk)` sink fails by THROWING.
 * A real stream — a pipe to sshd, a file on a full disk — does not: the
 * failure (EPIPE, ENOSPC) arrives later, through the write callback AND as
 * an `error` event on the stream. See deliver().
 */
export interface ServeStdout {
	write(chunk: string, callback?: (error?: Error | null) => void): unknown;
	once?(event: "error", listener: (error: Error) => void): unknown;
	off?(event: "error", listener: (error: Error) => void): unknown;
}

export interface ServeOptions {
	/** Append the audit line to this file (one write, O_APPEND) instead of stderr. */
	readonly auditFile?: string;
	readonly timeoutMs?: number;
	/**
	 * The pinned fleet seed: its BIP-32 master fingerprint, 8 lower-case hex
	 * (see src/fleet/root.ts). A seed with another fingerprint is refused
	 * before stdin is read and before anything is derived.
	 */
	readonly expectRoot?: string;
}

export interface ServeResult {
	readonly exitCode: number;
	/** The audit line that was written (empty when none could be). */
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

/** The OpenSSH public-key fingerprint: `SHA256:` + unpadded base64 of SHA-256(public key blob). */
export function sshKeyFingerprint(publicKeyBlob: Uint8Array): string {
	return `SHA256:${createHash("sha256").update(publicKeyBlob).digest("base64").replace(/=+$/, "")}`;
}

/**
 * The fingerprint in a line of the auth-info file:
 * `method[/submethod] SP key-type SP base64-key [SP more]`. Only a `publickey`
 * line counts; the fingerprint is computed from the base64 blob (checked
 * against its alphabet first), or taken from an explicit fingerprint token if
 * a line carries one and no blob.
 */
export function fingerprintFromAuthInfo(text: string): string {
	for (const raw of text.split("\n")) {
		const line = raw.trim();
		if (!/^publickey(?:\/[^\s]+)?(?:\s|$)/i.test(line)) continue;
		const [, type, blob] = line.split(/\s+/);
		if (type && blob && KEY_TYPE_PATTERN.test(type) && blob.length <= 8192 && KEY_BLOB_PATTERN.test(blob)) {
			return sshKeyFingerprint(Buffer.from(blob, "base64"));
		}
		const explicit = FINGERPRINT_PATTERN.exec(line);
		if (explicit) return explicit[0].replace(/^sha256|^md5/i, (prefix) => prefix.toUpperCase());
	}
	return "-";
}

/**
 * The fingerprint of the key that authenticated, from the file sshd points at
 * with SSH_USER_AUTH (`ExposeAuthInfo yes`), or `-`. Nothing from the file can
 * reach the audit line except through the closed fingerprint grammar, and at
 * most 4 KiB of a regular file are read.
 */
export function callerKeyFingerprint(env: Readonly<Record<string, string | undefined>>): string {
	const path = env.SSH_USER_AUTH;
	if (typeof path !== "string" || !path.startsWith("/")) return "-";
	let fd: number;
	try {
		fd = openSync(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0));
	} catch {
		return "-";
	}
	try {
		const stat = fstatSync(fd);
		if (!stat.isFile() || stat.size > MAX_AUTH_INFO_BYTES) return "-";
		const buffer = Buffer.alloc(MAX_AUTH_INFO_BYTES + 1);
		let total = 0;
		for (;;) {
			const n = readSync(fd, buffer, total, buffer.length - total, null);
			if (n === 0) break;
			total += n;
			if (total > MAX_AUTH_INFO_BYTES) return "-";
		}
		return fingerprintFromAuthInfo(buffer.subarray(0, total).toString("utf8"));
	} finally {
		closeSync(fd);
	}
}

/** The client address, from SSH_CONNECTION ("clientaddr clientport serveraddr serverport"), or `-`. */
export function callerAddress(env: Readonly<Record<string, string | undefined>>): string {
	const value = env.SSH_CONNECTION;
	if (typeof value !== "string") return "-";
	const [address, port] = value.split(" ");
	if (!address || !port || !ADDRESS_PATTERN.test(address) || !PORT_PATTERN.test(port)) return "-";
	return `${address}:${port}`;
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
			Array.isArray(purposes) && purposes.length <= FLEET_MAX_PURPOSES && purposes.every(isFleetPurpose)
				? purposes.join(",")
				: "-",
		publicOnly: typeof probed.public_only === "boolean" ? String(probed.public_only) : "-",
	};
}

/**
 * Opens the audit file for appending. One write(2) per line with O_APPEND is
 * atomic on a regular file, so concurrent sessions interleave whole lines.
 * Anything that is not a regular file is refused (a FIFO with no reader would
 * lose lines or block).
 *
 * So is a file that group or other can read. A missing file is created
 * 0600, but a PRE-EXISTING one keeps whatever mode it has — and the trail
 * lists every identifier and purpose requested, by key and address. It is
 * not tightened behind the operator's back: that could break whatever else
 * reads it. Fix it with `chmod 0600` and serve again.
 */
function openAuditFile(path: string): number {
	const fd = openSync(
		path,
		fsConstants.O_WRONLY | fsConstants.O_APPEND | fsConstants.O_CREAT | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0),
		0o600,
	);
	try {
		const stat = fstatSync(fd);
		if (!stat.isFile()) throw new Error("not a regular file");
		const mode = stat.mode & 0o777;
		if ((mode & 0o077) !== 0) {
			throw new Error(
				`it is mode 0${mode.toString(8)}: group or other can read an inventory of what was requested — chmod 0600 it`,
			);
		}
	} catch (error) {
		closeSync(fd);
		throw error;
	}
	// O_NONBLOCK was only for the open itself; the write side of a regular file ignores it.
	return fd;
}

/**
 * Writes the response to stdout and reports how the delivery ended: null
 * once stdout took it, else the error. Never throws.
 *
 * The order is deliberate: the audit line is already written (the secret has
 * been released as far as the KMS is concerned, and that is recorded BEFORE
 * the release, so a crash can never leave a release unrecorded). A failed
 * delivery therefore adds no second line; it is reported on stderr and by
 * the exit code.
 *
 * A real stream reports a failed write (EPIPE, ENOSPC) asynchronously —
 * through the write callback AND as an `error` event on the stream. Without
 * a listener that event is an uncaught exception: a stack trace, by crash.
 * So a listener is attached BEFORE the write. It is `once`, and on failure
 * it stays until the event has been emitted — the callback runs first and
 * the event on a later tick — because removing it in the callback would let
 * the event escape.
 */
function deliver(stdout: ServeStdout, chunk: string): Promise<Error | null> {
	return new Promise((resolve) => {
		if (typeof stdout.once !== "function") {
			// A plain sink: it fails synchronously, or not at all.
			try {
				stdout.write(chunk);
				resolve(null);
			} catch (error) {
				resolve(error as Error);
			}
			return;
		}
		let settled = false;
		const finish = (error: Error | null): void => {
			if (settled) return;
			settled = true;
			resolve(error);
		};
		const onError = (error: Error): void => finish(error);
		stdout.once("error", onError);
		try {
			stdout.write(chunk, (error?: Error | null) => {
				if (error) {
					finish(error); // the `error` event is still coming: the listener stays
					return;
				}
				stdout.off?.("error", onError);
				finish(null);
			});
		} catch (error) {
			// Thrown synchronously: no callback and no event will follow.
			stdout.off?.("error", onError);
			finish(error as Error);
		}
	});
}

/**
 * Everything `fleet serve` does, with its I/O injected so it can be tested
 * in-process. Returns the exit code; the caller owns process.exit.
 *
 * `openSource` is called once, BEFORE stdin is touched, so a misconfigured
 * KMS refuses without waiting on a client; the source it returns is closed
 * here, whatever happens. The source's root fingerprint is checked against
 * `options.expectRoot` right after it is opened — still before stdin — and
 * goes into every audit line as `root=`.
 */
export async function serve(
	openSource: () => KeySource,
	io: ServeIo,
	options: ServeOptions = {},
): Promise<ServeResult> {
	const ts = (io.now ?? (() => new Date()))().toISOString();
	const key = callerKeyFingerprint(io.env);
	const from = callerAddress(io.env);

	let auditFd: number | null = null;
	if (options.auditFile !== undefined) {
		try {
			auditFd = openAuditFile(options.auditFile);
		} catch (error) {
			const code = (error as NodeJS.ErrnoException).code ?? (error as Error).message;
			io.stderr.write(
				`bip85kms: error: cannot open audit file ${JSON.stringify(options.auditFile)} (${oneLine(String(code))}); refusing to serve unaudited\n`,
			);
			return { exitCode: 1, auditLine: "" };
		}
	}

	let source: KeySource | null = null;
	let sourceKind = "-";
	/**
	 * The seed's BIP-32 master fingerprint (public), or `-` exactly when no
	 * key source was opened — which is to say: nothing could have been derived.
	 */
	let root = "-";

	/** Writes exactly one audit line; every value comes from a closed grammar. */
	const audit = (fields: readonly (readonly [string, string])[]): string => {
		const line = `${AUDIT_PREFIX} v=1 ts=${ts} key=${key} from=${from} root=${root} ${fields.map(([n, v]) => `${n}=${v}`).join(" ")}`;
		if (auditFd !== null) writeSync(auditFd, `${line}\n`);
		else io.stderr.write(`${line}\n`);
		return line;
	};
	const refused = (
		reason: string,
		message: string,
		extra: readonly (readonly [string, string])[] = [],
	): ServeResult => {
		audit([["event", "derive"], ["result", "refused"], ["reason", reason], ...extra]);
		io.stderr.write(`bip85kms: error: ${oneLine(message)}\n`);
		return { exitCode: 1, auditLine: "" };
	};
	/**
	 * The request was served and audited; only the DELIVERY failed (a closed
	 * pipe, a full disk). One audit line — never a contradicting second one —
	 * a one-line message, exit 1, and never a stack trace: the error's code
	 * is all that is printed.
	 */
	const undelivered = (error: unknown): ServeResult => {
		const what = (error as NodeJS.ErrnoException | null)?.code ?? (error instanceof Error ? error.name : "error");
		io.stderr.write(`bip85kms: error: cannot write the response (${oneLine(String(what))})\n`);
		return { exitCode: 1, auditLine: "" };
	};

	/** True once the "ok" audit line is written: nothing may add a second one. */
	let audited = false;
	try {
		// A malformed pin is a misconfiguration: refuse before the seed is read.
		if (options.expectRoot !== undefined && !ROOT_PATTERN.test(options.expectRoot)) {
			return refused("bad-root", "--expect-root must be exactly 8 hex digits (the BIP-32 master fingerprint; fleet root prints it)");
		}

		// The seed first: a misconfigured KMS refuses before waiting on a client.
		try {
			source = openSource();
		} catch (error) {
			// Seed-file errors are written to carry the path and the offending
			// metadata only — never a word of the mnemonic.
			if (error instanceof FleetError) return refused(reasonOf(error.code), error.message);
			throw error;
		}
		sourceKind = SOURCE_KIND_PATTERN.test(source.kind) ? source.kind : "-";

		// Then its identity — the pinned fleet seed or nothing: before stdin is
		// touched, and before a single byte is derived.
		try {
			root = checkedRoot(source, options.expectRoot);
		} catch (error) {
			if (!(error instanceof FleetError)) throw error;
			// The seed's own fingerprint (when it is well-formed) belongs in the
			// line: it shows WHICH seed was found instead of the pinned one.
			if (ROOT_PATTERN.test(source.rootFingerprint)) root = source.rootFingerprint;
			return refused(reasonOf(error.code), error.message, [["source", sourceKind]]);
		}

		if (!io.stdin || io.stdinIsTTY) {
			return refused("stdin-unavailable", "stdin is a terminal or closed; pipe exactly one JSON request", [["source", sourceKind]]);
		}

		let bytes: Uint8Array;
		try {
			bytes = await readAllInput(io.stdin, {
				maxBytes: FLEET_MAX_REQUEST_BYTES,
				timeoutMs: io.timeoutMs ?? DEFAULT_STDIN_TIMEOUT_MS,
			});
		} catch (error) {
			if (error instanceof ServeError) return refused(error.reason, error.message, [["source", sourceKind]]);
			throw error;
		}

		let request;
		try {
			request = parseFleetRequest(bytes);
		} catch (error) {
			if (error instanceof FleetError) {
				const safe = safeRequestFields(bytes);
				return refused(
					reasonOf(error.code),
					error.message,
					[["source", sourceKind], ["id", safe.id], ["purposes", safe.purposes], ["public_only", safe.publicOnly]],
				);
			}
			throw error;
		}

		let derivation;
		try {
			derivation = await deriveFleet(source, request);
		} catch (error) {
			// A key source is a trust boundary: its error text is not echoed.
			const why = error instanceof FleetError ? error.message : `unexpected ${error instanceof Error ? error.name : "error"}`;
			return refused("derive", `derivation failed: ${why}`, [
				["source", sourceKind],
				["id", request.id],
				["purposes", request.purposes.join(",")],
				["public_only", String(request.publicOnly)],
			]);
		}

		const auditLine = audit([
			["event", "derive"],
			["result", "ok"],
			["source", sourceKind],
			["id", request.id],
			["purposes", request.purposes.join(",")],
			["public_only", String(request.publicOnly)],
		]);
		audited = true;
		// The audit line is written; the response goes out last, and its
		// delivery is awaited: a real stdout fails asynchronously.
		const delivery = await deliver(io.stdout, `${serializeFleetResponse(derivation.response)}\n`);
		return delivery === null ? { exitCode: 0, auditLine } : undelivered(delivery);
	} catch (error) {
		if (audited) return undelivered(error);
		// Anything unexpected: a generic line only (an exception message could
		// carry anything), and still exactly one audit line.
		const what = (error as NodeJS.ErrnoException).code ?? (error instanceof Error ? error.name : "error");
		return refused("internal", `unexpected ${oneLine(String(what))}`, [["source", sourceKind]]);
	} finally {
		try {
			await source?.close();
		} catch {
			// Closing must never turn a completed request into a failure.
		}
		if (auditFd !== null) closeSync(auditFd);
	}
}
