/**
 * What happens when a stream fails — and that `fleet serve` never releases
 * a value it could not audit.
 *
 * `fleet serve` derives every key of a router fleet; an audit line that is
 * lost is the failure it exists to prevent. So the audit line is a
 * PRECONDITION of the response, in both modes: without `--audit-file` the
 * write to stderr is awaited like the write of the response is; with it the
 * audit file is opened before the request is read and its write must take
 * every byte. A target that is /dev/null would throw the line away, and is
 * refused as well — like every other character device that is not a terminal
 * (`2>/dev/zero` takes the line and keeps nothing, without an error). None of
 * it is ever a stack trace.
 *
 * A line the audit file could not take in full stays in it as a fragment: the
 * record of a release that was refused. It is left in place, and the next
 * line gets a line of its own: the fragment's missing line end is written
 * before it.
 *
 * The seed that emits no warning is the BIP-85 spec's own 12-word BIP-39
 * vector: published, so every value is public, and not one of the mnemonics
 * the seed-file source warns about — it behaves exactly like a real fleet
 * seed, where nothing reaches stderr before the audit line. Every other seed
 * here is a published BIP-39 test mnemonic too.
 *
 * Then the two rules the CLI itself has about a failed write: which
 * invocation reports it itself (`fleet serve` — decided from the parsed
 * arguments), and that a report never lands in a data stream.
 */
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { chmodSync, closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, rmSync, writeFileSync, writeSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable, Writable } from "node:stream";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import bip85Vectors from "../vectors/bip-0085-test-vectors.json";
import { handlesOwnStreams, watchStreams } from "../../src/cli";
import { isDevNull, nonTerminalCharacterDevice, serve, type ServeIo, type ServeResult } from "../../src/fleet/node/serve";
import { openSeedFileSource } from "../../src/fleet/node/seed-file-source";
import type { KeySource } from "../../src/fleet/source";
import { TEST_MNEMONIC_12 } from "./helpers";

/** The BIP-85 spec's 12-word BIP-39 vector ("12 English words") — published, and not in the seed source's warning list. */
const QUIET_MNEMONIC = bip85Vectors.vectors.find((vector) => vector.name === "12 English words")!.bip39_mnemonic!;

const REQUEST = JSON.stringify({ scheme: "conwrt-bip85-v1", id: "mac:020000000001", purposes: ["root_pw"], public_only: false });

/** One response line for REQUEST. The path is unkeyed, so it is the same for every seed; the value is not. */
const RESPONSE_LINE = /^\{"scheme":"conwrt-bip85-v1","values":\{"root_pw":\{"app":707764,"path":"m\/83696968'\/707764'\/20'\/33866236'","value":"[A-Za-z0-9+/]{20}","public":null\}\}\}\n$/;

const AUDIT_OK = /^bip85kms-fleet-audit v=1 ts=\S+ key=- from=- root=[0-9a-f]{8} event=derive result=ok source=seed-file id=mac:020000000001 purposes=root_pw public_only=false$/;

let dir = "";
let counter = 0;
/** A file in the test's private temp dir; every call gets a fresh name. */
function tmpFile(name: string, content: string, mode = 0o600): string {
	dir ||= mkdtempSync(join(tmpdir(), "bip85kms-streams-"));
	const path = join(dir, `${++counter}-${name}`);
	writeFileSync(path, content, { mode });
	chmodSync(path, mode);
	return path;
}
function tmpPath(name: string): string {
	dir ||= mkdtempSync(join(tmpdir(), "bip85kms-streams-"));
	return join(dir, `${++counter}-${name}`);
}
/** What a mode-0200 audit file was left holding: serve() could not read it (that is the case), but the test is its owner and can make it readable again. */
function readWriteOnlyFile(path: string): string {
	chmodSync(path, 0o600);
	return readFileSync(path, "utf8");
}
afterAll(() => {
	if (dir) rmSync(dir, { recursive: true, force: true });
});

const seedOf = (mnemonic: string): string => tmpFile("seed", `${mnemonic}\n`, 0o400);
/** The seed that emits no warning — what a real fleet seed looks like to serve(). */
const quiet = seedOf(QUIET_MNEMONIC);
/** The published 12-word test mnemonic: its warning is the first thing written to stderr. */
const loud = seedOf(TEST_MNEMONIC_12);

function makeIo(input: string | null = "") {
	let out = "";
	let err = "";
	const io = {
		stdin: input === null ? null : Readable.from([Buffer.from(input)]),
		stdinIsTTY: false,
		stdout: { write: (chunk: string): void => void (out += chunk) },
		stderr: { write: (chunk: string): void => void (err += chunk) },
		env: {},
		now: () => new Date("2026-12-25T17:30:00.000Z"),
	} satisfies ServeIo;
	return { io, out: () => out, err: () => err };
}

/** Opens the seed file exactly as the CLI does: its warnings go to the run's stderr THROUGH serve(), which watches them. */
const openSeed =
	(path: string, io: ServeIo) =>
	(warn: (message: string) => void = (message) => void io.stderr.write(`${message}\n`)): KeySource =>
		openSeedFileSource(path, { warn });

/**
 * A real stream whose every write fails, as a dead pipe's does: the write
 * callback reports the error, and Node emits `error` on a later tick. What
 * was handed to it is kept in `seen` — what the dead stream "saw".
 */
function deadStream(code: string, seen: string[]): Writable {
	return new Writable({
		write(chunk, _encoding, callback) {
			seen.push(chunk.toString());
			const error = new Error(`write ${code}`) as NodeJS.ErrnoException;
			error.code = code;
			setImmediate(() => callback(error));
		},
	});
}

/** The one line that says the audit line could not be written to stderr. */
const NO_AUDIT_ON_STDERR = "bip85kms: error: cannot write the audit line to stderr (EPIPE); refusing to serve unaudited\n";

/**
 * A successful run of the quiet seed with a working stderr: the audit line
 * a write must take in full, and the value a failing run must withhold.
 */
let quietAuditLine = "";
let quietValue = "";
beforeAll(async () => {
	const { io, out } = makeIo(REQUEST);
	const result = await serve(openSeed(quiet, io), io);
	expect(result.exitCode).toBe(0);
	quietAuditLine = result.auditLine;
	quietValue = JSON.parse(out()).values.root_pw.value as string;
	expect(quietValue).toMatch(/^[A-Za-z0-9+/]{20}$/);
});

describe("fleet serve, the audit line on stderr: a failed write means NO response", () => {
	it("control: the same seed and request with a working stderr — one response, ONE audit line and nothing else on stderr, exit 0", async () => {
		const { io, out, err } = makeIo(REQUEST);
		const result = await serve(openSeed(quiet, io), io);
		expect(result.exitCode).toBe(0);
		expect(out()).toMatch(RESPONSE_LINE);
		// A real fleet seed has nothing to say before the audit line: this is the premise of every case below.
		expect(err().trimEnd().split("\n")).toEqual([result.auditLine]);
		expect(result.auditLine).toMatch(AUDIT_OK);
		expect(JSON.parse(out()).values.root_pw.value).toBe(quietValue);
	});

	it("a stderr that fails SYNCHRONOUSLY (a plain sink that throws): no response, exit 1, one line on stdout", async () => {
		const { io, out } = makeIo(REQUEST);
		const seen: string[] = [];
		const io2 = {
			...io,
			stderr: {
				write: (chunk: string): void => {
					seen.push(chunk);
					const error = new Error("write EPIPE") as NodeJS.ErrnoException;
					error.code = "EPIPE";
					throw error;
				},
			},
		};
		const result = await serve(openSeed(quiet, io2), io2);
		expect(result.exitCode).toBe(1);
		expect(result.auditLine).toBe("");
		// stdout carries the one line that says why — and nothing else
		expect(out()).toBe(NO_AUDIT_ON_STDERR);
		// exactly one line was tried on the dead stream: the audit line, carrying no value
		expect(seen).toEqual([expect.stringMatching(/^bip85kms-fleet-audit v=1 .* result=ok .*public_only=false\n$/)]);
		expect(`${out()}${seen.join("")}`).not.toContain(quietValue);
	});

	it("a stderr that fails ASYNCHRONOUSLY (a dead pipe: the write callback reports EPIPE, `error` follows on a later tick): no response, exit 1, one line on stdout", async () => {
		const { io, out } = makeIo(REQUEST);
		const seen: string[] = [];
		const io2 = { ...io, stderr: deadStream("EPIPE", seen) };
		const result = await serve(openSeed(quiet, io2), io2);
		expect(result.exitCode).toBe(1);
		expect(result.auditLine).toBe("");
		expect(out()).toBe(NO_AUDIT_ON_STDERR);
		// the audit line — the very line a successful run writes — was handed to the dead stream exactly once
		expect(seen).toEqual([`${quietAuditLine}\n`]);
		expect(`${out()}${seen.join("")}`).not.toContain(quietValue);
	});

	it.each(["ENOSPC", "EBADF"])("the same for %s (a full disk, a read-only descriptor): the error's code, and only it, names the failure", async (code) => {
		const { io, out } = makeIo(REQUEST);
		const io2 = { ...io, stderr: deadStream(code, []) };
		const result = await serve(openSeed(quiet, io2), io2);
		expect(result.exitCode).toBe(1);
		expect(out()).toBe(`bip85kms: error: cannot write the audit line to stderr (${code}); refusing to serve unaudited\n`);
		expect(`${out()}`).not.toMatch(/\n\s+at |Unhandled|Error: write/);
	});

	it("a REFUSED request whose audit line cannot be written: one line on stdout, exit 1 — the request was never answered", async () => {
		const { io, out } = makeIo("{not json");
		const seen: string[] = [];
		const io2 = { ...io, stderr: deadStream("EPIPE", seen) };
		const result = await serve(openSeed(quiet, io2), io2);
		expect(result.exitCode).toBe(1);
		expect(out()).toBe(NO_AUDIT_ON_STDERR);
		// the refusal's own audit line was tried — once — and its message is not on stdout: one line, the one that matters
		expect(seen).toEqual([expect.stringMatching(/^bip85kms-fleet-audit v=1 .* result=refused reason=not-json .*public_only=-\n$/)]);
	});

	it("a seed whose WARNING cannot be written (the published test mnemonic): refused BEFORE the request is read or anything is derived — without the crash this used to be", async () => {
		const { io, out } = makeIo(null);
		let touched = false;
		const seen: string[] = [];
		const io2 = { ...io, stderr: deadStream("EPIPE", seen) };
		// A stdin that never ends: reading it would cost the whole timeout.
		const result = await serve(openSeed(loud, io2), { ...io2, stdin: new Readable({ read: () => void (touched = true) }), timeoutMs: 300 }, {});
		expect(result.exitCode).toBe(1);
		expect(touched).toBe(false);
		expect(out()).toBe(NO_AUDIT_ON_STDERR);
		expect(seen.join("")).toMatch(/^warning: the seed is a PUBLISHED BIP-39 test mnemonic/);
	});
});

describe("fleet serve: an audit target that is /dev/null would throw the line away", () => {
	it("isDevNull: a descriptor on /dev/null is recognised, one on a regular file is not, and neither is a closed number", () => {
		const devNull = openSync("/dev/null", "w");
		try {
			expect(isDevNull(devNull)).toBe(true);
		} finally {
			closeSync(devNull);
		}
		const file = openSync(tmpFile("plain", "not the null device\n"), "r");
		try {
			expect(isDevNull(file)).toBe(false);
		} finally {
			closeSync(file);
		}
		expect(isDevNull(file)).toBe(false);
	});

	it("stderr is /dev/null (`2>/dev/null`, or descriptor 2 closed at exec): refused before the seed is read and before the request is — one line on STDOUT names --audit-file", async () => {
		let opened = false;
		const { io, out, err } = makeIo(REQUEST);
		const result = await serve(
			() => {
				opened = true;
				return openSeedFileSource(quiet, { warn: () => {} });
			},
			{ ...io, stderrIsDevNull: true },
		);
		expect(result.exitCode).toBe(1);
		expect(result.auditLine).toBe("");
		expect(opened).toBe(false);
		expect(out()).toBe("bip85kms: error: stderr is /dev/null, so the audit line would be discarded; refusing to serve unaudited — pass --audit-file <path>\n");
		expect(err()).toBe(""); // nothing is written to a stream that would discard it
	});

	it("with --audit-file a stderr on /dev/null is fine: the file is the audit target", async () => {
		const audit = tmpFile("audit.log", "", 0o600);
		const { io, out } = makeIo(REQUEST);
		const result = await serve(openSeed(quiet, io), { ...io, stderrIsDevNull: true }, { auditFile: audit });
		expect(result.exitCode).toBe(0);
		expect(out()).toMatch(RESPONSE_LINE);
		expect(readFileSync(audit, "utf8")).toBe(`${result.auditLine}\n`);
	});

	it("--audit-file /dev/null: refused — one line on stderr names the flag; nothing is derived", async () => {
		const { io, out, err } = makeIo(REQUEST);
		const result = await serve(openSeed(quiet, io), io, { auditFile: "/dev/null" });
		expect(result.exitCode).toBe(1);
		expect(result.auditLine).toBe("");
		expect(out()).toBe("");
		expect(err()).toBe('bip85kms: error: --audit-file "/dev/null" is /dev/null: the audit line would be discarded; refusing to serve unaudited\n');
	});
});

describe("fleet serve: an audit target that is any other character device would not keep the line either", () => {
	/** The one line that says stderr is a character device that is not a terminal — on stdout: it cannot be said on stderr. */
	const DEVICE_REFUSAL = (device: string): string =>
		`bip85kms: error: stderr is a character device (${device}), so the audit line would not be kept; refusing to serve unaudited — pass --audit-file <path>\n`;

	it.skipIf(!existsSync("/dev/full"))(
		"nonTerminalCharacterDevice: /dev/zero and /dev/full are named by the path they were opened by (and so is /dev/null, which isDevNull names more precisely); a regular file and a closed number are none",
		() => {
			for (const path of ["/dev/zero", "/dev/full", "/dev/null"]) {
				const fd = openSync(path, "w");
				try {
					expect(nonTerminalCharacterDevice(fd), path).toBe(path);
					expect(isDevNull(fd), path).toBe(path === "/dev/null");
				} finally {
					closeSync(fd);
				}
			}
			const file = openSync(tmpFile("plain", "a trail, kept\n"), "r");
			try {
				expect(nonTerminalCharacterDevice(file)).toBeNull();
			} finally {
				closeSync(file);
			}
			expect(nonTerminalCharacterDevice(file)).toBeNull();
		},
	);

	it.each([
		["/dev/zero", ""],
		["/dev/full", ""],
		["1:5", " — a descriptor whose path the kernel no longer names: its device numbers"],
	])("stderr is a character device that is not a terminal (%s%s): refused before the seed is read and before the request is — one line on STDOUT names --audit-file", async (device, said) => {
		let opened = false;
		const { io, out, err } = makeIo(REQUEST);
		const result = await serve(
			() => {
				opened = true;
				return openSeedFileSource(quiet, { warn: () => {} });
			},
			{ ...io, stderrCharacterDevice: device },
		);
		expect(result.exitCode).toBe(1);
		expect(result.auditLine).toBe("");
		expect(opened).toBe(false);
		expect(out()).toBe(DEVICE_REFUSAL(device));
		expect(err()).toBe(""); // nothing is written to a stream that would not keep it
	});

	it("/dev/null keeps its own message: it is checked first, whatever else the descriptor is", async () => {
		const { io, out } = makeIo(REQUEST);
		const result = await serve(openSeed(quiet, io), { ...io, stderrIsDevNull: true, stderrCharacterDevice: "/dev/null" });
		expect(result.exitCode).toBe(1);
		expect(out()).toBe("bip85kms: error: stderr is /dev/null, so the audit line would be discarded; refusing to serve unaudited — pass --audit-file <path>\n");
	});

	it("with --audit-file a stderr on any such device is fine: the file is the audit target", async () => {
		const audit = tmpFile("audit.log", "", 0o600);
		const { io, out } = makeIo(REQUEST);
		const result = await serve(openSeed(quiet, io), { ...io, stderrCharacterDevice: "/dev/zero" }, { auditFile: audit });
		expect(result.exitCode).toBe(0);
		expect(out()).toMatch(RESPONSE_LINE);
		expect(readFileSync(audit, "utf8")).toBe(`${result.auditLine}\n`);
	});
});

describe("fleet serve, the audit line in --audit-file: the file must take all of it", () => {
	it("control: the same seed and request — one response, the audit line in the file and nowhere else, exit 0", async () => {
		const audit = tmpFile("audit.log", "previous line\n");
		const { io, out, err } = makeIo(REQUEST);
		const result = await serve(openSeed(quiet, io), io, { auditFile: audit });
		expect(result.exitCode).toBe(0);
		expect(out()).toMatch(RESPONSE_LINE);
		expect(err()).toBe("");
		expect(readFileSync(audit, "utf8")).toBe(`previous line\n${result.auditLine}\n`);
	});

	const devFull = (() => {
		try {
			return openSync("/dev/full", "w");
		} catch {
			return null;
		}
	})();
	afterAll(() => {
		if (devFull !== null) closeSync(devFull);
	});

	it.skipIf(devFull === null)("a write that fails AFTER the file was opened — a full disk (ENOSPC): no response, exit 1, one line on stderr, the file untouched", async () => {
		const audit = tmpFile("audit.log", "previous line\n");
		const { io, out, err } = makeIo(REQUEST);
		// serve() opened the audit file fine; the write it makes then lands on a full disk.
		const result = await serve(openSeed(quiet, io), { ...io, writeAudit: (_fd, chunk) => writeSync(devFull as number, chunk) }, { auditFile: audit });
		expect(result.exitCode).toBe(1);
		expect(result.auditLine).toBe("");
		expect(out()).toBe("");
		expect(err()).toBe(`bip85kms: error: cannot write the audit line to ${JSON.stringify(audit)} (ENOSPC); refusing to serve unaudited\n`);
		expect(readFileSync(audit, "utf8")).toBe("previous line\n");
	});

	it("a write to a READ-ONLY descriptor (EBADF) after the file was opened: no response, exit 1, one line on stderr", async () => {
		const audit = tmpFile("audit.log", "previous line\n");
		const readOnly = openSync(audit, "r");
		const { io, out, err } = makeIo(REQUEST);
		try {
			const result = await serve(openSeed(quiet, io), { ...io, writeAudit: (_fd, chunk) => writeSync(readOnly, chunk) }, { auditFile: audit });
			expect(result.exitCode).toBe(1);
			expect(result.auditLine).toBe("");
			expect(out()).toBe("");
			expect(err()).toBe(`bip85kms: error: cannot write the audit line to ${JSON.stringify(audit)} (EBADF); refusing to serve unaudited\n`);
		} finally {
			closeSync(readOnly);
		}
		expect(readFileSync(audit, "utf8")).toBe("previous line\n");
	});

	it("a write that takes only PART of the line (how a disk that runs full fails — no errno, fewer bytes) is no audit line: no response", async () => {
		const audit = tmpFile("audit.log", "");
		const { io, out, err } = makeIo(REQUEST);
		const result = await serve(openSeed(quiet, io), { ...io, writeAudit: (fd, chunk) => writeSync(fd, chunk.slice(0, 9)) }, { auditFile: audit });
		expect(result.exitCode).toBe(1);
		expect(result.auditLine).toBe("");
		expect(out()).toBe("");
		expect(err()).toBe(
			`bip85kms: error: cannot write the audit line to ${JSON.stringify(audit)} (short write: 9 of ${quietAuditLine.length + 1} bytes); refusing to serve unaudited\n`,
		);
		// what did land is a fragment without a line end — it can never be read as a record
		expect(readFileSync(audit, "utf8")).toBe("bip85kms-");
	});

	it.skipIf(process.getuid?.() === 0)(
		"a file that cannot be WRITTEN is refused before the request is read: the open is the check (EACCES on a read-only file)",
		async () => {
			const audit = tmpFile("audit.log", "previous line\n", 0o400);
			const { io, out, err } = makeIo(null);
			let touched = false;
			const result = await serve(openSeed(quiet, io), { ...io, stdin: new Readable({ read: () => void (touched = true) }), timeoutMs: 300 }, { auditFile: audit });
			expect(result.exitCode).toBe(1);
			expect(touched).toBe(false);
			expect(out()).toBe("");
			expect(err()).toBe(`bip85kms: error: cannot open audit file ${JSON.stringify(audit)} (EACCES); refusing to serve unaudited\n`);
		},
	);

	it("a dead stderr is not the audit target here: the request is served and audited in the file, and a failed write still costs exit 1", async () => {
		const audit = tmpFile("audit.log", "", 0o600);
		// The published test mnemonic: its warning is the one thing this run has to say on stderr.
		const loudIo = makeIo(REQUEST);
		const io = { ...loudIo.io, stderr: deadStream("EPIPE", []) };
		const warned = await serve(openSeed(loud, io), io, { auditFile: audit });
		expect(warned.exitCode).toBe(1);
		expect(warned.auditLine).toMatch(AUDIT_OK);
		expect(loudIo.out()).toMatch(RESPONSE_LINE);
		expect(readFileSync(audit, "utf8")).toBe(`${warned.auditLine}\n`);
		// A real fleet seed has nothing to say on stderr: nothing fails there, and the request is a plain success.
		const quietIo = makeIo(REQUEST);
		const io2 = { ...quietIo.io, stderr: deadStream("EPIPE", []) };
		const served = await serve(openSeed(quiet, io2), io2, { auditFile: audit });
		expect(served.exitCode).toBe(0);
		expect(readFileSync(audit, "utf8")).toBe(`${warned.auditLine}\n${served.auditLine}\n`);
	});
});

describe("fleet serve, the audit file after a SHORT write: the next line starts at a line of its own", () => {
	/** What a short write leaves in the file: the first 20 bytes of a line, and no line end. */
	const TRUNCATED = "bip85kms-fleet-audit";
	/** The one line that says the audit file could not take what was written to it. */
	const NO_AUDIT_IN_FILE = (audit: string, what: string): string =>
		`bip85kms: error: cannot write the audit line to ${JSON.stringify(audit)} (${what}); refusing to serve unaudited\n`;
	/** serve() with a given writer for the audit descriptor, a request that never arrives, and a stdin that tells when it was read. */
	async function serveWithoutRequest(
		audit: string,
		writeAudit: NonNullable<ServeIo["writeAudit"]>,
	): Promise<{ result: ServeResult; out: () => string; err: () => string; touched: boolean }> {
		let touched = false;
		const { io, out, err } = makeIo(null);
		const guarded = { ...io, writeAudit, stdin: new Readable({ read: () => void (touched = true) }), timeoutMs: 300 };
		return { result: await serve(openSeed(quiet, guarded), guarded, { auditFile: audit }), out, err, touched };
	}

	it("a file whose last line has no line end: the line end is written FIRST — the truncated line stays where it is, and the audit line is a line of its own", async () => {
		const audit = tmpFile("audit.log", TRUNCATED);
		const { io, out, err } = makeIo(REQUEST);
		const writes: string[] = [];
		const result = await serve(openSeed(quiet, io), { ...io, writeAudit: (fd, chunk) => (writes.push(chunk), writeSync(fd, chunk)) }, { auditFile: audit });
		expect(result.exitCode).toBe(0);
		expect(out()).toMatch(RESPONSE_LINE);
		expect(err()).toBe("");
		expect(writes).toEqual(["\n", `${result.auditLine}\n`]);
		expect(result.auditLine).toMatch(AUDIT_OK);
		// Line by line: the fragment — kept, it is the record of a release that was refused —, then this request's line.
		expect(readFileSync(audit, "utf8").split("\n")).toEqual([TRUNCATED, result.auditLine, ""]);
	});

	it.each([
		["an empty file", ""],
		["a file whose last line is complete", "previous line\n"],
	])("control, %s: no line end is added — the one write is the audit line, and the file holds it as its own last line", async (_, content) => {
		const audit = tmpFile("audit.log", content);
		const { io, out } = makeIo(REQUEST);
		const writes: string[] = [];
		const result = await serve(openSeed(quiet, io), { ...io, writeAudit: (fd, chunk) => (writes.push(chunk), writeSync(fd, chunk)) }, { auditFile: audit });
		expect(result.exitCode).toBe(0);
		expect(writes).toEqual([`${result.auditLine}\n`]);
		expect(readFileSync(audit, "utf8")).toBe(`${content}${result.auditLine}\n`);
	});

	it("the line end is an audit write like any other: one that takes only part of it is no line end — no response", async () => {
		const audit = tmpFile("audit.log", TRUNCATED);
		const { io, out, err } = makeIo(REQUEST);
		const writes: string[] = [];
		const result = await serve(openSeed(quiet, io), { ...io, writeAudit: (fd, chunk) => (writes.push(chunk), writeSync(fd, chunk.slice(0, 0))) }, { auditFile: audit });
		expect(result.exitCode).toBe(1);
		expect(result.auditLine).toBe("");
		expect(out()).toBe("");
		expect(writes).toEqual(["\n"]);
		expect(err()).toBe(NO_AUDIT_IN_FILE(audit, "short write: 0 of 1 bytes"));
		expect(readFileSync(audit, "utf8")).toBe(TRUNCATED);
	});

	it("when the line end cannot be written (a read-only descriptor, EBADF): no response, exit 1, one line on stderr — the request is never read, the file is untouched", async () => {
		const audit = tmpFile("audit.log", TRUNCATED);
		const readOnly = openSync(audit, "r");
		try {
			const { result, out, err, touched } = await serveWithoutRequest(audit, (fd, chunk) => writeSync(readOnly, chunk));
			expect(result.exitCode).toBe(1);
			expect(result.auditLine).toBe("");
			expect(touched).toBe(false);
			expect(out()).toBe("");
			expect(err()).toBe(NO_AUDIT_IN_FILE(audit, "EBADF"));
			expect(readFileSync(audit, "utf8")).toBe(TRUNCATED);
		} finally {
			closeSync(readOnly);
		}
	});

	const devFull = existsSync("/dev/full") ? openSync("/dev/full", "w") : null;
	afterAll(() => {
		if (devFull !== null) closeSync(devFull);
	});

	it.skipIf(devFull === null)("the same on a full disk (ENOSPC — the state a short write leaves the disk in): no response, exit 1, one line on stderr", async () => {
		const audit = tmpFile("audit.log", TRUNCATED);
		const { result, out, err, touched } = await serveWithoutRequest(audit, (_fd, chunk) => writeSync(devFull as number, chunk));
		expect(result.exitCode).toBe(1);
		expect(result.auditLine).toBe("");
		expect(touched).toBe(false);
		expect(out()).toBe("");
		expect(err()).toBe(NO_AUDIT_IN_FILE(audit, "ENOSPC"));
		expect(readFileSync(audit, "utf8")).toBe(TRUNCATED);
	});

	/**
	 * A mode-0200 file is a trail this account may append to but not read
	 * back. Whether its last line is finished cannot be seen then — so the
	 * line end is written anyway, BLIND: the one write that makes a glued
	 * line impossible. What it costs is one empty line before a record, and
	 * only when the file already ended in a line end.
	 */
	describe.skipIf(process.getuid?.() === 0)(
		"a file this account cannot read back (mode 0200): whether its last line is finished cannot be seen, so the line end is written blind — never a line glued to another",
		() => {
			/** One served request on the file, with an audit writer that records what it is asked to write. The file is not read: see readWriteOnlyFile. */
			async function serveRecording(audit: string): Promise<{ result: ServeResult; out: string; err: string; writes: string[] }> {
				const { io, out, err } = makeIo(REQUEST);
				const writes: string[] = [];
				const result = await serve(
					openSeed(quiet, io),
					{ ...io, writeAudit: (fd, chunk) => (writes.push(chunk), writeSync(fd, chunk)) },
					{ auditFile: audit },
				);
				return { result, out: out(), err: err(), writes };
			}

			it("a fragment at its end: the line end is written blind — the fragment is kept, and the record that follows is a line of its own", async () => {
				const audit = tmpFile("audit.log", TRUNCATED, 0o200);
				const { result, out, err, writes } = await serveRecording(audit);
				expect(result.exitCode).toBe(0);
				expect(out).toMatch(RESPONSE_LINE);
				expect(err).toBe("");
				expect(result.auditLine).toMatch(AUDIT_OK);
				expect(writes).toEqual(["\n", `${result.auditLine}\n`]);
				// Line by line: the fragment, then this request's record — not the two read as one.
				expect(readWriteOnlyFile(audit).split("\n")).toEqual([TRUNCATED, result.auditLine, ""]);
			});

			it("control, an empty file: no line end — that the file is empty is known from the descriptor itself, nothing has to be seen", async () => {
				const audit = tmpFile("audit.log", "", 0o200);
				const { result, out, writes } = await serveRecording(audit);
				expect(result.exitCode).toBe(0);
				expect(out).toMatch(RESPONSE_LINE);
				expect(writes).toEqual([`${result.auditLine}\n`]);
				expect(readWriteOnlyFile(audit)).toBe(`${result.auditLine}\n`);
			});

			it("a file that ended in a line end: ONE empty line before the record — the price of not being able to look; never a line glued to another", async () => {
				const audit = tmpFile("audit.log", "previous line\n", 0o200);
				const { result, out, err, writes } = await serveRecording(audit);
				expect(result.exitCode).toBe(0);
				expect(out).toMatch(RESPONSE_LINE);
				expect(err).toBe("");
				expect(writes).toEqual(["\n", `${result.auditLine}\n`]);
				expect(readWriteOnlyFile(audit)).toBe(`previous line\n\n${result.auditLine}\n`);
			});

			it("served again on the same file: again one empty line before its record — one per run, and each record on a line of its own", async () => {
				const audit = tmpFile("audit.log", "previous line\n", 0o200);
				const first = await serveRecording(audit);
				const second = await serveRecording(audit);
				expect(first.result.exitCode).toBe(0);
				expect(second.result.exitCode).toBe(0);
				expect(readWriteOnlyFile(audit).split("\n")).toEqual(["previous line", "", first.result.auditLine, "", second.result.auditLine, ""]);
			});

			it("a file this account can neither read nor write (mode 0000): the open is refused — no response, exit 1, the request is never read", async () => {
				const audit = tmpFile("audit.log", TRUNCATED, 0o000);
				const { result, out, err, touched } = await serveWithoutRequest(audit, (fd, chunk) => writeSync(fd, chunk));
				expect(result.exitCode).toBe(1);
				expect(result.auditLine).toBe("");
				expect(touched).toBe(false);
				expect(out()).toBe("");
				expect(err()).toBe(`bip85kms: error: cannot open audit file ${JSON.stringify(audit)} (EACCES); refusing to serve unaudited\n`);
				expect(readWriteOnlyFile(audit)).toBe(TRUNCATED);
			});

			it("the line end is an audit write here too: a read-only descriptor (EBADF) means no response, exit 1, one line on stderr — the request is never read, the file is untouched", async () => {
				const audit = tmpFile("audit.log", TRUNCATED, 0o200);
				const readOnly = openSync(tmpFile("other.log", "not the audit file\n"), "r");
				try {
					const { result, out, err, touched } = await serveWithoutRequest(audit, (_fd, chunk) => writeSync(readOnly, chunk));
					expect(result.exitCode).toBe(1);
					expect(result.auditLine).toBe("");
					expect(touched).toBe(false);
					expect(out()).toBe("");
					expect(err()).toBe(NO_AUDIT_IN_FILE(audit, "EBADF"));
					expect(readWriteOnlyFile(audit)).toBe(TRUNCATED);
				} finally {
					closeSync(readOnly);
				}
			});

			it.skipIf(devFull === null)("the same on a full disk (ENOSPC): no response, exit 1, one line on stderr — the request is never read, the file is untouched", async () => {
				const audit = tmpFile("audit.log", TRUNCATED, 0o200);
				const { result, out, err, touched } = await serveWithoutRequest(audit, (_fd, chunk) => writeSync(devFull as number, chunk));
				expect(result.exitCode).toBe(1);
				expect(result.auditLine).toBe("");
				expect(touched).toBe(false);
				expect(out()).toBe("");
				expect(err()).toBe(NO_AUDIT_IN_FILE(audit, "ENOSPC"));
				expect(readWriteOnlyFile(audit)).toBe(TRUNCATED);
			});
		});
});

// --- the CLI's own stream handling, in process --------------------------------

/** A stream that records what it is given — and fails every write when asked to. */
function fakeStream({ failWith, isTTY = false }: { failWith?: string; isTTY?: boolean } = {}) {
	const chunks: string[] = [];
	const stream = new Writable({
		write(chunk, _encoding, callback) {
			chunks.push(chunk.toString());
			if (!failWith) return callback();
			const error = new Error(`write ${failWith}`) as NodeJS.ErrnoException;
			error.code = failWith;
			callback(error);
		},
	});
	return { chunks, stream: Object.assign(stream, { isTTY }) as unknown as NodeJS.WriteStream };
}

const tick = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

describe("which invocations report their own failed writes (handlesOwnStreams)", () => {
	it("`fleet serve` without --help/-h does; with either it is an ordinary command; `-h` as a VALUE is a file name, not help", () => {
		expect(handlesOwnStreams(["fleet", "serve"])).toBe(true);
		expect(handlesOwnStreams(["fleet", "serve", "--seed-file", "/etc/conwrt-fleet/master.seed", "--expect-root", "73c5da0a"])).toBe(true);
		// the finding: a seed file literally named "-h" is a serve whose audit channel is stderr
		expect(handlesOwnStreams(["fleet", "serve", "--seed-file", "-h"])).toBe(true);
		expect(handlesOwnStreams(["fleet", "serve", "--seed-file=-h"])).toBe(true);
		expect(handlesOwnStreams(["fleet", "serve", "--audit-file", "-h"])).toBe(true);
		for (const argv of [["fleet", "serve", "--help"], ["fleet", "serve", "-h"], ["fleet", "serve", "--seed-file", "/x", "-h"], ["fleet", "serve", "--audit-file", "/a", "--help"]]) {
			expect(handlesOwnStreams(argv), argv.join(" ")).toBe(false);
		}
		// every other command — and a malformed argument, which main() reports like every other error
		for (const argv of [[], ["help"], ["fleet", "root"], ["fleet", "derive", "--seed-file", "-h"], ["serve"], ["fleet", "serve", "--bogus"], ["fleet", "serve", "--bogus", "--help"]]) {
			expect(handlesOwnStreams(argv), argv.join(" ")).toBe(false);
		}
	});
});

describe("the CLI's stream watcher: a failed write is exit 1 and never a stack trace — and never a line in a data stream", () => {
	it("a failed write to stderr: exit 1, and NOTHING on a stdout that is not a terminal — it is the command's data stream", async () => {
		const out = fakeStream();
		const err = fakeStream({ failWith: "EPIPE" });
		let failures = 0;
		const failed = watchStreams(out.stream, err.stream, () => void (failures += 1), true);
		err.stream.write("warning: the seed is a PUBLISHED BIP-39 test mnemonic\n");
		await tick();
		expect(failed()).toBe("stderr");
		expect(failures).toBe(1);
		expect(out.chunks).toEqual([]);
	});

	it("the same on a stdout that IS a terminal: the one line is said there", async () => {
		const out = fakeStream({ isTTY: true });
		const err = fakeStream({ failWith: "EPIPE" });
		const failed = watchStreams(out.stream, err.stream, () => {}, true);
		err.stream.write("warning\n");
		await tick();
		expect(failed()).toBe("stderr");
		expect(out.chunks).toEqual(["bip85kms: error: cannot write to stderr (EPIPE); the output is incomplete\n"]);
	});

	it("a failed write to stdout: one line on stderr, terminal or not", async () => {
		const err = fakeStream();
		const out = fakeStream({ failWith: "EPIPE" });
		const failed = watchStreams(out.stream, err.stream, () => {}, true);
		out.stream.write("73c5da0a\n");
		await tick();
		expect(failed()).toBe("stdout");
		expect(err.chunks).toEqual(["bip85kms: error: cannot write to stdout (EPIPE); the output is incomplete\n"]);
	});

	it("silent (serve reports its own): nothing is written to the other stream, even on a terminal — only the exit code says it", async () => {
		const out = fakeStream({ isTTY: true });
		const err = fakeStream({ failWith: "EPIPE" });
		const failed = watchStreams(out.stream, err.stream, () => {}, false);
		err.stream.write("bip85kms: usage error: …\n");
		await tick();
		expect(failed()).toBe("stderr");
		expect(out.chunks).toEqual([]);
	});

	it("both streams fail: the report that cannot be written does not turn into a crash, and the first failure stands", async () => {
		const out = fakeStream({ failWith: "EPIPE", isTTY: true });
		const err = fakeStream({ failWith: "EPIPE" });
		const failed = watchStreams(out.stream, err.stream, () => {}, true);
		err.stream.write("warning\n");
		await tick();
		await tick();
		expect(failed()).toBe("stderr");
		expect(out.chunks).toEqual(["bip85kms: error: cannot write to stderr (EPIPE); the output is incomplete\n"]);
	});
});

// --- end to end: a real process, a real descriptor ----------------------------

const REPO = join(import.meta.dirname, "..", "..");
const TSX = join(REPO, "node_modules", ".bin", "tsx");
const CLI = join(REPO, "src", "cli.ts");

/** What a run of the real `fleet serve` came to. */
interface Run {
	status: number | null;
	stdout: string;
	/** What stderr saw: the pipe's text, the file's, or — for a terminal — what the terminal showed. */
	stderr: string;
	crashed: boolean;
}

/** stderr as `runServe` can set it. */
type StderrState = "pipe" | "dead" | "devnull" | "closed" | "zero" | "full" | "file" | "pty";

/** The character devices a stderr state names; each is passed to the child as an open descriptor. */
const STDERR_DEVICES = { devnull: "/dev/null", zero: "/dev/zero", full: "/dev/full" } as const;

/** `script` (util-linux) allocates a pseudo-terminal for a command: the terminal case below needs it. */
const hasScript = spawnSync("script", ["-q", "-e", "-c", "true", "/dev/null"], { stdio: "ignore" }).status === 0;

/** One word for `sh -c`, whatever it holds. */
const shellWord = (word: string): string => `'${word.replace(/'/g, `'\\''`)}'`;

/** The environment of a spawned serve: a diagnostic report goes to `reports` if the child dies of an uncaught exception. */
function reportEnv(reports: string): NodeJS.ProcessEnv {
	return { ...process.env, NODE_OPTIONS: `${process.env.NODE_OPTIONS ?? ""} --report-uncaught-exception --report-directory=${reports}`.trim() };
}

/** Collects a child's output until it is gone. */
function collect(child: ChildProcess): Promise<{ status: number | null; stdout: string; stderr: string }> {
	let stdout = "";
	let stderr = "";
	child.stdout?.setEncoding("utf8");
	child.stdout?.on("data", (chunk: string) => {
		stdout += chunk;
	});
	child.stderr?.setEncoding("utf8");
	child.stderr?.on("data", (chunk: string) => {
		stderr += chunk;
	});
	return new Promise((resolve) => child.on("close", (status) => resolve({ status, stdout, stderr })));
}

/**
 * `fleet serve` as a real process, with stderr in a given state:
 *   dead    the read end of its stderr pipe is closed on this side BEFORE the child writes — a client that is gone
 *   devnull descriptor 2 is /dev/null (`2>/dev/null`)
 *   closed  descriptor 2 is closed at exec (`2>&-`); Node re-opens it — on /dev/null
 *   zero    descriptor 2 is /dev/zero (`2>/dev/zero`): a character device that is not a terminal
 *   full    descriptor 2 is /dev/full (`2>/dev/full`): the same, and every write to it fails
 *   file    descriptor 2 is a regular file: a kept trail
 *   pty     descriptor 2 is a pseudo-terminal (runServeOnPty): a line someone watches
 *
 * With stderr dead, or on a device that keeps nothing, NODE_OPTIONS makes
 * Node write a diagnostic report into `reports` if the child dies of an
 * uncaught exception: that file is then the only place a crash shows.
 */
async function runServe(
	args: readonly string[],
	{ stdin, stderr, cwd = REPO }: { stdin: string | "held-open"; stderr: StderrState; cwd?: string },
): Promise<Run> {
	if (stderr === "pty") {
		if (stdin === "held-open") throw new Error("a pseudo-terminal takes its input from a file here: give the request");
		return runServeOnPty(args, stdin, cwd);
	}
	const reports = tmpPath("reports");
	mkdirSync(reports);
	const env = reportEnv(reports);
	// A character device is passed as an open descriptor; a file keeps what is written to it.
	const device = Object.hasOwn(STDERR_DEVICES, stderr) ? STDERR_DEVICES[stderr as keyof typeof STDERR_DEVICES] : undefined;
	const log = stderr === "file" ? tmpPath("stderr.log") : null;
	const target = device !== undefined ? openSync(device, "w") : log !== null ? openSync(log, "w") : null;
	const command = [CLI, "fleet", "serve", ...args];
	const child =
		stderr === "closed"
			? spawn("sh", ["-c", 'exec "$0" "$@" 2>&-', TSX, ...command], { cwd, stdio: ["pipe", "pipe", "pipe"], env })
			: spawn(TSX, command, { cwd, stdio: ["pipe", "pipe", target ?? "pipe"], env });
	if (target !== null) closeSync(target);
	if (stderr === "dead") child.stderr?.destroy();
	// "held-open": the request never arrives and stdin never ends — a serve that waited for it would hit its timeout.
	if (stdin !== "held-open") child.stdin?.end(stdin);
	const run = await collect(child);
	return { ...run, stderr: log !== null ? readFileSync(log, "utf8") : run.stderr, crashed: readdirSync(reports).length > 0 };
}

/**
 * `fleet serve` with stderr on a pseudo-terminal — what an operator who
 * watches the KMS has. `script` allocates one and runs the command on it;
 * the command's stdin and stdout are files, so the response and what the
 * terminal showed are read separately. A terminal ends its lines with CRLF.
 */
async function runServeOnPty(args: readonly string[], request: string, cwd: string): Promise<Run> {
	const reports = tmpPath("reports");
	mkdirSync(reports);
	const input = tmpPath("request.json");
	const output = tmpPath("response");
	writeFileSync(input, request);
	writeFileSync(output, "");
	const script = tmpPath("serve.sh");
	writeFileSync(script, `#!/bin/sh\nexec "$1" "$2" "$3" fleet serve ${args.map(shellWord).join(" ")} < ${shellWord(input)} > ${shellWord(output)}\n`);
	const child = spawn(
		"script",
		["-q", "-e", "-c", ["sh", script, process.execPath, TSX, CLI].map(shellWord).join(" "), "/dev/null"],
		{ cwd, stdio: ["ignore", "pipe", "pipe"], env: reportEnv(reports) },
	);
	const run = await collect(child);
	// What the terminal showed (script's stdout) is the child's stderr; the child's stdout is the file.
	return { status: run.status, stdout: readFileSync(output, "utf8"), stderr: run.stdout, crashed: readdirSync(reports).length > 0 };
}

describe("fleet serve end to end (spawned through tsx: a real stderr, a real exit code)", () => {
	it("a seed that emits no warning and a client that is gone (dead stderr): NO response — one line on stdout, exit 1, no stack trace", async () => {
		const run = await runServe(["--seed-file", quiet], { stdin: REQUEST, stderr: "dead" });
		expect(run.crashed).toBe(false);
		expect(run.status).toBe(1);
		expect(run.stdout).toBe(NO_AUDIT_ON_STDERR);
		expect(run.stdout).not.toMatch(RESPONSE_LINE);
	});

	it.each([
		["descriptor 2 is /dev/null", "devnull"],
		["descriptor 2 is closed at exec", "closed"],
	] as const)("stderr is the null device (%s): refused before the request is read — one line on stdout names --audit-file, exit 1", async (_, stderr) => {
		const run = await runServe(["--seed-file", quiet], { stdin: "held-open", stderr });
		expect(run.crashed).toBe(false);
		expect(run.status).toBe(1);
		expect(run.stdout).toBe("bip85kms: error: stderr is /dev/null, so the audit line would be discarded; refusing to serve unaudited — pass --audit-file <path>\n");
	});

	it("--audit-file /dev/null: refused before the request is read — one line on stderr names the flag, exit 1, nothing on stdout", async () => {
		const run = await runServe(["--seed-file", quiet, "--audit-file", "/dev/null"], { stdin: "held-open", stderr: "pipe" });
		expect(run.crashed).toBe(false);
		expect(run.status).toBe(1);
		expect(run.stdout).toBe("");
		expect(run.stderr).toBe('bip85kms: error: --audit-file "/dev/null" is /dev/null: the audit line would be discarded; refusing to serve unaudited\n');
	});

	/** The one line that says stderr is a character device that is not a terminal. */
	const deviceRefusal = (device: string): string =>
		`bip85kms: error: stderr is a character device (${device}), so the audit line would not be kept; refusing to serve unaudited — pass --audit-file <path>\n`;

	it("stderr is /dev/zero (`2>/dev/zero`: it takes the line and keeps nothing, without an error): refused before the request is read — nothing is served, one line on stdout names --audit-file, exit 1", async () => {
		const run = await runServe(["--seed-file", quiet], { stdin: "held-open", stderr: "zero" });
		expect(run.crashed).toBe(false);
		expect(run.status).toBe(1);
		expect(run.stdout).toBe(deviceRefusal("/dev/zero"));
		expect(run.stdout).not.toMatch(RESPONSE_LINE);
	});

	it.skipIf(!existsSync("/dev/full"))(
		"stderr is /dev/full (`2>/dev/full`: a write there fails anyway — the device is refused FIRST, before the seed and the request): nothing is served, one line on stdout names --audit-file, exit 1",
		async () => {
			const run = await runServe(["--seed-file", quiet], { stdin: "held-open", stderr: "full" });
			expect(run.crashed).toBe(false);
			expect(run.status).toBe(1);
			expect(run.stdout).toBe(deviceRefusal("/dev/full"));
			expect(run.stdout).not.toMatch(RESPONSE_LINE);
		},
	);

	it.each([
		["a pipe", "pipe"],
		["a regular file", "file"],
	] as const)("stderr on %s keeps the line: served — exit 0, one response, and one audit line there, nothing else", async (_, stderr) => {
		const run = await runServe(["--seed-file", quiet], { stdin: REQUEST, stderr });
		expect(run.crashed).toBe(false);
		expect(run.status).toBe(0);
		expect(run.stdout).toMatch(RESPONSE_LINE);
		expect(run.stderr.trimEnd().split("\n")).toEqual([expect.stringMatching(/^bip85kms-fleet-audit v=1 .* result=ok .* public_only=false$/)]);
	});

	it.skipIf(!hasScript)("stderr on a terminal (a pseudo-terminal): a line someone watches is a kept trail — served, exit 0, the audit line on the terminal", async () => {
		const run = await runServe(["--seed-file", quiet], { stdin: REQUEST, stderr: "pty" });
		expect(run.crashed).toBe(false);
		expect(run.status).toBe(0);
		expect(run.stdout).toMatch(RESPONSE_LINE);
		expect(run.stderr.replace(/\r\n/g, "\n").trimEnd().split("\n")).toEqual([expect.stringMatching(/^bip85kms-fleet-audit v=1 .* result=ok .* public_only=false$/)]);
	});

	it("with --audit-file, a stderr on /dev/zero is fine: the file is the audit target — served, the line is in the file", async () => {
		const audit = tmpFile("audit.log", "", 0o600);
		const run = await runServe(["--seed-file", quiet, "--audit-file", audit], { stdin: REQUEST, stderr: "zero" });
		expect(run.crashed).toBe(false);
		expect(run.status).toBe(0);
		expect(run.stdout).toMatch(RESPONSE_LINE);
		expect(readFileSync(audit, "utf8").trimEnd().split("\n")).toEqual([expect.stringMatching(/^bip85kms-fleet-audit v=1 .* result=ok /)]);
	});

	it("a seed file literally named `-h`: still a serve that handles its own streams — a dead stderr means no response and no report, exit 1, no crash", async () => {
		const cwd = tmpPath("cwd");
		mkdirSync(cwd);
		writeFileSync(join(cwd, "-h"), `${TEST_MNEMONIC_12}\n`, { mode: 0o400 });
		chmodSync(join(cwd, "-h"), 0o400);
		const run = await runServe(["--seed-file", "-h"], { stdin: REQUEST, stderr: "dead", cwd });
		expect(run.crashed).toBe(false);
		expect(run.status).toBe(1);
		expect(run.stdout).toBe(NO_AUDIT_ON_STDERR);
	});

	it("control, the normal paths: exactly one response and exactly one audit line — on stderr, or in the audit file with nothing on stderr", async () => {
		const onStderr = await runServe(["--seed-file", quiet], { stdin: REQUEST, stderr: "pipe" });
		expect(onStderr.crashed).toBe(false);
		expect(onStderr.status).toBe(0);
		expect(onStderr.stdout).toMatch(RESPONSE_LINE);
		expect(onStderr.stderr.trimEnd().split("\n")).toEqual([expect.stringMatching(/^bip85kms-fleet-audit v=1 .* result=ok .* public_only=false$/)]);

		const audit = tmpFile("audit.log", "", 0o600);
		const inFile = await runServe(["--seed-file", quiet, "--audit-file", audit], { stdin: REQUEST, stderr: "pipe" });
		expect(inFile.crashed).toBe(false);
		expect(inFile.status).toBe(0);
		expect(inFile.stdout).toBe(onStderr.stdout);
		expect(inFile.stderr).toBe("");
		expect(readFileSync(audit, "utf8").trimEnd().split("\n")).toEqual([expect.stringMatching(/^bip85kms-fleet-audit v=1 .* result=ok /)]);
	});
});

// --- a REAL failing write on the real descriptor: a full filesystem ------------------

/**
 * The only way an unprivileged process can make a write(2) to an open regular
 * file fail for real: a size-limited tmpfs in a user namespace with its own
 * mount namespace, filled before the audit line is written. Where the kernel
 * does not allow that, these two cases are skipped.
 */
const userNamespace = spawnSync("unshare", ["-Urm", "true"], { stdio: "ignore" });
const canMountTmpfs = userNamespace.error === undefined && userNamespace.status === 0;

/**
 * `fleet serve` with its seed and its audit file on a FULL tmpfs. The audit
 * file is opened fine (serve is started after the disk is full); the audit
 * write then needs what the filesystem has no room for: `lastPage` says
 * whether the file's last page is full (the write fails with ENOSPC) or has
 * 20 bytes left (the write takes those 20 and stops: a short write, no errno).
 * The file holds complete lines up to its last byte, like any audit file
 * that never saw a short write.
 */
async function serveOnFullTmpfs(lastPage: "full" | "20-bytes-left"): Promise<{ status: number | null; stdout: string; stderr: string }> {
	const mountPoint = tmpPath("full");
	mkdirSync(mountPoint);
	const script = [
		"set -eu",
		"umask 077",
		"page=$(getconf PAGESIZE)",
		'n=$page; [ "$6" = "20-bytes-left" ] && n=$((page - 20))',
		'mount -t tmpfs -o size=64k,uid=0,gid=0,mode=0700 none "$1"',
		'printf "%s\\n" "$2" > "$1/seed" && chmod 0400 "$1/seed"',
		'head -c $((n - 1)) /dev/zero | tr "\\0" x > "$1/audit.log"',
		'printf "\\n" >> "$1/audit.log"',
		// Fill what is left. Running out of space is the point: head fails, and that is fine.
		'head -c 64k /dev/zero > "$1/filler" 2>/dev/null || true',
		'exec "$3" "$4" "$5" fleet serve --seed-file "$1/seed" --audit-file "$1/audit.log"',
	].join("\n");
	const child = spawn("unshare", ["-Urm", "sh", "-c", script, "sh", mountPoint, QUIET_MNEMONIC, process.execPath, TSX, CLI, lastPage], {
		cwd: REPO,
		stdio: ["pipe", "pipe", "pipe"],
	});
	let stdout = "";
	let stderr = "";
	child.stdout?.setEncoding("utf8");
	child.stdout?.on("data", (chunk: string) => {
		stdout += chunk;
	});
	child.stderr?.setEncoding("utf8");
	child.stderr?.on("data", (chunk: string) => {
		stderr += chunk;
	});
	child.stdin?.end(REQUEST);
	const status = await new Promise<number | null>((resolve) => child.on("close", resolve));
	return { status, stdout, stderr };
}

/**
 * `fleet serve` TWICE on a tmpfs that is full at the first request: the
 * first audit write is cut short (20 bytes land, the rest does not fit) and
 * that request is refused; the space is freed; the second request finds an
 * audit file whose last line has no line end. Returns what each run printed
 * and the audit file as it was left.
 */
async function serveAfterShortWriteOnTmpfs(): Promise<{ first: { status: string; stdout: string; stderr: string }; second: { status: string; stdout: string; stderr: string }; audit: string }> {
	const mountPoint = tmpPath("short");
	const out = tmpPath("short-out");
	mkdirSync(mountPoint);
	mkdirSync(out);
	mkdirSync(join(out, "reports"));
	const script = [
		"set -eu",
		"umask 077",
		"page=$(getconf PAGESIZE)",
		'mount -t tmpfs -o size=64k,uid=0,gid=0,mode=0700 none "$1"',
		'printf "%s\\n" "$2" > "$1/seed" && chmod 0400 "$1/seed"',
		// complete lines, 20 bytes short of a full last page: what the first audit write gets is those 20 bytes
		'head -c $((page - 21)) /dev/zero | tr "\\0" x > "$1/audit.log"',
		'printf "\\n" >> "$1/audit.log"',
		'head -c 64k /dev/zero > "$1/filler" 2>/dev/null || true',
		// Each request's exit status is kept: a refusal is the point of the first one.
		"set +e",
		'printf "%s" "$3" | "$4" "$5" "$6" fleet serve --seed-file "$1/seed" --audit-file "$1/audit.log" > "$7/first.out" 2> "$7/first.err"',
		'echo $? > "$7/first.status"',
		'rm "$1/filler"',
		'printf "%s" "$3" | "$4" "$5" "$6" fleet serve --seed-file "$1/seed" --audit-file "$1/audit.log" > "$7/second.out" 2> "$7/second.err"',
		'echo $? > "$7/second.status"',
		// The mount dies with the namespace: the file is copied out first.
		'cp "$1/audit.log" "$7/audit.log"',
	].join("\n");
	const child = spawn("unshare", ["-Urm", "sh", "-c", script, "sh", mountPoint, QUIET_MNEMONIC, REQUEST, process.execPath, TSX, CLI, out], {
		cwd: REPO,
		stdio: ["ignore", "pipe", "pipe"],
		env: reportEnv(join(out, "reports")),
	});
	const run = await collect(child);
	expect(run.stderr).toBe("");
	expect(run.status).toBe(0);
	const read = (name: string): string => readFileSync(join(out, name), "utf8");
	return {
		first: { status: read("first.status"), stdout: read("first.out"), stderr: read("first.err") },
		second: { status: read("second.status"), stdout: read("second.out"), stderr: read("second.err") },
		audit: read("audit.log"),
	};
}

describe.skipIf(!canMountTmpfs)("fleet serve on a full filesystem (a tmpfs in a user namespace: a real write(2) fails on the real audit descriptor)", () => {
	it("the audit file's last page is full — the append has no room (ENOSPC): no response, exit 1, one line on stderr", async () => {
		const run = await serveOnFullTmpfs("full");
		expect(run.status).toBe(1);
		expect(run.stdout).toBe("");
		expect(run.stderr).toMatch(/^bip85kms: error: cannot write the audit line to ".*audit\.log" \(ENOSPC\); refusing to serve unaudited\n$/);
	});

	it("20 bytes left in the last page — the write takes them and stops (a short write): no response, exit 1, one line on stderr", async () => {
		const run = await serveOnFullTmpfs("20-bytes-left");
		expect(run.status).toBe(1);
		expect(run.stdout).toBe("");
		expect(run.stderr).toMatch(
			new RegExp(`^bip85kms: error: cannot write the audit line to ".*audit\\.log" \\(short write: 20 of ${quietAuditLine.length + 1} bytes\\); refusing to serve unaudited\\n$`),
		);
	});

	it("a short write, then space freed, then a second request: the file holds the truncated line — kept —, its line end, and the second line at a line of its own", async () => {
		const run = await serveAfterShortWriteOnTmpfs();
		// The first request: 20 bytes of room, so its audit line is cut short and nothing is released.
		expect(run.first.status).toBe("1\n");
		expect(run.first.stdout).toBe("");
		expect(run.first.stderr).toMatch(
			new RegExp(`^bip85kms: error: cannot write the audit line to ".*audit\\.log" \\(short write: 20 of ${quietAuditLine.length + 1} bytes\\); refusing to serve unaudited\\n$`),
		);
		// The second: served and audited.
		expect(run.second.status).toBe("0\n");
		expect(run.second.stdout).toMatch(RESPONSE_LINE);
		expect(run.second.stderr).toBe("");
		// The file, line by line: what was there before, the fragment of the refused line, then a line of its own.
		expect(run.audit.split("\n")).toEqual([
			expect.stringMatching(/^x+$/),
			"bip85kms-fleet-audit",
			expect.stringMatching(/^bip85kms-fleet-audit v=1 ts=\S+ key=- from=- root=[0-9a-f]{8} event=derive result=ok source=seed-file id=mac:020000000001 purposes=root_pw public_only=false$/),
			"",
		]);
	});
});
