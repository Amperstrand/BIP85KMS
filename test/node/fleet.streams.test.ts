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
 * refused as well. None of it is ever a stack trace.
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
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, closeSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, rmSync, writeFileSync, writeSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable, Writable } from "node:stream";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import bip85Vectors from "../vectors/bip-0085-test-vectors.json";
import { handlesOwnStreams, watchStreams } from "../../src/cli";
import { isDevNull, serve, type ServeIo } from "../../src/fleet/node/serve";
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

/**
 * `fleet serve` as a real process, with stderr in a given state:
 *   dead    the read end of its stderr pipe is closed on this side BEFORE the child writes — a client that is gone
 *   devnull descriptor 2 is /dev/null (`2>/dev/null`)
 *   closed descriptor 2 is closed at exec (`2>&-`); Node re-opens it — on /dev/null
 * NODE_OPTIONS makes Node write a diagnostic report into `reports` if the
 * child dies of an uncaught exception: with stderr dead, that file is the
 * only place a crash shows.
 */
async function runServe(
	args: readonly string[],
	{ stdin, stderr, cwd = REPO }: { stdin: string | "held-open"; stderr: "pipe" | "dead" | "devnull" | "closed"; cwd?: string },
): Promise<{ status: number | null; stdout: string; stderr: string; crashed: boolean }> {
	const reports = tmpPath("reports");
	mkdirSync(reports);
	const env = { ...process.env, NODE_OPTIONS: `${process.env.NODE_OPTIONS ?? ""} --report-uncaught-exception --report-directory=${reports}`.trim() };
	const devNull = stderr === "devnull" ? openSync("/dev/null", "w") : null;
	const command = [CLI, "fleet", "serve", ...args];
	const child =
		stderr === "closed"
			? spawn("sh", ["-c", 'exec "$0" "$@" 2>&-', TSX, ...command], { cwd, stdio: ["pipe", "pipe", "pipe"], env })
			: spawn(TSX, command, { cwd, stdio: ["pipe", "pipe", devNull ?? "pipe"], env });
	devNull !== null && closeSync(devNull);
	let stdout = "";
	let stderrText = "";
	child.stdout?.setEncoding("utf8");
	child.stdout?.on("data", (chunk: string) => {
		stdout += chunk;
	});
	child.stderr?.setEncoding("utf8");
	child.stderr?.on("data", (chunk: string) => {
		stderrText += chunk;
	});
	if (stderr === "dead") child.stderr?.destroy();
	// "held-open": the request never arrives and stdin never ends — a serve that waited for it would hit its timeout.
	if (stdin !== "held-open") child.stdin?.end(stdin);
	const status = await new Promise<number | null>((resolve) => child.on("close", resolve));
	return { status, stdout, stderr: stderrText, crashed: readdirSync(reports).length > 0 };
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
		'head -c "$n" /dev/zero | tr "\\0" x > "$1/audit.log"',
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
});
