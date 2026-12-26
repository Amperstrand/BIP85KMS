/**
 * The seed-file key source (Node only) — the ONE source implemented today.
 *
 * The mnemonic is protected by file permissions and nothing else, so the
 * rules are strict and every one of them fails closed:
 *
 *   - a REGULAR file (no symlinks, directories, devices or FIFOs),
 *   - owned by the current uid,
 *   - mode exactly 0400,
 *   - at most 4 KiB of UTF-8 text: a 12, 15, 18, 21 or 24-word English
 *     BIP-39 mnemonic with a valid checksum.
 *
 * The checks run on the OPEN file descriptor (fstat), not on the path, so the
 * file cannot be swapped between the check and the read. `--allow-insecure-
 * seed-file` relaxes them for tests only and always prints a warning.
 *
 * The seed is never read from an environment variable by this code, and
 * `fleet serve` / `fleet derive` take no mnemonic argument: the path is the
 * only way in.
 *
 * This class is a KeySource (src/fleet/source.ts): it owns the master key,
 * derivation only sees the two operations. A source backed by the
 * Amperstrand signer project would implement the same interface next to it.
 */

import { closeSync, constants as fsConstants, fstatSync, openSync, readSync } from "node:fs";
import { fleetMasterFromSeedText, isPublishedTestMnemonic } from "../mnemonic";
import { FleetError } from "../scheme";
import { MasterKeySource, type KeySource } from "../source";

/** The longest seed file (24 words) is under 300 bytes; anything bigger is not a seed file. */
export const MAX_SEED_FILE_BYTES = 4096;

/** Required permission bits: owner read, nothing else. */
export const REQUIRED_SEED_FILE_MODE = 0o400;

export interface SeedFileOptions {
	/** Tests only: relax the ownership/mode/type checks (still bounded in size). */
	readonly allowInsecure?: boolean;
	/** Where warnings go; defaults to stderr. */
	readonly warn?: (message: string) => void;
}

const defaultWarn = (message: string): void => {
	process.stderr.write(`${message}\n`);
};

function modeString(mode: number): string {
	return `0${(mode & 0o7777).toString(8)}`;
}

/** Paths are operator-supplied; keep them quotable in messages. */
function describe(path: string): string {
	return JSON.stringify(path);
}

function wordCountOf(text: string): number {
	return text.trim().split(/\s+/).filter(Boolean).length;
}

/**
 * The refusal for a seed file that could not be opened: the path and what
 * the errno means — never the file's content.
 */
function unreadable(path: string, code: string): FleetError {
	const why =
		code === "ELOOP"
			? "it is a symlink"
			: code === "ENOENT"
				? "it does not exist"
				: code === "EACCES"
					? "permission denied"
					: `open failed (${code})`;
	return new FleetError("SEED_FILE_UNREADABLE", `cannot read seed file ${describe(path)}: ${why}`);
}

const errnoOf = (error: unknown): string => (error as NodeJS.ErrnoException).code ?? "ERR";

/**
 * Reads the seed file and returns its text (the mnemonic). Throws FleetError
 * on any refusal; messages carry the path and the offending metadata, never
 * the file's content.
 */
export function readSeedFile(path: string, options: SeedFileOptions = {}): string {
	const allowInsecure = options.allowInsecure === true;
	const warn = options.warn ?? defaultWarn;
	if (allowInsecure) {
		warn(
			"warning: --allow-insecure-seed-file given: seed file permission checks are relaxed (TESTS ONLY, never on a real KMS)",
		);
	}

	const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
	if (uid === undefined && !allowInsecure) {
		throw new FleetError(
			"INSECURE_SEED_FILE",
			`cannot verify seed file ownership on this platform; refusing ${describe(path)} (no POSIX uid)`,
		);
	}

	// O_NOFOLLOW refuses a symlink outright; O_NONBLOCK keeps a FIFO from
	// blocking the open (fstat below rejects it anyway).
	const nofollow = fsConstants.O_NOFOLLOW ?? 0;
	const nonblock = fsConstants.O_NONBLOCK ?? 0;
	let fd: number;
	try {
		fd = openSync(path, fsConstants.O_RDONLY | nofollow | nonblock);
	} catch (error) {
		const code = errnoOf(error);
		if (code !== "ELOOP" || !allowInsecure) throw unreadable(path, code);
		warn(`warning: seed file ${describe(path)} is a symlink (allowed by --allow-insecure-seed-file)`);
		// Follow the link. The target can refuse for its own reasons — a
		// DANGLING symlink is ENOENT here — and gets the same mapping: a raw
		// Node error is never this file's way of saying no.
		try {
			fd = openSync(path, fsConstants.O_RDONLY | nonblock);
		} catch (targetError) {
			throw unreadable(path, errnoOf(targetError));
		}
	}

	try {
		const stat = fstatSync(fd);
		// Never anything but a regular file, whatever the flag says: a device,
		// a FIFO or a directory is not something to read a seed from.
		if (!stat.isFile()) {
			throw new FleetError("SEED_FILE_UNREADABLE", `seed file ${describe(path)} is not a regular file`);
		}
		const problems: string[] = [];
		if (uid !== undefined && stat.uid !== uid) problems.push(`owned by uid ${stat.uid}, not the current uid ${uid}`);
		if ((stat.mode & 0o7777) !== REQUIRED_SEED_FILE_MODE) {
			problems.push(`mode ${modeString(stat.mode)}, must be ${modeString(REQUIRED_SEED_FILE_MODE)}`);
		}
		if (stat.size > MAX_SEED_FILE_BYTES) problems.push(`larger than ${MAX_SEED_FILE_BYTES} bytes`);

		if (problems.length > 0) {
			if (!allowInsecure) {
				throw new FleetError(
					"INSECURE_SEED_FILE",
					`seed file ${describe(path)} is insecure (${problems.join("; ")}); refusing to read it — fix it with: chown "$(id -un)" <seed> && chmod 0400 <seed>`,
				);
			}
			warn(`warning: seed file ${describe(path)} is insecure (${problems.join("; ")}) — allowed by --allow-insecure-seed-file`);
		}

		const buffer = Buffer.alloc(MAX_SEED_FILE_BYTES + 1);
		let total = 0;
		for (;;) {
			if (total >= buffer.length) {
				throw new FleetError("SEED_FILE_UNREADABLE", `seed file ${describe(path)} is larger than ${MAX_SEED_FILE_BYTES} bytes`);
			}
			const n = readSync(fd, buffer, total, buffer.length - total, null);
			if (n === 0) break;
			total += n;
		}
		const bytes = buffer.subarray(0, total);
		try {
			return new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes);
		} catch {
			throw new FleetError("SEED_FILE_UNREADABLE", `seed file ${describe(path)} is not valid UTF-8`);
		}
	} finally {
		closeSync(fd);
	}
}

/**
 * A KeySource over a seed file. Opening it performs every check above and
 * builds the master key once; the file is not read again.
 */
export class SeedFileSource implements KeySource {
	readonly kind = "seed-file";
	/** Word count of the mnemonic — not secret. */
	readonly wordCount: number;
	/** The BIP-32 master fingerprint — public information (src/fleet/root.ts). */
	readonly rootFingerprint: string;
	#inner: MasterKeySource | null;

	constructor(path: string, options: SeedFileOptions = {}) {
		const warn = options.warn ?? defaultWarn;
		const text = readSeedFile(path, options);
		if (isPublishedTestMnemonic(text)) {
			warn(
				"warning: the seed is a PUBLISHED BIP-39 test mnemonic — every value derived from it is public. Never use it for real devices.",
			);
		}
		this.wordCount = wordCountOf(text);
		this.#inner = new MasterKeySource(fleetMasterFromSeedText(text));
		this.rootFingerprint = this.#inner.rootFingerprint;
	}

	async bip85Entropy(app: number, params: readonly number[]): Promise<Uint8Array> {
		return this.#require().bip85Entropy(app, params);
	}

	async nip06SecretKey(account: number): Promise<Uint8Array> {
		return this.#require().nip06SecretKey(account);
	}

	close(): void {
		this.#inner?.close();
		this.#inner = null;
	}

	#require(): MasterKeySource {
		if (!this.#inner) throw new FleetError("BAD_SOURCE", "the seed-file key source is closed");
		return this.#inner;
	}
}

/** Opens a seed-file key source; throws FleetError on any refusal. The caller must close() it. */
export function openSeedFileSource(path: string, options: SeedFileOptions = {}): SeedFileSource {
	return new SeedFileSource(path, options);
}
