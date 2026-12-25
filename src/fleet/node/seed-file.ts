/**
 * Reading the fleet seed from a file (Node only).
 *
 * The mnemonic is protected by file permissions and nothing else, so the
 * rules are strict and every one of them fails closed:
 *
 *   - a REGULAR file (no symlinks, directories, devices or FIFOs),
 *   - owned by the current uid,
 *   - mode exactly 0400,
 *   - at most 4 KiB.
 *
 * The checks run on the OPEN file descriptor (fstat), not on the path, so the
 * file cannot be swapped between the check and the read. `--allow-insecure-
 * seed-file` relaxes them for tests only and always prints a warning.
 *
 * The seed is never read from an environment variable by this code.
 */

import { closeSync, constants as fsConstants, fstatSync, openSync, readSync } from "node:fs";
import { FleetError } from "../scheme";

/** A 24-word mnemonic is under 300 bytes; anything bigger is not a seed file. */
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
		const code = (error as NodeJS.ErrnoException).code ?? "ERR";
		const why = code === "ELOOP" ? "it is a symlink" : code === "ENOENT" ? "it does not exist" : `open failed (${code})`;
		if (code === "ELOOP" && allowInsecure) {
			warn(`warning: seed file ${describe(path)} is a symlink (allowed by --allow-insecure-seed-file)`);
			fd = openSync(path, fsConstants.O_RDONLY | nonblock);
		} else {
			throw new FleetError("SEED_FILE_UNREADABLE", `cannot read seed file ${describe(path)}: ${why}`);
		}
	}

	try {
		const stat = fstatSync(fd);
		const problems: string[] = [];
		if (!stat.isFile()) problems.push("not a regular file");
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
		if (!stat.isFile()) {
			throw new FleetError("SEED_FILE_UNREADABLE", `seed file ${describe(path)} is not a regular file`);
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

function describe(path: string): string {
	// Paths are operator-supplied; keep them quotable in messages.
	return JSON.stringify(path);
}
