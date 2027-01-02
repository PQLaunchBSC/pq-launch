// Durable issuance-log persistence + public snapshot format (item 2).
//
// The signer core (permit_signer.mjs) appends to the in-memory
// hash-chained IssuanceLog before returning a signature, but only the
// caller can make that append durable. This module is that caller-side
// layer:
//
// - The log lives on disk as JSONL, one entry per line, exactly the
//   IssuanceLog.toJSONL format. persist(entry) appends the single new
//   line and fsyncs the file (and its directory) before returning, so
//   when the API releases the signature the entry is already on disk.
//   That ordering is the whole point of the public log: a signature
//   that left the building always has a durable, published entry; a
//   launch with no matching entry means the key signed outside this
//   service.
// - Opening an existing file re-verifies the full hash chain
//   (IssuanceLog.fromJSONL) and refuses to start on a broken chain —
//   fail closed, never append onto a tampered history. It also
//   refuses a log file or parent directory that is group/other-
//   writable, and refuses a symlink at the log path (pass 59,
//   cf. the reader state file): since lost-201 recovery re-signs
//   the stored digest of a log entry, write access to the log is
//   equivalent to signing authority for the entries it can plant,
//   so the log gets the same permission posture as the seed file
//   (whose check in permit_service_main.mjs this mirrors). New log
//   files are created 0o600; the public snapshot is the mirror
//   channel and stays 0o644 (publishSnapshot below), and
//   GET /permits/log serves from memory, so nothing legitimate
//   needs to read the log file directly as another user.
// - Torn-write recovery: a crash mid-append can leave a final line
//   that is not newline-terminated and does not parse. That entry was
//   never fsynced, hence its signature was never released, so the
//   partial tail is truncated on open and the nonce is safely reused.
//   A newline-terminated line that does not parse, or any chain
//   mismatch, is corruption/tampering and aborts the open.
// - persist() only accepts the exact next entry of the in-memory log
//   (seq and entryHash must match), so a caller bug cannot write a
//   different history to disk than the one rate limits were checked
//   against. If persist throws, the caller must withhold the
//   signature; the in-memory entry stays (nonce burned, rate limit
//   counted) and a restart drops it, which is safe because the
//   signature never left.
//
// Public snapshot: { format, version, count, headHash, entries } —
// what GET /permits/log mirrors and what a static publication (repo /
// IPFS / object storage) would serve. verifyPublicSnapshot recomputes
// the chain and the head, so any mirror can be checked offline.
// publishSnapshot(path) is the publication primitive (pass 19): the
// snapshot is written to a temp file in the same directory, fsynced,
// renamed over the target, and the directory fsynced, so a mirror
// reading the file at any moment sees either the old snapshot or the
// new one whole — never a torn write. Republishing an unchanged
// snapshot is a no-op while the file this store wrote is still in
// place (pass 32), so the periodic publisher does not rewrite and
// fsync the whole history every interval. Verification alone does not
// prove freshness: an old (prefix) snapshot verifies forever, so a
// mirror must compare count/headHash against the latest anchor it
// has seen and refuse to roll back.

import { accessSync, closeSync, constants, existsSync, fstatSync, fsyncSync, ftruncateSync, lstatSync, openSync, readSync, realpathSync, renameSync, statSync, truncateSync, unlinkSync, writeSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';

import { IssuanceLog, verifyIssuanceLog } from './permit_signer.mjs';

export const PUBLIC_LOG_FORMAT = 'pqlaunch-issuance-log';
export const PUBLIC_LOG_VERSION = 1;
const GENESIS_HASH = '0x' + '00'.repeat(32);

// Upper bound on the log read at open (pass 54): entries are a
// few hundred bytes, so 1 GiB is on the order of a million
// issuances — far past legitimate history, while still bounding
// startup memory against a wrong/growing file.
const MAX_LOG_BYTES = 1024 * 1024 * 1024;

/// Read the existing log through a file descriptor (pass 54):
/// the stat gate above and a path-based read are two lookups, so
/// a FIFO/device swapped in between blocked startup forever (or
/// read as an empty log). O_NONBLOCK makes opening a FIFO return
/// immediately, fstat on the descriptor proves what was actually
/// opened is a regular file, and the read itself is bounded —
/// a file growing under the reader cannot OOM the process.
function readLogText(path) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error(`issuance log path is not a regular file: ${path}`);
    }
    if (stat.size > MAX_LOG_BYTES) {
      throw new Error(`issuance log is implausibly large (> ${MAX_LOG_BYTES} bytes): ${path}`);
    }
    const chunks = [];
    let total = 0;
    for (;;) {
      const buf = Buffer.alloc(1024 * 1024);
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      total += n;
      if (total > MAX_LOG_BYTES) {
        throw new Error(`issuance log is implausibly large (> ${MAX_LOG_BYTES} bytes): ${path}`);
      }
      chunks.push(buf.subarray(0, n));
    }
    return Buffer.concat(chunks, total).toString('utf8');
  } finally {
    closeSync(fd);
  }
}

function fsyncDir(path) {
  const fd = openSync(dirname(path), 'r');
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

/// Open (or create on first persist) the durable log at `path`.
/// Returns { log, persistedSeq, persist(entry), publicSnapshot() }.
/// Throws on a corrupt/tampered existing file.
export function openIssuanceLog(path) {
  // Pass 41: a NUL byte reached statSync and threw a raw
  // ERR_INVALID_ARG_VALUE TypeError instead of this refusal.
  if (typeof path !== 'string' || path === '' || path.includes('\0')) {
    throw new Error('issuance log path must be a non-empty string');
  }
  // Fail at startup, not at first issuance (pass 26): a log path in a
  // missing directory previously opened fine, reported health ok,
  // and then 503'd every POST /permits forever.
  let parentStat;
  try {
    parentStat = statSync(dirname(path));
  } catch {
    throw new Error(`issuance log directory does not exist: ${dirname(path)}`);
  }
  if (!parentStat.isDirectory()) {
    throw new Error(`issuance log directory is not a directory: ${dirname(path)}`);
  }
  let log = new IssuanceLog();
  let persistedSeq = 0;

  // Stat-gate the existing path (pass 36, cf. reader state file
  // pass 28): a FIFO log path blocked startup forever in
  // readFileSync, a directory threw a raw EISDIR, and a character
  // device (/dev/null) read as an empty log whose appends then
  // vanished while persist reported durable — signatures released
  // with no log line at all. Only a regular file is a log.
  let existingStat = null;
  try {
    existingStat = statSync(path);
  } catch (e) {
    if (e?.code !== 'ENOENT') throw e;
  }
  // A symlink at the log path refuses (pass 59): statSync above
  // follows it, so a link to a regular file opened as that file
  // — appends then landed in the link target (the seed file, in
  // the pass-25 scenario the service-main alias check guards at
  // its layer), and a broken link read as "no log yet" until the
  // first append's O_EXCL refused. lstat sees the link itself;
  // a link planted after open is caught by the file-identity
  // check / first-append O_EXCL.
  try {
    if (lstatSync(path).isSymbolicLink()) {
      throw new Error(`issuance log path must not be a symlink: ${path}`);
    }
  } catch (e) {
    if (e?.code !== 'ENOENT') throw e;
  }
  if (existingStat && !existingStat.isFile()) {
    throw new Error(`issuance log path is not a regular file: ${path}`);
  }

  // Refuse group/other-writable log or parent directory (see
  // header): recovery re-signs stored digests, so anyone who
  // can write the log — or replace it via a writable parent —
  // can plant an entry and have its digest signed. Checked
  // before any read/truncate below so a refused open mutates
  // nothing. Readability is not restricted (existing logs are
  // 0o644 and the contents are public via the snapshot); only
  // writability is signing authority. Mirrors the seed-file
  // check in permit_service_main.mjs, scoped to write bits.
  if ((parentStat.mode & 0o022) !== 0) {
    throw new Error(
      `issuance log directory permissions ${(parentStat.mode & 0o777).toString(8)} ` +
      `grant group/other write access; chmod 755 or stricter: ${dirname(path)}`,
    );
  }
  if (existingStat && (existingStat.mode & 0o022) !== 0) {
    throw new Error(
      `issuance log file permissions ${(existingStat.mode & 0o777).toString(8)} ` +
      `grant group/other write access; chmod 600: ${path}`,
    );
  }

  // Fail at startup on an unwritable log (pass 41, cf. pass 26):
  // a read-only log file, a log in a read-only directory, or a
  // parent directory the process cannot open for the directory
  // fsync all opened fine, reported health ok, and then 503'd
  // every issuance forever. The parent needs read+execute for
  // fsyncDir's open, plus write when the file still has to be
  // created; an existing file needs write for appends and the
  // torn-tail truncation below.
  try {
    accessSync(dirname(path), constants.R_OK | constants.X_OK);
    accessSync(existingStat ? path : dirname(path), constants.W_OK);
  } catch {
    throw new Error(
      `issuance log is not writable (check file and directory permissions): ${path}`,
    );
  }

  if (existingStat) {
    const text = readLogText(path);
    if (text.length > 0) {
      const endsWithNewline = text.endsWith('\n');
      const lines = text.split('\n');
      const lastLine = endsWithNewline ? '' : lines[lines.length - 1];
      let body = text;
      let tornTail = false;
      if (!endsWithNewline && lastLine.trim() !== '') {
        try {
          JSON.parse(lastLine);
          // Complete JSON but no newline: the write finished, only the
          // terminator is missing. Keep the entry; chain verification
          // below decides, and the next persist re-terminates first.
        } catch {
          // Torn tail: never fsynced, signature never released.
          body = text.slice(0, text.length - lastLine.length);
          tornTail = true;
        }
      }
      // Verify before truncating (pass 41): the truncation used to
      // run first, so a failed open (corrupt earlier line) still
      // mutated the log, destroying the tail as evidence; and
      // with invalid UTF-8 in the body the decoded replacement
      // characters made Buffer.byteLength(body) longer than the
      // body's byte offset, so the truncate retained torn bytes
      // or extended the file. A body that verifies is valid
      // UTF-8 JSONL whose re-encoding round-trips exactly, so
      // the offset is exact only after verification.
      log = IssuanceLog.fromJSONL(body);
      persistedSeq = log.entries.length;
      if (tornTail) {
        truncateSync(path, Buffer.byteLength(body, 'utf8'));
        // fsync the file itself, not only the directory, so a crash
        // cannot resurrect the torn tail (pass 10).
        const fd = openSync(path, 'r+');
        try {
          fsyncSync(fd);
        } finally {
          closeSync(fd);
        }
        fsyncDir(path);
      } else if (!endsWithNewline && lastLine.trim() !== '') {
        // Re-terminate so the next append starts on its own line.
        const fd = openSync(path, 'a');
        try {
          writeSync(fd, '\n');
          fsyncSync(fd);
        } finally {
          closeSync(fd);
        }
      }
    }
  }

  // File identity + expected size (pass 26): persist used to append
  // blindly, so a log file rotated away (logrotate), truncated, or
  // appended to by a second writer between issuances silently forked
  // the durable history — the next signature was released onto a file
  // holding only seq N (or a foreign line), and the damage surfaced
  // only when a restart refused the broken chain. Every append now
  // first proves the file is still the one this store opened/created,
  // at exactly the size this store left it; anything else withholds
  // the signature. A same-size in-place rewrite is not caught here —
  // chain verification at next open remains the backstop, and the
  // path is operator-controlled.
  let fileIdentity = null;
  let expectedSize = 0;
  if (existsSync(path)) {
    const st = statSync(path);
    fileIdentity = { dev: st.dev, ino: st.ino };
    expectedSize = st.size;
  }

  function assertFileIntact(stat) {
    if (
      (fileIdentity &&
        (stat.dev !== fileIdentity.dev || stat.ino !== fileIdentity.ino)) ||
      stat.size !== expectedSize
    ) {
      throw new Error(
        'issuance log file changed outside this store (rotated, truncated, or foreign append); refusing to append onto a forked history',
      );
    }
  }

  // Set when an entry is durable in the file but the directory fsync
  // (which makes a newly created file's name durable) failed. The
  // entry counts as persisted — retrying must not append it twice —
  // and the dir sync is retried before the next append / on an
  // idempotent re-persist of that entry (pass 14).
  let dirSyncPending = false;

  function appendDurable(expected) {
    const line = Buffer.from(JSON.stringify(expected) + '\n', 'utf8');
    // Check before opening when a file is already tracked, and
    // open it 'r+' rather than 'a' (pass 41): 'a' recreates a
    // rotated-away path as an empty file, and while the stat
    // check above refuses the common case, a rotation landing
    // between that check and the open still left an empty file
    // behind — a later restart opened it as an empty log and
    // reused seqs/nonces against already-released signatures.
    // 'r+' never creates; writes go at the verified offset.
    // Only the first-ever append (no tracked file) creates, and
    // it creates exclusively (pass 54): 'a' followed a symlink
    // planted at the log path after open (appending the public
    // history into its target) and blocked forever on a planted
    // FIFO. O_CREAT|O_EXCL fails if anything — file, symlink, or
    // FIFO — now occupies the path, withholding the signature
    // instead of writing into a foreign file.
    if (fileIdentity) assertFileIntact(statSync(path));
    const fd = fileIdentity
      ? openSync(path, 'r+')
      : openSync(
          path,
          constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY,
          // Owner-only (see header): write access to the log is
          // signing authority via recovery, and the public
          // snapshot / GET /permits/log are the read channels.
          0o600,
        );
    let durable = false;
    try {
      const before = fstatSync(fd);
      // Prove what was opened is a regular file before writing
      // (pass 54): the tracked-file path could have been swapped
      // for a device between the stat check and the open.
      if (!before.isFile()) {
        throw new Error(`issuance log path is not a regular file: ${path}`);
      }
      assertFileIntact(before);
      const originalSize = before.size;
      try {
        // writeSync may write fewer bytes than requested (pass 10): a
        // partial line fsynced as if complete would release a signature
        // whose log entry is torn on disk and truncated at next open.
        let written = 0;
        while (written < line.length) {
          const n = writeSync(fd, line, written, line.length - written, originalSize + written);
          if (n <= 0) throw new Error('short write persisting issuance log entry');
          written += n;
        }
        fsyncSync(fd);
      } catch (e) {
        // Roll the file back to its pre-append size (pass 14): a
        // partial line left behind would be concatenated with the
        // next append into a newline-terminated unparseable line,
        // which open() treats as corruption and bricks the log.
        // Best effort — if rollback itself fails, the torn-tail
        // recovery at next open still applies as long as no further
        // append lands after the partial bytes.
        try {
          ftruncateSync(fd, originalSize);
          fsyncSync(fd);
          // The exclusively-created first file now exists (pass
          // 54): track it, or the retry would O_EXCL against our
          // own empty file and brick issuance until restart.
          if (!fileIdentity) {
            fileIdentity = { dev: before.dev, ino: before.ino };
            expectedSize = originalSize;
          }
        } catch {
          // Rollback failed: the on-disk size is no longer known, so
          // poison the expectation — every later append refuses until
          // a restart re-verifies (torn-tail recovery) instead of
          // concatenating onto partial bytes.
          expectedSize = -1;
        }
        throw e;
      }
      fileIdentity = { dev: before.dev, ino: before.ino };
      expectedSize = originalSize + line.length;
      // Pass 52: count the entry persisted BEFORE close. A
      // closeSync failure after write+fsync (NFS close-EIO) used
      // to leave the line on disk but persistedSeq unadvanced, so
      // the retry appended the same line again and bricked the
      // log's hash chain on reopen.
      persistedSeq += 1;
      durable = true;
    } finally {
      try {
        closeSync(fd);
      } catch (e) {
        // If the entry is already durable (persistedSeq advanced
        // above), a close failure must not report the append as
        // failed — the caller would retry into a duplicate. The
        // directory fsync below still runs; its failure is the
        // dirSyncPending path. A close failure before durability
        // (write/rollback path) still propagates.
        if (!durable) throw e;
      }
    }
    try {
      fsyncDir(path);
      dirSyncPending = false;
    } catch (e) {
      dirSyncPending = true;
      throw e;
    }
  }

  function persist(entry) {
    // Snapshot seq/entryHash once (pass 53): a getter entry that
    // changed seq between reads appended literal "undefined"
    // lines past the log end and bricked reopen. The backlog loop
    // is also bounded by the log length.
    const seq = entry?.seq;
    const entryHash = entry?.entryHash;
    const target = Number.isSafeInteger(seq) ? log.entryAt(seq - 1) : undefined;
    if (!target || target.entryHash !== entryHash) {
      throw new Error(
        `persist expects a log entry of this store (next seq ${persistedSeq + 1}); refusing to write a divergent history`,
      );
    }
    if (seq <= persistedSeq) {
      // Idempotent retry of an already-durable entry (e.g. the caller
      // saw the directory-fsync failure above): never append twice.
      // Still prove the file is the one holding the entry (pass 26):
      // reporting "durable" for a file rotated away since would
      // release a signature with no durable log line.
      assertFileIntact(statSync(path));
      if (dirSyncPending) {
        fsyncDir(path);
        dirSyncPending = false;
      }
      return persistedSeq;
    }
    if (dirSyncPending) {
      assertFileIntact(statSync(path));
      fsyncDir(path);
      dirSyncPending = false;
    }
    // Flush any backlog first (pass 14): if an earlier entry's persist
    // failed (signature withheld, entry kept in memory), the next
    // issuance appends seq+1 and calls persist on it. Writing only
    // that entry would fork disk vs memory; refusing wedged every
    // later issuance until restart. The backlog entries' signatures
    // never left, so publishing their log lines is safe.
    while (persistedSeq < seq && persistedSeq < log.length) {
      appendDurable(log.entryAt(persistedSeq));
    }
    return persistedSeq;
  }

  // The durable prefix's identity without copying it (pass 59):
  // count + head hash from the persisted seq and the single tip
  // entry. publishSnapshot compares this against the last
  // publication BEFORE building the O(log) entries copy, so the
  // periodic publisher's unchanged case costs O(1), not a full
  // history copy per interval.
  function durableTip() {
    // Only durably persisted entries are published (pass 10). The
    // in-memory log can hold an entry whose persist failed (signature
    // withheld, nonce burned in-process); publishing it would fork the
    // public history when a restart drops it and reuses its seq.
    // Pass 36: the same applies while dirSyncPending — the entry's
    // bytes are fsynced but the file name may not be durable yet,
    // so a crash could lose the log file while a snapshot in
    // another directory survives showing the entry; the restart
    // would reuse its seq against that published history. The
    // pending entry joins the snapshot once the directory sync
    // lands (retried on the next persist).
    const count = dirSyncPending ? persistedSeq - 1 : persistedSeq;
    return {
      count,
      headHash: count > 0 ? log.entryAt(count - 1).entryHash : GENESIS_HASH,
    };
  }

  function publicSnapshot() {
    const { count, headHash } = durableTip();
    const entries = Object.freeze(log.entriesRange(0, count));
    return Object.freeze({
      format: PUBLIC_LOG_FORMAT,
      version: PUBLIC_LOG_VERSION,
      count: entries.length,
      headHash,
      entries,
    });
  }

  // Last snapshot this store actually wrote (pass 32): the periodic
  // publisher called publishSnapshot every interval and rewrote +
  // fsynced the entire history even when nothing had been issued —
  // O(log size) event-loop-blocking work per interval forever, and
  // constant inode/mtime churn for any mirror syncing the file.
  // An unchanged snapshot (same path/count/head) is skipped while
  // the exact file this store wrote (dev+inode+size) is still in
  // place; a deleted or replaced snapshot republishes, so the
  // self-healing property is kept. A same-size in-place edit of
  // the same inode is the one change the skip cannot see, so a
  // real rewrite is forced after 60 skips (about hourly at the
  // default 60 s interval) to bound how long such an edit can
  // stand; mirror-side chain verification catches it regardless.
  let lastPublished = null;
  let snapshotSkips = 0;

  /// Atomically publish the current public snapshot to `path`
  /// (pass 19) and return the snapshot published. Temp file is
  /// unlinked first and created exclusive (wx) — the reader
  /// daemon's state-file pattern (pass 17) — so a planted symlink at
  /// the predictable temp path is removed, not followed; rename
  /// replaces a symlink at `path` itself rather than writing through
  /// it. Mode 0o644 subject to umask (pass 32): the snapshot is the
  /// public log, also served unauthenticated over HTTP, and the
  /// copied state-file 0o600 made it unreadable to a static mirror
  /// running as another user while startup still reported success.
  /// Only the persisted prefix is published, as publicSnapshot().
  function publishSnapshot(snapshotPath) {
    if (typeof snapshotPath !== 'string' || snapshotPath === '' ||
        snapshotPath.includes('\0')) {
      throw new Error('snapshot path must be a non-empty string');
    }
    // Pass 36: publishing over the log itself destroyed it — the
    // snapshot JSON replaced the JSONL history and the next open
    // refused the broken chain (service-main config checks guard
    // the env paths, but the store primitive did not). The temp
    // sibling is guarded too: snapshot `x` unlinks `x.tmp` first,
    // so a log living at `x.tmp` was deleted before the rename.
    // Canonicalize through symlinked directories so an alias of
    // the log path is caught, not just the identical string.
    const canonical = (p) => {
      try {
        return realpathSync(p);
      } catch {
        try {
          return join(realpathSync(dirname(p)), basename(p));
        } catch {
          return resolve(p);
        }
      }
    };
    const logCanonical = canonical(path);
    if (
      canonical(snapshotPath) === logCanonical ||
      canonical(`${snapshotPath}.tmp`) === logCanonical
    ) {
      throw new Error('refusing to publish snapshot over the issuance log itself');
    }
    // Retry a pending directory sync (pass 41): it was retried
    // only on the next persist, so after one transient fsync
    // failure the periodic publisher served a snapshot missing
    // the last entry indefinitely, until another issuance
    // happened to land. A still-failing sync publishes the
    // durable prefix as before, never the pending entry.
    if (dirSyncPending) {
      try {
        fsyncDir(path);
        dirSyncPending = false;
      } catch {
        // Still pending; publicSnapshot excludes the entry.
      }
    }
    // Compare the durable tip before building anything (pass
    // 59): publicSnapshot() copies every entry, so building it
    // to discover the publication is unchanged paid O(log) per
    // publisher interval forever — the copy the pass-32 skip
    // exists to avoid, minus only the write. The snapshot is
    // built only when actually publishing; a skipped call
    // returns the exact frozen snapshot object the last
    // publication wrote (callers read count/headHash/entries
    // from it; the service-main publisher ignores the return).
    const tip = durableTip();
    if (
      lastPublished &&
      lastPublished.path === snapshotPath &&
      lastPublished.count === tip.count &&
      lastPublished.headHash === tip.headHash &&
      snapshotSkips < 60
    ) {
      try {
        const st = statSync(snapshotPath);
        if (
          st.dev === lastPublished.dev &&
          st.ino === lastPublished.ino &&
          st.size === lastPublished.size
        ) {
          snapshotSkips += 1;
          return lastPublished.snapshot;
        }
      } catch {
        // Deleted or unreadable: fall through and republish.
      }
    }
    const snapshot = publicSnapshot();
    const bytes = Buffer.from(JSON.stringify(snapshot) + '\n', 'utf8');
    const tmp = `${snapshotPath}.tmp`;
    try {
      unlinkSync(tmp);
    } catch (e) {
      if (e?.code !== 'ENOENT') throw e;
    }
    const fd = openSync(tmp, 'wx', 0o644);
    try {
      let written = 0;
      while (written < bytes.length) {
        const n = writeSync(fd, bytes, written, bytes.length - written);
        if (n <= 0) throw new Error('short write publishing issuance log snapshot');
        written += n;
      }
      fsyncSync(fd);
    } catch (e) {
      try { closeSync(fd); } catch { /* already closing */ }
      try { unlinkSync(tmp); } catch { /* best effort */ }
      throw e;
    }
    closeSync(fd);
    try {
      renameSync(tmp, snapshotPath);
    } catch (e) {
      // Do not leave the temp snapshot behind on a failed rename
      // (pass 32): write failures cleaned up, rename failures did
      // not, leaving a stale `<path>.tmp` copy next to the target.
      try { unlinkSync(tmp); } catch { /* best effort */ }
      throw e;
    }
    fsyncDir(snapshotPath);
    const st = statSync(snapshotPath);
    lastPublished = {
      path: snapshotPath,
      count: snapshot.count,
      headHash: snapshot.headHash,
      dev: st.dev,
      ino: st.ino,
      size: st.size,
      // Retained for the skip path's return value (pass 59):
      // one frozen copy, shared, instead of rebuilding per call.
      snapshot,
    };
    snapshotSkips = 0;
    return snapshot;
  }

  return Object.freeze({
    log,
    get persistedSeq() {
      return persistedSeq;
    },
    persist,
    publicSnapshot,
    publishSnapshot,
  });
}

/// Offline check of a published snapshot: format, count, head, and the
/// full hash chain must all agree. Returns { ok } / { ok:false, reason }.
const SNAPSHOT_KEYS = ['format', 'version', 'count', 'headHash', 'entries'];

export function verifyPublicSnapshot(snapshot) {
  // Pass 41: a throwing getter / Proxy anywhere in the envelope
  // or entries escaped as a raw exception, breaking the
  // { ok:false } contract mirrors rely on (cf. verifyIssuanceLog's
  // never-throws rule, pass 33). Anything that throws while
  // being inspected is simply not a valid snapshot.
  try {
    return verifyPublicSnapshotInner(snapshot);
  } catch {
    return { ok: false, reason: 'malformed' };
  }
}

function verifyPublicSnapshotInner(snapshot) {
  if (snapshot === null || typeof snapshot !== 'object' || Array.isArray(snapshot)) {
    return { ok: false, reason: 'not_an_object' };
  }
  // Exact envelope (pass 19): extra top-level fields are
  // unauthenticated metadata riding on a valid chain — a mirror
  // could attach a fake "signature"/"chainId"/"official" claim that
  // verification appeared to bless. Entries already had this rule
  // (pass 10); the envelope did not.
  const keys = Object.keys(snapshot);
  if (keys.length !== SNAPSHOT_KEYS.length || !SNAPSHOT_KEYS.every((k) => k in snapshot)) {
    return { ok: false, reason: 'bad_envelope' };
  }
  if (snapshot.format !== PUBLIC_LOG_FORMAT) return { ok: false, reason: 'bad_format' };
  if (snapshot.version !== PUBLIC_LOG_VERSION) return { ok: false, reason: 'bad_version' };
  if (!Array.isArray(snapshot.entries)) return { ok: false, reason: 'entries_not_array' };
  if (snapshot.count !== snapshot.entries.length) return { ok: false, reason: 'count_mismatch' };
  const last = snapshot.entries[snapshot.entries.length - 1];
  const head = snapshot.entries.length
    ? last !== null && typeof last === 'object'
      ? last.entryHash
      : null
    : GENESIS_HASH;
  if (snapshot.headHash !== head) return { ok: false, reason: 'head_mismatch' };
  const chain = verifyIssuanceLog(snapshot.entries);
  if (!chain.ok) return { ok: false, reason: 'chain_broken', badSeq: chain.badSeq };
  return { ok: true };
}
