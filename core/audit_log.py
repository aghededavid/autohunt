"""
Request-level audit logging — a tamper-evident trail of every outbound
action AutoHunt takes during a run, for two reasons a bug bounty tool
specifically needs it:

  1. Scope/chain-of-custody evidence. If a program ever disputes what was
     done against their assets (or a researcher needs to prove they
     didn't), "here are our scan logs, trust us" isn't evidence — a log
     a researcher could have quietly edited after the fact isn't either.
     A hash-chained log is: altering any entry breaks every hash after
     it, and that's independently checkable.
  2. Rate-limit / good-faith accountability. Exactly what hit the target,
     when, and how much of it, in a form that survives being handed to
     someone else.

Design, same pattern as David's existing tamper-evident audit-log
service (hash chain + Merkle checkpoints over it): every entry's hash
commits to the previous entry's hash (a broken link anywhere invalidates
the rest of the chain), and every CHECKPOINT_INTERVAL entries also get a
Merkle root over that block, which lets a verifier confirm a block's
integrity without replaying every entry's hash by hand — same idea,
reimplemented here in Python against SQLite rather than Go/Postgres,
since that's this project's stack.

IMPORTANT — granularity is NOT uniform, and this module is honest about
that rather than papering over it: most of AutoHunt's actual network
traffic happens inside external binaries (nuclei, sqlmap, dalfox, the
httpx/amass/subfinder/dnsx/wafw00f CLIs) that AutoHunt shells out to.
AutoHunt has no visibility into the individual HTTP requests those
binaries make internally — doing that would need a MITM logging proxy
in front of every one of them, which is a materially bigger feature than
this. So entries come in two kinds (see RequestLog.granularity in
db/models.py):
  - "request": a real HTTP request AutoHunt's own Python code made
    directly (JS fetching, SSRF probes, takeover checks, tech
    fingerprinting, GitHub/crt.sh API calls) — method/url/status/bytes
    are exact, one entry per request.
  - "tool_invocation": one external-binary run — command, target,
    exit code, duration. This is coarser by necessity, not by choice:
    it proves WHEN a tool was run against WHAT target for HOW LONG, but
    not the individual requests that tool made on the wire.
Both kinds share the same hash chain, so tampering with either kind is
still detectable the same way.

Writes go through a raw sqlite3 connection with BEGIN IMMEDIATE rather
than the SQLAlchemy session used everywhere else in this codebase. This
is deliberate: Celery runs each task in its own worker process, so
"read the last hash, then insert the next one" is a read-then-write
race across process boundaries. A pooled ORM session doesn't serialize
that for us; an explicit SQLite write-lock does — BEGIN IMMEDIATE
acquires the write lock before the SELECT, so the read-last/compute/
insert sequence the chain depends on is atomic across every retry race.
"""

import hashlib
import json
import os
import sqlite3
import time
from datetime import datetime, timezone

from db.models import get_engine

CHECKPOINT_INTERVAL = 25


def _canonical_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def _genesis_hash(run_id: int) -> str:
    return hashlib.sha256(f"autohunt-audit-genesis:{run_id}".encode()).hexdigest()


def compute_entry_hash(prev_hash: str, seq: int, module: str, granularity: str,
                        method, url, detail_json: str, timestamp_iso: str) -> str:
    """`detail_json` and `timestamp_iso` must be the exact strings being
    stored, not re-derived at verify time — hashing a re-serialized
    value instead of the stored bytes would make verification diverge
    from append for reasons that have nothing to do with tampering
    (key ordering, float precision, timezone formatting), which would
    make the whole chain look broken when nothing was actually altered."""
    payload = {
        "prev_hash": prev_hash,
        "seq": seq,
        "module": module,
        "granularity": granularity,
        "method": method,
        "url": url,
        "detail": detail_json,
        "timestamp": timestamp_iso,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _pair_hash(a: str, b: str) -> str:
    return hashlib.sha256((a + b).encode()).hexdigest()


def merkle_root(hashes: list) -> str:
    """Standard binary Merkle root; an odd node at any level carries up
    unchanged (duplicating it would silently make two different blocks
    of entries hash to the same root in edge cases)."""
    if not hashes:
        return hashlib.sha256(b"").hexdigest()
    level = list(hashes)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(_pair_hash(level[i], level[i + 1]))
            else:
                nxt.append(level[i])
        level = nxt
    return level[0]


class AuditLog:
    def __init__(self, db_path: str = None):
        self.db_path = db_path or os.getenv("DB_PATH", "autohunt.db")
        # Ensures the request_log table exists (same engine/schema path
        # as every other table) even though this class never writes
        # through that engine's session.
        get_engine(self.db_path)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    # ------------------------------------------------------------------ #
    # Writing                                                             #
    # ------------------------------------------------------------------ #

    def append(self, run_id: int, module: str, granularity: str,
               method: str = None, url: str = None, detail: dict = None,
               max_retries: int = 10) -> int:
        """Append one entry to run_id's chain. Returns the entry's seq
        number. Retries on SQLITE_BUSY (another worker process holds the
        write lock) rather than failing the caller's scan over a lock
        contention blip."""
        detail = detail or {}
        detail_json = json.dumps(detail, sort_keys=True, separators=(",", ":"), default=str)

        last_err = None
        for attempt in range(max_retries):
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                cur = conn.execute(
                    "SELECT seq, entry_hash FROM request_log WHERE run_id = ? "
                    "ORDER BY seq DESC LIMIT 1",
                    (run_id,),
                )
                last = cur.fetchone()
                seq = (last[0] + 1) if last else 1
                prev_hash = last[1] if last else _genesis_hash(run_id)
                timestamp_iso = _canonical_timestamp()
                entry_hash = compute_entry_hash(
                    prev_hash, seq, module, granularity, method, url,
                    detail_json, timestamp_iso,
                )

                checkpoint_root = None
                if seq % CHECKPOINT_INTERVAL == 0:
                    block_cur = conn.execute(
                        "SELECT entry_hash FROM request_log WHERE run_id = ? "
                        "AND seq > ? AND seq < ? ORDER BY seq",
                        (run_id, seq - CHECKPOINT_INTERVAL, seq),
                    )
                    block_hashes = [r[0] for r in block_cur.fetchall()] + [entry_hash]
                    checkpoint_root = merkle_root(block_hashes)

                conn.execute(
                    "INSERT INTO request_log "
                    "(run_id, seq, timestamp, module, granularity, method, url, "
                    " detail, prev_hash, entry_hash, checkpoint_root) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (run_id, seq, timestamp_iso, module, granularity, method, url,
                     detail_json, prev_hash, entry_hash, checkpoint_root),
                )
                conn.commit()
                return seq
            except sqlite3.OperationalError as e:
                last_err = e
                try:
                    conn.rollback()
                except Exception:
                    pass
                time.sleep(0.05 * (attempt + 1))
            finally:
                conn.close()

        raise RuntimeError(
            f"AuditLog.append: could not acquire the write lock after "
            f"{max_retries} attempts: {last_err}"
        )

    # ------------------------------------------------------------------ #
    # Reading / verifying                                                 #
    # ------------------------------------------------------------------ #

    def get_entries(self, run_id: int) -> list:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT seq, timestamp, module, granularity, method, url, detail, "
                "prev_hash, entry_hash, checkpoint_root "
                "FROM request_log WHERE run_id = ? ORDER BY seq",
                (run_id,),
            ).fetchall()
        finally:
            conn.close()
        cols = ["seq", "timestamp", "module", "granularity", "method", "url",
                "detail", "prev_hash", "entry_hash", "checkpoint_root"]
        return [dict(zip(cols, row)) for row in rows]

    def verify_chain(self, run_id: int) -> dict:
        """Replay the stored chain, recomputing every hash from its
        stored fields and comparing — this is the actual tamper-evidence
        check. A verifier that only confirms rows exist, without
        recomputing, would pass a chain that had been edited directly in
        the database, which defeats the entire point of this feature.

        Returns {"ok": bool, "checked": int, "broken_at_seq": int|None,
        "reason": str|None}.
        """
        entries = self.get_entries(run_id)
        expected_prev = _genesis_hash(run_id)
        block_hashes = []

        for i, e in enumerate(entries, start=1):
            if e["seq"] != i:
                return {"ok": False, "checked": i - 1, "broken_at_seq": e["seq"],
                        "reason": f"sequence gap or duplicate — expected seq {i}, found {e['seq']}"}

            if e["prev_hash"] != expected_prev:
                return {"ok": False, "checked": i - 1, "broken_at_seq": e["seq"],
                        "reason": "prev_hash does not match the preceding entry's stored hash"}

            recomputed = compute_entry_hash(
                e["prev_hash"], e["seq"], e["module"], e["granularity"],
                e["method"], e["url"], e["detail"], e["timestamp"],
            )
            if recomputed != e["entry_hash"]:
                return {"ok": False, "checked": i - 1, "broken_at_seq": e["seq"],
                        "reason": "entry_hash does not match its recomputed hash — "
                                  "this row's stored fields were altered after being written"}

            block_hashes.append(e["entry_hash"])
            if e["seq"] % CHECKPOINT_INTERVAL == 0:
                recomputed_root = merkle_root(block_hashes[-CHECKPOINT_INTERVAL:])
                if e["checkpoint_root"] != recomputed_root:
                    return {"ok": False, "checked": i, "broken_at_seq": e["seq"],
                            "reason": "Merkle checkpoint root does not match this block's entries"}

            expected_prev = e["entry_hash"]

        return {"ok": True, "checked": len(entries), "broken_at_seq": None, "reason": None}

    def summary(self, run_id: int) -> dict:
        """Counts by module/granularity — the quick human-readable view
        of what this run actually did, for the CLI and for handing to a
        program alongside the report."""
        entries = self.get_entries(run_id)
        by_module = {}
        for e in entries:
            by_module.setdefault(e["module"], {"request": 0, "tool_invocation": 0})
            by_module[e["module"]][e["granularity"]] = (
                by_module[e["module"]].get(e["granularity"], 0) + 1
            )
        return {"total": len(entries), "by_module": by_module}
