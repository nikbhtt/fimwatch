"""Compare a baseline with the current tree and rank every change by severity."""
from __future__ import annotations

import fnmatch
import json
import stat
from dataclasses import dataclass, field, asdict
from pathlib import Path

from .scan import FileRecord

SEVERITIES = ["critical", "high", "medium", "low", "info"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}

DEFAULT_CRITICAL = ["etc/passwd", "etc/shadow", "etc/group", "etc/sudoers", "etc/sudoers.d/*",
                    "*/.ssh/authorized_keys", ".ssh/authorized_keys", "etc/ssh/sshd_config", "etc/hosts",
                    "etc/ld.so.preload", "etc/pam.d/*"]
DEFAULT_HIGH = ["bin/*", "sbin/*", "usr/bin/*", "usr/sbin/*", "usr/local/bin/*", "etc/cron*", "etc/cron*/*",
                "var/spool/cron/*", "etc/systemd/system/*", "lib/systemd/system/*", "etc/rc.local",
                "*.sh", "*.service", "*.timer", "*.so", "*.so.*"]


@dataclass
class Policy:
    critical: list[str] = field(default_factory=lambda: list(DEFAULT_CRITICAL))
    high: list[str] = field(default_factory=lambda: list(DEFAULT_HIGH))
    ignore: list[str] = field(default_factory=list)
    expected: list[str] = field(default_factory=list)   # paths allowed to change (e.g. app logs, caches)

    @classmethod
    def from_file(cls, path: str | Path) -> "Policy":
        data = json.loads(Path(path).read_text())
        unknown = set(data) - {"critical", "high", "ignore", "expected"}
        if unknown:
            raise ValueError(f"unknown policy keys: {sorted(unknown)}")
        return cls(**data)


def _match(path: str, globs: list[str]) -> bool:
    return any(fnmatch.fnmatch(path, g) for g in globs)


@dataclass
class Change:
    path: str
    kind: str            # added, removed, modified, mode, owner, type, target
    severity: str
    detail: str
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _bump(current: str, new: str) -> str:
    return new if RANK[new] < RANK[current] else current


def _mode_flags(mode: int) -> list[str]:
    flags = []
    if mode & stat.S_ISUID:
        flags.append("setuid")
    if mode & stat.S_ISGID:
        flags.append("setgid")
    if mode & stat.S_IWOTH:
        flags.append("world-writable")
    return flags


def _rate(path: str, kind: str, old: FileRecord | None, new: FileRecord | None, policy: Policy) -> tuple[str, list[str]]:
    rec = new or old
    sev, why = ("info", []) if rec.kind == "dir" else ("medium", [])
    if kind == "added" and rec.kind == "file":
        sev = "low"
        if rec.mode & 0o111:
            sev, why = "high", why + ["new executable file"]
    if kind == "removed":
        sev = "info" if rec.kind == "dir" else "medium"
    if kind in {"type", "target"}:
        sev, why = "high", why + ["type changed" if kind == "type" else "symlink now points elsewhere"]
    if _match(path, policy.high):
        sev, why = _bump(sev, "high"), why + ["sensitive location"]
    if _match(path, policy.critical):
        sev, why = "critical", why + ["critical file"]
    old_flags = set(_mode_flags(old.mode)) if old else set()
    new_flags = set(_mode_flags(new.mode)) if new else set()
    gained = sorted(new_flags - old_flags)
    if {"setuid", "setgid"} & set(gained) and rec.kind == "file":
        sev, why = "critical", why + [f"gained {f}" for f in gained if f != "world-writable"]
    if "world-writable" in gained:
        sev, why = _bump(sev, "high"), why + ["became world-writable"]
    return sev, why


def compare(old: dict[str, FileRecord], new: dict[str, FileRecord], policy: Policy | None = None) -> list[Change]:
    policy = policy or Policy()
    changes: list[Change] = []

    def add(path, kind, detail, o, n):
        if _match(path, policy.ignore):
            return
        sev, why = _rate(path, kind, o, n, policy)
        if _match(path, policy.expected) and sev not in {"critical"}:
            sev, why = "info", why + ["expected to change"]
        changes.append(Change(path, kind, sev, detail, why))

    for path in sorted(set(old) | set(new)):
        o, n = old.get(path), new.get(path)
        if o is None:
            add(path, "added", f"new {n.kind}" + (f", {n.size} bytes, mode {n.mode:o}" if n.kind == "file" else ""), None, n)
            continue
        if n is None:
            add(path, "removed", f"{o.kind} removed", o, None)
            continue
        if o.kind != n.kind:
            add(path, "type", f"{o.kind} -> {n.kind}", o, n)
            continue
        if o.kind == "symlink" and o.target != n.target:
            add(path, "target", f"{o.target} -> {n.target}", o, n)
        if o.kind == "file" and o.sha256 != n.sha256:
            add(path, "modified", f"content changed ({o.size} -> {n.size} bytes)", o, n)
        if o.mode != n.mode:
            add(path, "mode", f"mode {o.mode:o} -> {n.mode:o}", o, n)
        if (o.uid, o.gid) != (n.uid, n.gid):
            add(path, "owner", f"owner {o.uid}:{o.gid} -> {n.uid}:{n.gid}", o, n)
    changes.sort(key=lambda c: (RANK[c.severity], c.path, c.kind))
    return changes


def summary(changes: list[Change]) -> dict[str, int]:
    return {s: sum(c.severity == s for c in changes) for s in SEVERITIES}
