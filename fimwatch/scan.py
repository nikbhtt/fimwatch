"""Walk a directory tree and record hash, size, mode, owner and link target for every entry."""
from __future__ import annotations

import fnmatch
import hashlib
import os
import stat
from dataclasses import dataclass, asdict
from pathlib import Path


@dataclass(frozen=True)
class FileRecord:
    path: str              # relative, always with forward slashes
    kind: str              # file, dir, symlink
    size: int
    mode: int              # permission bits, e.g. 0o644
    uid: int
    gid: int
    sha256: str = ""       # files only
    target: str = ""       # symlinks only

    def to_dict(self) -> dict:
        return asdict(self)


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while block := fh.read(chunk):
            h.update(block)
    return h.hexdigest()


def ignored(rel: str, patterns: list[str]) -> bool:
    parts = rel.split("/")
    for pat in patterns:
        if fnmatch.fnmatch(rel, pat) or any(fnmatch.fnmatch(p, pat) for p in parts):
            return True
    return False


def scan_tree(root: str | Path, ignore: list[str] | None = None) -> dict[str, FileRecord]:
    """Never follows symlinks: a link is recorded with its target, so a swapped target shows up as a change."""
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"{root} is not a directory")
    ignore = ignore or []
    out: dict[str, FileRecord] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        rel_dir = base.relative_to(root).as_posix()
        keep = []
        for d in sorted(dirnames):
            rel = f"{rel_dir}/{d}" if rel_dir != "." else d
            if ignored(rel, ignore):
                continue
            p = base / d
            if p.is_symlink():                       # os.walk lists dir symlinks as dirs
                filenames.append(d)
                continue
            st = p.lstat()
            out[rel] = FileRecord(rel, "dir", 0, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid)
            keep.append(d)
        dirnames[:] = keep
        for f in sorted(set(filenames)):
            rel = f"{rel_dir}/{f}" if rel_dir != "." else f
            if ignored(rel, ignore):
                continue
            p = base / f
            st = p.lstat()
            mode = stat.S_IMODE(st.st_mode)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = FileRecord(rel, "symlink", 0, mode, st.st_uid, st.st_gid, target=os.readlink(p))
            elif stat.S_ISREG(st.st_mode):
                out[rel] = FileRecord(rel, "file", st.st_size, mode, st.st_uid, st.st_gid, sha256=sha256_file(p))
    return dict(sorted(out.items()))
