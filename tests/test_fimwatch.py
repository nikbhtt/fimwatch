import json
import os
from pathlib import Path

import pytest

from fimwatch import BaselineError, FileRecord, Policy, compare, load_baseline, save_baseline, scan_tree
from fimwatch.cli import main
from fimwatch.diff import summary

KEY = b"test-key"


@pytest.fixture
def w(tmp_path):
    def _w(rel, text="x\n", mode=0o644):
        p = tmp_path / "root" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        p.chmod(mode)
        return p
    return _w


@pytest.fixture
def tree(tmp_path, w):
    root = tmp_path / "root"
    w("etc/passwd", "root:x:0:0::/root:/bin/bash\n")
    w("etc/app.conf", "a=1\n", 0o640)
    w("usr/local/bin/tool", "#!/bin/sh\n", 0o755)
    w("srv/www/index.html", "<h1>hi</h1>\n")
    w("srv/www/cache/page.tmp", "tmp\n")
    os.symlink("app.conf", root / "etc/current.conf")
    return root


def rec(path, **kw):
    base = dict(path=path, kind="file", size=1, mode=0o644, uid=1000, gid=1000, sha256="a")
    base.update(kw)
    return FileRecord(**base)


def by_path(changes):
    return {(c.path, c.kind): c for c in changes}


def test_scan_records_files_dirs_and_links(tree):
    recs = scan_tree(tree)
    assert recs["etc/passwd"].kind == "file" and len(recs["etc/passwd"].sha256) == 64
    assert recs["etc"].kind == "dir"
    assert recs["etc/current.conf"].kind == "symlink" and recs["etc/current.conf"].target == "app.conf"
    assert recs["usr/local/bin/tool"].mode == 0o755
    assert list(recs) == sorted(recs)


def test_scan_ignore_patterns(tree):
    recs = scan_tree(tree, ignore=["cache", "*.html"])
    assert "srv/www/cache" not in recs and "srv/www/cache/page.tmp" not in recs
    assert "srv/www/index.html" not in recs and "etc/passwd" in recs


def test_symlinked_directory_is_not_followed(tree, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("s")
    os.symlink(outside, tree / "srv/link")
    recs = scan_tree(tree)
    assert recs["srv/link"].kind == "symlink"
    assert not any(p.startswith("srv/link/") for p in recs)


def test_no_changes(tree):
    assert compare(scan_tree(tree), scan_tree(tree)) == []


def test_baseline_roundtrip_and_tamper_detection(tree, tmp_path):
    path = tmp_path / "b.json"
    recs = scan_tree(tree)
    save_baseline(path, str(tree), recs, KEY, ["*.tmp"], created="2026-12-20T00:00:00+00:00")
    b = load_baseline(path, KEY)
    assert b.records == recs and b.ignore == ["*.tmp"]
    with pytest.raises(BaselineError, match="signature"):
        load_baseline(path, b"wrong-key")
    doc = json.loads(path.read_text())
    doc["baseline"]["records"][0]["sha256"] = "0" * 64
    path.write_text(json.dumps(doc))
    with pytest.raises(BaselineError, match="signature"):
        load_baseline(path, KEY)
    with pytest.raises(BaselineError):
        save_baseline(path, str(tree), recs, b"")


def test_severity_of_real_changes(tree, w):
    before = scan_tree(tree)
    (tree / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\nsupport:x:0:0::/:/bin/sh\n")
    (tree / "usr/local/bin/tool").chmod(0o4755)
    (tree / "etc/app.conf").chmod(0o646)
    w("srv/www/upload/run.php", "<?php ?>", 0o755)
    w("srv/www/about.html", "about")
    (tree / "srv/www/index.html").write_text("<h1>v2</h1>\n")
    (tree / "etc/current.conf").unlink()
    os.symlink("/tmp/elsewhere.conf", tree / "etc/current.conf")
    (tree / "srv/www/cache/page.tmp").unlink()
    ch = by_path(compare(before, scan_tree(tree)))
    assert ch[("etc/passwd", "modified")].severity == "critical"
    assert ch[("usr/local/bin/tool", "mode")].severity == "critical"
    assert "gained setuid" in ch[("usr/local/bin/tool", "mode")].reasons
    assert ch[("etc/app.conf", "mode")].severity == "high"
    assert ch[("srv/www/upload/run.php", "added")].severity == "high"
    assert ch[("srv/www/about.html", "added")].severity == "low"
    assert ch[("srv/www/index.html", "modified")].severity == "medium"
    assert ch[("etc/current.conf", "target")].severity == "high"
    assert ch[("srv/www/cache/page.tmp", "removed")].severity == "medium"
    assert ch[("srv/www/upload", "added")].severity == "info"


def test_type_and_owner_changes_from_records():
    old = {"a": rec("a"), "b": rec("b", uid=0, gid=0)}
    new = {"a": rec("a", kind="symlink", sha256="", target="/etc/shadow"), "b": rec("b", uid=1000, gid=1000)}
    ch = by_path(compare(old, new))
    assert ch[("a", "type")].severity == "high" and ch[("a", "type")].detail == "file -> symlink"
    assert ch[("b", "owner")].severity == "medium" and "0:0 -> 1000:1000" in ch[("b", "owner")].detail


def test_policy_expected_ignore_and_order():
    old = {"var/log/x.log": rec("var/log/x.log"), "etc/shadow": rec("etc/shadow"), "tmp/a": rec("tmp/a")}
    new = {"var/log/x.log": rec("var/log/x.log", sha256="b"), "etc/shadow": rec("etc/shadow", sha256="b"),
           "tmp/a": rec("tmp/a", sha256="b")}
    pol = Policy(expected=["var/log/*", "etc/*"], ignore=["tmp/*"])
    changes = compare(old, new, pol)
    assert [(c.path, c.severity) for c in changes] == [("etc/shadow", "critical"), ("var/log/x.log", "info")]
    assert summary(changes) == {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 1}


def test_policy_file_validation(tmp_path):
    p = tmp_path / "p.json"
    p.write_text(json.dumps({"critical": ["x"], "expected": ["y"]}))
    assert Policy.from_file(p).critical == ["x"]
    p.write_text(json.dumps({"criticial": ["x"]}))
    with pytest.raises(ValueError):
        Policy.from_file(p)


def test_cli_init_check_exit_codes_and_update(tree, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("FIMWATCH_KEY", "k1")
    b = str(tmp_path / "base.json")
    assert main(["init", str(tree), "--baseline", b]) == 0
    assert main(["check", str(tree), "--baseline", b]) == 0
    assert "no changes" in capsys.readouterr().out
    (tree / "srv/www/index.html").write_text("changed")            # medium only
    assert main(["check", str(tree), "--baseline", b]) == 0          # default --fail-on high
    assert main(["check", str(tree), "--baseline", b, "--fail-on", "medium"]) == 1
    out = tmp_path / "r.json"
    main(["check", str(tree), "--baseline", b, "--format", "json", "-o", str(out)])
    rep = json.loads(out.read_text())
    assert rep["summary"]["medium"] == 1 and rep["changes"][0]["path"] == "srv/www/index.html"
    assert main(["check", str(tree), "--baseline", b, "--update"]) == 0
    assert main(["check", str(tree), "--baseline", b, "--fail-on", "info"]) == 0   # accepted
    (tree / "etc/passwd").write_text("tampered")
    assert main(["check", str(tree), "--baseline", b, "--update"]) == 1
    assert main(["check", str(tree), "--baseline", b]) == 1          # not accepted: still critical


def test_cli_errors(tree, tmp_path, monkeypatch):
    b = str(tmp_path / "base.json")
    monkeypatch.delenv("FIMWATCH_KEY", raising=False)
    assert main(["init", str(tree), "--baseline", b]) == 2           # no key
    monkeypatch.setenv("FIMWATCH_KEY", "k1")
    main(["init", str(tree), "--baseline", b])
    monkeypatch.setenv("FIMWATCH_KEY", "other")
    assert main(["check", str(tree), "--baseline", b]) == 2          # wrong key / tampered
    assert main(["check", str(tmp_path / "nope"), "--baseline", b]) == 2
