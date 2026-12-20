# fimwatch

[![CI](https://github.com/nikbhtt/fimwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/fimwatch/actions/workflows/ci.yml)

File integrity monitoring for servers and folders you own. fimwatch takes a signed baseline of a directory tree, then reports every change since that baseline, ranked by severity. A new uid-0 line in `/etc/passwd` or an extra SSH key is critical. A deploy that changes `index.html` is medium. Growing log files are noise. It uses only the Python standard library.

Demo / open-source project. The demo works on a fake server tree it creates itself.

## The problem

Small teams often have no file integrity monitoring at all, or they run a tool whose report lists 4,000 changed files after every deploy, so nobody reads it. Compliance checklists such as PCI DSS 11.5 still ask for it, and incident responders always want to know which files changed on this box.

## What it does

- **Records the tree.** Each entry gets its SHA-256, size, permission bits, owner and type, and symlinks get their target. Symlinks are never followed, so a link pointed somewhere else shows up as a change.
- **Signs the baseline.** The baseline is JSON signed with HMAC-SHA256 using a key from an environment variable. If someone who changed `/etc/passwd` also edits the baseline to hide it, the check refuses to run (exit 2) instead of reporting "no changes".
- **Ranks every change:**
  - **critical:** critical files (passwd, shadow, sudoers, `authorized_keys`, sshd and PAM config, `ld.so.preload`), or any file that gains setuid or setgid
  - **high:** a new executable file, a file that becomes world-writable, a symlink that points somewhere new, a file replaced by a link or directory, or changes in sensitive places (cron, systemd units, `bin` directories, shell scripts, shared libraries)
  - **medium:** other content, permission or owner changes, and removed files
  - **low:** new non-executable files
  - **info:** directories, and paths marked as expected to change
- **Lets you tune it** with a JSON policy of `critical`, `high`, `ignore` and `expected` globs.
- **Fits CI and cron.** It writes text or JSON reports, `--fail-on` sets the exit code, and `--update` accepts the new state only when nothing high or critical changed.

## Quick start

```bash
pip install -e ".[dev]"
python examples/demo.py
```

The demo builds a fake host, takes a baseline, then simulates an intrusion alongside normal activity:

```
[CRITICAL] modified etc/passwd: content changed (69 -> 100 bytes) (critical file)
[CRITICAL] modified home/app/.ssh/authorized_keys: content changed (60 -> 117 bytes) (critical file)
[CRITICAL] mode     usr/local/bin/report: mode 755 -> 4755 (sensitive location; gained setuid)
[HIGH    ] mode     etc/app/config.yaml: mode 640 -> 666 (sensitive location; became world-writable)
[HIGH    ] target   etc/app/current.yaml: ../app/config.yaml -> /tmp/other.yaml (symlink now points elsewhere; sensitive location)
[HIGH    ] added    etc/cron.d: new dir (sensitive location)
[HIGH    ] added    etc/cron.d/update: new file, 55 bytes, mode 644 (sensitive location)
[HIGH    ] added    srv/app/uploads/help.php: new file, 28 bytes, mode 755 (new executable file)
[MEDIUM  ] modified srv/app/index.html: content changed (18 -> 21 bytes)
[INFO    ] added    srv/app/uploads: new dir
[INFO    ] modified var/log/app/app.log: content changed (8 -> 23 bytes) (expected to change)
11 change(s): critical 3, high 5, medium 1, info 2
```

On a real machine:

```bash
export FIMWATCH_KEY="$(cat /root/.fimwatch-key)"     # keep the key off the monitored disk if you can
fimwatch init / --baseline /var/lib/fimwatch/base.json --policy policy.json --ignore 'proc' --ignore 'sys'
fimwatch check / --baseline /var/lib/fimwatch/base.json --policy policy.json --format json -o report.json
```

Exit codes: `0` nothing at or above `--fail-on` (default `high`), `1` changes at or above it, `2` error (missing key, wrong key, tampered baseline, bad path).

## Design choices

- **HMAC, not a plain checksum.** Anyone who can rewrite a file can also recompute a plain hash of the baseline. Without the key they cannot forge the signature.
- **Severity comes from what changed, not just where.** Gaining setuid is critical anywhere. A new executable in a web upload folder is high even though that folder is not on any list.
- **Expected churn goes to info, not out of the report.** Log files still show up, so a deleted log is visible, but they don't drown the real findings. Critical files cannot be marked as expected.
- **`--update` refuses to accept high or critical changes.** Otherwise a nightly job could quietly bless an attacker's changes.
- **Symlinks are not followed.** Following them could walk outside the tree or loop, and it would hide a retargeted link.

## Limits

It is a point-in-time check, not a real-time watcher, and it is only as trustworthy as the key and the Python running it. Store the key and baseline off the monitored host when you can.

## Tests

11 pytest functions cover scanning, ignore globs, symlinked directories not being followed, signed baseline round trips, tampering and wrong-key detection, severity of real file changes (setuid, world-writable, new executables, retargeted links, removals), type and owner changes, policy expected/ignore handling, and CLI exit codes including `--update` refusing critical changes. CI runs them on Python 3.10 and 3.12, then checks the demo's exact counts and that a hand-edited baseline is refused.

## License

MIT
