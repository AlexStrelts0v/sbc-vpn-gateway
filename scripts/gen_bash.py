#!/usr/bin/env python3
"""Synchronize generated shared Bash blocks from scripts/bash_common/*.sh.inc.

Usage:
    python3 scripts/gen_bash.py --check
    python3 scripts/gen_bash.py --write
"""

from __future__ import annotations

import argparse
import difflib
import os
import pathlib
import re
import stat
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
COMMON_DIR = REPO_ROOT / "scripts" / "bash_common"

TARGETS: tuple[str, ...] = (
    "install.sh",
    "update.sh",
    "restore.sh",
    "etc/wireguard/vpn-route.sh",
    "usr/local/bin/usb-eth-recover.sh",
)

BEGIN_RE = re.compile(r"^([ \t]*)# BEGIN GENERATED: ([a-z0-9_]+)[ \t]*$")
END_RE = re.compile(r"^([ \t]*)# END GENERATED: ([a-z0-9_]+)[ \t]*$")


def _load_fragment(name: str) -> str:
    path = COMMON_DIR / f"{name}.sh.inc"
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"missing fragment: scripts/bash_common/{name}.sh.inc")
    raw = path.read_bytes()
    if b"\r" in raw:
        raise ValueError(f"CR byte detected in scripts/bash_common/{name}.sh.inc (expected LF)")
    text = raw.decode("utf-8")
    return text.rstrip("\n")


def _indent_block(body: str, indent: str) -> str:
    if not indent:
        return body
    return "\n".join(f"{indent}{line}" if line else "" for line in body.split("\n"))


def _render_target(rel_path: str, text: str) -> tuple[str, int, set[str], list[str]]:
    errors: list[str] = []
    used_names: set[str] = set()
    if "\r" in text:
        errors.append(f"{rel_path}: CR byte detected (expected LF)")
        return text, 0, used_names, errors

    lines = text.split("\n")
    out: list[str] = []
    seen_names: set[str] = set()
    active_name: str | None = None
    active_indent = ""
    active_start = 0
    block_count = 0

    for idx, line in enumerate(lines, 1):
        m_begin = BEGIN_RE.match(line)
        m_end = END_RE.match(line)
        if m_begin:
            indent, name = m_begin.group(1), m_begin.group(2)
            if active_name is not None:
                errors.append(
                    f"{rel_path}:{idx}: nested BEGIN GENERATED '{name}' inside '{active_name}' (opened line {active_start})"
                )
                return text, block_count, used_names, errors
            if name in seen_names:
                errors.append(f"{rel_path}:{idx}: duplicate BEGIN GENERATED '{name}'")
                return text, block_count, used_names, errors
            seen_names.add(name)
            active_name = name
            active_indent = indent
            active_start = idx
            out.append(line)
            continue

        if m_end:
            indent, name = m_end.group(1), m_end.group(2)
            if active_name is None:
                errors.append(f"{rel_path}:{idx}: unmatched END GENERATED '{name}'")
                return text, block_count, used_names, errors
            if name != active_name:
                errors.append(
                    f"{rel_path}:{idx}: mismatched END GENERATED '{name}' (expected '{active_name}' from line {active_start})"
                )
                return text, block_count, used_names, errors
            if indent != active_indent:
                errors.append(
                    f"{rel_path}:{idx}: indentation mismatch for END GENERATED '{name}' (line {active_start})"
                )
                return text, block_count, used_names, errors
            try:
                body = _load_fragment(name)
            except ValueError as exc:
                errors.append(f"{rel_path}:{active_start}: {exc}")
                return text, block_count, used_names, errors
            if body:
                out.extend(_indent_block(body, active_indent).split("\n"))
            out.append(line)
            used_names.add(name)
            active_name = None
            active_indent = ""
            active_start = 0
            block_count += 1
            continue

        if active_name is None:
            out.append(line)

    if active_name is not None:
        errors.append(f"{rel_path}:{active_start}: unclosed BEGIN GENERATED '{active_name}'")
        return text, block_count, used_names, errors

    return "\n".join(out), block_count, used_names, errors


def _write_preserving_mode(path: pathlib.Path, content: str) -> None:
    st = os.stat(path)
    mode = stat.S_IMODE(st.st_mode)
    tmp_path = path.with_name(f".{path.name}.gen-bash-{os.getpid()}.tmp")
    data = content.encode("utf-8")
    try:
        with open(tmp_path, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate/check shared Bash blocks.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="Verify generated blocks match .sh.inc sources.")
    group.add_argument("--write", action="store_true", help="Update generated blocks in target scripts.")
    args = parser.parse_args(argv)
    write_mode = bool(args.write)

    total_blocks = 0
    used_fragments: set[str] = set()
    changed_files: list[str] = []
    all_errors: list[str] = []

    if not COMMON_DIR.is_dir():
        print(f"[FAIL] missing directory: {COMMON_DIR}", file=sys.stderr)
        return 1

    # Validate all fragment files are LF and ASCII on non-comment lines.
    available_fragments: set[str] = set()
    for inc in sorted(COMMON_DIR.glob("*.sh.inc")):
        if inc.name.endswith(".sh.inc"):
            available_fragments.add(inc.name[:-7])
        raw = inc.read_bytes()
        if b"\r" in raw:
            all_errors.append(f"scripts/bash_common/{inc.name}: CR byte detected (expected LF)")
            continue
        text = raw.decode("utf-8")
        for lineno, line in enumerate(text.split("\n"), 1):
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            for ch in line:
                if ord(ch) > 127:
                    all_errors.append(
                        f"scripts/bash_common/{inc.name}:{lineno}: non-ASCII char {ch!r} on non-comment line"
                    )
                    break

    for rel in TARGETS:
        path = REPO_ROOT / rel
        if not path.is_file():
            all_errors.append(f"{rel}: target script not found")
            continue
        raw = path.read_bytes()
        if b"\r" in raw:
            all_errors.append(f"{rel}: CR byte detected (expected LF)")
            continue
        orig = raw.decode("utf-8")
        rendered, count, used_names, errors = _render_target(rel, orig)
        if errors:
            all_errors.extend(errors)
            continue
        used_fragments.update(used_names)
        total_blocks += count
        if rendered != orig:
            if write_mode:
                _write_preserving_mode(path, rendered)
                changed_files.append(rel)
            else:
                diff = list(
                    difflib.unified_diff(
                        orig.splitlines(),
                        rendered.splitlines(),
                        fromfile=f"a/{rel}",
                        tofile=f"b/{rel}",
                        lineterm="",
                        n=2,
                    )
                )
                all_errors.append(f"{rel}: out of sync with scripts/bash_common/*.sh.inc")
                for line in diff[:40]:
                    print(line, file=sys.stderr)
                if len(diff) > 40:
                    print(f"... ({len(diff) - 40} more diff lines)", file=sys.stderr)

    if not write_mode:
        for unused in sorted(available_fragments - used_fragments):
            all_errors.append(f"scripts/bash_common/{unused}.sh.inc: unused fragment (not referenced by any target)")

    if all_errors:
        for err in all_errors:
            print(f"[FAIL] {err}", file=sys.stderr)
        return 1

    if write_mode:
        if changed_files:
            print(f"[OK] gen_bash wrote {len(changed_files)} file(s) ({total_blocks} blocks): {', '.join(changed_files)}")
        else:
            print(f"[OK] gen_bash already up to date ({len(TARGETS)} targets, {total_blocks} blocks)")
    else:
        print(f"[OK] gen_bash check passed ({len(TARGETS)} targets, {total_blocks} blocks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
