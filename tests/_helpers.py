import importlib.util
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)


def load_module(name, filename, env=None):
    """Loads opt/<filename> as a fresh module, optionally patching os.environ during exec."""
    path = os.path.join(OPT_DIR, filename)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    if env is not None:
        with mock.patch.dict(os.environ, env):
            spec.loader.exec_module(mod)
    else:
        spec.loader.exec_module(mod)
    return mod


def load_tg_bot(name="tg_bot_test_mod", env=None):
    return load_module(name, "tg-bot.py", env=env)


def load_pi_dash(name="pi_dash_test_mod", env=None):
    return load_module(name, "pi-dash.py", env=env)


def load_example_cfg():
    path = os.path.join(REPO_ROOT, "etc", "xray", "config.example.json")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def find_bash():
    b = shutil.which("bash")
    if b:
        return b
    for cand in (r"C:\Program Files\Git\bin\bash.exe", "/bin/bash", "/usr/bin/bash"):
        if os.path.exists(cand):
            return cand
    return None


def to_bash_path(path, bash=None):
    if os.name == "nt" and bash:
        try:
            r = subprocess.run(
                [bash, "-c", 'cygpath -u "$1"', "_", path],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if r.returncode == 0 and r.stdout.strip():
                return r.stdout.strip()
        except Exception:
            pass
    p = os.path.abspath(path).replace("\\", "/")
    if len(p) >= 2 and p[1] == ":":
        return "/" + p[0].lower() + p[2:]
    return p


def _scan_bash_braces(line, depth, state):
    """Updates bash brace depth and quoting state across lines.

    state is a stack containing 'dquote' / 'squote' / 'param' contexts so
    nested double quotes like "${v#"${v%%...}"}" and multi-line single-quoted
    awk blocks are tracked accurately.
    """
    escaped = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        top = state[-1] if state else None
        if escaped:
            escaped = False
            i += 1
            continue
        if top == "squote":
            if ch == "'":
                state.pop()
            i += 1
            continue
        if top == "dquote":
            if ch == "\\":
                escaped = True
            elif ch == '"':
                state.pop()
            elif ch == "$" and i + 1 < n and line[i + 1] == "{":
                state.append("param")
                i += 1
            i += 1
            continue
        # unquoted or inside ${...} parameter expansion
        if ch == "\\":
            escaped = True
        elif ch == "'":
            state.append("squote")
        elif ch == '"':
            state.append("dquote")
        elif ch == "$" and i + 1 < n and line[i + 1] == "{":
            state.append("param")
            i += 1
        elif ch == "#" and top != "param" and (i == 0 or line[i - 1] in " \t;|&("):
            break
        elif ch == "{":
            depth += 1
        elif ch == "}":
            if top == "param":
                state.pop()
            else:
                depth -= 1
        i += 1
    return depth


def extract_bash_fn(src, fn_name):
    """Extracts a top-level bash function definition using heredoc- and quote-aware brace tracking."""
    pat = re.compile(
        rf"^(?:function\s+{re.escape(fn_name)}(?:\s*\(\))?|{re.escape(fn_name)}\s*\(\))\s*\{{"
    )
    heredoc_re = re.compile(r"(?<!<)<<(-?)\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2(?!<)")
    lines = src.splitlines()
    start_idx = None
    for idx, line in enumerate(lines):
        if pat.match(line):
            start_idx = idx
            break
    if start_idx is None:
        raise AssertionError(f"Bash function {fn_name}() not found")

    depth = 0
    state = []
    heredoc_end = None
    heredoc_strip_tabs = False
    for idx in range(start_idx, len(lines)):
        line = lines[idx]
        if heredoc_end is not None:
            candidate = line.lstrip("\t") if heredoc_strip_tabs else line
            if candidate == heredoc_end:
                heredoc_end = None
                heredoc_strip_tabs = False
            continue
        depth = _scan_bash_braces(line, depth, state)
        if depth <= 0 and not state:
            return "\n".join(lines[start_idx : idx + 1])
        if not state:
            m_hd = heredoc_re.search(line)
            if m_hd:
                heredoc_strip_tabs = bool(m_hd.group(1))
                heredoc_end = m_hd.group(3)
    raise AssertionError(f"Unterminated bash function {fn_name}()")


def win_atomic_write(path, content, mode=None, root_own=False):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)


def _nla(nla_type, payload):
    nla_len = 4 + len(payload)
    pad = (4 - (nla_len % 4)) % 4
    return struct.pack("=HH", nla_len, nla_type) + payload + (b"\x00" * pad)


def build_ct_msg(src_ip, dst_ip, proto, sport, dport):
    """Builds a synthetic Netlink conntrack IPv4 tuple message."""
    ip_nested = _nla(1, socket.inet_aton(src_ip)) + _nla(2, socket.inet_aton(dst_ip))
    pr_nested = (
        _nla(1, bytes([proto]))
        + _nla(2, struct.pack("!H", sport))
        + _nla(3, struct.pack("!H", dport))
    )
    tuple_orig = _nla(0x8000 | 1, _nla(0x8000 | 1, ip_nested) + _nla(0x8000 | 2, pr_nested))
    nfgen = struct.pack("=BBH", socket.AF_INET, 0, 0)
    body = nfgen + tuple_orig
    hdr = struct.pack("=IHHII", 16 + len(body), (1 << 8) | 0, 0, 1, 0)
    return hdr + body
