import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
INSTALL_SH_PATH = os.path.join(REPO_ROOT, "install.sh")
UPDATE_SH_PATH = os.path.join(REPO_ROOT, "update.sh")
VERSIONS_PATH = os.path.join(REPO_ROOT, "versions.env")

VERSION_KEYS = ("ADGUARD_VERSION", "XRAY_VERSION")
SHA_KEYS = (
    "ADGUARD_SHA256_ARM64",
    "ADGUARD_SHA256_AMD64",
    "XRAY_SHA256_ARM64",
    "XRAY_SHA256_AMD64",
)


def _find_bash():
    b = shutil.which("bash")
    if b:
        return b
    for cand in (r"C:\Program Files\Git\bin\bash.exe", "/bin/bash", "/usr/bin/bash"):
        if os.path.exists(cand):
            return cand
    return None


def _parse_versions_env(path):
    with open(path, "rb") as f:
        raw = f.read()
    kv = {}
    for lineno, line in enumerate(raw.decode("utf-8").splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "=" not in s:
            raise AssertionError(f"Line {lineno} is not KEY=VALUE: {line!r}")
        k, v = s.split("=", 1)
        if not re.fullmatch(r"[A-Z0-9_]+", k):
            raise AssertionError(f"Invalid key on line {lineno}: {k!r}")
        if k in kv:
            raise AssertionError(f"Duplicate key: {k}")
        if v.startswith(('"', "'")) or "$(" in v or "`" in v or ";" in v:
            raise AssertionError(f"Unsafe value for {k}: {v!r}")
        kv[k] = v
    return kv


def _extract_manifest_entries(text):
    m = re.search(r"MANIFEST=\((.*?)\)", text, re.S)
    if not m:
        raise AssertionError("MANIFEST=(...) block not found")
    entries = re.findall(r'"([^"]+:[0-7]{3})"', m.group(1))
    entries.extend(re.findall(r'MANIFEST\+=\("([^"]+:[0-7]{3})"\)', text))
    return entries


_extract_manifest = _extract_manifest_entries


def _extract_python_heredoc(text, marker_regex):
    m = re.search(marker_regex + r"(?:[^\n]*\\\n)*[^\n]*<<'PY'[^\n]*\n(.*?)\nPY\n", text, re.S)
    if not m:
        raise AssertionError(f"Python heredoc not found for pattern: {marker_regex}")
    return m.group(1)


class TestVersionsEnv(unittest.TestCase):

    def test_versions_format_and_no_prerelease_or_placeholders(self):
        kv = _parse_versions_env(VERSIONS_PATH)
        ver_re = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._-]*$")
        bad_tokens = ("todo", "fixme", "placeholder", "change", "beta", "alpha", "edge", "-b.", "-rc")
        for key in VERSION_KEYS:
            val = kv[key]
            self.assertRegex(val, ver_re, key)
            low = val.lower()
            for tok in bad_tokens:
                self.assertNotIn(tok, low, f"{key}={val!r}")

    def test_sha256_checksums_strict_hex_and_non_placeholder(self):
        kv = _parse_versions_env(VERSIONS_PATH)
        sha_re = re.compile(r"^[0-9a-f]{64}$")
        for key in SHA_KEYS:
            val = kv[key]
            self.assertRegex(val, sha_re, key)
            self.assertGreater(len(set(val)), 4, f"Suspicious placeholder checksum for {key}: {val!r}")
            self.assertFalse(val.startswith("00000000"), f"Zero-prefixed placeholder for {key}")
            self.assertNotEqual(val, "deadbeef" * 8)
        # Arm64 and amd64 archives must have distinct checksums
        self.assertNotEqual(kv["ADGUARD_SHA256_ARM64"], kv["ADGUARD_SHA256_AMD64"])
        self.assertNotEqual(kv["XRAY_SHA256_ARM64"], kv["XRAY_SHA256_AMD64"])


class TestInstallShStaticAndContracts(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with open(INSTALL_SH_PATH, "rb") as f:
            cls.raw = f.read()
        cls.text = cls.raw.decode("utf-8")
        with open(UPDATE_SH_PATH, "r", encoding="utf-8") as f:
            cls.update_text = f.read()
        cls.manifest = _extract_manifest_entries(cls.text)
        cls.update_manifest = _extract_manifest_entries(cls.update_text)

    def test_manifest_matches_update_sh_and_files_exist(self):
        self.assertEqual(self.manifest, self.update_manifest)
        self.assertGreaterEqual(len(self.manifest), 18)
        for entry in self.manifest:
            rel, mode = entry.split(":", 1)
            full = os.path.join(REPO_ROOT, *rel.split("/"))
            self.assertTrue(os.path.isfile(full), f"Missing manifest file: {rel}")
            expected_mode = "755" if rel.endswith(".sh") else "644"
            self.assertEqual(mode, expected_mode, f"Unexpected mode for {rel}: {mode}")

    def test_template_resolution_covers_private_and_public_repos(self):
        template_pairs = [
            ("opt/AdGuardHome/AdGuardHome.example.yaml", "opt/AdGuardHome/AdGuardHome.yaml"),
            ("etc/wireguard/custom.example.sh", "etc/wireguard/custom.sh"),
            ("etc/wireguard/ag-ipset.example.txt", "etc/wireguard/ag-ipset.txt"),
            ("etc/bot-links.example.txt", "etc/bot-links.txt"),
        ]
        for primary, fallback in template_pairs:
            self.assertIn(f'resolve_template_src "{primary}" "{fallback}"', self.text)
            exists_any = os.path.isfile(os.path.join(REPO_ROOT, *primary.split("/"))) or os.path.isfile(
                os.path.join(REPO_ROOT, *fallback.split("/"))
            )
            self.assertTrue(exists_any, f"Neither {primary} nor {fallback} exists in {REPO_ROOT}")

        fixed_files = [
            "etc/xray/config.example.json",
            "etc/default/tg-bot.example",
            "etc/default/pi-dash.example",
            "etc/default/ai-sub.example",
            "etc/wireguard/bypass-macs.txt",
            "etc/bot-guide.txt",
            "etc/bot-features.txt",
            "etc/systemd/system/wg-quick@wg0.service.d/restart.conf",
            "etc/systemd/journald.conf.d/00-volatile.conf",
            "etc/ssh/sshd_config.d/00-no-password.conf",
            "versions.env",
        ]
        for rel in fixed_files:
            self.assertTrue(os.path.isfile(os.path.join(REPO_ROOT, *rel.split("/"))), f"Missing template: {rel}")

    def test_safe_env_parser_without_source_or_eval(self):
        self.assertIn("while IFS='=' read -r k v", self.text)
        self.assertIn("_validate_versions_env", self.text)
        for key in (
            "ADGUARD_VERSION",
            "ADGUARD_SHA256_ARM64",
            "ADGUARD_SHA256_AMD64",
            "XRAY_VERSION",
            "XRAY_SHA256_ARM64",
            "XRAY_SHA256_AMD64",
        ):
            self.assertIn(key, self.text)
        self.assertIsNone(re.search(r"^\s*(source|\.)\s+", self.text, re.M))
        self.assertIsNone(re.search(r"^\s*eval\s+", self.text, re.M))
        self.assertNotIn("source /etc/os-release", self.text)
        self.assertNotIn("source /etc/vpnpi/install.env", self.text)
        self.assertNotIn("source \"$VERSIONS_FILE\"", self.text)

    def test_no_direct_resolv_conf_overwrite(self):
        code_lines = [ln for ln in self.text.splitlines() if not ln.lstrip().startswith("#")]
        code = "\n".join(code_lines)
        forbidden_patterns = (
            r">{1,2}\s*/etc/resolv\.conf",
            r"\btee\b[^\n]*/etc/resolv\.conf",
            r"\bcp\b[^\n]*/etc/resolv\.conf",
            r"\bmv\b[^\n]*/etc/resolv\.conf",
            r"\bsed\s+-i[^\n]*/etc/resolv\.conf",
            r"\brm\b[^\n]*/etc/resolv\.conf",
            r"\bcat\b[^\n]*>\s*/etc/resolv\.conf",
        )
        for pat in forbidden_patterns:
            self.assertIsNone(re.search(pat, code), f"Direct /etc/resolv.conf write matched: {pat}")
        # Only broken-symlink repair is allowed
        self.assertIn("[ -L /etc/resolv.conf ] && [ ! -e /etc/resolv.conf ]", code)
        self.assertIn("ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf", code)

    def test_existing_user_configs_are_protected(self):
        # Must never write wg0.conf
        self.assertIsNone(re.search(r'atomic_install_file[^\n]*wg0\.conf', self.text))
        self.assertIsNone(re.search(r'>{1,2}\s*[^\n]*wg0\.conf', self.text))

        guarded_paths = [
            "/opt/AdGuardHome/AdGuardHome.yaml",
            "/etc/devices.json",
            "/etc/default/tg-bot",
            "/etc/default/pi-dash",
        ]
        for path in guarded_paths:
            self.assertIn(f"[ ! -e {path} ] && [ ! -L {path} ]", self.text, path)

        for dst in (
            "/etc/xray/config.json",
            "/etc/wireguard/custom.sh",
            "/etc/wireguard/ag-ipset.txt",
            "/etc/wireguard/bypass-macs.txt",
            "/etc/default/ai-sub",
        ):
            self.assertRegex(self.text, rf'install_if_missing\s+\S+\s+"{re.escape(dst)}"', dst)

        # install.env is only updated when explicit CLI flags are passed, with backup
        self.assertIn('if [ ! -e "$INSTALL_ENV_FILE" ]; then', self.text)
        self.assertIn('elif [ "$CLI_NETWORK_OR_PROFILE_SET" -eq 1 ]; then', self.text)
        self.assertIn('cp -a -- "$INSTALL_ENV_FILE" "${BACKUP_DIR}/install.env"', self.text)

    def test_no_forbidden_stacks_and_no_blind_curl_pipe_sh(self):
        code = "\n".join(ln for ln in self.text.splitlines() if not ln.lstrip().startswith("#"))
        low = code.lower()
        for banned in ("docker ", "fastapi", "uvicorn", "nginx", "caddy", "pip install", "pip3 install"):
            self.assertNotIn(banned, low, banned)
        self.assertIsNone(re.search(r"curl[^\n]*\|\s*(sudo\s+)?(ba)?sh\b", code))

    def test_embedded_config_generators_produce_safe_defaults(self):
        agh_tmpl = os.path.join(REPO_ROOT, "opt", "AdGuardHome", "AdGuardHome.example.yaml")
        if not os.path.isfile(agh_tmpl):
            agh_tmpl = os.path.join(REPO_ROOT, "opt", "AdGuardHome", "AdGuardHome.yaml")

        agh_code = _extract_python_heredoc(self.text, r'python3 - "\$AGH_TMPL_SRC" "\$agh_yaml_tmp"')
        tg_code = _extract_python_heredoc(self.text, r'python3 - "\$TG_BOT_TMPL_SRC" "\$tg_env_tmp"')
        dash_code = _extract_python_heredoc(self.text, r'python3 - "\$PI_DASH_TMPL_SRC" "\$dash_env_tmp"')
        env_code = _extract_python_heredoc(self.text, r'python3 - "\$base_file" "\$out_file"')

        with tempfile.TemporaryDirectory() as td:
            agh_out = os.path.join(td, "AdGuardHome.yaml")
            agh_pw = os.path.join(td, "agh.pw")
            agh_user = os.path.join(td, "agh.user")
            fake_bcrypt_dir = os.path.join(td, "fake_bcrypt")
            os.makedirs(fake_bcrypt_dir, exist_ok=True)
            with open(os.path.join(fake_bcrypt_dir, "bcrypt.py"), "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "def gensalt(rounds=12):\n"
                    "    assert rounds == 10\n"
                    "    return b'$2b$10$abcdefghijklmnopqrstuv'\n"
                    "def hashpw(pw, salt):\n"
                    "    assert isinstance(pw, bytes) and len(pw) >= 12\n"
                    "    return salt + b'1234567890123456789012345678901'\n"
                )
            env_with_bcrypt = dict(os.environ)
            env_with_bcrypt["PYTHONPATH"] = fake_bcrypt_dir
            subprocess.run(
                [sys.executable, "-c", agh_code, agh_tmpl, agh_out, "enp1s0", "10.0.5.2", "10.0.5.1", "10.0.5.0/24", agh_pw, agh_user],
                check=True,
                timeout=15,
                env=env_with_bcrypt,
            )
            with open(agh_out, "rb") as f:
                agh_raw = f.read()
            self.assertNotIn(b"\r", agh_raw)
            agh_txt = agh_raw.decode("utf-8")
            self.assertIn("  enabled: false\n", agh_txt)
            self.assertNotIn("  enabled: true\n  filtering", agh_txt)
            self.assertIn("  interface_name: enp1s0\n", agh_txt)
            self.assertIn("    gateway_ip: 10.0.5.2\n", agh_txt)
            if "range_start:" in agh_txt:
                self.assertIn("    range_start: 10.0.5.50\n", agh_txt)
                self.assertIn("    range_end: 10.0.5.200\n", agh_txt)
                self.assertIn("    subnet_mask: 255.255.255.0\n", agh_txt)
            self.assertIn("    - 10.0.5.1\n", agh_txt)
            # dns.private_networks includes RFC1918, loopback, link-local, Tailscale CGNAT and IPv6 local ranges
            m_priv = re.search(r"^  private_networks:\n((?:    - [^\n]+\n)+)", agh_txt, re.M)
            self.assertIsNotNone(m_priv, "dns.private_networks list missing in generated AdGuardHome.yaml")
            priv_entries = [ln.strip()[2:].strip() for ln in m_priv.group(1).splitlines()]
            for net in (
                "127.0.0.0/8",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "100.64.0.0/10",
                "::1/128",
                "fc00::/7",
                "fe80::/10",
            ):
                self.assertIn(net, priv_entries)
            # Non-/24 subnets recalculate DHCP range_start/range_end/subnet_mask properly
            small_in = os.path.join(td, "small.yaml")
            small_out = os.path.join(td, "small_out.yaml")
            with open(small_in, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "dns:\n  port: 53\ndhcp:\n  dhcpv4:\n"
                    "    gateway_ip: 192.168.0.2\n    range_start: 192.168.0.50\n"
                    "    range_end: 192.168.0.200\n    subnet_mask: 255.255.255.0\n"
                    "  interface_name: eth0\n  enabled: false\n"
                )
            subprocess.run(
                [sys.executable, "-c", agh_code, small_in, small_out, "enp2s0", "172.20.1.2", "172.20.1.1", "172.20.1.0/28", os.path.join(td, "s.pw"), os.path.join(td, "s.u")],
                check=True,
                timeout=15,
            )
            with open(small_out, encoding="utf-8") as rf:
                small_txt = rf.read()
            self.assertNotIn("192.168.0.50", small_txt)
            self.assertIn("    range_start: 172.20.1.4\n", small_txt)
            self.assertIn("    range_end: 172.20.1.12\n", small_txt)
            self.assertIn("    subnet_mask: 255.255.255.240\n", small_txt)

            tiny_out = os.path.join(td, "tiny_out.yaml")
            subprocess.run(
                [sys.executable, "-c", agh_code, small_in, tiny_out, "enp2s0", "10.9.9.2", "10.9.9.1", "10.9.9.0/30", os.path.join(td, "t.pw"), os.path.join(td, "t.u")],
                check=True,
                timeout=15,
            )
            with open(tiny_out, encoding="utf-8") as rf:
                tiny_txt = rf.read()
            self.assertIn('    range_start: ""\n', tiny_txt)
            self.assertIn('    range_end: ""\n', tiny_txt)
            self.assertIn("    subnet_mask: 255.255.255.252\n", tiny_txt)
            for net in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"):
                self.assertIn(f"    - {net}\n", agh_txt)
            with open(agh_tmpl, encoding="utf-8") as f:
                agh_tmpl_txt = f.read()
            if "CHANGE_ME_BCRYPT_HASH" in agh_tmpl_txt:
                self.assertNotIn("CHANGE_ME_BCRYPT_HASH", agh_txt)
                self.assertIn("$2b$10$abcdefghijklmnopqrstuv1234567890123456789012345678901", agh_txt)
                self.assertTrue(os.path.isfile(agh_pw))
                with open(agh_pw, encoding="utf-8") as f:
                    self.assertGreaterEqual(len(f.read().strip()), 12)
                with open(agh_user, encoding="utf-8") as f:
                    self.assertEqual(f.read().strip(), "admin")

            # Without python3-bcrypt: exits 42 and leaves placeholder intact without crashing
            bc_in = os.path.join(td, "bc.yaml")
            bc_out = os.path.join(td, "bc_out.yaml")
            bc_pw = os.path.join(td, "bc.pw")
            bc_user = os.path.join(td, "bc.user")
            with open(bc_in, "w", encoding="utf-8", newline="\n") as f:
                f.write("users:\n  - name: admin\n    password: CHANGE_ME_BCRYPT_HASH\ndns:\n  port: 53\n")
            no_bc = subprocess.run(
                [sys.executable, "-c", "import sys; sys.modules['bcrypt']=None\n" + agh_code, bc_in, bc_out, "eth0", "192.168.0.2", "192.168.0.1", "192.168.0.0/24", bc_pw, bc_user],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(no_bc.returncode, 42, no_bc.stderr)
            with open(bc_out, encoding="utf-8") as f:
                self.assertIn("CHANGE_ME_BCRYPT_HASH", f.read())
            self.assertFalse(os.path.exists(bc_pw))

            # Minimal template without dhcp.enabled or allowed_clients
            mini_in = os.path.join(td, "mini.yaml")
            mini_out = os.path.join(td, "mini_out.yaml")
            with open(mini_in, "w", encoding="utf-8", newline="\n") as f:
                f.write("dns:\n  port: 53\n")
            subprocess.run(
                [sys.executable, "-c", agh_code, mini_in, mini_out, "end0", "172.20.1.2", "172.20.1.1", "172.20.1.0/24", os.path.join(td, "m.pw"), os.path.join(td, "m.user")],
                check=True,
                timeout=15,
            )
            with open(mini_out, encoding="utf-8") as f:
                mini_txt = f.read()
            self.assertIn("dhcp:\n  enabled: false\n", mini_txt)
            self.assertIn("  allowed_clients:\n", mini_txt)
            self.assertIn("    - 100.64.0.0/10\n", mini_txt)

            # tg-bot env generator blanks placeholders cleanly
            tg_out = os.path.join(td, "tg-bot")
            subprocess.run(
                [sys.executable, "-c", tg_code, os.path.join(REPO_ROOT, "etc", "default", "tg-bot.example"), tg_out],
                check=True,
                timeout=15,
            )
            with open(tg_out, encoding="utf-8") as f:
                tg_txt = f.read()
            self.assertIn("\nTG_BOT_TOKEN=\n", tg_txt)
            self.assertIn("\nTG_ADMIN_ID=\n", tg_txt)
            self.assertNotIn("your_bot_token_here", tg_txt)
            self.assertNotIn("your_telegram_numeric_id_here", tg_txt)

            # pi-dash env generator reads PIN from a 0600 file and writes strict auth flags
            pin = secrets.token_hex(8)
            pin_file = os.path.join(td, "dash.pin")
            with open(pin_file, "w", encoding="utf-8", newline="\n") as f:
                f.write(pin)
            dash_out = os.path.join(td, "pi-dash")
            subprocess.run(
                [sys.executable, "-c", dash_code, os.path.join(REPO_ROOT, "etc", "default", "pi-dash.example"), dash_out, pin_file],
                check=True,
                timeout=15,
            )
            with open(dash_out, encoding="utf-8") as f:
                dash_txt = f.read()
            self.assertIn(f"\nDASH_PIN={pin}\n", dash_txt)
            self.assertIn("\nDASH_REQUIRE_AUTH_GET=1\n", dash_txt)
            self.assertIn("\nDASH_HTTP_DEMO=0\n", dash_txt)

            # install.env create & selective CLI update preserving unrelated keys/comments
            env_out = os.path.join(td, "install.env")
            subprocess.run(
                [sys.executable, "-c", env_code, "", env_out, "0", "eth0", "0", "192.168.0.1", "0", "192.168.0.2", "0", "192.168.0.0/24", "0", "low-mem", "24MiB"],
                check=True,
                timeout=15,
            )
            with open(env_out, "a", encoding="utf-8", newline="\n") as f:
                f.write("# custom note\n")
            env_upd = os.path.join(td, "install.env.upd")
            subprocess.run(
                [sys.executable, "-c", env_code, env_out, env_upd, "1", "enp2s0", "0", "192.168.0.1", "0", "192.168.0.2", "0", "192.168.0.0/24", "1", "standard", "64MiB"],
                check=True,
                timeout=15,
            )
            with open(env_upd, encoding="utf-8") as f:
                upd_txt = f.read()
            self.assertIn("LAN_IF=enp2s0\n", upd_txt)
            self.assertIn("GW_IP=192.168.0.1\n", upd_txt)
            self.assertIn("VPNPI_PROFILE=standard\n", upd_txt)
            self.assertIn("XRAY_TEMP_GOMEMLIMIT=64MiB\n", upd_txt)
            self.assertIn("# custom note\n", upd_txt)

    def test_install_sh_profile_manifest_resolved_order_and_xray_placeholder_runtime(self):
        # 98-low-mem.conf and 00-volatile.conf must NOT be in unconditional base MANIFEST=(...)
        base_m = re.search(r"MANIFEST=\((.*?)\)", self.text, re.S)
        self.assertIsNotNone(base_m)
        self.assertNotIn("98-low-mem.conf", base_m.group(1))
        self.assertNotIn("00-volatile.conf", base_m.group(1))
        # Port :53 fix (systemd-resolved) must run strictly AFTER downloading packages and binaries
        apt_pos = self.text.index("apt-get install -y --no-install-recommends")
        agh_dl_pos = self.text.index('curl -fsSL --proto \'=https\' --proto-redir \'=https\' --connect-timeout 15 --max-time 300 -o "$agh_tgz"')
        xray_dl_pos = self.text.index('curl -fsSL --proto \'=https\' --proto-redir \'=https\' --connect-timeout 15 --max-time 300 -o "$xray_zip"')
        resolved_pos = self.text.index("systemctl restart systemd-resolved")
        agh_start_pos = self.text.index("systemctl enable --now AdGuardHome")
        self.assertLess(apt_pos, resolved_pos)
        self.assertLess(agh_dl_pos, resolved_pos)
        self.assertLess(xray_dl_pos, resolved_pos)
        self.assertLess(resolved_pos, agh_start_pos)
        # Runtime test of embedded xray_cfg_has_placeholders Python snippet + grep guard
        code = _extract_python_heredoc(self.text, r'python3 - "\$cfg"')
        m_grep = re.search(r"grep -Eqi '([^']+)' \"\$cfg\"", self.text)
        self.assertIsNotNone(m_grep)
        with tempfile.TemporaryDirectory() as td:
            tpl = os.path.join(REPO_ROOT, "etc", "xray", "config.example.json")
            with open(tpl, encoding="utf-8") as f:
                tpl_raw = f.read()
                tpl_data = __import__("json").loads(tpl_raw)
            self.assertIsNotNone(re.search(m_grep.group(1), tpl_raw, re.I), "bash grep must catch config.example.json")
            # Python snippet rejects example.com placeholder domains and accepts real nodes
            ex_cfg = os.path.join(td, "example.json")
            real_cfg = os.path.join(td, "real.json")
            ex_data = __import__("json").loads(tpl_raw)
            for ob in ex_data["outbounds"]:
                if ob.get("protocol") == "vless":
                    ob["settings"]["address"] = "best.example.com"
                    ob["settings"]["id"] = "11111111-2222-3333-4444-555555555555"
            with open(ex_cfg, "w", encoding="utf-8") as f:
                __import__("json").dump(ex_data, f)
            r_ex = subprocess.run([sys.executable, "-c", code, ex_cfg], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(r_ex.returncode, 0, "example.com config must be rejected by python snippet")
            for ob in tpl_data["outbounds"]:
                if ob.get("protocol") == "vless":
                    ob["settings"]["address"] = "203.0.113.10"
                    ob["settings"]["id"] = "11111111-2222-3333-4444-555555555555"
            with open(real_cfg, "w", encoding="utf-8") as f:
                __import__("json").dump(tpl_data, f)
            r_real = subprocess.run([sys.executable, "-c", code, real_cfg], capture_output=True, text=True, timeout=10)
            self.assertEqual(r_real.returncode, 0, f"real config must pass python snippet: {r_real.stderr}")
        # Key protections (zram, standard dropin, installed.env, sshd reload, accept_ra=0, regular resolv.conf)
        for tok in ("zramswap", "90-standard-mem.conf", "/etc/vpnpi-installed.env", "reload sshd", "99-vpnpi-lan-ipv6.conf", "accept_ra = 0", "resolv.conf.vpnpi-bak", "SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh"):
            self.assertIn(tok, self.text)


class TestInstallShDryRunPosix(unittest.TestCase):
    @unittest.skipUnless(
        os.name == "posix" and shutil.which("bash") and shutil.which("sha256sum") and shutil.which("apt-get") and shutil.which("systemctl"),
        "POSIX host with bash, sha256sum, apt-get, and systemctl required",
    )
    def test_dry_run_valid_and_invalid_cli_flags(self):
        with tempfile.TemporaryDirectory() as tmp_parent:
            tmp_src = os.path.join(tmp_parent, "src")
            shutil.copytree(
                REPO_ROOT,
                tmp_src,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git", ".github", "tests"),
            )
            proc = subprocess.run(
                [
                    "bash",
                    INSTALL_SH_PATH,
                    "--dry-run",
                    "--from-dir",
                    tmp_src,
                    "--profile",
                    "standard",
                    "--lan-if",
                    "enp1s0",
                    "--gw-ip",
                    "10.0.5.1",
                    "--lan-ip",
                    "10.0.5.2",
                    "--lan-cidr",
                    "10.0.5.0/24",
                    "--skip-tailscale",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertIn("standard", proc.stdout)
            self.assertIn("LAN_IF=enp1s0", proc.stdout)
            self.assertIn("GW_IP=10.0.5.1", proc.stdout)
            self.assertIn("--dry-run", proc.stdout)
            self.assertFalse(os.path.exists(os.path.join(tmp_src, "opt", "__pycache__")))

        for bad_args in (
            ["--dry-run", "--profile", "huge"],
            ["--dry-run", "--lan-if", "bad;if"],
            ["--dry-run", "--gw-ip", "999.1.1.1"],
            ["--dry-run", "--lan-ip", "01.2.3.4"],
            ["--dry-run", "--lan-cidr", "10.0.0.0/4"],
        ):
            bad = subprocess.run(
                ["bash", INSTALL_SH_PATH, *bad_args],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(bad.returncode, 0, f"Expected failure for {bad_args}")

        with tempfile.TemporaryDirectory() as td:
            miss = subprocess.run(
                ["bash", INSTALL_SH_PATH, "--dry-run", "--from-dir", td],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(miss.returncode, 0)


class TestUpdateSh(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with open(UPDATE_SH_PATH, "rb") as f:
            raw = f.read()
        cls.raw = raw
        cls.text = raw.decode("utf-8")
        cls.manifest = _extract_manifest_entries(cls.text)

    def test_manifest_files_exist_and_modes(self):
        self.assertGreaterEqual(len(self.manifest), 18)
        seen = set()
        for entry in self.manifest:
            rel, mode = entry.split(":", 1)
            self.assertNotIn(rel, seen, f"Duplicate manifest entry: {rel}")
            seen.add(rel)
            full = os.path.join(REPO_ROOT, *rel.split("/"))
            self.assertTrue(os.path.isfile(full), f"Missing manifest file in repo: {rel}")
            expected_mode = "755" if rel.endswith(".sh") else "644"
            self.assertEqual(mode, expected_mode, f"Unexpected mode for {rel}: {mode}")

    def test_manifest_excludes_forbidden_paths(self):
        forbidden_substrings = (
            "wg0.conf",
            "wireguard/profiles",
            "custom.sh",
            "config.json",
            "AdGuardHome.yaml",
            "etc/default/tg-bot",
            "etc/default/pi-dash",
            "etc/default/ai-sub",
            "etc/ssl/vpnpi",
            "devices.json",
            "resolv.conf",
            "sshd_config.d",
            "NetworkManager",
            "netplan",
            "systemd/network",
            "etc/network/interfaces",
            "install.env",
        )
        for entry in self.manifest:
            rel = entry.split(":", 1)[0]
            for bad in forbidden_substrings:
                self.assertNotIn(bad, rel, f"Forbidden path {bad!r} in manifest entry {rel!r}")

    def test_never_restarts_tailscaled_or_wg_or_reboots(self):
        self.assertIsNone(re.search(r"RESTART_SVCS[^\n]*(tailscaled|wg-quick)", self.text))
        self.assertIsNone(re.search(r"systemctl\s+restart\s+[^\n]*(tailscaled|wg-quick)", self.text))
        self.assertIsNone(re.search(r"^\s*(sudo\s+)?(reboot|shutdown|poweroff)\b", self.text, re.M))
        self.assertNotIn("apt-get install", re.sub(r'echo\s+"[^"]*"', "", self.text))

    def test_safe_env_parser_without_source_or_eval(self):
        self.assertIn("while IFS='=' read -r k v", self.text)
        self.assertIsNone(re.search(r"^\s*(source|\.)\s+", self.text, re.M))
        self.assertIsNone(re.search(r"^\s*eval\s+", self.text, re.M))

    def test_preflight_atomic_install_and_rollback(self):
        preflight_pos = self.text.index("py_compile.compile")
        bash_n_pos = self.text.index('bash -n "$shf"')
        apply_pos = self.text.index("APPLY_STARTED=1")
        self.assertLess(preflight_pos, apply_pos)
        self.assertLess(bash_n_pos, apply_pos)
        self.assertIn('cfile = os.path.join(pyc_dir, f"{idx}.pyc")', self.text)
        self.assertIn('mktemp "${dir}/.vpnpi-upd.XXXXXX"', self.text)
        self.assertIn('chmod "$mode" "$tmp"', self.text)
        self.assertIn('chown root:root "$tmp"', self.text)
        self.assertIn('mv -f -- "$tmp" "$dst"', self.text)
        self.assertIn('if [ "$src_sha" != "$dst_sha" ]; then', self.text)
        self.assertIn("rollback_changes()", self.text)
        self.assertIn("trap 'on_exit' EXIT", self.text)
        self.assertIn('chmod 700 "$BACKUP_DIR"', self.text)
        self.assertIn("systemctl daemon-reload", self.text)
        self.assertIn("modprobe tcp_bbr 2>/dev/null || true", self.text)
        self.assertIn("sysctl --system >/dev/null", self.text)
        self.assertIn("SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh", self.text)
        self.assertIn("systemctl is-active --quiet", self.text)
        self.assertIn("command -v conntrack", self.text)

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash") and shutil.which("sha256sum"), "POSIX shell tools required")
    def test_dry_run_and_missing_file_preflight(self):
        with tempfile.TemporaryDirectory() as src_td:
            for entry in self.manifest:
                rel = entry.split(":", 1)[0]
                src = os.path.join(REPO_ROOT, *rel.split("/"))
                dst = os.path.join(src_td, *rel.split("/"))
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)
            shutil.copy2(VERSIONS_PATH, os.path.join(src_td, "versions.env"))
            proc = subprocess.run(
                ["bash", UPDATE_SH_PATH, "--dry-run", "--from-dir", src_td],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertIn("--dry-run", proc.stdout)
            # Confirm py_compile did not leave __pycache__ in $SRC_DIR
            self.assertFalse(os.path.exists(os.path.join(src_td, "opt", "__pycache__")))

        with tempfile.TemporaryDirectory() as td:
            bad = subprocess.run(
                ["bash", UPDATE_SH_PATH, "--dry-run", "--from-dir", td],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("pre-flight", bad.stderr)

    def test_update_sh_profile_manifest_and_xray_config_classifier_runtime(self):
        base_m = re.search(r"MANIFEST=\((.*?)\)", self.text, re.S)
        self.assertIsNotNone(base_m)
        self.assertNotIn("98-low-mem.conf", base_m.group(1))
        self.assertNotIn("00-volatile.conf", base_m.group(1))
        for tok in ("should_run_vpn_route()", "wg0_is_configured", "90-standard-mem.conf", "--check-config -c /opt/AdGuardHome/AdGuardHome.yaml -w /opt/AdGuardHome"):
            self.assertIn(tok, self.text)
        # Runtime test of update.sh embedded migration/configured classifier
        code = _extract_python_heredoc(self.text, r'mig_state=\$\(python3 - "\$XRAY_CFG" "\$migrated_tmp"')
        with tempfile.TemporaryDirectory() as td:
            tpl = os.path.join(REPO_ROOT, "etc", "xray", "config.example.json")
            out_p = os.path.join(td, "mig.json")
            r_tpl = subprocess.run([sys.executable, "-c", code, tpl, out_p], capture_output=True, text=True, timeout=10)
            self.assertEqual(r_tpl.returncode, 0, r_tpl.stderr)
            self.assertEqual(r_tpl.stdout.strip(), "template")
            real_p = os.path.join(td, "legacy.json")
            with open(real_p, "w", encoding="utf-8") as f:
                __import__("json").dump({
                    "inbounds": [{"tag": "redir-in", "protocol": "dokodemo-door"}],
                    "outbounds": [{
                        "tag": "best",
                        "protocol": "vless",
                        "settings": {"vnext": [{"address": "203.0.113.10", "port": 443, "users": [{"id": "11111111-2222-3333-4444-555555555555", "encryption": "none"}]}]},
                    }],
                }, f)
            r_leg = subprocess.run([sys.executable, "-c", code, real_p, out_p], capture_output=True, text=True, timeout=10)
            self.assertEqual(r_leg.returncode, 10, r_leg.stderr)
            self.assertEqual(r_leg.stdout.strip(), "configured")
            self.assertTrue(os.path.isfile(out_p))


class TestBatch6InstallerUpdaterRuntime(unittest.TestCase):
    def test_manifest_backup_restore_and_permissions_parity(self):
        with open(os.path.join(REPO_ROOT, "install.sh"), encoding="utf-8") as f:
            ish = f.read()
        with open(os.path.join(REPO_ROOT, "update.sh"), encoding="utf-8") as f:
            ush = f.read()
        with open(os.path.join(REPO_ROOT, "restore.sh"), encoding="utf-8") as f:
            rsh = f.read()
        with open(os.path.join(OPT_DIR, "bot_ext.py"), encoding="utf-8") as f:
            bext = f.read()

        # Manifest parity between install.sh and update.sh
        self.assertEqual(_extract_manifest(ish), _extract_manifest(ush))
        man = _extract_manifest(ush)
        self.assertIn("etc/wireguard/vpn-route.sh:755", man)
        self.assertIn("etc/systemd/system/wg-quick@wg0.service.d/restart.conf:644", man)
        self.assertIn("etc/systemd/journald.conf.d/00-volatile.conf:644", man)

        # Backup and restore cover /etc/cron.d/vpnpi and 10-vpnpi-no-stub.conf
        self.assertIn('"/etc/cron.d/vpnpi"', bext)
        self.assertIn('"/etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf"', bext)
        self.assertIn('"etc/cron.d/vpnpi"', rsh)
        self.assertIn('"etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf"', rsh)

        # Unified permissions
        self.assertIn("chmod 755 /etc/wireguard/vpn-route.sh", rsh)
        self.assertIn("chmod 755 /etc/vpnpi", rsh)
        self.assertIn("chmod 644 /etc/vpnpi/install.env", rsh)
        self.assertIn("chmod 644 /etc/cron.d/vpnpi", rsh)
        self.assertIn("chmod 644 /etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf", rsh)

        # restore.sh hardening checks
        self.assertIn('export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"', rsh)
        for parent_dir in ("etc/systemd", "etc/systemd/resolved.conf.d", "etc/cron.d", "etc/vpnpi", "usr/local/bin", "var/lib"):
            self.assertIn(parent_dir, rsh)
        self.assertNotIn('"etc/systemd/",', rsh)
        self.assertIn('"etc/systemd/system/"', rsh)
        self.assertIn('"etc/systemd/resolved.conf.d/"', rsh)
        self.assertIn('/etc/ssh/sshd_config.d/99-no-password.conf "$ROLLBACK_DIR/etc/ssh/sshd_config.d/99-no-password.conf"', rsh)
        self.assertIn('if [ "${SERVICES_STOPPED:-0}" -eq 1 ]; then\n        rm -f /etc/vpnpi-root.crontab', rsh)
        self.assertIn("! systemctl is-active --quiet NetworkManager", rsh)
        self.assertIn("if [ -x /etc/wireguard/vpn-route.sh ] && systemctl is-active --quiet wg-quick@wg0", rsh)

        # Runtime test of restore.sh crontab dedup + merge helper
        dedup_code = _extract_python_heredoc(rsh, r'python3 - /etc/vpnpi-root\.crontab /etc/cron\.d/vpnpi "\$filtered_cron" "\$host_cron"')
        with tempfile.TemporaryDirectory() as td:
            ct = os.path.join(td, "root.ct")
            cd = os.path.join(td, "vpnpi.cron")
            hc = os.path.join(td, "host.ct")
            out = os.path.join(td, "filtered.ct")
            with open(cd, "w", encoding="utf-8", newline="\n") as f:
                f.write("0 4 * * * root UPDATE_RU_ZONE=1 /etc/wireguard/vpn-route.sh\n0 12 * * 0 root python3 -c \"import bot_ext; bot_ext.backup()\"\n")
            with open(ct, "w", encoding="utf-8", newline="\n") as f:
                f.write("0 4 * * * /etc/wireguard/vpn-route.sh\n0 12 * * 0 python3 -c \"import bot_ext; bot_ext.backup()\"\n")
            res_all_dup = subprocess.run([sys.executable, "-c", dedup_code, ct, cd, out], capture_output=True, text=True, timeout=10)
            self.assertEqual(res_all_dup.returncode, 10)
            self.assertIn("[WARN]", res_all_dup.stderr)

            with open(ct, "w", encoding="utf-8", newline="\n") as f:
                f.write("0 4 * * * /etc/wireguard/vpn-route.sh\n0 3 1 * * /usr/local/bin/custom-job\n")
            with open(hc, "w", encoding="utf-8", newline="\n") as f:
                f.write("15 * * * * /usr/local/bin/host-only-job\n")
            res_partial = subprocess.run([sys.executable, "-c", dedup_code, ct, cd, out, hc], capture_output=True, text=True, timeout=10)
            self.assertEqual(res_partial.returncode, 0, res_partial.stderr)
            with open(out, encoding="utf-8") as f:
                filtered_txt = f.read()
            self.assertNotIn("vpn-route.sh", filtered_txt)
            self.assertIn("host-only-job", filtered_txt)
            self.assertIn("custom-job", filtered_txt)

            # Duplicate already in host crontab is skipped (rc 10)
            with open(hc, "w", encoding="utf-8", newline="\n") as f:
                f.write("0 3 1 * *  /usr/local/bin/custom-job\n")
            res_host_dup = subprocess.run([sys.executable, "-c", dedup_code, ct, cd, out, hc], capture_output=True, text=True, timeout=10)
            self.assertEqual(res_host_dup.returncode, 10)

    def test_update_sh_warnings_skip_inactive_strict_versions_and_tarfile(self):
        with open(os.path.join(REPO_ROOT, "update.sh"), encoding="utf-8") as f:
            ush = f.read()
        self.assertIn('sysctl --system >/dev/null || echo "[WARN] sysctl --system finished with warnings" >&2', ush)
        self.assertIn("_maybe_add_restart_svc", ush)
        self.assertIn("systemctl is-active --quiet", ush)
        self.assertIn("[SKIP]", ush)
        self.assertIn("tarfile.open", ush)
        self.assertIn("_validate_versions_env", ush)
        # Standard profile removes legacy low-mem files and restarts systemd-journald
        self.assertIn("REMOVE_LEGACY_98_LOW_MEM=1", ush)
        self.assertIn("REMOVE_LEGACY_00_VOLATILE=1", ush)
        self.assertIn("rm -f -- /etc/sysctl.d/98-low-mem.conf", ush)
        self.assertIn("rm -f -- /etc/systemd/journald.conf.d/00-volatile.conf", ush)
        self.assertIn("systemctl restart systemd-journald", ush)
        # Restart order: AdGuardHome / xray-ai strictly before tg-bot / pi-dash, with 2s settle before is-active
        self.assertLess(ush.index('_maybe_add_restart_svc "AdGuardHome"'), ush.index('_maybe_add_restart_svc "tg-bot"'))
        self.assertLess(ush.index('_maybe_add_restart_svc "xray-ai"'), ush.index('_maybe_add_restart_svc "tg-bot"'))
        self.assertIn("    sleep 2\n    for svc in \"${RESTART_SVCS[@]}\"; do", ush)

        bash = _find_bash()
        if not bash:
            self.skipTest("bash not available")
        m_val = re.search(r"(_validate_versions_env\(\) \{.*?\n\})", ush, re.S)
        self.assertIsNotNone(m_val)
        fn_sh = m_val.group(1)

        with tempfile.TemporaryDirectory() as td:
            bad_zero = os.path.join(td, "zero.env")
            with open(bad_zero, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "ADGUARD_VERSION=v1.0.3\n"
                    "ADGUARD_SHA256_ARM64=" + ("0" * 64) + "\n"
                    "ADGUARD_SHA256_AMD64=" + ("a" * 63 + "b") + "\n"
                    "XRAY_VERSION=v26.12.22\n"
                    "XRAY_SHA256_ARM64=" + ("c" * 63 + "d") + "\n"
                    "XRAY_SHA256_AMD64=" + ("e" * 63 + "f") + "\n"
                )
            r1 = subprocess.run([bash, "-c", f"set -euo pipefail\n{fn_sh}\n_validate_versions_env \"{bad_zero.replace(chr(92), '/')}\""], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(r1.returncode, 0)

            bad_dup = os.path.join(td, "dup.env")
            with open(bad_dup, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "ADGUARD_VERSION=v1.0.3\n"
                    "ADGUARD_VERSION=v1.0.3\n"
                    "ADGUARD_SHA256_ARM64=" + ("1" * 63 + "2") + "\n"
                    "ADGUARD_SHA256_AMD64=" + ("3" * 63 + "4") + "\n"
                    "XRAY_VERSION=v26.12.22\n"
                    "XRAY_SHA256_ARM64=" + ("5" * 63 + "6") + "\n"
                    "XRAY_SHA256_AMD64=" + ("7" * 63 + "8") + "\n"
                )
            r2 = subprocess.run([bash, "-c", f"set -euo pipefail\n{fn_sh}\n_validate_versions_env \"{bad_dup.replace(chr(92), '/')}\""], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(r2.returncode, 0)

            bad_unk = os.path.join(td, "unk.env")
            with open(bad_unk, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "ADGUARD_VERSION=v1.0.3\n"
                    "EXTRA_KEY=1\n"
                    "ADGUARD_SHA256_ARM64=" + ("1" * 63 + "2") + "\n"
                    "ADGUARD_SHA256_AMD64=" + ("3" * 63 + "4") + "\n"
                    "XRAY_VERSION=v26.12.22\n"
                    "XRAY_SHA256_ARM64=" + ("5" * 63 + "6") + "\n"
                    "XRAY_SHA256_AMD64=" + ("7" * 63 + "8") + "\n"
                )
            r3 = subprocess.run([bash, "-c", f"set -euo pipefail\n{fn_sh}\n_validate_versions_env \"{bad_unk.replace(chr(92), '/')}\""], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(r3.returncode, 0)

    def test_install_sh_pin_file_comment_stub_resolv_cron_yaml_and_ssh_keys(self):
        with open(os.path.join(REPO_ROOT, "install.sh"), encoding="utf-8") as f:
            ish = f.read()

        # M-2: PIN never passed on python3 argv
        self.assertNotIn('"$PI_DASH_TMPL_SRC" "$dash_env_tmp" "$GENERATED_DASH_PIN"', ish)
        self.assertIn('"$PI_DASH_TMPL_SRC" "$dash_env_tmp" "$dash_pin_tmp"', ish)

        # L-15: neutral template comment
        self.assertIn("# Resolve template files (example or local config)", ish)
        self.assertNotIn("приватным", ish)

        # L-6: handles stub-resolv.conf symlink switch
        self.assertIn("*stub-resolv.conf)", ish)
        self.assertIn('os.symlink(target, tmp_name)', ish)
        self.assertIn('os.replace(tmp_name, link_path)', ish)

        # L-4: YAML editor strips inline comment before [] and allows 2-space list items
        agh_code = _extract_python_heredoc(ish, r'python3 - "\$AGH_TMPL_SRC" "\$agh_yaml_tmp"')
        with tempfile.TemporaryDirectory() as td:
            yin = os.path.join(td, "in.yaml")
            yout = os.path.join(td, "out.yaml")
            with open(yin, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "dns:\n"
                    "  allowed_clients: [] # open\n"
                    "  bootstrap_dns:\n"
                    "  - 192.168.0.1\n"
                    "  port: 53\n"
                )
            subprocess.run(
                [sys.executable, "-c", agh_code, yin, yout, "eth0", "10.0.0.2", "10.0.0.1", "10.0.0.0/24", os.path.join(td, "pw"), os.path.join(td, "u")],
                check=True,
                timeout=10,
            )
            with open(yout, encoding="utf-8") as f:
                ytxt = f.read()
            self.assertIn("  allowed_clients:\n", ytxt)
            self.assertIn("    - 100.64.0.0/10\n", ytxt)
            self.assertIn("  - 10.0.0.1\n", ytxt)

        # M-12: strict authorized_keys validation (fallback regex branch without ssh-keygen)
        bash = _find_bash()
        if bash:
            m_ak = re.search(r"(_has_authorized_key_file\(\) \{.*?\n\})", ish, re.S)
            self.assertIsNotNone(m_ak)
            ak_fn = m_ak.group(1)
            with tempfile.TemporaryDirectory() as td:
                bad_kf = os.path.join(td, "bad_keys")
                good_kf = os.path.join(td, "good_keys")
                with open(bad_kf, "w", encoding="utf-8", newline="\n") as f:
                    f.write("# just a comment\nnot really an ssh key\n")
                with open(good_kf, "w", encoding="utf-8", newline="\n") as f:
                    f.write("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterial1234567890 user@host\n")
                r_bad = subprocess.run(
                    [bash, "-c", f"set -euo pipefail\ncommand() {{ return 1; }}\n{ak_fn}\n_has_authorized_key_file \"{bad_kf.replace(chr(92), '/')}\""],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertNotEqual(r_bad.returncode, 0)
                r_good = subprocess.run(
                    [bash, "-c", f"set -euo pipefail\ncommand() {{ return 1; }}\n{ak_fn}\n_has_authorized_key_file \"{good_kf.replace(chr(92), '/')}\""],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(r_good.returncode, 0, r_good.stderr)

    def test_wg0_postup_skip_ru_download_adguard_0755_and_systemd_tuning(self):
        fn_bodies = {}
        for name in ("install.sh", "update.sh", "restore.sh"):
            with open(os.path.join(REPO_ROOT, name), encoding="utf-8") as f:
                txt = f.read()
            m_fn = re.search(r"(ensure_wg0_postup_skip_ru_download\(\)\s*\{.*?\n\})", txt, re.S)
            self.assertIsNotNone(m_fn, name)
            fn_bodies[name] = m_fn.group(1)
            self.assertIn("chmod 755 /opt/AdGuardHome", txt, name)
            self.assertNotRegex(txt, r"chmod\s+700[^;&\n]*/opt/AdGuardHome(?:\s|$|;|&)", name)
            # AdGuardHome.yaml (0600) and /opt/AdGuardHome/data (0700) stay protected
            if name == "install.sh":
                self.assertIn("chmod 700 /etc/wireguard /etc/wireguard/profiles /etc/xray /opt/AdGuardHome/data", txt)
                self.assertIn('atomic_install_file "$agh_yaml_tmp" "/opt/AdGuardHome/AdGuardHome.yaml" "600"', txt)
            elif name == "restore.sh":
                self.assertIn("chmod 600 /opt/AdGuardHome/AdGuardHome.yaml", txt)
                self.assertIn("chmod 700 /opt/AdGuardHome/data", txt)

        self.assertEqual(fn_bodies["install.sh"], fn_bodies["update.sh"])
        self.assertEqual(fn_bodies["install.sh"], fn_bodies["restore.sh"])

        with open(os.path.join(REPO_ROOT, "update.sh"), encoding="utf-8") as f:
            upd_txt = f.read()
        py_code = _extract_python_heredoc(upd_txt, r'python3 - "\$conf"')
        with tempfile.TemporaryDirectory() as td:
            conf = os.path.join(td, "wg0.conf")
            cases = [
                (
                    "direct",
                    "[Interface]\nAddress = 10.0.0.2/32\nMTU = 1280\n"
                    "PostUp = /etc/wireguard/vpn-route.sh\n"
                    "PostDown = /etc/wireguard/vpn-route.sh down\n[Peer]\nAllowedIPs = 0.0.0.0/0\n",
                    "PostUp = SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh\n",
                    "PostDown = /etc/wireguard/vpn-route.sh down\n",
                ),
                (
                    "bash_wrapper",
                    "[Interface]\nPostUp = /bin/bash /etc/wireguard/vpn-route.sh\n",
                    "PostUp = SKIP_RU_DOWNLOAD=1 /bin/bash /etc/wireguard/vpn-route.sh\n",
                    None,
                ),
                (
                    "timeout_wrapper",
                    "[Interface]\nPostUp = /usr/bin/timeout 60 /etc/wireguard/vpn-route.sh\n",
                    "PostUp = SKIP_RU_DOWNLOAD=1 /usr/bin/timeout 60 /etc/wireguard/vpn-route.sh\n",
                    None,
                ),
                (
                    "env_wrapper",
                    "[Interface]\nPostUp = /usr/bin/env /etc/wireguard/vpn-route.sh\n",
                    "PostUp = SKIP_RU_DOWNLOAD=1 /usr/bin/env /etc/wireguard/vpn-route.sh\n",
                    None,
                ),
                (
                    "nohup_setsid_wrappers",
                    "[Interface]\nPostUp = nohup /etc/wireguard/vpn-route.sh && setsid /etc/wireguard/vpn-route.sh\n",
                    "PostUp = SKIP_RU_DOWNLOAD=1 nohup /etc/wireguard/vpn-route.sh && SKIP_RU_DOWNLOAD=1 setsid /etc/wireguard/vpn-route.sh\n",
                    None,
                ),
                (
                    "and_chain_and_segment_scope",
                    "[Interface]\nPostUp = SKIP_RU_DOWNLOAD=1 echo init && /usr/bin/timeout 60 /etc/wireguard/vpn-route.sh\n",
                    "PostUp = SKIP_RU_DOWNLOAD=1 echo init && SKIP_RU_DOWNLOAD=1 /usr/bin/timeout 60 /etc/wireguard/vpn-route.sh\n",
                    None,
                ),
                (
                    "semicolon_or_chain",
                    "[Interface]\nPostUp = true; false || /bin/bash /etc/wireguard/vpn-route.sh\n",
                    "PostUp = true; false || SKIP_RU_DOWNLOAD=1 /bin/bash /etc/wireguard/vpn-route.sh\n",
                    None,
                ),
                (
                    "quoted_shell_c",
                    '[Interface]\nPostUp = /bin/sh -c "echo hi && /etc/wireguard/vpn-route.sh"\n',
                    'PostUp = SKIP_RU_DOWNLOAD=1 /bin/sh -c "echo hi && /etc/wireguard/vpn-route.sh"\n',
                    None,
                ),
            ]
            for label, src_txt, expected_postup, extra_expected in cases:
                with self.subTest(case=label):
                    with open(conf, "w", encoding="utf-8", newline="\n") as f:
                        f.write(src_txt)
                    r1 = subprocess.run([sys.executable, "-c", py_code, conf], capture_output=True, text=True, timeout=10)
                    self.assertEqual(r1.returncode, 10, f"{label}: {r1.stderr}")
                    self.assertEqual(r1.stdout, "")
                    with open(conf, encoding="utf-8") as f:
                        after = f.read()
                    self.assertIn(expected_postup, after)
                    if extra_expected:
                        self.assertIn(extra_expected, after)
                    # Strict idempotency on second run
                    r2 = subprocess.run([sys.executable, "-c", py_code, conf], capture_output=True, text=True, timeout=10)
                    self.assertEqual(r2.returncode, 0, f"{label} rerun: {r2.stderr}")
                    with open(conf, encoding="utf-8") as f:
                        self.assertEqual(f.read(), after)

            # Already-prefixed env wrapper stays untouched
            env_already = "[Interface]\nPostUp = /usr/bin/env SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh\n"
            with open(conf, "w", encoding="utf-8", newline="\n") as f:
                f.write(env_already)
            r_pre = subprocess.run([sys.executable, "-c", py_code, conf], capture_output=True, text=True, timeout=10)
            self.assertEqual(r_pre.returncode, 0, r_pre.stderr)
            with open(conf, encoding="utf-8") as f:
                self.assertEqual(f.read(), env_already)

        for unit, expected in (
            ("AdGuardHome.service", ("TimeoutStopSec=15s", "OOMScoreAdjust=-100")),
            ("xray-ai.service", ("TimeoutStopSec=15s", "OOMScoreAdjust=-100")),
            ("tg-bot.service", ("wg-quick@wg0.service", "TimeoutStopSec=15s", "OOMScoreAdjust=200")),
            ("pi-dash.service", ("TimeoutStopSec=15s", "OOMScoreAdjust=200")),
        ):
            with open(os.path.join(REPO_ROOT, "etc", "systemd", "system", unit), encoding="utf-8") as f:
                utxt = f.read()
            for tok in expected:
                self.assertIn(tok, utxt, f"{unit}: missing {tok}")

    def test_restore_sh_standard_host_creates_90_standard_mem_dropin(self):
        with open(os.path.join(REPO_ROOT, "restore.sh"), encoding="utf-8") as f:
            rsh = f.read()
        self.assertIn("ensure_standard_mem_dropin", rsh)
        self.assertIn('std_mem_rel="etc/systemd/system/tg-bot.service.d/90-standard-mem.conf"', rsh)

        # Verify Pi Zero backup low-mem files are excluded on HOST_IS_STANDARD=1
        ext_code = _extract_python_heredoc(rsh, r'extract_count=\$\(python3 - "\$tar_list"')
        with tempfile.TemporaryDirectory() as td:
            out_list = os.path.join(td, "extract.list")
            tar_list = "\n".join([
                "etc/sysctl.d/98-low-mem.conf",
                "etc/sysctl.d/98-rpi.conf",
                "etc/systemd/journald.conf.d/00-volatile.conf",
                "opt/tg-bot.py",
                "etc/wireguard/wg0.conf",
            ])
            tar_verbose = "\n".join(["-rw-r--r-- root/root 1 2026-01-01 00:00 " + ln for ln in tar_list.splitlines()])
            r = subprocess.run(
                [sys.executable, "-c", ext_code, tar_list, tar_verbose, out_list, "0", "0", "1", "0"],
                capture_output=True, text=True, check=True, timeout=10,
            )
            self.assertEqual(r.stdout.strip(), "2")
            with open(out_list, "rb") as f:
                picked = [x.decode("utf-8") for x in f.read().split(b"\x00") if x]
            self.assertEqual(picked, ["opt/tg-bot.py", "etc/wireguard/wg0.conf"])

        bash = _find_bash()
        if not bash:
            self.skipTest("bash not available")
        m_fn = re.search(r"(ensure_standard_mem_dropin\(\)\s*\{.*?\n\})", rsh, re.S)
        self.assertIsNotNone(m_fn)
        fn_std = m_fn.group(1)
        with tempfile.TemporaryDirectory() as td:
            root_std = os.path.join(td, "std_root")
            root_low_rpi = os.path.join(td, "low_rpi_root")
            root_low_x86 = os.path.join(td, "low_x86_root")
            rpi_model = os.path.join(td, "rpi_model")
            x86_model = os.path.join(td, "x86_model")
            with open(rpi_model, "wb") as f:
                f.write(b"Raspberry Pi Zero 2 W Rev 1.0\x00")
            with open(x86_model, "wb") as f:
                f.write(b"Generic x86_64 Host\x00")
            fn_rpi = re.search(r"(_is_rpi_host\(\)\s*\{.*?\n\})", rsh, re.S).group(1)
            fn_wr = re.search(r"(_write_dropin_file\(\)\s*\{.*?\n\})", rsh, re.S).group(1)

            # standard host -> creates all 4 service 90-standard-mem.conf + 10-standard-journal.conf + 20-standard-watchdog.conf
            harness_std = (
                f'chown() {{ :; }}\nHOST_IS_STANDARD=1\n'
                f'VPNPI_TARGET_ROOT="{root_std.replace(os.sep, "/")}"\n'
                f'VPNPI_DT_MODEL_FILE="{x86_model.replace(os.sep, "/")}"\n'
                f'{fn_rpi}\n{fn_wr}\n{fn_std}\nensure_standard_mem_dropin\n'
            )
            rs = subprocess.run([bash, "-c", harness_std], capture_output=True, text=True, timeout=10)
            self.assertEqual(rs.returncode, 0, rs.stderr)
            expected_files = {
                "etc/systemd/system/tg-bot.service.d/90-standard-mem.conf": "[Service]\nMemoryHigh=256M\nMemoryMax=384M\n",
                "etc/systemd/system/AdGuardHome.service.d/90-standard-mem.conf": '[Service]\nEnvironment="GOMEMLIMIT=256MiB"\nMemoryHigh=320M\nMemoryMax=512M\n',
                "etc/systemd/system/xray-ai.service.d/90-standard-mem.conf": '[Service]\nEnvironment="GOMEMLIMIT=192MiB"\nMemoryHigh=256M\nMemoryMax=384M\n',
                "etc/systemd/system/pi-dash.service.d/90-standard-mem.conf": "[Service]\nMemoryHigh=160M\nMemoryMax=256M\n",
                "etc/systemd/journald.conf.d/10-standard-journal.conf": "[Journal]\nStorage=persistent\nSystemMaxUse=100M\nSystemKeepFree=500M\nMaxRetentionSec=14day\n",
                "etc/systemd/system.conf.d/20-standard-watchdog.conf": "[Manager]\nRuntimeWatchdogSec=60s\n",
            }
            for rel, content in expected_files.items():
                fp = os.path.join(root_std, rel)
                self.assertTrue(os.path.isfile(fp), rel)
                with open(fp, encoding="utf-8") as f:
                    self.assertEqual(f.read(), content, rel)
                if os.name != "nt":
                    self.assertEqual(os.stat(fp).st_mode & 0o777, 0o644)

            # low-mem RPi host -> removes all standard drop-ins including 20-standard-watchdog.conf
            for rel in expected_files:
                fp = os.path.join(root_low_rpi, rel)
                os.makedirs(os.path.dirname(fp), exist_ok=True)
                with open(fp, "w", encoding="utf-8") as f:
                    f.write("old\n")
            harness_low_rpi = (
                f'chown() {{ :; }}\nHOST_IS_STANDARD=0\n'
                f'VPNPI_TARGET_ROOT="{root_low_rpi.replace(os.sep, "/")}"\n'
                f'VPNPI_DT_MODEL_FILE="{rpi_model.replace(os.sep, "/")}"\n'
                f'{fn_rpi}\n{fn_wr}\n{fn_std}\nensure_standard_mem_dropin\n'
            )
            rl = subprocess.run([bash, "-c", harness_low_rpi], capture_output=True, text=True, timeout=10)
            self.assertEqual(rl.returncode, 0, rl.stderr)
            for rel in expected_files:
                self.assertFalse(os.path.exists(os.path.join(root_low_rpi, rel)), rel)

            # low-mem non-RPi host -> still installs 20-standard-watchdog.conf (60s)
            harness_low_x86 = (
                f'chown() {{ :; }}\nHOST_IS_STANDARD=0\n'
                f'VPNPI_TARGET_ROOT="{root_low_x86.replace(os.sep, "/")}"\n'
                f'VPNPI_DT_MODEL_FILE="{x86_model.replace(os.sep, "/")}"\n'
                f'{fn_rpi}\n{fn_wr}\n{fn_std}\nensure_standard_mem_dropin\n'
            )
            rx = subprocess.run([bash, "-c", harness_low_x86], capture_output=True, text=True, timeout=10)
            self.assertEqual(rx.returncode, 0, rx.stderr)
            self.assertTrue(os.path.isfile(os.path.join(root_low_x86, "etc/systemd/system.conf.d/20-standard-watchdog.conf")))
            self.assertFalse(os.path.exists(os.path.join(root_low_x86, "etc/systemd/system/tg-bot.service.d/90-standard-mem.conf")))

    def test_update_sh_rollback_reverts_wg0_dwc2_agh_meta_and_usb_unit(self):
        with open(UPDATE_SH_PATH, encoding="utf-8") as f:
            ush = f.read()
        self.assertIn("AGH_DIR_PREV_META=", ush)
        self.assertIn("USB_ETH_RECOVER_TOUCHED=", ush)
        self.assertIn("VPNPI_UPDATE_BACKUP_DIR", ush)
        self.assertIn("VPNPI_UPDATE_BACKED_UP_LIST", ush)
        self.assertIn("VPNPI_UPDATE_NEW_FILES_LIST", ush)

        bash = _find_bash()
        if not bash:
            self.skipTest("bash not available")

        def _extract_fn(text, name):
            m = re.search(rf"({name}\(\)\s*\{{.*?\n\}})", text, re.S)
            self.assertIsNotNone(m, f"function {name} not found")
            return m.group(1)

        fn_postup = _extract_fn(ush, "ensure_wg0_postup_skip_ru_download")
        fn_dwc2 = _extract_fn(ush, "ensure_rpi_zero_dwc2")
        fn_rb = _extract_fn(ush, "rollback_changes")
        fn_env = _extract_fn(ush, "_read_env_value")
        fn_zero = _extract_fn(ush, "_is_rpi_zero")
        fn_usb = _extract_fn(ush, "manage_usb_eth_recover_service")
        py_exe = sys.executable.replace(os.sep, "/")

        with tempfile.TemporaryDirectory() as td:
            wg_rel = "etc/wireguard/wg0.conf"
            cfg_rel = "boot/firmware/config.txt"
            wg_path = os.path.join(td, wg_rel)
            cfg_path = os.path.join(td, cfg_rel)
            bak_dir = os.path.join(td, "backup")
            os.makedirs(os.path.dirname(wg_path), exist_ok=True)
            os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
            os.makedirs(os.path.join(td, "usb_net", "eth0", "device"), exist_ok=True)
            os.makedirs(os.path.join(td, "net"), exist_ok=True)
            os.makedirs(bak_dir, exist_ok=True)
            model_f = os.path.join(td, "model")
            mods_f = os.path.join(td, "modules")
            env_f = os.path.join(td, "install.env")
            bak_list = os.path.join(bak_dir, ".backed-up")
            new_list = os.path.join(bak_dir, ".new-files")
            unit_f = os.path.join(td, "usb-eth-recover.service")
            sc_log = os.path.join(td, "systemctl.log")

            orig_wg = "[Interface]\nPostUp = /bin/bash /etc/wireguard/vpn-route.sh\n"
            orig_cfg = "[all]\ngpu_mem=16\n"
            with open(wg_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(orig_wg)
            with open(cfg_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(orig_cfg)
            with open(model_f, "wb") as f:
                f.write(b"Raspberry Pi Zero 2 W Rev 1.0\x00")
            with open(mods_f, "w", encoding="utf-8", newline="\n") as f:
                f.write("")
            with open(env_f, "w", encoding="utf-8", newline="\n") as f:
                f.write("LAN_IF=eth0\n")
            with open(unit_f, "w", encoding="utf-8", newline="\n") as f:
                f.write("[Unit]\nDescription=test\n")
            with open(bak_list, "w", encoding="utf-8", newline="\n") as f:
                f.write("")
            with open(new_list, "w", encoding="utf-8", newline="\n") as f:
                f.write("")

            harness = "\n".join([
                "set -euo pipefail",
                f'python3() {{ "{py_exe}" "$@"; }}',
                "should_run_vpn_route() { return 1; }",
                "sysctl() { return 0; }",
                f'systemctl() {{ printf "%s\\n" "$*" >> "{sc_log.replace(os.sep, "/")}"; if [ "$1" = "is-enabled" ]; then echo "disabled"; fi; return 0; }}',
                f'atomic_copy_meta() {{ local src="$1" dst="$2"; dst="${{dst#/}}"; mkdir -p "$(dirname "$dst")"; cp -f -- "$src" "$dst"; }}',
                'rm() { local a args=(); for a in "$@"; do if [[ "$a" == /boot/* ]]; then a="${a#/}"; fi; args+=("$a"); done; command rm "${args[@]}"; }',
                'BACKUP_DIR="backup"',
                'BACKED_UP_LIST="backup/.backed-up"',
                'NEW_FILES_LIST="backup/.new-files"',
                "NO_RESTART=1",
                "RESTART_SVCS=()",
                "ROLLBACK_DONE=0",
                'AGH_DIR_PREV_META=""',
                "USB_ETH_RECOVER_TOUCHED=0",
                "USB_ETH_RECOVER_WAS_ENABLED=0",
                fn_env,
                fn_zero,
                fn_usb,
                fn_postup,
                fn_dwc2,
                fn_rb,
                'APPLY_STARTED=1',
                'VPNPI_WG0_CONF="etc/wireguard/wg0.conf" VPNPI_UPDATE_BACKUP_DIR="$BACKUP_DIR" VPNPI_UPDATE_BACKED_UP_LIST="$BACKED_UP_LIST" VPNPI_UPDATE_NEW_FILES_LIST="$NEW_FILES_LIST" ensure_wg0_postup_skip_ru_download',
                'grep -q "SKIP_RU_DOWNLOAD=1 /bin/bash /etc/wireguard/vpn-route.sh" "etc/wireguard/wg0.conf"',
                'VPNPI_DT_MODEL_FILE="model" VPNPI_BOOT_CONFIG="boot/firmware/config.txt" VPNPI_SYS_CLASS_NET="usb_net" VPNPI_INSTALL_ENV_FILE="install.env" VPNPI_UPDATE_BACKUP_DIR="$BACKUP_DIR" VPNPI_UPDATE_BACKED_UP_LIST="$BACKED_UP_LIST" VPNPI_UPDATE_NEW_FILES_LIST="$NEW_FILES_LIST" ensure_rpi_zero_dwc2',
                'grep -q "dtoverlay=dwc2,dr_mode=host" "boot/firmware/config.txt"',
                'test -f "boot/firmware/config.txt.pre-dwc2"',
                'VPNPI_DT_MODEL_FILE="model" VPNPI_USB_ETH_RECOVER_UNIT="usb-eth-recover.service" manage_usb_eth_recover_service',
                'test "$USB_ETH_RECOVER_TOUCHED" -eq 1',
                'test "$USB_ETH_RECOVER_WAS_ENABLED" -eq 0',
                "rollback_changes",
            ])
            harness_path = os.path.join(td, "harness.sh")
            with open(harness_path, "w", encoding="utf-8", newline="\n") as hf:
                hf.write(harness + "\n")
            res = subprocess.run([bash, harness_path.replace(os.sep, "/")], cwd=td, capture_output=True, text=True, timeout=20)
            self.assertEqual(res.returncode, 0, res.stderr)
            with open(bak_list, encoding="utf-8") as f:
                backed = f.read().splitlines()
            self.assertIn(os.path.normpath(wg_rel), [os.path.normpath(x) for x in backed])
            self.assertIn(os.path.normpath(cfg_rel), [os.path.normpath(x) for x in backed])
            # Rollback restored both files and removed .pre-dwc2 and disabled usb-eth-recover.service
            with open(wg_path, encoding="utf-8") as f:
                self.assertEqual(f.read(), orig_wg)
            with open(cfg_path, encoding="utf-8") as f:
                self.assertEqual(f.read(), orig_cfg)
            self.assertFalse(os.path.exists(cfg_path + ".pre-dwc2"))
            with open(sc_log, encoding="utf-8") as f:
                calls = f.read().splitlines()
            self.assertIn("enable usb-eth-recover.service", calls)
            self.assertIn("disable usb-eth-recover.service", calls)

            self.assertIn('IFS=: read -r agh_prev_mode agh_prev_uid agh_prev_gid <<< "$AGH_DIR_PREV_META"', ush)
            self.assertIn('chmod "$agh_prev_mode" /opt/AdGuardHome', ush)
            self.assertIn('chown "${agh_prev_uid}:${agh_prev_gid}" /opt/AdGuardHome', ush)

            # Unchanged wg0.conf must NOT be added to BACKED_UP_LIST
            with open(bak_list, "w", encoding="utf-8", newline="\n") as f:
                f.write("")
            with open(wg_path, "w", encoding="utf-8", newline="\n") as f:
                f.write("[Interface]\nPostUp = SKIP_RU_DOWNLOAD=1 /bin/bash /etc/wireguard/vpn-route.sh\n")
            harness2_path = os.path.join(td, "harness2.sh")
            with open(harness2_path, "w", encoding="utf-8", newline="\n") as hf:
                hf.write("\n".join([
                    "set -euo pipefail",
                    f'python3() {{ "{py_exe}" "$@"; }}',
                    fn_postup,
                    'VPNPI_WG0_CONF="etc/wireguard/wg0.conf" VPNPI_UPDATE_BACKUP_DIR="backup" VPNPI_UPDATE_BACKED_UP_LIST="backup/.backed-up" ensure_wg0_postup_skip_ru_download',
                ]) + "\n")
            res2 = subprocess.run([bash, harness2_path.replace(os.sep, "/")], cwd=td, capture_output=True, text=True, timeout=10)
            self.assertEqual(res2.returncode, 0, res2.stderr)
            with open(bak_list, encoding="utf-8") as f:
                self.assertEqual(f.read().strip(), "")


class TestUsbEthRecoverAndDwc2(unittest.TestCase):

    @staticmethod
    def _to_bash_path(bash, path):
        p = path.replace(os.sep, "/")
        if os.name == "nt":
            return subprocess.run([bash, "-c", f'cygpath -u "{p}"'], capture_output=True, text=True, check=True).stdout.strip()
        return p

    def test_unit_file_and_script_contracts(self):
        unit_path = os.path.join(REPO_ROOT, "etc", "systemd", "system", "usb-eth-recover.service")
        script_path = os.path.join(REPO_ROOT, "usr", "local", "bin", "usb-eth-recover.sh")
        self.assertTrue(os.path.isfile(unit_path))
        self.assertTrue(os.path.isfile(script_path))

        with open(unit_path, "rb") as f:
            unit_raw = f.read()
        self.assertNotIn(b"\r\n", unit_raw)
        unit_txt = unit_raw.decode("utf-8")
        for expected in (
            "Type=oneshot",
            "TimeoutStartSec=45",
            "After=systemd-udevd.service local-fs.target",
            "Before=NetworkManager.service wg-quick@wg0.service AdGuardHome.service",
            "ExecStart=/usr/local/bin/usb-eth-recover.sh",
            "WantedBy=multi-user.target",
        ):
            self.assertIn(expected, unit_txt)

        with open(script_path, "rb") as f:
            script_raw = f.read()
        self.assertNotIn(b"\r\n", script_raw)
        script_txt = script_raw.decode("utf-8")
        self.assertIn("USB_ETH_RECOVER_MODEL_FILE:-/proc/device-tree/model", script_txt)
        self.assertIn("Raspberry Pi Zero", script_txt)
        self.assertIn("logger -t usb-eth-recover", script_txt)
        self.assertIn("usb*/authorized", script_txt)
        self.assertIn("exit 0", script_txt)
        self.assertLess(script_txt.index("MODEL_FILE"), script_txt.index("_wait_iface \"$lan_if\""))

        for name in ("install.sh", "update.sh", "restore.sh"):
            with open(os.path.join(REPO_ROOT, name), encoding="utf-8") as f:
                txt = f.read()
            self.assertIn("_is_rpi_zero()", txt, name)
            self.assertIn("ensure_rpi_zero_dwc2()", txt, name)
            self.assertIn("usb-eth-recover.service", txt, name)
        with open(os.path.join(REPO_ROOT, "install.sh"), encoding="utf-8") as f:
            self.assertRegex(f.read(), r"if _is_rpi_zero;\s*then\s*systemctl enable usb-eth-recover\.service")
        with open(os.path.join(REPO_ROOT, "update.sh"), encoding="utf-8") as f:
            utxt = f.read()
            self.assertIn("manage_usb_eth_recover_service", utxt)
            self.assertIn("systemctl disable usb-eth-recover.service", utxt)
        with open(os.path.join(REPO_ROOT, "restore.sh"), encoding="utf-8") as f:
            rsh = f.read()
            self.assertIn("chmod 755 /usr/local/bin/usb-eth-recover.sh", rsh)
            self.assertIn("systemctl disable usb-eth-recover.service", rsh)

    def test_usb_eth_recover_script_runtime(self):
        bash = _find_bash()
        if not bash:
            self.skipTest("bash not available")
        script_path = self._to_bash_path(bash, os.path.join(REPO_ROOT, "usr", "local", "bin", "usb-eth-recover.sh"))

        with tempfile.TemporaryDirectory() as td:
            model_file = os.path.join(td, "model")
            env_file = os.path.join(td, "install.env")
            sys_net = os.path.join(td, "net")
            sys_usb = os.path.join(td, "usb")
            log_file = os.path.join(td, "logger.log")
            bin_dir = os.path.join(td, "bin")
            os.makedirs(sys_net, exist_ok=True)
            os.makedirs(os.path.join(sys_usb, "usb1"), exist_ok=True)
            os.makedirs(bin_dir, exist_ok=True)

            with open(model_file, "wb") as f:
                f.write(b"Raspberry Pi Zero 2 W Rev 1.0\x00")
            with open(env_file, "w", encoding="utf-8", newline="\n") as f:
                f.write('LAN_IF="enx01"\n')

            auth_file = os.path.join(sys_usb, "usb1", "authorized")
            with open(auth_file, "w", encoding="utf-8", newline="\n") as f:
                f.write("1\n")

            logger_sh = os.path.join(bin_dir, "logger")
            with open(logger_sh, "w", encoding="utf-8", newline="\n") as f:
                f.write('#!/bin/bash\nprintf "%s\\n" "$*" >> "$MOCK_LOG"\n')
            os.chmod(logger_sh, 0o755)

            base_env = dict(os.environ)
            base_env["USB_ETH_RECOVER_LOGGER"] = self._to_bash_path(bash, logger_sh)
            base_env["MOCK_LOG"] = self._to_bash_path(bash, log_file)
            base_env["USB_ETH_RECOVER_MODEL_FILE"] = self._to_bash_path(bash, model_file)
            base_env["USB_ETH_RECOVER_ENV"] = self._to_bash_path(bash, env_file)
            base_env["USB_ETH_RECOVER_SYS_NET"] = self._to_bash_path(bash, sys_net)
            base_env["USB_ETH_RECOVER_SYS_USB"] = self._to_bash_path(bash, sys_usb)
            base_env["USB_ETH_RECOVER_WAIT_INIT"] = "0"
            base_env["USB_ETH_RECOVER_WAIT_AFTER"] = "0"
            base_env["USB_ETH_RECOVER_RESET_SLEEP"] = "0"
            base_env["USB_ETH_RECOVER_MAX_ATTEMPTS"] = "3"

            # 0) Non-Zero / missing model file -> exits 0 immediately without touching USB or logging
            for label, model_bytes in (
                ("x86_64_generic", b"Generic x86_64 Host\x00"),
                ("rpi4", b"Raspberry Pi 4 Model B Rev 1.4\x00"),
                ("missing", None),
            ):
                with self.subTest(model=label):
                    if model_bytes is None:
                        if os.path.exists(model_file):
                            os.remove(model_file)
                    else:
                        with open(model_file, "wb") as f:
                            f.write(model_bytes)
                    with open(auth_file, "w", encoding="utf-8", newline="\n") as f:
                        f.write("untouched\n")
                    with open(log_file, "w", encoding="utf-8", newline="\n") as f:
                        f.write("")
                    env_nz = dict(base_env)
                    env_nz["USB_ETH_RECOVER_WAIT_INIT"] = "30"
                    res_nz = subprocess.run([bash, script_path], env=env_nz, capture_output=True, text=True, timeout=5)
                    self.assertEqual(res_nz.returncode, 0, res_nz.stderr)
                    with open(auth_file, encoding="utf-8") as f:
                        self.assertEqual(f.read().strip(), "untouched")
                    with open(log_file, encoding="utf-8") as f:
                        self.assertEqual(f.read(), "")

            with open(model_file, "wb") as f:
                f.write(b"Raspberry Pi Zero 2 W Rev 1.0\x00")
            with open(auth_file, "w", encoding="utf-8", newline="\n") as f:
                f.write("1\n")

            # 1) Missing iface -> 3 reset attempts, still exits 0 and leaves authorized=1
            res1 = subprocess.run([bash, script_path], env=base_env, capture_output=True, text=True, timeout=15)
            self.assertEqual(res1.returncode, 0, res1.stderr)
            with open(auth_file, encoding="utf-8") as f:
                self.assertEqual(f.read().strip(), "1")
            with open(log_file, encoding="utf-8") as f:
                logs1 = f.read()
            self.assertIn("attempt 1/3", logs1)
            self.assertIn("attempt 3/3", logs1)
            self.assertIn("still missing after 3 USB reset attempt(s)", logs1)

            # 2) Interface present -> no reset attempts
            os.makedirs(os.path.join(sys_net, "enx01"), exist_ok=True)
            with open(log_file, "w", encoding="utf-8", newline="\n") as f:
                f.write("")
            res2 = subprocess.run([bash, script_path], env=base_env, capture_output=True, text=True, timeout=15)
            self.assertEqual(res2.returncode, 0, res2.stderr)
            with open(log_file, encoding="utf-8") as f:
                logs2 = f.read()
            self.assertIn("interface enx01 present", logs2)
            self.assertNotIn("resetting USB", logs2)

            # 3) Missing env -> fallback eth0, no writable USB buses -> exits 0
            os.remove(env_file)
            os.remove(auth_file)
            with open(log_file, "w", encoding="utf-8", newline="\n") as f:
                f.write("")
            res3 = subprocess.run([bash, script_path], env=base_env, capture_output=True, text=True, timeout=15)
            self.assertEqual(res3.returncode, 0, res3.stderr)
            with open(log_file, encoding="utf-8") as f:
                logs3 = f.read()
            self.assertIn("interface eth0 missing, no writable USB buses found", logs3)

    def test_usb_eth_recover_enable_disable_gate_in_scripts(self):
        bash = _find_bash()
        if not bash:
            self.skipTest("bash not available")

        def _extract_fn(text, name):
            m = re.search(rf"({name}\(\)\s*\{{.*?\n\}})", text, re.S)
            self.assertIsNotNone(m, f"function {name} not found")
            return m.group(1)

        with open(INSTALL_SH_PATH, encoding="utf-8") as f:
            ish = f.read()
        with open(UPDATE_SH_PATH, encoding="utf-8") as f:
            ush = f.read()
        with open(os.path.join(REPO_ROOT, "restore.sh"), encoding="utf-8") as f:
            rsh = f.read()

        fn_z_i = _extract_fn(ish, "_is_rpi_zero")
        fn_z_u = _extract_fn(ush, "_is_rpi_zero")
        fn_z_r = _extract_fn(rsh, "_is_rpi_zero")
        self.assertEqual(fn_z_i, fn_z_u)
        self.assertEqual(fn_z_i, fn_z_r)
        fn_usb = _extract_fn(ush, "manage_usb_eth_recover_service")

        with tempfile.TemporaryDirectory() as td:
            model_f = os.path.join(td, "model")
            unit_f = os.path.join(td, "usb-eth-recover.service")
            log_f = os.path.join(td, "sc.log")
            with open(unit_f, "w", encoding="utf-8", newline="\n") as f:
                f.write("[Unit]\nDescription=test\n")

            def _run_manage(model_bytes, initial_state):
                if model_bytes is None:
                    if os.path.exists(model_f):
                        os.remove(model_f)
                else:
                    with open(model_f, "wb") as f:
                        f.write(model_bytes)
                with open(log_f, "w", encoding="utf-8", newline="\n") as f:
                    f.write("")
                harness = "\n".join([
                    "set -euo pipefail",
                    f'systemctl() {{ printf "%s\\n" "$*" >> "{log_f.replace(os.sep, "/")}"; if [ "$1" = "is-enabled" ]; then echo "{initial_state}"; fi; return 0; }}',
                    "USB_ETH_RECOVER_TOUCHED=0",
                    "USB_ETH_RECOVER_WAS_ENABLED=0",
                    fn_z_u,
                    fn_usb,
                    f'VPNPI_DT_MODEL_FILE="{model_f.replace(os.sep, "/")}" VPNPI_USB_ETH_RECOVER_UNIT="{unit_f.replace(os.sep, "/")}" manage_usb_eth_recover_service',
                    'echo "${USB_ETH_RECOVER_TOUCHED}:${USB_ETH_RECOVER_WAS_ENABLED}"',
                ])
                r = subprocess.run([bash, "-c", harness], capture_output=True, text=True, timeout=10)
                self.assertEqual(r.returncode, 0, r.stderr)
                with open(log_f, encoding="utf-8") as f:
                    return r.stdout.strip().splitlines()[-1], f.read().splitlines()

            # Non-Zero host with disabled unit -> neither enable nor disable
            flags, calls = _run_manage(b"Generic x86_64 Host\x00", "disabled")
            self.assertEqual(flags, "0:0")
            self.assertNotIn("enable usb-eth-recover.service", calls)
            self.assertNotIn("disable usb-eth-recover.service", calls)

            # Non-Zero host with stale enabled unit -> disabled and tracked for rollback
            flags, calls = _run_manage(b"Generic x86_64 Host\x00", "enabled")
            self.assertEqual(flags, "1:1")
            self.assertIn("disable usb-eth-recover.service", calls)
            self.assertNotIn("enable usb-eth-recover.service", calls)

            # Missing model file with enabled-runtime -> disabled and tracked
            flags, calls = _run_manage(None, "enabled-runtime")
            self.assertEqual(flags, "1:1")
            self.assertIn("disable usb-eth-recover.service", calls)

            # Pi Zero host with disabled unit -> enabled and tracked
            flags, calls = _run_manage(b"Raspberry Pi Zero 2 W Rev 1.0\x00", "disabled")
            self.assertEqual(flags, "1:0")
            self.assertIn("enable usb-eth-recover.service", calls)
            self.assertNotIn("disable usb-eth-recover.service", calls)

            # Pi Zero host already enabled -> untouched
            flags, calls = _run_manage(b"Raspberry Pi Zero 2 W Rev 1.0\x00", "enabled")
            self.assertEqual(flags, "0:0")
            self.assertNotIn("enable usb-eth-recover.service", calls)
            self.assertNotIn("disable usb-eth-recover.service", calls)

            # Check restore.sh and install.sh block snippets directly
            m_r = re.search(r'(if \[ "\$\(unit_load_state "usb-eth-recover\.service"\)" != "not-found" \]; then.*?\nfi)', rsh, re.S)
            self.assertIsNotNone(m_r)
            restore_block = m_r.group(1)
            for model_bytes, state, want, forbid in (
                (b"Generic x86_64 Host\x00", "enabled", "disable usb-eth-recover.service", "enable usb-eth-recover.service"),
                (b"Generic x86_64 Host\x00", "disabled", None, "enable usb-eth-recover.service"),
                (b"Raspberry Pi Zero 2 W Rev 1.0\x00", "disabled", "enable usb-eth-recover.service", "disable usb-eth-recover.service"),
            ):
                with open(model_f, "wb") as f:
                    f.write(model_bytes)
                with open(log_f, "w", encoding="utf-8", newline="\n") as f:
                    f.write("")
                rh = "\n".join([
                    "set -euo pipefail",
                    'unit_load_state() { echo "loaded"; }',
                    f'systemctl() {{ printf "%s\\n" "$*" >> "{log_f.replace(os.sep, "/")}"; if [ "$1" = "is-enabled" ]; then echo "{state}"; fi; return 0; }}',
                    fn_z_r,
                    f'VPNPI_DT_MODEL_FILE="{model_f.replace(os.sep, "/")}"',
                    "export VPNPI_DT_MODEL_FILE",
                    restore_block,
                ])
                rr = subprocess.run([bash, "-c", rh], capture_output=True, text=True, timeout=10)
                self.assertEqual(rr.returncode, 0, rr.stderr)
                with open(log_f, encoding="utf-8") as f:
                    rcalls = f.read().splitlines()
                if want:
                    self.assertIn(want, rcalls)
                self.assertNotIn(forbid, rcalls)

            # install.sh snippet: non-Zero skips enable, Pi Zero enables
            m_i = re.search(r'(if \[ -f /etc/systemd/system/usb-eth-recover\.service \]; then.*?\nfi)', ish, re.S)
            self.assertIsNotNone(m_i)
            inst_block = m_i.group(1).replace("/etc/systemd/system/usb-eth-recover.service", unit_f.replace(os.sep, "/"))
            for model_bytes, expect_enable in (
                (b"Generic x86_64 Host\x00", False),
                (b"Raspberry Pi Zero 2 W Rev 1.0\x00", True),
            ):
                with open(model_f, "wb") as f:
                    f.write(model_bytes)
                with open(log_f, "w", encoding="utf-8", newline="\n") as f:
                    f.write("")
                ih = "\n".join([
                    "set -euo pipefail",
                    f'systemctl() {{ printf "%s\\n" "$*" >> "{log_f.replace(os.sep, "/")}"; return 0; }}',
                    fn_z_i,
                    f'VPNPI_DT_MODEL_FILE="{model_f.replace(os.sep, "/")}"',
                    "export VPNPI_DT_MODEL_FILE",
                    inst_block,
                ])
                ri = subprocess.run([bash, "-c", ih], capture_output=True, text=True, timeout=10)
                self.assertEqual(ri.returncode, 0, ri.stderr)
                with open(log_f, encoding="utf-8") as f:
                    icalls = f.read().splitlines()
                if expect_enable:
                    self.assertIn("enable usb-eth-recover.service", icalls)
                else:
                    self.assertNotIn("enable usb-eth-recover.service", icalls)

    def test_ensure_rpi_zero_dwc2_runtime_and_guards(self):
        bash = _find_bash()
        if not bash:
            self.skipTest("bash not available")

        with open(INSTALL_SH_PATH, encoding="utf-8") as f:
            ish = f.read()
        with open(UPDATE_SH_PATH, encoding="utf-8") as f:
            ush = f.read()
        with open(os.path.join(REPO_ROOT, "restore.sh"), encoding="utf-8") as f:
            rsh = f.read()

        def _extract_fn(text, name):
            m = re.search(rf"({name}\(\)\s*\{{.*?\n\}})", text, re.S)
            self.assertIsNotNone(m, f"function {name} not found")
            return m.group(1)

        fn_i = _extract_fn(ish, "ensure_rpi_zero_dwc2")
        fn_u = _extract_fn(ush, "ensure_rpi_zero_dwc2")
        fn_r = _extract_fn(rsh, "ensure_rpi_zero_dwc2")
        self.assertEqual(fn_i, fn_u)
        self.assertEqual(fn_i, fn_r)
        read_env_fn = _extract_fn(ish, "_read_env_value")

        sample_cfg = (
            "[cm5]\n"
            "dtoverlay=dwc2,dr_mode=host\n\n"
            "[all]\n"
            "gpu_mem=16\n"
            "dtoverlay=disable-wifi\n"
        )

        def _run_helper(model_text, cfg_text, has_usb_nic=False, has_global_cdc_only=False, has_cfg=True, existing_bak=None):
            with tempfile.TemporaryDirectory() as td:
                model_f = os.path.join(td, "model")
                cfg_f = os.path.join(td, "config.txt")
                bak_f = cfg_f + ".pre-dwc2"
                net_d = os.path.join(td, "usb_net" if has_usb_nic else "pci_net")
                drv_d = os.path.join(td, "cdc_ether")
                mods_f = os.path.join(td, "modules")
                env_f = os.path.join(td, "install.env")
                os.makedirs(os.path.join(net_d, "eth0"), exist_ok=True)
                with open(model_f, "wb") as f:
                    f.write(model_text.encode("utf-8") + b"\x00")
                if has_cfg:
                    with open(cfg_f, "w", encoding="utf-8", newline="\n") as f:
                        f.write(cfg_text)
                if existing_bak is not None:
                    with open(bak_f, "w", encoding="utf-8", newline="\n") as f:
                        f.write(existing_bak)
                if has_usb_nic:
                    os.makedirs(os.path.join(net_d, "eth0", "device"), exist_ok=True)
                if has_global_cdc_only:
                    os.makedirs(drv_d, exist_ok=True)
                with open(mods_f, "w", encoding="utf-8", newline="\n") as f:
                    f.write("cdc_ether 16384 0\n" if has_global_cdc_only else "")
                with open(env_f, "w", encoding="utf-8", newline="\n") as f:
                    f.write("LAN_IF=eth0\n")

                py_exe = sys.executable.replace(os.sep, "/")
                harness = f'python3() {{ "{py_exe}" "$@"; }}\n{read_env_fn}\n{fn_i}\nensure_rpi_zero_dwc2\n'
                env = dict(os.environ)
                env["VPNPI_DT_MODEL_FILE"] = model_f.replace(os.sep, "/")
                env["VPNPI_BOOT_CONFIG"] = cfg_f.replace(os.sep, "/")
                env["VPNPI_SYS_CLASS_NET"] = net_d.replace(os.sep, "/")
                env["VPNPI_INSTALL_ENV_FILE"] = env_f.replace(os.sep, "/")
                res = subprocess.run([bash, "-c", harness], env=env, capture_output=True, text=True, timeout=15)
                cfg_after = None
                if os.path.exists(cfg_f):
                    with open(cfg_f, encoding="utf-8") as cf:
                        cfg_after = cf.read()
                bak_after = None
                if os.path.exists(bak_f):
                    with open(bak_f, encoding="utf-8") as bf:
                        bak_after = bf.read()
                return res, cfg_after, bak_after

        # Non-Zero / x86 / Pi 4 must never be touched
        for other_model in ("Generic x86_64 Host", "Raspberry Pi 4 Model B Rev 1.4"):
            res, cfg_after, bak_after = _run_helper(other_model, sample_cfg, has_usb_nic=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(cfg_after, sample_cfg)
            self.assertIsNone(bak_after)

        # Pi Zero without USB LAN on selected LAN_IF (even with unrelated global cdc_ether) must not be touched
        res_nousb, cfg_nousb, bak_nousb = _run_helper("Raspberry Pi Zero 2 W Rev 1.0", sample_cfg, has_usb_nic=False, has_global_cdc_only=True)
        self.assertEqual(res_nousb.returncode, 0, res_nousb.stderr)
        self.assertEqual(cfg_nousb, sample_cfg)
        self.assertIsNone(bak_nousb)

        # Pi Zero with USB LAN adds dtoverlay=dwc2,dr_mode=host under [all] and saves backup
        res_ok, cfg_ok, bak_ok = _run_helper("Raspberry Pi Zero 2 W Rev 1.0", sample_cfg, has_usb_nic=True)
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        self.assertEqual(bak_ok, sample_cfg)
        self.assertIn("[all]\ngpu_mem=16\ndtoverlay=disable-wifi\ndtoverlay=dwc2,dr_mode=host\n", cfg_ok)
        self.assertEqual(cfg_ok.count("dtoverlay=dwc2,dr_mode=host"), 2)  # [cm5] + [all]

        # Idempotent on second run (preserves original backup)
        res_idem, cfg_idem, bak_idem = _run_helper(
            "Raspberry Pi Zero 2 W Rev 1.0",
            cfg_ok,
            has_usb_nic=True,
            existing_bak=sample_cfg,
        )
        self.assertEqual(res_idem.returncode, 0, res_idem.stderr)
        self.assertEqual(cfg_idem, cfg_ok)
        self.assertEqual(bak_idem, sample_cfg)

        # Existing bare dtoverlay=dwc2 (with or without options / before section) is recognized without duplication
        for already_cfg in (
            "[all]\ndtoverlay=dwc2\n",
            "[all]\ndtoverlay=dwc2,dr_mode=otg\n",
            "dtoverlay=dwc2 # global before [all]\n[all]\ngpu_mem=16\n",
        ):
            res_ex, cfg_ex, bak_ex = _run_helper("Raspberry Pi Zero 2 W Rev 1.0", already_cfg, has_usb_nic=True)
            self.assertEqual(res_ex.returncode, 0, res_ex.stderr)
            self.assertEqual(cfg_ex, already_cfg)
            self.assertIsNone(bak_ex)

        # Missing [all] section creates [all] and appends directive
        no_all_cfg = "[cm5]\ndtoverlay=dwc2,dr_mode=host\n"
        res_noall, cfg_noall, bak_noall = _run_helper("Raspberry Pi Zero 2 W Rev 1.0", no_all_cfg, has_usb_nic=True)
        self.assertEqual(res_noall.returncode, 0, res_noall.stderr)
        self.assertEqual(bak_noall, no_all_cfg)
        self.assertIn("\n[all]\ndtoverlay=dwc2,dr_mode=host\n", cfg_noall)

    def test_wg0_postup_sudo_subshell_and_if_then(self):
        bash = _find_bash()
        if not bash:
            self.skipTest("bash not available")
        for name in ("install.sh", "update.sh", "restore.sh"):
            with open(os.path.join(REPO_ROOT, name), encoding="utf-8") as f:
                txt = f.read()
            m_fn = re.search(r"(ensure_wg0_postup_skip_ru_download\(\)\s*\{.*?\n\})", txt, re.S)
            self.assertIsNotNone(m_fn, name)
            fn_body = m_fn.group(1)
            cases = [
                ("PostUp = sudo /etc/wireguard/vpn-route.sh", "PostUp = sudo env SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh"),
                ("PostUp = sudo -n -u root /etc/wireguard/vpn-route.sh", "PostUp = sudo -n -u root env SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh"),
                ("PostUp = sudo --preserve-env=FOO /etc/wireguard/vpn-route.sh", "PostUp = sudo --preserve-env=FOO env SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh"),
                ("PostUp = sudo env FOO=1 /etc/wireguard/vpn-route.sh", "PostUp = sudo env SKIP_RU_DOWNLOAD=1 FOO=1 /etc/wireguard/vpn-route.sh"),
                ("PostUp = ( /etc/wireguard/vpn-route.sh )", "PostUp = ( SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh )"),
                ("PostUp = (/etc/wireguard/vpn-route.sh)", "PostUp = (SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh)"),
                ("PostUp = if [ -x /etc/wireguard/vpn-route.sh ]; then /etc/wireguard/vpn-route.sh; fi", "PostUp = if [ -x /etc/wireguard/vpn-route.sh ]; then SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh; fi"),
                ("PostUp = case x in *) /etc/wireguard/vpn-route.sh;; esac", "PostUp = case x in *) /etc/wireguard/vpn-route.sh;; esac"),
            ]
            py_exe = sys.executable.replace(os.sep, "/")
            with tempfile.TemporaryDirectory() as td:
                wg_conf = os.path.join(td, "wg0.conf")
                with open(wg_conf, "w", encoding="utf-8", newline="\n") as wf:
                    wf.write("[Interface]\n" + "\n".join(src for src, _ in cases) + "\n")
                harness = f'python3() {{ "{py_exe}" "$@"; }}\n{fn_body}\nVPNPI_WG0_CONF="{wg_conf.replace(os.sep, "/")}" ensure_wg0_postup_skip_ru_download\n'
                harness_sh = os.path.join(td, "harness.sh")
                with open(harness_sh, "w", encoding="utf-8", newline="\n") as hf:
                    hf.write(harness)
                res = subprocess.run([bash, harness_sh.replace(os.sep, "/")], capture_output=True, text=True, timeout=15)
                self.assertEqual(res.returncode, 0, f"{name}: {res.stderr}")
                with open(wg_conf, encoding="utf-8") as rf:
                    got_lines = rf.read().splitlines()[1:]
                self.assertEqual(got_lines, [exp for _, exp in cases], name)
                for line in got_lines:
                    cmd = line.split("=", 1)[1].strip()
                    chk = subprocess.run([bash, "-n", "-c", cmd], capture_output=True, text=True, timeout=10)
                    self.assertEqual(chk.returncode, 0, f"{name} invalid bash syntax for {cmd!r}: {chk.stderr}")

    def test_prune_old_backups_keeps_latest_three(self):
        bash = _find_bash()
        if not bash:
            self.skipTest("bash not available")
        for name in ("install.sh", "update.sh"):
            with open(os.path.join(REPO_ROOT, name), encoding="utf-8") as f:
                txt = f.read()
            m_fn = re.search(r"(prune_old_backups\(\)\s*\{.*?\n\})", txt, re.S)
            self.assertIsNotNone(m_fn, name)
            py_exe = sys.executable.replace(os.sep, "/")
            with tempfile.TemporaryDirectory() as td:
                for pref in ("vpnpi-update-", "vpnpi-install-"):
                    for i in range(1, 6):
                        os.makedirs(os.path.join(td, f"{pref}2026010{i}-000000"), exist_ok=True)
                os.makedirs(os.path.join(td, "unrelated-dir"), exist_ok=True)
                harness = (
                    f'python3() {{ "{py_exe}" "$@"; }}\n'
                    f'{m_fn.group(1)}\n'
                    f'VPNPI_BACKUPS_ROOT="{td.replace(os.sep, "/")}" VPNPI_BACKUP_KEEP=3 prune_old_backups\n'
                )
                res = subprocess.run([bash, "-c", harness], capture_output=True, text=True, timeout=15)
                self.assertEqual(res.returncode, 0, f"{name}: {res.stderr}")
                remaining = sorted(os.listdir(td))
                self.assertEqual(
                    remaining,
                    [
                        "unrelated-dir",
                        "vpnpi-install-20260103-000000",
                        "vpnpi-install-20260104-000000",
                        "vpnpi-install-20260105-000000",
                        "vpnpi-update-20260103-000000",
                        "vpnpi-update-20260104-000000",
                        "vpnpi-update-20260105-000000",
                    ],
                )

    def test_restore_allows_tg_bot_env_and_update_zip_validation_parity(self):
        with open(os.path.join(REPO_ROOT, "restore.sh"), encoding="utf-8") as f:
            rsh = f.read()
        self.assertIn('"etc/tg-bot.env",', rsh)
        self.assertIn("[ -f /etc/tg-bot.env ] && [ ! -L /etc/tg-bot.env ] && chmod 600 /etc/tg-bot.env && chown root:root /etc/tg-bot.env", rsh)
        with open(INSTALL_SH_PATH, encoding="utf-8") as f:
            ish = f.read()
        with open(UPDATE_SH_PATH, encoding="utf-8") as f:
            ush = f.read()
        # Xray zip validation logic matches install.sh
        for needle in (
            'info.filename.replace("\\\\", "/")',
            'if ".." in parts or norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":"):',
            "if stat.S_ISLNK(file_mode) or (file_mode != 0 and not stat.S_ISREG(file_mode)):",
        ):
            self.assertIn(needle, ish)
            self.assertIn(needle, ush)
        # update.sh runs idempotent host migrations even when TOTAL_CHANGES == 0 (when DRY_RUN == 0)
        m_zero = re.search(r'if \[ "\$TOTAL_CHANGES" -eq 0 \]; then\n(.*?)exit 0\nfi', ush, re.S)
        self.assertIsNotNone(m_zero)
        zero_blk = m_zero.group(1)
        self.assertIn("ensure_wg0_postup_skip_ru_download", zero_blk)
        self.assertIn("manage_usb_eth_recover_service", zero_blk)
        self.assertIn("ensure_rpi_zero_dwc2", zero_blk)
        self.assertIn('if [ "$DRY_RUN" -eq 0 ]; then', zero_blk)
        # 99-vpnpi-lan-ipv6.conf managed in install.sh, update.sh, restore.sh
        self.assertIn("99-vpnpi-lan-ipv6.conf", ush)
        self.assertIn("ensure_lan_ipv6_sysctl", rsh)
        # custom fallback rejects wg/tailscale/tun/lo and leading dash/dot
        for rel in ("etc/wireguard/custom.sh", "etc/wireguard/custom.example.sh"):
            p = os.path.join(REPO_ROOT, rel)
            if os.path.isfile(p):
                with open(p, encoding="utf-8") as f:
                    ctxt = f.read()
                self.assertIn("^(wg|tailscale|tun|lo)", ctxt, rel)
                self.assertIn("^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$", ctxt, rel)

    def test_prefinal_idempotent_lan_ipv6_selective_restart_and_restore_fixes(self):
        with open(INSTALL_SH_PATH, encoding="utf-8") as f:
            ish = f.read()
        with open(UPDATE_SH_PATH, encoding="utf-8") as f:
            ush = f.read()
        with open(os.path.join(REPO_ROOT, "restore.sh"), encoding="utf-8") as f:
            rsh = f.read()

        # 1) Unified header in install.sh, update.sh, restore.sh
        hdr = "# Disable IPv6 Router Advertisements on LAN interface (managed by vpnpi)"
        for name, txt in (("install.sh", ish), ("update.sh", ush), ("restore.sh", rsh)):
            self.assertIn(hdr, txt, name)
            self.assertNotIn(f"(managed by {name})", txt, name)

        # 2) install.sh print_plan SHA-256 checks, VLAN name, BACKUP_DIR -$$
        self.assertIn("_plan_generated_file(", ish)
        self.assertIn('net.ipv6.conf.${sysctl_lan_if}.accept_ra=0', ish)
        self.assertNotIn('net.ipv6.conf.${LAN_IF}.accept_ra=0', ish)
        self.assertIn('BACKUP_DIR="/var/backups/vpnpi-install-${ts}-$$"', ish)

        # 3) update.sh selective restart (no unconditional tg-bot / pi-dash)
        self.assertIn('if [ "$TG_BOT_CHANGED" -eq 1 ]; then', ush)
        self.assertIn('if [ "$PI_DASH_CHANGED" -eq 1 ]; then', ush)
        self.assertIn("TG_BOT_CHANGED=0", ush)
        self.assertIn("PI_DASH_CHANGED=0", ush)

        # 4) restore.sh P2 fixes: live IP priority, standard host removes low-mem files, cleanup_tmp sysctl/journald
        self.assertIn('HOST_LAN_IP="${host_addr_cidr%/*}"', rsh)
        self.assertIn('"${root_prefix}/etc/sysctl.d/98-low-mem.conf"', rsh)
        self.assertIn('"${root_prefix}/etc/systemd/journald.conf.d/00-volatile.conf"', rsh)
        self.assertIn("rb_sysctl=1", rsh)
        self.assertIn("rb_journald=1", rsh)
        self.assertIn("sysctl --system", rsh.split("cleanup_tmp()", 1)[1].split("trap 'cleanup_tmp'", 1)[0])
        self.assertIn("systemctl restart systemd-journald", rsh.split("cleanup_tmp()", 1)[1].split("trap 'cleanup_tmp'", 1)[0])
        self.assertLess(rsh.index("ensure_standard_mem_dropin\nmodprobe"), rsh.index("sysctl --system >/dev/null 2>&1 || true\nensure_rpi_zero_dwc2"))

        # 5) bot_ext.py sanitized env for temp xray + VPNPI_GIT_TOKEN / DASH_PIN redaction
        with open(os.path.join(REPO_ROOT, "opt", "bot_ext.py"), encoding="utf-8") as f:
            btxt = f.read()
        self.assertNotIn("env = dict(os.environ)", btxt)
        self.assertIn('env = _sanitized_subprocess_env({"GOMEMLIMIT": gomemlimit})', btxt)
        self.assertIn('env = _sanitized_subprocess_env({"GOMEMLIMIT": get_xray_temp_gomemlimit()})', btxt)
        self.assertIn('(PROJECT_UPDATE_ENV_ALT, "VPNPI_GIT_TOKEN")', btxt)
        self.assertIn('for k in ("VPNPI_GIT_TOKEN", "TG_BOT_TOKEN", "DASH_PIN"):', btxt)
        from unittest import mock
        if OPT_DIR not in sys.path:
            sys.path.insert(0, OPT_DIR)
        import bot_ext
        with tempfile.TemporaryDirectory() as td:
            tb_env = os.path.join(td, "tg-bot")
            leg_env = os.path.join(td, "tg-bot.env")
            pd_env = os.path.join(td, "pi-dash")
            with open(tb_env, "w", encoding="utf-8") as f:
                f.write("TG_BOT_TOKEN=111:AAA\nVPNPI_GIT_TOKEN=ghp_NEWTOKEN1\n")
            with open(leg_env, "w", encoding="utf-8") as f:
                f.write("VPNPI_GIT_TOKEN=ghp_OLDTOKEN2\n")
            with open(pd_env, "w", encoding="utf-8") as f:
                f.write("DASH_PIN=987654\n")
            with mock.patch.object(bot_ext, "AI_SUB_ENV", os.path.join(td, "none")), \
                 mock.patch.object(bot_ext, "TG_BOT_ENV", tb_env), \
                 mock.patch.object(bot_ext, "PROJECT_UPDATE_ENV_ALT", leg_env), \
                 mock.patch.object(bot_ext, "PI_DASH_ENV", pd_env):
                _env, secs = bot_ext._load_log_redact_context()
            for tok in ("111:AAA", "ghp_NEWTOKEN1", "ghp_OLDTOKEN2", "987654"):
                self.assertIn(tok, secs)

        # 6) Behavioral test: real update.sh restart selection skips tg-bot/pi-dash on sysctl-only changes
        bash = _find_bash()
        if bash:
            m_case = re.search(r'(        case "\$rel" in\n            opt/bot_ext\.py\)\n.*?\n        esac)', ush, re.S)
            m_rst = re.search(r'(if \[ "\$NO_RESTART" -eq 0 \] && \[ "\$TOTAL_CHANGES" -gt 0 \]; then\n.*?\nfi)', ush, re.S)
            self.assertIsNotNone(m_case)
            self.assertIsNotNone(m_rst)
            for rel_changed, exp in (
                ("etc/sysctl.d/99-net-tune.conf", "R="),
                ("opt/pi-dash.py", "R=pi-dash"),
                ("opt/tg-bot.py", "R=tg-bot"),
                ("opt/bot_ext.py", "R=tg-bot pi-dash"),
            ):
                harness = (
                    '#!/bin/bash\n'
                    'set -euo pipefail\n'
                    'NO_RESTART=0; TOTAL_CHANGES=1; NEED_AGH_UPGRADE=0; NEED_XRAY_UPGRADE=0\n'
                    'AGH_UNIT_CHANGED=0; XRAY_UNIT_CHANGED=0; TG_BOT_CHANGED=0; PI_DASH_CHANGED=0\n'
                    'RESTART_SVCS=()\n'
                    '_maybe_add_restart_svc() { RESTART_SVCS+=("$1"); }\n'
                    f'rel="{rel_changed}"\n'
                    f'{m_case.group(1)}\n'
                    f'{m_rst.group(1)}\n'
                    'echo "R=${RESTART_SVCS[*]}"\n'
                )
                res = subprocess.run([bash, "-c", harness], capture_output=True, text=True, timeout=10)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stdout.strip(), exp, rel_changed)

    def test_update_sh_sha_flag_and_version_file_fallback(self):
        with open(UPDATE_SH_PATH, encoding="utf-8") as f:
            ush = f.read()
        for tok in ("--sha)", "--sha=*)", "${SRC_DIR}/.vpnpi-version", "VPNPI_INSTALLED_SHA is empty"):
            self.assertIn(tok, ush)
        m_san = re.search(r"(_sanitize_env_val\(\)\s*\{.*?\n\})", ush, re.S)
        m_has = re.search(r"(has_installed_meta\(\)\s*\{.*?\n\})", ush, re.S)
        m_wr = re.search(r"(write_installed_env\(\)\s*\{.*?\n\})", ush, re.S)
        self.assertIsNotNone(m_san)
        self.assertIsNotNone(m_has)
        self.assertIsNotNone(m_wr)
        bash = _find_bash()
        if not bash:
            return
        with tempfile.TemporaryDirectory() as td:
            src_dir = os.path.join(td, "src")
            tmp_dir = os.path.join(td, "tmp")
            os.makedirs(src_dir)
            os.makedirs(tmp_dir)
            with open(os.path.join(src_dir, "VERSION"), "w", encoding="utf-8", newline="\n") as f:
                f.write("2.0.0\n")
            src_p = src_dir.replace("\\", "/")
            tmp_p = tmp_dir.replace("\\", "/")
            out_p = os.path.join(td, "installed.env").replace("\\", "/")

            def _run_wr(cli_sha="", env_sha="", ver_file=None):
                vf = os.path.join(src_dir, ".vpnpi-version")
                if ver_file is None:
                    if os.path.exists(vf):
                        os.unlink(vf)
                else:
                    with open(vf, "w", encoding="utf-8", newline="\n") as f:
                        f.write(ver_file)
                harness = (
                    '#!/bin/bash\n'
                    'set -euo pipefail\n'
                    f'SRC_DIR="{src_p}"\n'
                    f'TMP_DIR="{tmp_p}"\n'
                    f'CLI_SHA="{cli_sha}"\n'
                    f'VPNPI_INSTALL_SHA="{env_sha}"\n'
                    'VPNPI_INSTALL_REF="main"\n'
                    f'atomic_install_file() {{ cp "$1" "{out_p}"; }}\n'
                    f'{m_san.group(1)}\n'
                    f'{m_has.group(1)}\n'
                    f'{m_wr.group(1)}\n'
                    'write_installed_env\n'
                )
                r = subprocess.run([bash, "-c", harness], capture_output=True, text=True, timeout=10)
                self.assertEqual(r.returncode, 0, r.stderr)
                with open(out_p, encoding="utf-8") as f:
                    return f.read(), r.stderr

            sha_cli = "9ddb45cfc47ed890e8c3cf6bab366f3aa7dc2aed"
            sha_env = "1111111222222233333334444444555555566666"
            sha_vf = "aaaaaaaabbbbbbbbccccccccddddddddeeeeeeee"

            # 1) --sha overrides env and .vpnpi-version
            content, err = _run_wr(cli_sha=sha_cli, env_sha=sha_env, ver_file=sha_vf + "\n")
            self.assertIn(f"VPNPI_INSTALLED_SHA={sha_cli}", content)
            self.assertEqual(err, "")
            # 2) env overrides .vpnpi-version
            content, err = _run_wr(env_sha=sha_env, ver_file=sha_vf + "\n")
            self.assertIn(f"VPNPI_INSTALLED_SHA={sha_env}", content)
            self.assertEqual(err, "")
            # 3) .vpnpi-version fallback when no .git / flag / env
            content, err = _run_wr(ver_file=sha_vf + "\n")
            self.assertIn(f"VPNPI_INSTALLED_SHA={sha_vf}", content)
            self.assertEqual(err, "")
            # 4) Empty SHA emits warning
            content, err = _run_wr()
            self.assertIn("VPNPI_INSTALLED_SHA=\n", content)
            self.assertIn("VPNPI_INSTALLED_SHA is empty", err)
            # 5) Invalid .vpnpi-version ignored with warning
            content, err = _run_wr(ver_file="not-a-sha\n")
            self.assertIn("VPNPI_INSTALLED_SHA=\n", content)
            self.assertIn("Ignoring invalid install SHA format", err)

        # CLI rejects invalid --sha immediately
        bad = subprocess.run([bash, UPDATE_SH_PATH, "--dry-run", "--sha", "bad!sha"], capture_output=True, text=True, timeout=10)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("invalid --sha", bad.stderr)


if __name__ == "__main__":
    unittest.main()
