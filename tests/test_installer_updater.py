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

    def test_wg0_postup_skip_ru_download_adguard_0700_and_systemd_tuning(self):
        for name in ("install.sh", "update.sh", "restore.sh"):
            with open(os.path.join(REPO_ROOT, name), encoding="utf-8") as f:
                txt = f.read()
            self.assertIn("ensure_wg0_postup_skip_ru_download", txt, name)
            self.assertIn("chmod 700", txt, name)
            self.assertNotIn("chmod 755 /opt/AdGuardHome", txt, name)
            self.assertIn("/opt/AdGuardHome", txt, name)

        with open(os.path.join(REPO_ROOT, "update.sh"), encoding="utf-8") as f:
            upd_txt = f.read()
        py_code = _extract_python_heredoc(upd_txt, r'python3 - "\$conf"')
        with tempfile.TemporaryDirectory() as td:
            conf = os.path.join(td, "wg0.conf")
            orig = (
                "[Interface]\n"
                "Address = 10.0.0.2/32\n"
                "MTU = 1280\n"
                "PostUp = /etc/wireguard/vpn-route.sh\n"
                "PostDown = /etc/wireguard/vpn-route.sh down\n"
                "[Peer]\n"
                "AllowedIPs = 0.0.0.0/0\n"
            )
            with open(conf, "w", encoding="utf-8", newline="\n") as f:
                f.write(orig)
            r1 = subprocess.run([sys.executable, "-c", py_code, conf], capture_output=True, text=True, timeout=10)
            self.assertEqual(r1.returncode, 10, r1.stderr)
            self.assertEqual(r1.stdout, "")
            with open(conf, encoding="utf-8") as f:
                after = f.read()
            self.assertIn("PostUp = SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh\n", after)
            self.assertIn("PostDown = /etc/wireguard/vpn-route.sh down\n", after)
            self.assertIn("Address = 10.0.0.2/32\n", after)
            # Idempotent on second run
            r2 = subprocess.run([sys.executable, "-c", py_code, conf], capture_output=True, text=True, timeout=10)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            # Handles /usr/bin/env prefix too
            with open(conf, "w", encoding="utf-8", newline="\n") as f:
                f.write("[Interface]\nPostUp = /usr/bin/env /etc/wireguard/vpn-route.sh\n")
            r3 = subprocess.run([sys.executable, "-c", py_code, conf], capture_output=True, text=True, timeout=10)
            self.assertEqual(r3.returncode, 10, r3.stderr)
            with open(conf, encoding="utf-8") as f:
                self.assertIn("PostUp = /usr/bin/env SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh\n", f.read())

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
        self.assertIn("logger -t usb-eth-recover", script_txt)
        self.assertIn("usb*/authorized", script_txt)
        self.assertIn("exit 0", script_txt)

        for name in ("install.sh", "update.sh", "restore.sh"):
            with open(os.path.join(REPO_ROOT, name), encoding="utf-8") as f:
                txt = f.read()
            self.assertIn("ensure_rpi_zero_dwc2()", txt, name)
            self.assertIn("usb-eth-recover.service", txt, name)
        with open(os.path.join(REPO_ROOT, "restore.sh"), encoding="utf-8") as f:
            rsh = f.read()
        self.assertIn("chmod 755 /usr/local/bin/usb-eth-recover.sh", rsh)

    def test_usb_eth_recover_script_runtime(self):
        bash = _find_bash()
        if not bash:
            self.skipTest("bash not available")
        script_path = self._to_bash_path(bash, os.path.join(REPO_ROOT, "usr", "local", "bin", "usb-eth-recover.sh"))

        with tempfile.TemporaryDirectory() as td:
            env_file = os.path.join(td, "install.env")
            sys_net = os.path.join(td, "net")
            sys_usb = os.path.join(td, "usb")
            log_file = os.path.join(td, "logger.log")
            bin_dir = os.path.join(td, "bin")
            os.makedirs(sys_net, exist_ok=True)
            os.makedirs(os.path.join(sys_usb, "usb1"), exist_ok=True)
            os.makedirs(bin_dir, exist_ok=True)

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
            base_env["USB_ETH_RECOVER_ENV"] = self._to_bash_path(bash, env_file)
            base_env["USB_ETH_RECOVER_SYS_NET"] = self._to_bash_path(bash, sys_net)
            base_env["USB_ETH_RECOVER_SYS_USB"] = self._to_bash_path(bash, sys_usb)
            base_env["USB_ETH_RECOVER_WAIT_INIT"] = "0"
            base_env["USB_ETH_RECOVER_WAIT_AFTER"] = "0"
            base_env["USB_ETH_RECOVER_RESET_SLEEP"] = "0"
            base_env["USB_ETH_RECOVER_MAX_ATTEMPTS"] = "3"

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

        def _run_helper(model_text, cfg_text, has_cdc=False, has_cfg=True, existing_bak=None):
            with tempfile.TemporaryDirectory() as td:
                model_f = os.path.join(td, "model")
                cfg_f = os.path.join(td, "config.txt")
                bak_f = cfg_f + ".pre-dwc2"
                net_d = os.path.join(td, "net")
                drv_d = os.path.join(td, "cdc_ether")
                mods_f = os.path.join(td, "modules")
                env_f = os.path.join(td, "install.env")
                os.makedirs(net_d, exist_ok=True)
                with open(model_f, "wb") as f:
                    f.write(model_text.encode("utf-8") + b"\x00")
                if has_cfg:
                    with open(cfg_f, "w", encoding="utf-8", newline="\n") as f:
                        f.write(cfg_text)
                if existing_bak is not None:
                    with open(bak_f, "w", encoding="utf-8", newline="\n") as f:
                        f.write(existing_bak)
                if has_cdc:
                    os.makedirs(drv_d, exist_ok=True)
                with open(mods_f, "w", encoding="utf-8", newline="\n") as f:
                    f.write("")
                with open(env_f, "w", encoding="utf-8", newline="\n") as f:
                    f.write("LAN_IF=eth0\n")

                py_exe = sys.executable.replace(os.sep, "/")
                harness = f'python3() {{ "{py_exe}" "$@"; }}\n{read_env_fn}\n{fn_i}\nensure_rpi_zero_dwc2\n'
                env = dict(os.environ)
                env["VPNPI_DT_MODEL_FILE"] = model_f.replace(os.sep, "/")
                env["VPNPI_BOOT_CONFIG"] = cfg_f.replace(os.sep, "/")
                env["VPNPI_SYS_CLASS_NET"] = net_d.replace(os.sep, "/")
                env["VPNPI_CDC_ETHER_DRV"] = drv_d.replace(os.sep, "/")
                env["VPNPI_PROC_MODULES"] = mods_f.replace(os.sep, "/")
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
        for other_model in ("HP t520 Flexible Series TC", "Raspberry Pi 4 Model B Rev 1.4"):
            res, cfg_after, bak_after = _run_helper(other_model, sample_cfg, has_cdc=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(cfg_after, sample_cfg)
            self.assertIsNone(bak_after)

        # Pi Zero without USB LAN / cdc_ether must not be touched
        res_nousb, cfg_nousb, bak_nousb = _run_helper("Raspberry Pi Zero 2 W Rev 1.0", sample_cfg, has_cdc=False)
        self.assertEqual(res_nousb.returncode, 0, res_nousb.stderr)
        self.assertEqual(cfg_nousb, sample_cfg)
        self.assertIsNone(bak_nousb)

        # Pi Zero with cdc_ether adds dtoverlay=dwc2,dr_mode=host under [all] and saves backup
        res_ok, cfg_ok, bak_ok = _run_helper("Raspberry Pi Zero 2 W Rev 1.0", sample_cfg, has_cdc=True)
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        self.assertEqual(bak_ok, sample_cfg)
        self.assertIn("[all]\ngpu_mem=16\ndtoverlay=disable-wifi\ndtoverlay=dwc2,dr_mode=host\n", cfg_ok)
        self.assertEqual(cfg_ok.count("dtoverlay=dwc2,dr_mode=host"), 2)  # [cm5] + [all]

        # Idempotent on second run (preserves original backup)
        res_idem, cfg_idem, bak_idem = _run_helper(
            "Raspberry Pi Zero 2 W Rev 1.0",
            cfg_ok,
            has_cdc=True,
            existing_bak=sample_cfg,
        )
        self.assertEqual(res_idem.returncode, 0, res_idem.stderr)
        self.assertEqual(cfg_idem, cfg_ok)
        self.assertEqual(bak_idem, sample_cfg)

        # Missing [all] section creates [all] and appends directive
        no_all_cfg = "[cm5]\ndtoverlay=dwc2,dr_mode=host\n"
        res_noall, cfg_noall, bak_noall = _run_helper("Raspberry Pi Zero 2 W Rev 1.0", no_all_cfg, has_cdc=True)
        self.assertEqual(res_noall.returncode, 0, res_noall.stderr)
        self.assertEqual(bak_noall, no_all_cfg)
        self.assertIn("\n[all]\ndtoverlay=dwc2,dr_mode=host\n", cfg_noall)


if __name__ == "__main__":
    unittest.main()
