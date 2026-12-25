import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
INSTALL_SH_PATH = os.path.join(REPO_ROOT, "install.sh")
UPDATE_SH_PATH = os.path.join(REPO_ROOT, "update.sh")
VERSIONS_PATH = os.path.join(REPO_ROOT, "versions.env")
CI_YML_PATH = os.path.join(REPO_ROOT, ".github", "workflows", "ci.yml")


def _extract_manifest_entries(text):
    m = re.search(r"MANIFEST=\((.*?)\)", text, re.S)
    if not m:
        raise AssertionError("MANIFEST=(...) block not found")
    entries = re.findall(r'"([^"]+:[0-7]{3})"', m.group(1))
    entries.extend(re.findall(r'MANIFEST\+=\("([^"]+:[0-7]{3})"\)', text))
    return entries


def _extract_python_heredoc(text, marker_regex):
    m = re.search(marker_regex + r"(?:[^\n]*\\\n)*[^\n]*<<'PY'[^\n]*\n(.*?)\nPY\n", text, re.S)
    if not m:
        raise AssertionError(f"Python heredoc not found for pattern: {marker_regex}")
    return m.group(1)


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

    def test_lf_header_and_strict_mode(self):
        self.assertNotIn(b"\r\n", self.raw)
        self.assertNotIn(b"\r", self.raw)
        self.assertTrue(self.text.startswith("#!/bin/bash\n"))
        self.assertIn("set -euo pipefail", self.text)
        self.assertIn('export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"', self.text)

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

    def test_required_features_flags_profiles_resolved_ssh_cron_and_guards(self):
        tokens = [
            "--from-dir",
            "--dry-run",
            "--yes",
            "--non-interactive",
            "--profile",
            "--lan-if",
            "--gw-ip",
            "--lan-ip",
            "--lan-cidr",
            "--skip-tailscale",
            "--with-tailscale",
            "--with-ssh-hardening",
            "--help",
            "1572864",
            "low-mem",
            "standard",
            "zram-tools",
            "aarch64|arm64)",
            "x86_64|amd64)",
            "AdGuardHome_linux_arm64.tar.gz",
            "AdGuardHome_linux_amd64.tar.gz",
            "Xray-linux-arm64-v8a.zip",
            "Xray-linux-64.zip",
            "--proto '=https'",
            "--proto-redir '=https'",
            "tarfile.open",
            "zipfile.ZipFile",
            "stat.S_ISLNK",
            "flock -n 9",
            "/run/vpnpi-install.lock",
            "py_compile.compile",
            'bash -n "$shf"',
            "command -v conntrack",
            "/etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf",
            "DNSStubListener=no",
            "systemctl restart systemd-resolved",
            "find_ssh_authorized_keys",
            "authorized_keys",
            "sshd -t",
            "python3-bcrypt",
            "secrets.token_urlsafe(12)",
            "bcrypt.hashpw",
            "bcrypt.gensalt(rounds=10)",
            "GENERATED_AGH_PASS",
            "AGH_BCRYPT_MISSING",
            "root_crontab_has_vpn_route",
            "root_crontab_has_backup",
            "crontab -l 2>/dev/null",
            "[WARN] root crontab already has vpn-route.sh and bot_ext.backup(); skipping /etc/cron.d/vpnpi to avoid duplicates",
            "[WARN] root crontab already has vpn-route.sh; omitting it from /etc/cron.d/vpnpi to avoid duplicates",
            "[WARN] root crontab already has bot_ext.backup(); omitting it from /etc/cron.d/vpnpi to avoid duplicates",
            "/etc/cron.d/vpnpi",
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "UPDATE_RU_ZONE=1 /etc/wireguard/vpn-route.sh 2>&1 | /usr/bin/logger -t ru-zone",
            "bot_ext.backup()",
            "secrets.token_hex(8)",
            "DASH_REQUIRE_AUTH_GET",
            "DASH_HTTP_DEMO",
            "--check-config",
            "wg0_is_configured",
            "tg_bot_is_configured",
            "xray_is_configured",
            "waiting for config",
        ]
        for tok in tokens:
            self.assertIn(tok, self.text, f"Missing expected token: {tok}")

        self.assertNotIn(":3000", self.text)
        self.assertGreaterEqual(
            self.text.count("[WARN] root crontab already has vpn-route.sh; omitting it from /etc/cron.d/vpnpi to avoid duplicates"),
            2,
        )
        self.assertGreaterEqual(
            self.text.count("[WARN] root crontab already has bot_ext.backup(); omitting it from /etc/cron.d/vpnpi to avoid duplicates"),
            2,
        )

        # 98-low-mem.conf and 00-volatile.conf must NOT be in the unconditional base MANIFEST=(...)
        base_m = re.search(r"MANIFEST=\((.*?)\)", self.text, re.S)
        self.assertIsNotNone(base_m)
        self.assertNotIn("98-low-mem.conf", base_m.group(1))
        self.assertNotIn("00-volatile.conf", base_m.group(1))
        self.assertIn("etc/systemd/system/wg-quick@wg0.service.d/restart.conf:644", base_m.group(1))
        self.assertIn(
            'if [ "$VPNPI_PROFILE" = "low-mem" ]; then\n'
            '    MANIFEST+=("etc/sysctl.d/98-low-mem.conf:644")\n'
            '    MANIFEST+=("etc/systemd/journald.conf.d/00-volatile.conf:644")\n'
            'fi',
            self.text,
        )

        # Port :53 fix (systemd-resolved) must run strictly AFTER downloading packages and binaries
        apt_pos = self.text.index("apt-get install -y --no-install-recommends")
        agh_dl_pos = self.text.index('curl -fsSL --proto \'=https\' --proto-redir \'=https\' --connect-timeout 15 --max-time 300 -o "$agh_tgz"')
        xray_dl_pos = self.text.index('curl -fsSL --proto \'=https\' --proto-redir \'=https\' --connect-timeout 15 --max-time 300 -o "$xray_zip"')
        resolved_pos = self.text.index('systemctl restart systemd-resolved')
        agh_start_pos = self.text.index('systemctl enable --now AdGuardHome')
        self.assertLess(apt_pos, resolved_pos)
        self.assertLess(agh_dl_pos, resolved_pos)
        self.assertLess(xray_dl_pos, resolved_pos)
        self.assertLess(resolved_pos, agh_start_pos)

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
            self.assertIn("    - 10.0.5.1\n", agh_txt)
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

    def test_ci_workflow_checks_install_sh_and_feat_branches(self):
        with open(CI_YML_PATH, "rb") as f:
            raw = f.read()
        self.assertNotIn(b"\r", raw)
        txt = raw.decode("utf-8")
        self.assertIn('"feat/*"', txt)
        self.assertGreaterEqual(txt.count("install.sh"), 2)
        self.assertIn("bash -n", txt)
        self.assertIn("shellcheck -S warning", txt)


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

    def test_batch5a_install_sh_zram_template_agh_and_standard_dropin(self):
        with open(INSTALL_SH_PATH, "r", encoding="utf-8") as f:
            text = f.read()
        self.assertIn('[ "${#MISSING_PACKAGES[@]}" -eq 0 ]', text)
        self.assertIn("ALGO=zstd", text)
        self.assertIn("PERCENT=50", text)
        self.assertIn('atomic_install_file "${TMP_DIR}/zramswap" "/etc/default/zramswap" "644"', text)
        self.assertIn("xray_cfg_has_placeholders", text)
        self.assertIn("90-standard-mem.conf", text)
        self.assertIn("MemoryHigh=256M", text)
        self.assertIn("MemoryMax=384M", text)
        self.assertIn("/etc/vpnpi-installed.env", text)
        self.assertIn("/etc/sysctl.d/98-rpi.conf", text)
        self.assertIn("reload sshd", text)
        self.assertGreaterEqual(text.count("Generated AdGuard Home login (save it now!):"), 2)


if __name__ == "__main__":
    unittest.main()
