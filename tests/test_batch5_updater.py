import os
import re
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
VERSIONS_PATH = os.path.join(REPO_ROOT, "versions.env")
UPDATE_SH_PATH = os.path.join(REPO_ROOT, "update.sh")

REQUIRED_VERSION_KEYS = {
    "ADGUARD_VERSION",
    "ADGUARD_SHA256_ARM64",
    "ADGUARD_SHA256_AMD64",
    "XRAY_VERSION",
    "XRAY_SHA256_ARM64",
    "XRAY_SHA256_AMD64",
}

VERSION_KEYS = ("ADGUARD_VERSION", "XRAY_VERSION")
SHA_KEYS = (
    "ADGUARD_SHA256_ARM64",
    "ADGUARD_SHA256_AMD64",
    "XRAY_SHA256_ARM64",
    "XRAY_SHA256_AMD64",
)


def _parse_versions_env(path):
    with open(path, "rb") as f:
        raw = f.read()
    if b"\r" in raw:
        raise AssertionError("versions.env must use LF line endings only")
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


def _extract_manifest_entries(update_text):
    m = re.search(r"MANIFEST=\((.*?)\)", update_text, re.S)
    if not m:
        raise AssertionError("MANIFEST=(...) block not found in update.sh")
    entries = re.findall(r'"([^"]+:[0-7]{3})"', m.group(1))
    entries.extend(re.findall(r'MANIFEST\+=\("([^"]+:[0-7]{3})"\)', update_text))
    return entries


class TestVersionsEnv(unittest.TestCase):
    def test_versions_env_exists_and_valid_lf(self):
        self.assertTrue(os.path.isfile(VERSIONS_PATH))
        kv = _parse_versions_env(VERSIONS_PATH)
        self.assertEqual(set(kv.keys()), REQUIRED_VERSION_KEYS)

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


class TestUpdateSh(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(UPDATE_SH_PATH, "rb") as f:
            raw = f.read()
        cls.raw = raw
        cls.text = raw.decode("utf-8")
        cls.manifest = _extract_manifest_entries(cls.text)

    def test_update_sh_lf_and_header(self):
        self.assertNotIn(b"\r\n", self.raw)
        self.assertNotIn(b"\r", self.raw)
        self.assertTrue(self.text.startswith("#!/bin/bash\n"))
        self.assertIn("set -euo pipefail", self.text)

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

    def test_cli_flags_arch_support_and_https_download(self):
        for token in (
            "--from-dir",
            "--dry-run",
            "--upgrade-bins",
            "--no-restart",
            "--yes",
            "aarch64|arm64)",
            "x86_64|amd64)",
            "AdGuardHome_linux_arm64.tar.gz",
            "AdGuardHome_linux_amd64.tar.gz",
            "Xray-linux-arm64-v8a.zip",
            "Xray-linux-64.zip",
            "--proto '=https'",
            "--proto-redir '=https'",
        ):
            self.assertIn(token, self.text, token)

    def test_low_mem_conditional_and_legacy_98_rpi_removal(self):
        self.assertIn(
            'if [ "$VPNPI_PROFILE" = "low-mem" ]; then\n'
            '    MANIFEST+=("etc/sysctl.d/98-low-mem.conf:644")\n'
            '    MANIFEST+=("etc/systemd/journald.conf.d/00-volatile.conf:644")\n'
            'fi',
            self.text,
        )
        self.assertIn('1572864', self.text)
        self.assertIn('backup_target_if_present "etc/sysctl.d/98-rpi.conf"', self.text)
        self.assertIn('rm -f -- /etc/sysctl.d/98-rpi.conf', self.text)
        # Ensure 98-low-mem.conf and 00-volatile.conf are NOT inside the unconditional base MANIFEST=(...)
        base_m = re.search(r"MANIFEST=\((.*?)\)", self.text, re.S)
        self.assertIsNotNone(base_m)
        self.assertNotIn("98-low-mem.conf", base_m.group(1))
        self.assertNotIn("00-volatile.conf", base_m.group(1))
        self.assertIn("etc/systemd/system/wg-quick@wg0.service.d/restart.conf:644", base_m.group(1))

    def test_batch5a_update_sh_guards_meta_and_standard_dropin(self):
        self.assertIn("should_run_vpn_route()", self.text)
        self.assertIn("wg0_is_configured", self.text)
        self.assertIn('"$NEW_AGH_BIN" --check-config -c /opt/AdGuardHome/AdGuardHome.yaml -w /opt/AdGuardHome', self.text)
        self.assertIn("stat -c '%a:%u:%g'", self.text)
        self.assertIn('^[0-9a-fA-F]{7,40}$', self.text)
        self.assertIn('[ -n "${VPNPI_INSTALL_REF:-}" ]', self.text)
        self.assertIn("90-standard-mem.conf", self.text)
        self.assertIn("MemoryHigh=256M", self.text)
        self.assertIn("MemoryMax=384M", self.text)
        self.assertIn('print("configured" if is_configured(out_txt, data) else "template")', self.text)
        self.assertIn('if [ "$mig_state" = "configured" ]; then', self.text)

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


if __name__ == "__main__":
    unittest.main()
