import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

os.environ.setdefault("DASH_PIN", "test-pin-1234")

import bot_ext  # noqa: E402


def _load_pi_dash():
    path = os.path.join(OPT_DIR, "pi-dash.py")
    spec = importlib.util.spec_from_file_location("pi_dash_vm_bugfixes_mod", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _find_bash():
    b = shutil.which("bash")
    if b:
        return b
    for cand in (r"C:\Program Files\Git\bin\bash.exe", "/bin/bash", "/usr/bin/bash"):
        if os.path.exists(cand):
            return cand
    return None


pi_dash = _load_pi_dash()


class TestAdGuardV103AndCheckConfig(unittest.TestCase):
    def test_versions_env_pins_adguard_v103_checksums(self):
        with open(os.path.join(REPO_ROOT, "versions.env"), "r", encoding="utf-8") as f:
            txt = f.read()
        self.assertIn("ADGUARD_VERSION=v1.0.3\n", txt)
        self.assertIn(
            "ADGUARD_SHA256_ARM64=87ccc0d235f4d6b1746ca173d4df9e6badda0a03ff91c499c4bf6d2df78cee45\n",
            txt,
        )
        self.assertIn(
            "ADGUARD_SHA256_AMD64=a0c599480f511178abec1fe1c05a7a7656a9772611618f1968243bd62ccabd2e\n",
            txt,
        )

    def test_install_sh_checks_adguard_config_with_workdir_and_prints_stderr(self):
        with open(os.path.join(REPO_ROOT, "install.sh"), "r", encoding="utf-8") as f:
            txt = f.read()
        self.assertIn(
            'agh_cfg_err=$("$AGH_BIN" --check-config -c /opt/AdGuardHome/AdGuardHome.yaml -w /opt/AdGuardHome 2>&1)',
            txt,
        )
        self.assertIn('printf \'%s\\n\' "$agh_cfg_err" >&2', txt)
        self.assertNotIn('--check-config -c /opt/AdGuardHome/AdGuardHome.yaml >/dev/null 2>&1', txt)

    def test_adguard_template_has_schema_version_35(self):
        agh_path = os.path.join(REPO_ROOT, "opt", "AdGuardHome", "AdGuardHome.example.yaml")
        if not os.path.isfile(agh_path):
            agh_path = os.path.join(REPO_ROOT, "opt", "AdGuardHome", "AdGuardHome.yaml")
        with open(agh_path, "r", encoding="utf-8") as f:
            txt = f.read()
        self.assertRegex(txt, r"(?m)^schema_version:\s*35\s*$")


class TestPiDashTempNullAndFastDot(unittest.TestCase):
    def test_dat_returns_none_when_temp_unavailable(self):
        with mock.patch.object(bot_ext, "read_cpu_temp_c", return_value=None), \
             mock.patch.object(pi_dash, "get_uptime", return_value="1m"), \
             mock.patch.object(pi_dash, "_read_mem_metrics", return_value=(100, 50, 50, 0, 50, 0, 0, 0, 50.0)), \
             mock.patch.object(pi_dash, "get_conntrack", return_value="0"), \
             mock.patch.object(pi_dash, "_trigger_cache_refresh_bg"):
            snap = pi_dash.dat()
        self.assertIsNone(snap["t"])
        self.assertIn('"t": null', json.dumps(snap))

    def test_frontend_temp_badge_handles_null_and_non_finite_neutrally(self):
        html = pi_dash.P
        self.assertNotIn("innerHTML", html)
        self.assertEqual(pi_dash._CSP_HEADER, pi_dash._build_csp_header(html))
        script_src = re.search(r"script-src ([^;]+)", pi_dash._CSP_HEADER).group(1)
        self.assertIn("'sha256-", script_src)
        self.assertNotIn("'unsafe-inline'", script_src)
        self.assertIn(
            'if(isNumVal(d.t)){'
            '\n        const tv=Number(d.t);'
            '\n        tEl.textContent=tv.toFixed(1)+" °C";'
            '\n        tEl.style.color=tv<60?"var(--ok)":(tv<72?"var(--warn)":"var(--err)");'
            '\n      }else{'
            '\n        tEl.textContent="н/д";'
            '\n        tEl.style.color="var(--text-muted)";'
            '\n      }',
            html,
        )

    def test_frontend_fast_dot_requires_exists_and_active_xray_ai(self):
        html = pi_dash.P
        self.assertIn('const svcs=d.services||{};\n  const fast=d.fast;', html)
        self.assertIn('const fastReady=!!(fast&&fast.exists===true&&fast.remark);', html)
        self.assertIn('const fastActive=fastReady&&!!svcs["xray-ai"];', html)
        self.assertIn('if(fastdot)fastdot.className="dot "+(fastActive?"on":(fastReady?"off":"stale"));', html)
        self.assertIn('if(fastReady){', html)
        self.assertNotIn('((fast&&fast.remark)?"on":"stale")', html)


class TestFastOutboundPlaceholderDetection(unittest.TestCase):
    def _fast_cfg(self, address, uid, proto="vless"):
        return {
            "outbounds": [
                {
                    "tag": "fast",
                    "protocol": proto,
                    "settings": {
                        "vnext": [
                            {
                                "address": address,
                                "port": 443,
                                "users": [{"id": uid, "encryption": "none"}],
                            }
                        ]
                    },
                }
            ]
        }

    def test_example_config_fast_is_not_configured(self):
        ex_path = os.path.join(REPO_ROOT, "etc", "xray", "config.example.json")
        with mock.patch.object(bot_ext, "XRAY_CFG", ex_path):
            self.assertIs(bot_ext.ai_fast_exists(), False)
            self.assertEqual(bot_ext.ai_fast_summary(), "не выбран (fallback на best)")

    def test_placeholder_variants_return_false_and_real_nodes_return_true(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_p = os.path.join(td, "config.json")
            bad_cases = [
                self._fast_cfg("YOUR_FAST_SERVER_IP_OR_HOST", "11111111-2222-3333-4444-555555555555"),
                self._fast_cfg("CHANGE_ME", "11111111-2222-3333-4444-555555555555"),
                self._fast_cfg("<server-ip>", "11111111-2222-3333-4444-555555555555"),
                self._fast_cfg("example.com", "11111111-2222-3333-4444-555555555555"),
                self._fast_cfg("fast.example.com", "11111111-2222-3333-4444-555555555555"),
                self._fast_cfg("203.0.113.10", "00000000-0000-0000-0000-000000000000"),
                self._fast_cfg("203.0.113.10", "YOUR_UUID"),
                self._fast_cfg("203.0.113.10", "CHANGE_ME"),
                self._fast_cfg("203.0.113.10", "<uuid>"),
                self._fast_cfg("", "11111111-2222-3333-4444-555555555555"),
                self._fast_cfg("203.0.113.10", ""),
                {"outbounds": [{"tag": "fast", "protocol": "vless", "settings": {}}]},
                {"outbounds": [{"tag": "fast"}]},
            ]
            for cfg in bad_cases:
                with open(cfg_p, "w", encoding="utf-8") as f:
                    json.dump(cfg, f)
                with mock.patch.object(bot_ext, "XRAY_CFG", cfg_p):
                    self.assertIs(bot_ext.ai_fast_exists(), False, msg=cfg)

            good_cases = [
                self._fast_cfg("203.0.113.10", "11111111-2222-3333-4444-555555555555"),
                self._fast_cfg("node1.provider.net", "11111111-2222-3333-4444-555555555555"),
                self._fast_cfg("10.0.0.3", "u"),
            ]
            for cfg in good_cases:
                with open(cfg_p, "w", encoding="utf-8") as f:
                    json.dump(cfg, f)
                with mock.patch.object(bot_ext, "XRAY_CFG", cfg_p):
                    self.assertIs(bot_ext.ai_fast_exists(), True, msg=cfg)


class TestRestoreShStatusesAndSkipping(unittest.TestCase):
    def _read_restore(self):
        with open(os.path.join(REPO_ROOT, "restore.sh"), "r", encoding="utf-8") as f:
            return f.read()

    def test_restore_sh_static_contracts(self):
        rsh = self._read_restore()
        self.assertNotIn(') || status="not-found"', rsh)
        self.assertIn("systemctl show -p LoadState --value", rsh)
        self.assertIn("systemctl is-active \"$svc\" 2>/dev/null || true", rsh)
        self.assertIn("[SKIP]", rsh)
        self.assertIn("[FAIL]", rsh)
        self.assertIn("FAIL_COUNT", rsh)
        self.assertIn("failing service(s)", rsh)
        self.assertIn("exit 1", rsh)

    def test_restore_sh_service_loop_runtime_under_bash(self):
        bash = _find_bash()
        if not bash:
            self.skipTest("bash binary not installed")
        rsh = self._read_restore()
        start_helpers = rsh.index("_read_env_value()")
        end_helpers = rsh.index("cleanup_tmp()")
        helpers_sh = rsh[start_helpers:end_helpers]

        start_loop = rsh.index('echo "[INFO] Restarting services..."')
        loop_sh = rsh[start_loop:]

        def run_case(load_states, active_states, wg_ok, tg_ok, xray_ok):
            with tempfile.TemporaryDirectory() as td:
                state_dir = os.path.join(td, "state")
                os.makedirs(state_dir, exist_ok=True)
                log_file = os.path.join(td, "calls.log")
                bin_dir = os.path.join(td, "bin")
                os.makedirs(bin_dir, exist_ok=True)
                systemctl_py = os.path.join(bin_dir, "systemctl_mock.py")
                with open(systemctl_py, "w", encoding="utf-8", newline="\n") as f:
                    f.write(
                        "import json, os, sys\n"
                        "args = sys.argv[1:]\n"
                        "with open(os.environ['MOCK_LOG'], 'a', encoding='utf-8') as lf:\n"
                        "    lf.write(' '.join(args) + '\\n')\n"
                        "ls = json.loads(os.environ['MOCK_LOAD'])\n"
                        "ac = json.loads(os.environ['MOCK_ACTIVE'])\n"
                        "if args[:4] == ['show', '-p', 'LoadState', '--value']:\n"
                        "    print(ls.get(args[4], 'not-found'))\n"
                        "    sys.exit(0)\n"
                        "if args and args[0] == 'is-active':\n"
                        "    st = ac.get(args[1], 'inactive')\n"
                        "    print(st)\n"
                        "    sys.exit(0 if st == 'active' else 3)\n"
                        "if args and args[0] == 'restart':\n"
                        "    st = ac.get(args[1], 'active')\n"
                        "    sys.exit(0 if st == 'active' else 1)\n"
                        "sys.exit(0)\n"
                    )
                py_posix = sys.executable.replace("\\", "/")
                mock_py_posix = systemctl_py.replace("\\", "/")
                log_posix = log_file.replace("\\", "/")
                harness = (
                    "set -euo pipefail\n"
                    f'export MOCK_LOG="{log_posix}"\n'
                    f'systemctl() {{ "{py_posix}" "{mock_py_posix}" "$@"; }}\n'
                    + helpers_sh
                    + "\n"
                    + f"wg0_is_configured() {{ return {0 if wg_ok else 1}; }}\n"
                    + f"tg_bot_is_configured() {{ return {0 if tg_ok else 1}; }}\n"
                    + f"xray_is_configured() {{ return {0 if xray_ok else 1}; }}\n"
                    + loop_sh
                    + "\n"
                )
                env = dict(os.environ)
                env["MOCK_LOAD"] = json.dumps(load_states)
                env["MOCK_ACTIVE"] = json.dumps(active_states)
                res = subprocess.run([bash, "-c", harness], capture_output=True, text=True, env=env, timeout=15)
                calls = open(log_file, encoding="utf-8").read() if os.path.exists(log_file) else ""
                return res, calls

        # Case 1: missing tailscaled, unconfigured wg0/tg-bot/xray-ai, healthy AdGuardHome/pi-dash -> exit 0
        res1, calls1 = run_case(
            load_states={
                "tailscaled": "not-found",
                "wg-quick@wg0": "loaded",
                "AdGuardHome": "loaded",
                "xray-ai": "loaded",
                "tg-bot": "loaded",
                "pi-dash": "loaded",
            },
            active_states={
                "AdGuardHome": "active",
                "pi-dash": "active",
                "wg-quick@wg0": "inactive",
                "tg-bot": "inactive",
                "xray-ai": "inactive",
            },
            wg_ok=False,
            tg_ok=False,
            xray_ok=False,
        )
        self.assertEqual(res1.returncode, 0, res1.stdout + res1.stderr)
        self.assertIn("[SKIP] tailscaled: not-found", res1.stdout)
        self.assertIn("[SKIP] wg-quick@wg0: inactive (not configured)", res1.stdout)
        self.assertIn("[SKIP] tg-bot: inactive (not configured)", res1.stdout)
        self.assertIn("[SKIP] xray-ai: inactive (not configured)", res1.stdout)
        self.assertIn("[OK] AdGuardHome: active", res1.stdout)
        self.assertIn("[OK] pi-dash: active", res1.stdout)
        self.assertIn("[OK] vpnpi restore completed successfully!", res1.stdout)
        for skipped in ("tailscaled", "wg-quick@wg0", "tg-bot", "xray-ai"):
            self.assertNotIn(f"restart {skipped}", calls1)
            self.assertNotIn(f"enable {skipped}", calls1)

        # Case 2: configured services return inactive/failed (exit 3) -> real status shown, NOT not-found, exit 1
        res2, _ = run_case(
            load_states={
                "tailscaled": "not-found",
                "wg-quick@wg0": "loaded",
                "AdGuardHome": "loaded",
                "xray-ai": "loaded",
                "tg-bot": "loaded",
                "pi-dash": "loaded",
            },
            active_states={
                "AdGuardHome": "failed",
                "pi-dash": "inactive",
                "wg-quick@wg0": "active",
                "tg-bot": "active",
                "xray-ai": "active",
            },
            wg_ok=True,
            tg_ok=True,
            xray_ok=True,
        )
        self.assertEqual(res2.returncode, 1, res2.stdout + res2.stderr)
        self.assertIn("[FAIL] AdGuardHome: failed", res2.stdout)
        self.assertIn("[FAIL] pi-dash: inactive", res2.stdout)
        self.assertNotIn("AdGuardHome: not-found", res2.stdout)
        self.assertNotIn("pi-dash: not-found", res2.stdout)
        self.assertNotIn("completed successfully!", res2.stdout)
        self.assertIn("2 failing service(s)", res2.stderr)


class TestCliScriptsAsciiOnlyOutput(unittest.TestCase):
    def test_no_non_ascii_in_code_or_output_strings(self):
        for name in ("install.sh", "update.sh", "restore.sh"):
            path = os.path.join(REPO_ROOT, name)
            with open(path, "rb") as f:
                raw = f.read()
            self.assertNotIn(b"\r", raw, f"CR byte found in {name}")
            for lineno, line in enumerate(raw.decode("utf-8").splitlines(), 1):
                if line.lstrip().startswith("#"):
                    continue
                non_ascii = [ch for ch in line if ord(ch) > 127]
                self.assertEqual(non_ascii, [], f"{name}:{lineno} has non-ASCII chars: {line!r}")

    def test_cli_help_and_non_root_output_are_ascii(self):
        bash = _find_bash()
        if not bash:
            self.skipTest("bash binary not installed")
        for script in ("install.sh", "update.sh"):
            full = os.path.join(REPO_ROOT, script)
            res = subprocess.run([bash, full, "--help"], capture_output=True, text=True, timeout=10)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue((res.stdout + res.stderr).isascii(), f"Non-ASCII help output from {script}")


if __name__ == "__main__":
    unittest.main()
