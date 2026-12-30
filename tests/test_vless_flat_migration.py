import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

os.environ.setdefault("TG_BOT_TOKEN", "123456:TEST_TOKEN")
os.environ.setdefault("TG_ADMIN_ID", "99999999")
os.environ.setdefault("DASH_PIN", "test-pin-1234")

import bot_ext  # noqa: E402


def _find_bash():
    b = shutil.which("bash")
    if b:
        return b
    for cand in (r"C:\Program Files\Git\bin\bash.exe", "/bin/bash", "/usr/bin/bash"):
        if os.path.exists(cand):
            return cand
    return None


def _posix_path(p):
    p = os.path.abspath(p).replace("\\", "/")
    if len(p) >= 2 and p[1] == ":":
        return "/" + p[0].lower() + p[2:]
    return p


def _read_repo(rel):
    with open(os.path.join(REPO_ROOT, *rel.split("/")), "r", encoding="utf-8") as f:
        return f.read()


def _legacy_vless_ob(tag, address, uid="11111111-2222-3333-4444-555555555555", port=443, encryption="none", flow=None, level=None):
    user = {"id": uid}
    if encryption is not None:
        user["encryption"] = encryption
    if flow is not None:
        user["flow"] = flow
    if level is not None:
        user["level"] = level
    return {
        "tag": tag,
        "protocol": "vless",
        "settings": {"vnext": [{"address": address, "port": port, "users": [user]}]},
        "streamSettings": {"network": "tcp", "security": "reality", "sockopt": {"mark": 255}},
    }


def _flat_vless_ob(tag, address, uid="11111111-2222-3333-4444-555555555555", port=443, encryption="none", flow=None, level=None):
    st = {"address": address, "port": port, "id": uid, "encryption": encryption}
    if flow:
        st["flow"] = flow
    if level is not None:
        st["level"] = level
    return {
        "tag": tag,
        "protocol": "vless",
        "settings": st,
        "streamSettings": {"network": "tcp", "security": "reality", "sockopt": {"mark": 255}},
    }


def _make_python3_bin_env(td):
    """Creates a bin/python3 shim pointing to sys.executable for Git Bash on Windows."""
    bin_dir = os.path.join(td, "py3bin")
    os.makedirs(bin_dir, exist_ok=True)
    shim = os.path.join(bin_dir, "python3")
    exe_posix = _posix_path(sys.executable)
    with open(shim, "w", encoding="utf-8", newline="\n") as f:
        f.write(f'#!/bin/bash\nexec "{exe_posix}" "$@"\n')
    os.chmod(shim, 0o755)
    env = dict(os.environ)
    env["PATH"] = _posix_path(bin_dir) + ":" + env.get("PATH", "")
    return env


def _extract_fn(text, name):
    m = re.search(rf"^{re.escape(name)}\(\)\s*\{{.*?^\}}", text, re.S | re.M)
    if not m:
        raise AssertionError(f"Function {name}() not found")
    return m.group(0)


class TestVlessFlatFormatAndMigration(unittest.TestCase):
    def test_config_example_uses_flat_vless_settings_without_vnext(self):
        raw = _read_repo("etc/xray/config.example.json")
        self.assertNotIn("vnext", raw)
        self.assertNotIn("::/96", raw)
        cfg = json.loads(raw)
        self.assertEqual(cfg["routing"]["domainStrategy"], "AsIs")
        by_tag = {ob["tag"]: ob for ob in cfg["outbounds"]}
        for tag in ("best", "fast", "tg1", "tg2"):
            ob = by_tag[tag]
            self.assertEqual(ob["protocol"], "vless")
            st = ob["settings"]
            self.assertNotIn("vnext", st)
            self.assertNotIn("users", st)
            self.assertIn("address", st)
            self.assertEqual(st["port"], 443)
            self.assertEqual(st["id"], "00000000-0000-0000-0000-000000000000")
            self.assertEqual(st["encryption"], "none")
            self.assertEqual(ob["streamSettings"]["sockopt"], {"mark": 255})
        self.assertEqual(by_tag["wg-direct"]["protocol"], "freedom")
        self.assertEqual(by_tag["wg-direct"]["streamSettings"]["sockopt"]["mark"], 100)
        self.assertEqual(by_tag["block"], {
            "tag": "block",
            "protocol": "freedom",
            "settings": {
                "firewall": [{"action": "block", "delay": 0, "logLevel": "none"}],
            },
        })

    def test_generators_produce_flat_settings_and_omit_empty_flow(self):
        uri_with_flow = (
            "vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443"
            "?type=tcp&security=reality&sni=cdn.test&pbk=PUB&sid=aa11&flow=xtls-rprx-vision#FlowNode"
        )
        n1 = bot_ext._parse_vless_uri(uri_with_flow)
        self.assertIsNotNone(n1)
        st1 = n1["outbound"]["settings"]
        self.assertNotIn("vnext", st1)
        self.assertEqual(st1, {
            "address": "8.8.8.8",
            "port": 443,
            "id": "11111111-2222-3333-4444-555555555555",
            "encryption": "none",
            "flow": "xtls-rprx-vision",
        })

        uri_no_flow = (
            "vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443"
            "?type=tcp&security=reality&sni=cdn.test&pbk=PUB&sid=aa11#NoFlow"
        )
        n2 = bot_ext._parse_vless_uri(uri_no_flow)
        self.assertIsNotNone(n2)
        self.assertNotIn("vnext", n2["outbound"]["settings"])
        self.assertNotIn("flow", n2["outbound"]["settings"])

        flat_json = json.dumps({
            "remarks": "FlatNode",
            "outbounds": [_flat_vless_ob("x", "8.8.8.8", flow="xtls-rprx-vision", level=0)],
        })
        ext_flat = bot_ext._extract_xray_json_nodes(flat_json)
        self.assertEqual(len(ext_flat), 1)
        self.assertEqual(ext_flat[0]["outbound"]["settings"], {
            "address": "8.8.8.8",
            "port": 443,
            "id": "11111111-2222-3333-4444-555555555555",
            "encryption": "none",
            "flow": "xtls-rprx-vision",
            "level": 0,
        })

        legacy_json = json.dumps({
            "remarks": "LegacyNode",
            "outbounds": [_legacy_vless_ob("x", "1.1.1.1", flow="", level=0)],
        })
        ext_leg = bot_ext._extract_xray_json_nodes(legacy_json)
        self.assertEqual(len(ext_leg), 1)
        st_leg = ext_leg[0]["outbound"]["settings"]
        self.assertNotIn("vnext", st_leg)
        self.assertNotIn("flow", st_leg)
        self.assertEqual(st_leg["level"], 0)
        self.assertEqual(st_leg["address"], "1.1.1.1")

        san = bot_ext._sanitize_outbound(_legacy_vless_ob("best", "8.8.8.8", flow="xtls-rprx-vision"), tag="best")
        self.assertNotIn("vnext", san["settings"])
        self.assertEqual(san["settings"]["flow"], "xtls-rprx-vision")
        self.assertEqual(san["streamSettings"]["sockopt"], {"mark": 255})

    def test_migrate_xray_vnext_to_flat_idempotent_and_preserves_fields(self):
        legacy_best = _legacy_vless_ob(
            "best", "203.0.113.10", port=8443, encryption="custom-enc", flow="xtls-rprx-vision", level=0
        )
        legacy_best["settings"]["extraKeep"] = "keep-me"
        legacy_tg = _legacy_vless_ob("tg1", "198.51.100.5", encryption=None, flow="")
        empty_vnext = {"tag": "tg2", "protocol": "vless", "settings": {"vnext": []}}
        malformed = {"tag": "bad", "protocol": "vless", "settings": {"vnext": "oops"}}
        wg_direct = {"tag": "wg-direct", "protocol": "freedom", "streamSettings": {"sockopt": {"mark": 100}}}
        block = {"tag": "block", "protocol": "blackhole"}
        cfg = {"outbounds": [legacy_best, legacy_tg, empty_vnext, malformed, wg_direct, block]}

        self.assertTrue(bot_ext.migrate_xray_vnext_to_flat(cfg))
        by_tag = {ob["tag"]: ob for ob in cfg["outbounds"]}

        self.assertEqual(by_tag["best"]["settings"], {
            "address": "203.0.113.10",
            "port": 8443,
            "id": "11111111-2222-3333-4444-555555555555",
            "encryption": "custom-enc",
            "flow": "xtls-rprx-vision",
            "level": 0,
            "extraKeep": "keep-me",
        })
        self.assertEqual(by_tag["best"]["streamSettings"]["sockopt"], {"mark": 255})
        self.assertEqual(by_tag["tg1"]["settings"], {
            "address": "198.51.100.5",
            "port": 443,
            "id": "11111111-2222-3333-4444-555555555555",
            "encryption": "none",
        })
        self.assertEqual(by_tag["tg2"]["settings"], {})
        self.assertEqual(by_tag["bad"]["settings"], {"vnext": "oops"})
        self.assertEqual(by_tag["wg-direct"], {"tag": "wg-direct", "protocol": "freedom", "streamSettings": {"sockopt": {"mark": 100}}})
        self.assertEqual(by_tag["block"], {"tag": "block", "protocol": "blackhole"})

        # Second call is a strict no-op (only malformed non-list vnext remains)
        self.assertFalse(bot_ext.migrate_xray_vnext_to_flat(cfg))
        self.assertFalse(bot_ext.migrate_xray_vnext_to_flat({"outbounds": [_flat_vless_ob("best", "203.0.113.10")]}))

    def test_existence_xray_all_and_sub_update_migrate_legacy(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_p = os.path.join(td, "config.json")
            flag_p = os.path.join(td, "xray-all.flag")
            auto_p = os.path.join(td, "xray-all-auto.flag")
            best_m = os.path.join(td, "best.json")
            for cfg_obj, exp_best, exp_fast in (
                ({"outbounds": [_flat_vless_ob("best", "203.0.113.10"), _flat_vless_ob("fast", "198.51.100.2")]}, True, True),
                ({"outbounds": [_legacy_vless_ob("best", "203.0.113.10"), _legacy_vless_ob("fast", "198.51.100.2")]}, True, True),
                ({"outbounds": [_flat_vless_ob("best", "example.com"), _flat_vless_ob("fast", "203.0.113.10", uid="00000000-0000-0000-0000-000000000000")]}, False, False),
                ({"outbounds": [_legacy_vless_ob("best", "YOUR_BEST_SERVER_IP_OR_HOST"), _flat_vless_ob("fast", "CHANGE_ME")]}, False, False),
            ):
                with open(cfg_p, "w", encoding="utf-8") as f:
                    json.dump(cfg_obj, f)
                with mock.patch.object(bot_ext, "XRAY_CFG", cfg_p):
                    self.assertIs(bot_ext.ai_best_exists(), exp_best, msg=cfg_obj)
                    self.assertIs(bot_ext.ai_fast_exists(), exp_fast, msg=cfg_obj)

            # xray_all_set_mode accepts legacy vnext real config and migrates via _ensure_xray_wg_direct_and_youtube_rule
            legacy_cfg = {"inbounds": [], "outbounds": [_legacy_vless_ob("best", "203.0.113.10")], "routing": {"rules": []}}
            with open(cfg_p, "w", encoding="utf-8") as f:
                json.dump(legacy_cfg, f)
            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_p), \
                 mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag_p), \
                 mock.patch.object(bot_ext, "XRAY_ALL_AUTO_FLAG", auto_p), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_sync_xray_observatory_unlocked", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext, "_fsync_dir"), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
                ok, info = bot_ext.xray_all_set_mode(True)
            self.assertTrue(ok, msg=info)
            self.assertIn("fallback: best", info)

            # ai_sub_update migrates legacy vnext config even when endpoint matches identical flat node
            with open(best_m, "w", encoding="utf-8") as f:
                json.dump({"remark": "SameNode", "sub_key": "AI_SUB_URL"}, f)
            written = {}

            def fake_atomic(p, content, mode=0o600, root_own=True):
                written[p] = content
                with open(p, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(content)

            same_node = {"remark": "SameNode", "address": "203.0.113.10", "sni": "s.test", "outbound": _flat_vless_ob("best", "203.0.113.10")}
            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_p), \
                 mock.patch.object(bot_ext, "AI_BEST_META_FILE", best_m), \
                 mock.patch.object(bot_ext, "load_env_file", return_value={"AI_SUB_URL": "https://sub.test/list"}), \
                 mock.patch.object(bot_ext, "_fetch_sub_nodes", return_value=(True, [same_node], "")), \
                 mock.patch.object(bot_ext, "_ai_sub_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_save_sub_fingerprint_if_changed"), \
                 mock.patch.object(bot_ext, "_save_ai_sub_status"), \
                 mock.patch.object(bot_ext, "_validate_xray_cfg_text", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=fake_atomic), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")), \
                 mock.patch.object(bot_ext.time, "sleep"):
                ok_u, chg_u, msg_u = bot_ext.ai_sub_update()
            self.assertTrue(ok_u, msg=msg_u)
            self.assertTrue(chg_u)
            self.assertNotIn("vnext", written[cfg_p])
            self.assertIn("миграция VLESS -> flat", msg_u)


class TestShellScriptsFlatMigrationAndBugfixes(unittest.TestCase):
    def setUp(self):
        self.bash = _find_bash()
        if not self.bash:
            self.skipTest("bash binary not installed")

    def test_xray_is_configured_in_install_and_restore(self):
        cases = [
            ({"inbounds": [{}], "outbounds": [_flat_vless_ob("best", "203.0.113.10")]}, 0),
            ({"inbounds": [{}], "outbounds": [_legacy_vless_ob("best", "203.0.113.10")]}, 0),
            ({"inbounds": [{}], "outbounds": [_flat_vless_ob("best", "example.com")]}, 1),
            ({"inbounds": [{}], "outbounds": [_flat_vless_ob("best", "203.0.113.10", uid="00000000-0000-0000-0000-000000000000")]}, 1),
            ({"inbounds": [{}], "outbounds": [{"tag": "best", "protocol": "vless", "settings": {"vnext": [{"address": "203.0.113.10", "port": 443, "users": []}]}}]}, 1),
            ({"inbounds": [{}], "outbounds": [{"tag": "best", "protocol": "vless", "settings": {}}]}, 1),
        ]
        with tempfile.TemporaryDirectory() as td:
            cfg_p = os.path.join(td, "config.json")
            env = _make_python3_bin_env(td)
            for rel in ("install.sh", "restore.sh"):
                rel_src = _read_repo(rel)
                helper_code = ""
                if rel == "install.sh":
                    helper_code = _extract_fn(rel_src, "xray_cfg_has_placeholders").replace(
                        'local cfg="/etc/xray/config.json"',
                        f'local cfg="{_posix_path(cfg_p)}"',
                    ) + "\n"
                fn_code = _extract_fn(rel_src, "xray_is_configured").replace(
                    'local cfg="/etc/xray/config.json"',
                    f'local cfg="{_posix_path(cfg_p)}"',
                )
                for obj, expected_rc in cases:
                    with open(cfg_p, "w", encoding="utf-8") as f:
                        json.dump(obj, f)
                    script = f'set -euo pipefail\nXRAY_BIN="/nonexistent/xray"\n{helper_code}{fn_code}\nxray_is_configured\n'
                    res = subprocess.run([self.bash, "-c", script], capture_output=True, text=True, timeout=15, env=env)
                    self.assertEqual(res.returncode, expected_rc, msg=f"{rel} {obj}: {res.stderr}")

    def test_update_sh_preflight_migrates_backs_up_and_aborts_on_failure(self):
        upd = _read_repo("update.sh")
        start = upd.index('XRAY_CFG="/etc/xray/config.json"')
        end = upd.index('ts=$(date +%Y%m%d-%H%M%S)')
        preflight = upd[start:end]

        self.assertLess(upd.index("NEED_XRAY_CFG_MIGRATE=0"), upd.index('BACKUP_DIR="/var/backups/vpnpi-update-${ts}"'))
        self.assertLess(upd.index('backup_target_if_present "etc/xray/config.json"'), upd.index("APPLY_STARTED=1"))
        self.assertIn('atomic_install_file "$MIGRATED_XRAY_CFG" "$XRAY_CFG" "600"', upd)
        self.assertIn("[MIGRATE] /etc/xray/config.json: VLESS settings.vnext -> flat settings", upd)

        with tempfile.TemporaryDirectory() as td:
            env = _make_python3_bin_env(td)
            tmp_dir = os.path.join(td, "tmp")
            bak_dir = os.path.join(td, "bak")
            os.makedirs(tmp_dir)
            os.makedirs(bak_dir)
            cfg_p = os.path.join(td, "config.json")
            bak_list = os.path.join(bak_dir, ".backed-up")
            log_p = os.path.join(td, "xray.log")
            mock_xray = os.path.join(td, "mock-xray.sh")

            def _make_mock_xray(fail_mode):
                with open(mock_xray, "w", encoding="utf-8", newline="\n") as f:
                    f.write(
                        "#!/bin/bash\n"
                        f'printf "%s\\n" "$*" >> "{_posix_path(log_p)}"\n'
                        f'if [ "{fail_mode}" = "fail" ]; then echo "schema boom" >&2; exit 23; fi\n'
                        "exit 0\n"
                    )
                os.chmod(mock_xray, 0o755)

            legacy_obj = {
                "inbounds": [{"tag": "redir-in", "port": 12345}],
                "outbounds": [
                    _legacy_vless_ob("best", "203.0.113.10", flow="xtls-rprx-vision", level=0),
                    {"tag": "block", "protocol": "blackhole"},
                ],
            }
            orig_legacy_txt = json.dumps(legacy_obj, indent=2) + "\n"
            with open(cfg_p, "w", encoding="utf-8") as f:
                f.write(orig_legacy_txt)

            block = preflight.replace('XRAY_CFG="/etc/xray/config.json"', f'XRAY_CFG="{_posix_path(cfg_p)}"')

            # 1) Legacy vnext + passing test -> prepares migrated temp copy and sets NEED_XRAY_CFG_MIGRATE=1
            _make_mock_xray("ok")
            script_ok = (
                "set -euo pipefail\n"
                f'TMP_DIR="{_posix_path(tmp_dir)}"\n'
                f'NEW_XRAY_BIN="{_posix_path(mock_xray)}"\n'
                'NEED_XRAY_UPGRADE=1\nVPNPI_PROFILE="low-mem"\n'
                + block
                + 'printf "MIG=%s FILE=%s\\n" "$NEED_XRAY_CFG_MIGRATE" "$MIGRATED_XRAY_CFG"\n'
            )
            res_ok = subprocess.run([self.bash, "-c", script_ok], capture_output=True, text=True, timeout=15, env=env)
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertIn("MIG=1", res_ok.stdout)
            mig_p = os.path.join(tmp_dir, "xray-config-migrated.json")
            self.assertTrue(os.path.isfile(mig_p))
            with open(mig_p, encoding="utf-8") as f:
                mig_data = json.load(f)
            self.assertNotIn("vnext", json.dumps(mig_data))
            self.assertEqual(mig_data["outbounds"][0]["settings"]["flow"], "xtls-rprx-vision")
            self.assertEqual(mig_data["outbounds"][0]["settings"]["level"], 0)
            with open(log_p, encoding="utf-8") as f:
                self.assertIn("xray-config-migrated.json", f.read())

            # Simulate backup recording contract from update.sh
            os.makedirs(os.path.join(bak_dir, "etc", "xray"), exist_ok=True)
            shutil.copy2(cfg_p, os.path.join(bak_dir, "etc", "xray", "config.json"))
            with open(bak_list, "w", encoding="utf-8") as f:
                f.write("etc/xray/config.json\n")
            with open(os.path.join(bak_dir, "etc", "xray", "config.json"), encoding="utf-8") as f:
                self.assertIn("vnext", f.read())

            # 2) Legacy vnext + failing test -> aborts before disk write and prints stderr
            _make_mock_xray("fail")
            res_fail = subprocess.run([self.bash, "-c", script_ok], capture_output=True, text=True, timeout=15, env=env)
            self.assertNotEqual(res_fail.returncode, 0)
            self.assertIn("schema boom", res_fail.stderr)
            with open(cfg_p, encoding="utf-8") as f:
                self.assertEqual(f.read(), orig_legacy_txt)

            # 3) Already-flat configured config + failing test -> aborts before disk write and prints stderr
            flat_obj = {"inbounds": [{"tag": "redir-in", "port": 12345}], "outbounds": [_flat_vless_ob("best", "203.0.113.10")]}
            with open(cfg_p, "w", encoding="utf-8") as f:
                json.dump(flat_obj, f)
            res_flat_fail = subprocess.run([self.bash, "-c", script_ok], capture_output=True, text=True, timeout=15, env=env)
            self.assertNotEqual(res_flat_fail.returncode, 0)
            self.assertIn("schema boom", res_flat_fail.stderr)

            # 4) Already-flat template config -> skips xray run -test
            os.unlink(log_p)
            tmpl_obj = {"inbounds": [{"tag": "redir-in", "port": 12345}], "outbounds": [_flat_vless_ob("best", "YOUR_BEST_SERVER_IP_OR_HOST")]}
            with open(cfg_p, "w", encoding="utf-8") as f:
                json.dump(tmpl_obj, f)
            res_tmpl = subprocess.run([self.bash, "-c", script_ok], capture_output=True, text=True, timeout=15, env=env)
            self.assertEqual(res_tmpl.returncode, 0, res_tmpl.stderr)
            self.assertIn("MIG=0", res_tmpl.stdout)
            self.assertFalse(os.path.exists(log_p))

    def test_restore_sh_precheck_and_post_extract_migration(self):
        rsh = _read_repo("restore.sh")
        # Extract pre-check Python snippet for etc/xray/config.json
        m_pre = re.search(
            r'if extract_staged "etc/xray/config\.json"; then\n\s+if ! python3 - "\$STAGE_DIR/etc/xray/config\.json" <<\'PY\'\n(.*?)\nPY',
            rsh,
            re.S,
        )
        self.assertIsNotNone(m_pre)
        pre_code = m_pre.group(1)

        m_mig = re.search(
            r'^(if \[ -f /etc/xray/config\.json \] && \[ ! -L /etc/xray/config\.json \]; then\n.*?^fi)\n',
            rsh,
            re.S | re.M,
        )
        self.assertIsNotNone(m_mig)
        mig_block = m_mig.group(1)

        with tempfile.TemporaryDirectory() as td:
            env = _make_python3_bin_env(td)
            stage_d = os.path.join(td, "stage")
            xray_d = os.path.join(td, "etc-xray")
            os.makedirs(stage_d)
            os.makedirs(xray_d)
            cfg_p = os.path.join(xray_d, "config.json")
            mock_xray = os.path.join(td, "mock-xray.sh")
            with open(mock_xray, "w", encoding="utf-8", newline="\n") as f:
                f.write("#!/bin/bash\necho \"mock-xray-err\" >&2\nexit 1\n")
            os.chmod(mock_xray, 0o755)

            legacy_obj = {
                "inbounds": [{"tag": "redir-in", "port": 12345}],
                "outbounds": [
                    _legacy_vless_ob("best", "203.0.113.10", flow="xtls-rprx-vision", level=0),
                    _legacy_vless_ob("tg1", "198.51.100.7", encryption=None, flow=""),
                    {"tag": "block", "protocol": "blackhole"},
                ],
            }
            with open(cfg_p, "w", encoding="utf-8") as f:
                json.dump(legacy_obj, f)

            # Pre-check must accept legacy vnext backup
            pre_res = subprocess.run([sys.executable, "-c", pre_code, cfg_p], capture_output=True, text=True, timeout=15)
            self.assertEqual(pre_res.returncode, 0, pre_res.stderr)

            # Post-extract migration must convert to flat settings, log [MIGRATE], and warn with stderr when xray run -test fails
            patched = (
                mig_block
                .replace("/etc/xray/config.json", _posix_path(cfg_p))
                .replace("mktemp /etc/xray/.vpnpi-mig.XXXXXX", f"mktemp {_posix_path(xray_d)}/.vpnpi-mig.XXXXXX")
                .replace(" && chown root:root \"$xray_dst_tmp\"", "")
            )
            script = (
                "set -euo pipefail\n"
                f'STAGE_DIR="{_posix_path(stage_d)}"\n'
                f'XRAY_BIN="{_posix_path(mock_xray)}"\n'
                + patched
            )
            # Failing xray run -test on configured migrated config must abort (exit 1) BEFORE overwriting config.json
            res_fail = subprocess.run([self.bash, "-c", script], capture_output=True, text=True, timeout=15, env=env)
            self.assertEqual(res_fail.returncode, 1, res_fail.stderr)
            self.assertIn("[FAIL] xray run -test failed for migrated", res_fail.stderr)
            self.assertIn("mock-xray-err", res_fail.stderr)
            with open(cfg_p, encoding="utf-8") as f:
                still_legacy = json.load(f)
            self.assertIn("vnext", json.dumps(still_legacy))

            # Passing xray run -test migrates atomically to flat settings with [MIGRATE]
            mock_xray_ok = os.path.join(td, "mock-xray-ok.sh")
            with open(mock_xray_ok, "w", encoding="utf-8", newline="\n") as f:
                f.write("#!/bin/bash\nexit 0\n")
            os.chmod(mock_xray_ok, 0o755)
            script_ok = (
                "set -euo pipefail\n"
                f'STAGE_DIR="{_posix_path(stage_d)}"\n'
                f'XRAY_BIN="{_posix_path(mock_xray_ok)}"\n'
                + patched
            )
            res = subprocess.run([self.bash, "-c", script_ok], capture_output=True, text=True, timeout=15, env=env)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("[MIGRATE] ", res.stdout)
            self.assertIn("VLESS settings.vnext -> flat settings", res.stdout)
            with open(cfg_p, encoding="utf-8") as f:
                migrated = json.load(f)
            self.assertNotIn("vnext", json.dumps(migrated))
            self.assertEqual(migrated["outbounds"][0]["settings"]["flow"], "xtls-rprx-vision")
            self.assertEqual(migrated["outbounds"][0]["settings"]["level"], 0)
            self.assertEqual(migrated["outbounds"][1]["settings"]["encryption"], "none")
            self.assertNotIn("flow", migrated["outbounds"][1]["settings"])
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(cfg_p).st_mode), 0o600)

    def test_interactive_prompts_trim_crlf_and_spaces(self):
        for rel in ("install.sh", "update.sh", "restore.sh"):
            text = _read_repo(rel)
            lines = text.splitlines()
            read_idxs = [i for i, ln in enumerate(lines) if "read -r -p" in ln]
            self.assertTrue(read_idxs, rel)
            for idx in read_idxs:
                next_ln = lines[idx + 1] if idx + 1 < len(lines) else ""
                self.assertIn("_trim_reply", next_ln, f"{rel}:{idx + 1} missing _trim_reply")

            trim_fn = _extract_fn(text, "_trim_reply")
            for raw_py, expected in (
                (r"y\r\n", "ACCEPT"),
                (r" Y \r \n", "ACCEPT"),
                (r"\tyes\r\n", "ACCEPT"),
                (r"n\r\n", "REJECT"),
                (r" \r \n", "REJECT"),
            ):
                script = (
                    "set -euo pipefail\n"
                    + trim_fn
                    + f'\nIFS= read -r ans < <(printf "{raw_py}")\n'
                    'ans=$(_trim_reply "${ans:-}")\n'
                    'case "${ans:-}" in\n'
                    '  [yY]|[yY][eE][sS]) echo ACCEPT ;;\n'
                    '  *) echo REJECT ;;\n'
                    'esac\n'
                )
                res = subprocess.run([self.bash, "-c", script], capture_output=True, text=True, timeout=10)
                self.assertEqual(res.returncode, 0, f"{rel} {raw_py}: {res.stderr}")
                self.assertEqual(res.stdout.strip(), expected, f"{rel} {raw_py}")

    def test_install_sh_dry_run_no_duplicate_dropins_and_xray_test_hook(self):
        inst = _read_repo("install.sh")
        self.assertNotIn("JOURNAL_DROPIN_SRC", inst)
        self.assertNotIn('echo "  [SKIP] /etc/systemd/system/wg-quick@wg0.service.d/restart.conf exists"', inst)
        self.assertNotIn('echo "  [SKIP] /etc/systemd/journald.conf.d/00-volatile.conf exists"', inst)
        self.assertIn('"$XRAY_BIN" run -test -c /etc/xray/config.json 2>&1', inst)
        self.assertIn("[WARN] xray run -test failed for /etc/xray/config.json", inst)
        self.assertIn('if [ "$XRAY_CFG_TEST_OK" -eq 0 ]; then', inst)

        # Verify install.sh xray test snippet prints stderr and sets XRAY_CFG_TEST_OK=0 on failure
        m_chk = re.search(r'^(XRAY_CFG_TEST_OK=1\nif \[ -x "\$XRAY_BIN" \].*?^fi)\n', inst, re.S | re.M)
        self.assertIsNotNone(m_chk)
        with tempfile.TemporaryDirectory() as td:
            cfg_p = os.path.join(td, "config.json")
            with open(cfg_p, "w", encoding="utf-8") as f:
                f.write("{}")
            mock_xray = os.path.join(td, "mock-xray.sh")
            with open(mock_xray, "w", encoding="utf-8", newline="\n") as f:
                f.write("#!/bin/bash\necho \"vless address missing\" >&2\nexit 1\n")
            os.chmod(mock_xray, 0o755)
            chk_sh = m_chk.group(1).replace("/etc/xray/config.json", _posix_path(cfg_p))
            script = f'set -euo pipefail\nXRAY_BIN="{_posix_path(mock_xray)}"\nXRAY_TEMP_GOMEMLIMIT="24MiB"\n{chk_sh}\necho "OK=$XRAY_CFG_TEST_OK"\n'
            res = subprocess.run([self.bash, "-c", script], capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("OK=0", res.stdout)
            self.assertIn("vless address missing", res.stderr)

        # Run real install.sh --dry-run on POSIX (or when sha256sum/awk/etc. exist)
        if os.name == "posix" and shutil.which("sha256sum"):
            for profile, exp_vol in (("standard", 0), ("low-mem", 1)):
                res = subprocess.run(
                    [self.bash, os.path.join(REPO_ROOT, "install.sh"), "--dry-run", "--profile", profile],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
                self.assertEqual(res.stdout.count("wg-quick@wg0.service.d/restart.conf"), 1, res.stdout)
                self.assertEqual(res.stdout.count("journald.conf.d/00-volatile.conf"), exp_vol, res.stdout)

    def test_batch5a_vless_vpn_route_and_bot_ext_fixes(self):
        # vpn-route.sh killswitch guard and ts-forward < ACCEPT check
        vr = _read_repo("etc/wireguard/vpn-route.sh")
        self.assertIn("VPN_KILLSWITCH_ACTIVE=0", vr)
        self.assertIn("(!pts || (cts==1 && pts<pa))", vr)

        # _parse_vless_uri: tcp+headerType=http, grpc+mode=multi, invalid extra -> None
        http_u = bot_ext._parse_vless_uri(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443"
            "?type=tcp&headerType=http&host=cdn.example.invalid&path=/a,/b&security=tls#t1"
        )
        self.assertIsNotNone(http_u)
        self.assertEqual(
            http_u["outbound"]["streamSettings"]["tcpSettings"]["header"]["request"]["path"],
            ["/a", "/b"],
        )
        self.assertEqual(
            http_u["outbound"]["streamSettings"]["tcpSettings"]["header"]["request"]["headers"]["Host"],
            ["cdn.example.invalid"],
        )
        grpc_u = bot_ext._parse_vless_uri(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443"
            "?type=grpc&mode=multi&serviceName=svc&security=tls#g1"
        )
        self.assertIsNotNone(grpc_u)
        self.assertTrue(grpc_u["outbound"]["streamSettings"]["grpcSettings"]["multiMode"])
        bad_extra = bot_ext._parse_vless_uri(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443"
            "?type=xhttp&security=tls&extra={broken#x1"
        )
        self.assertIsNone(bad_extra)

        # _extract_xray_json_nodes accepts case-insensitive protocol
        raw_json = json.dumps({
            "remarks": "CI",
            "outbounds": [{
                "protocol": "VLESS",
                "settings": {"address": "1.2.3.4", "port": 443, "id": "11111111-2222-3333-4444-555555555555", "encryption": "none"},
                "streamSettings": {"network": "splithttp", "security": "tls", "splithttpSettings": {"path": "/sh"}},
            }],
        })
        nodes = bot_ext._extract_xray_json_nodes(raw_json)
        self.assertEqual(len(nodes), 1)
        self.assertEqual(bot_ext._node_endpoint_key(nodes[0]), ("1.2.3.4", 443, "splithttp", "/sh"))

        # _migrate_vless_outbound_vnext_to_flat prioritizes flat keys like _read_vless_settings
        ob_mix = {
            "protocol": "vless",
            "settings": {
                "address": "1.2.3.20",
                "id": "11111111-2222-3333-4444-555555555555",
                "vnext": [{"address": "1.2.3.99", "port": 8443, "users": [{"id": "22222222-2222-3333-4444-555555555555", "encryption": "none"}]}],
            },
        }
        rs = bot_ext._read_vless_settings(ob_mix)
        self.assertEqual(rs["address"], "1.2.3.20")
        self.assertEqual(rs["port"], 8443)
        self.assertTrue(bot_ext._migrate_vless_outbound_vnext_to_flat(ob_mix))
        self.assertEqual(ob_mix["settings"]["address"], "1.2.3.20")
        self.assertEqual(ob_mix["settings"]["port"], 8443)
        self.assertEqual(ob_mix["settings"]["id"], "11111111-2222-3333-4444-555555555555")

        # _sanitize_download_settings caches DNS lookup within _sub_dns_budget
        ds = {"address": "cache-test.invalid-test.org", "port": 443, "security": "tls", "network": "tcp"}
        with bot_ext._sub_dns_budget(budget_sec=5.0), \
             mock.patch.object(bot_ext.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("1.2.3.5", 0))]) as m_dns:
            self.assertIsNotNone(bot_ext._sanitize_download_settings(ds))
            self.assertIsNotNone(bot_ext._sanitize_download_settings(ds))
        self.assertEqual(m_dns.call_count, 1)

        # _validate_github_release_url rejects .. traversal
        self.assertEqual(
            bot_ext._validate_github_release_url("https://github.com/acme/gw/releases/../../other/repo", "https://github.com/acme/gw/"),
            "",
        )
        self.assertEqual(
            bot_ext._validate_github_release_url("https://github.com/acme/gw/releases/%2e%2e/other", "https://github.com/acme/gw/"),
            "",
        )

        # _build_github_curl_stdin rejects control chars < 0x20 and 0x7F
        for ch in ("\x07", "\x1b", "\x7f", "\t"):
            with self.assertRaises(ValueError):
                bot_ext._build_github_curl_stdin(f"ghp_abc{ch}def")

        # _load_project_update_env lets /etc/default/tg-bot override /etc/tg-bot.env even with empty value
        with mock.patch("os.path.isfile", side_effect=lambda p: p in (bot_ext.PROJECT_UPDATE_ENV_ALT, bot_ext.TG_BOT_ENV)), \
             mock.patch.object(bot_ext, "load_env_file", side_effect=[{"VPNPI_GIT_TOKEN": "old"}, {"VPNPI_GIT_TOKEN": ""}]):
            env_res = bot_ext._load_project_update_env()
        self.assertEqual(env_res["VPNPI_GIT_TOKEN"], "")

        # _bin_update_proxy_candidates puts proxies before None in Xray-All mode
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True):
            cands = bot_ext._bin_update_proxy_candidates()
        self.assertEqual(cands[-1], None)
        self.assertIn(bot_ext.AI_FAST_SOCKS, cands[:2])

        # smoke_probe marks wg0 as warn in Xray-All mode when wg0 probe fails
        with mock.patch.object(bot_ext, "_lan_if_name", return_value="eth0"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "_run_out", return_value=""), \
             mock.patch.object(bot_ext, "_dns_udp_probe", return_value=(True, 5, "OK")), \
             mock.patch.object(bot_ext, "_curl_smoke_probe", side_effect=lambda url, **kw: (False, 100, "000") if kw.get("interface") == "wg0" else (True, 50, "204")), \
             mock.patch.object(bot_ext, "_check_route_ru", return_value={"id": "route_ru", "name": "RU", "ok": True, "ms": 1, "code": "OK"}), \
             mock.patch.object(bot_ext, "_check_route_world", return_value={"id": "route_world", "name": "W", "ok": True, "ms": 1, "code": "OK"}), \
             mock.patch.object(bot_ext, "_check_route_ai", return_value={"id": "route_ai", "name": "AI", "ok": True, "ms": 1, "code": "OK"}), \
             mock.patch.object(bot_ext, "_check_route_ipv6", return_value={"id": "route_ipv6", "name": "V6", "ok": True, "ms": 1, "code": "OK"}):
            sp_res = bot_ext.smoke_probe()
        wg_item = next(x for x in sp_res if x["id"] == "wg0")
        self.assertTrue(wg_item["ok"])
        self.assertEqual(wg_item["status"], "warn")
        self.assertEqual(wg_item["code"], "WARN")
        self.assertIn("выключен (идёт Xray)", wg_item["detail"])

        # swap_wg calls _validate_wg_profile_strict and rejects IPv6
        msgs = []
        v6_wg = "[Interface]\nPrivateKey = A\nAddress = 10.0.0.2/32, fd00::2/128\n[Peer]\nPublicKey = B\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
        bot_ext.swap_wg(v6_wg, msgs.append, lambda: "WG")
        self.assertTrue(msgs and "IPv6" in msgs[0])

        # rollback_xray deletes stale meta when outbound changed even if tag still exists
        with tempfile.TemporaryDirectory() as td:
            cfg_p = os.path.join(td, "config.json")
            bak_p = cfg_p + ".bak"
            meta_best = os.path.join(td, "ai-best-meta.json")
            meta_fast = os.path.join(td, "ai-fast-meta.json")
            meta_tg = os.path.join(td, "ai-tg-meta.json")
            old_cfg = {"inbounds": [{}], "outbounds": [_flat_vless_ob("best", "203.0.113.1"), _flat_vless_ob("fast", "203.0.113.2")]}
            bak_cfg = {"inbounds": [{}], "outbounds": [_flat_vless_ob("best", "203.0.113.9"), _flat_vless_ob("fast", "203.0.113.2")]}
            for path, data in ((cfg_p, old_cfg), (bak_p, bak_cfg), (meta_best, {"remark": "OldBest"}), (meta_fast, {"remark": "SameFast"}), (meta_tg, {"tg1": {"remark": "OldTG"}})):
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(data, f)
            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_p), \
                 mock.patch.object(bot_ext, "AI_BEST_META_FILE", meta_best), \
                 mock.patch.object(bot_ext, "AI_FAST_META_FILE", meta_fast), \
                 mock.patch.object(bot_ext, "AI_TG_META_FILE", meta_tg), \
                 mock.patch.object(bot_ext, "_validate_xray_cfg_text", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=lambda p, c, **kw: open(p, "w", encoding="utf-8").write(c)), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stderr="")):
                ok_rb, _ = bot_ext.rollback_xray()
            self.assertTrue(ok_rb)
            self.assertFalse(os.path.exists(meta_best))
            self.assertTrue(os.path.exists(meta_fast))
            self.assertFalse(os.path.exists(meta_tg))


if __name__ == "__main__":
    unittest.main()
