import importlib.util
import io
import json
import os
import subprocess as sp
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

os.environ.setdefault("TG_BOT_TOKEN", "123456:TEST_TOKEN")
os.environ.setdefault("TG_ADMIN_ID", "99999999")
os.environ.setdefault("DASH_PIN", "654321")

import bot_ext  # noqa: E402


def _load_mod(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(OPT_DIR, filename))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tg_bot = _load_mod("tg_bot_selfupd_mod", "tg-bot.py")
pi_dash = _load_mod("pi_dash_selfupd_mod", "pi-dash.py")


def _make_tar_gz(path, entries):
    """Создаёт tar.gz: entries = [(name, type_char, content_or_link, mode)]."""
    with tarfile.open(path, "w:gz") as tf:
        for name, kind, data, mode in entries:
            ti = tarfile.TarInfo(name=name)
            ti.mode = mode
            if kind == "d":
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            elif kind == "s":
                ti.type = tarfile.SYMTYPE
                ti.linkname = data
                tf.addfile(ti)
            elif kind == "f":
                ti.type = tarfile.FIFOTYPE
                tf.addfile(ti)
            else:
                raw = data.encode("utf-8") if isinstance(data, str) else data
                ti.size = len(raw)
                tf.addfile(ti, io.BytesIO(raw))


class _FakeReq:
    def settimeout(self, _t):
        pass


def _dash_call(method, path, headers=None, body=None, is_tls=True):
    h = object.__new__(pi_dash.H)
    h.command = method
    h.path = path
    h.headers = {k: v for k, v in (headers or {}).items()}
    h.headers.setdefault("Host", "192.168.1.2:443" if is_tls else "192.168.1.2:8888")
    raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
    if raw_body and "Content-Length" not in h.headers:
        h.headers["Content-Length"] = str(len(raw_body))
    h.rfile = io.BytesIO(raw_body)
    h.wfile = io.BytesIO()
    h.client_address = ("192.168.1.50", 50000)
    h.request = _FakeReq()
    h.connection = mock.Mock()
    h._status = None
    h._is_tls_request = lambda: is_tls
    h.send_response = lambda code, *_a: setattr(h, "_status", code)
    h.send_header = lambda *_a: None
    h.end_headers = lambda: None
    if method == "GET":
        h.do_GET()
    else:
        h.do_POST()
    data = h.wfile.getvalue()
    return h._status, json.loads(data.decode("utf-8")) if data else None


class TestProjectSelfUpdate(unittest.TestCase):
    def setUp(self):
        with bot_ext._project_update_lock:
            bot_ext._project_update_cache = None
            bot_ext._project_update_cache_ts = 0.0
            bot_ext._project_update_last_force_ts = 0.0
        with bot_ext._bin_update_lock:
            bot_ext._bin_update_notified_mem = {}
        self._orig_tls = pi_dash._tls_active
        self._orig_demo = pi_dash.DASH_HTTP_DEMO
        self._orig_auth_get = pi_dash.DASH_REQUIRE_AUTH_GET
        self._orig_pin = pi_dash._get_dash_pin()
        pi_dash._tls_active = True
        pi_dash.DASH_HTTP_DEMO = False
        pi_dash.DASH_REQUIRE_AUTH_GET = False
        pi_dash._set_dash_pin("654321")

    def tearDown(self):
        pi_dash._tls_active = self._orig_tls
        pi_dash.DASH_HTTP_DEMO = self._orig_demo
        pi_dash.DASH_REQUIRE_AUTH_GET = self._orig_auth_get
        pi_dash._set_dash_pin(self._orig_pin)

    def test_validate_repo_ref_and_url(self):
        self.assertEqual(bot_ext._validate_project_repo("acme/gw-tool"), "acme/gw-tool")
        for bad in ("", "acme", "acme/a/b", "../evil", "acme/..", "acme/repo;id", "acme/repo?x=1"):
            self.assertEqual(bot_ext._validate_project_repo(bad), "", msg=bad)

        self.assertEqual(bot_ext._validate_project_ref("feat/dash-ui"), "feat/dash-ui")
        self.assertEqual(bot_ext._validate_project_ref("v2.0.1"), "v2.0.1")
        for bad in ("", "/main", "main/", "a//b", "a/../b", "main@{1}", "main.lock", "a;rm"):
            self.assertEqual(bot_ext._validate_project_ref(bad), "", msg=bad)

        self.assertEqual(
            bot_ext._validate_project_github_url("https://github.com/acme/gw-tool/releases/tag/v2.0.1", "acme/gw-tool"),
            "https://github.com/acme/gw-tool/releases/tag/v2.0.1",
        )
        for bad in (
            "http://github.com/acme/gw-tool/releases/tag/v2.0.1",
            "https://evil.example/acme/gw-tool/releases/tag/v2.0.1",
            "https://github.com/other/gw-tool/releases/tag/v2.0.1",
            "https://user:pass@github.com/acme/gw-tool/releases/tag/v2.0.1",
        ):
            self.assertEqual(bot_ext._validate_project_github_url(bad, "acme/gw-tool"), "", msg=bad)

    def test_token_sent_via_stdin_never_argv_and_redacted(self):
        secret = "ghp_SUPERSECRET123456"
        seen = {}
        raw_ok = 'HTTP/2 200\r\n\r\n{"tag_name":"v2.1.0","html_url":"https://github.com/acme/gw/releases/tag/v2.1.0"}'

        def fake_curl(cmd, stdin_text, **_kw):
            seen["cmd"] = list(cmd)
            seen["stdin"] = stdin_text
            return (0, raw_ok, "")

        with mock.patch.object(bot_ext, "_bin_update_proxy_candidates", return_value=[None]), \
             mock.patch.object(bot_ext, "_run_curl_sub_bounded", side_effect=fake_curl):
            res = bot_ext._fetch_github_json("https://api.github.com/repos/acme/gw/releases/latest", token=secret)
        self.assertTrue(res["ok"])
        self.assertIn("-K", seen["cmd"])
        self.assertIn("-", seen["cmd"])
        self.assertNotIn(secret, " ".join(seen["cmd"]))
        self.assertNotIn("Authorization", " ".join(seen["cmd"]))
        self.assertIn(f'header = "Authorization: Bearer {secret}"', seen["stdin"])

        # Token must be stripped from stderr errors
        with mock.patch.object(bot_ext, "_bin_update_proxy_candidates", return_value=[None]), \
             mock.patch.object(bot_ext, "_run_curl_sub_bounded", return_value=(22, "", f"boom {secret}")):
            err = bot_ext._fetch_github_json("https://api.github.com/repos/acme/gw/releases/latest", token=secret)
        self.assertFalse(err["ok"])
        self.assertNotIn(secret, err["error"])

        # Tarball download also keeps token out of argv
        tar_seen = {}
        with tempfile.TemporaryDirectory() as td:
            dst = os.path.join(td, "pkg.tar.gz")

            def fake_run(cmd, input=None, **_kw):
                tar_seen["cmd"] = list(cmd)
                tar_seen["input"] = input
                with open(dst, "wb") as f:
                    f.write(b"fake")
                return mock.Mock(returncode=0, stdout=b"200", stderr=b"")

            with mock.patch.object(bot_ext, "_bin_update_proxy_candidates", return_value=[None]), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
                ok_dl, _err = bot_ext._download_github_tarball(
                    "https://api.github.com/repos/acme/gw/tarball/v2.1.0", dst, token=secret
                )
        self.assertTrue(ok_dl)
        self.assertIn("-K", tar_seen["cmd"])
        self.assertNotIn(secret, " ".join(tar_seen["cmd"]))
        self.assertIn(secret.encode("utf-8"), tar_seen["input"])

    def test_safe_extract_blocks_traversal_symlinks_and_fifo(self):
        with tempfile.TemporaryDirectory() as td:
            out_dir = os.path.join(td, "ext")
            # Valid tarball strips top-level prefix and sets update.sh +x
            good = os.path.join(td, "good.tar.gz")
            _make_tar_gz(good, [
                ("acme-gw-abc123/", "d", "", 0o755),
                ("acme-gw-abc123/update.sh", "r", "#!/bin/bash\necho ok\n", 0o644),
                ("acme-gw-abc123/VERSION", "r", "2.1.0\n", 0o644),
            ])
            ush = bot_ext._safe_extract_github_tarball(good, out_dir)
            self.assertTrue(os.path.isfile(ush))
            self.assertTrue(os.path.isfile(os.path.join(out_dir, "VERSION")))

            bad_cases = [
                ("traversal", [("acme-gw-1/../evil.sh", "r", "bad", 0o644)]),
                ("abs_path", [("/etc/passwd", "r", "bad", 0o644)]),
                ("symlink_escape", [("acme-gw-1/upd", "s", "../../outside", 0o777)]),
                ("abs_symlink", [("acme-gw-1/upd", "s", "/etc/shadow", 0o777)]),
                ("fifo", [("acme-gw-1/pipe", "f", "", 0o644)]),
                ("no_update_sh", [("acme-gw-1/README.md", "r", "hi", 0o644)]),
            ]
            for label, entries in bad_cases:
                p = os.path.join(td, f"{label}.tar.gz")
                _make_tar_gz(p, entries)
                with self.assertRaises(ValueError, msg=label):
                    bot_ext._safe_extract_github_tarball(p, out_dir)

    def test_check_project_update_modes_cache_and_http_errors(self):
        # Unconfigured
        with mock.patch.object(bot_ext, "_load_project_update_env", return_value={}), \
             mock.patch.object(bot_ext, "_load_installed_env", return_value={}):
            u = bot_ext.check_project_update()
        self.assertFalse(u["configured"])
        self.assertEqual(u["status"], "unconfigured")

        # Releases mode + TTL cache + force cooldown
        env_rel = {"VPNPI_GIT_REPO": "acme/gw", "VPNPI_GIT_MODE": "releases"}
        inst_rel = {"VPNPI_INSTALLED_VERSION": "2.0.0"}
        raw_rel = 'HTTP/2 200\r\n\r\n{"tag_name":"v2.1.0","html_url":"https://github.com/acme/gw/releases/tag/v2.1.0","published_at":"2026-12-25T10:00:00Z"}'
        with mock.patch.object(bot_ext, "_load_project_update_env", return_value=env_rel), \
             mock.patch.object(bot_ext, "_load_installed_env", return_value=inst_rel), \
             mock.patch.object(bot_ext, "_bin_update_proxy_candidates", return_value=[None]), \
             mock.patch.object(bot_ext, "_run_curl_sub_bounded", return_value=(0, raw_rel, "")) as m_curl, \
             mock.patch.object(bot_ext.time, "monotonic", return_value=500.0):
            r1 = bot_ext.check_project_update(force=False)
            self.assertEqual(r1["status"], "update_available")
            self.assertEqual(r1["latest_version"], "v2.1.0")
            self.assertEqual(m_curl.call_count, 1)
            r2 = bot_ext.check_project_update(force=False)
            self.assertTrue(r2["cached"])
            self.assertEqual(m_curl.call_count, 1)
            bot_ext.check_project_update(force=True)
            self.assertEqual(m_curl.call_count, 2)
            r4 = bot_ext.check_project_update(force=True)
            self.assertTrue(r4["cooldown"])
            self.assertEqual(m_curl.call_count, 2)

        # Branch mode + SHA match vs update_available
        with bot_ext._project_update_lock:
            bot_ext._project_update_cache = None
        env_br = {"VPNPI_GIT_REPO": "acme/gw", "VPNPI_GIT_MODE": "branch", "VPNPI_GIT_REF": "feat/test"}
        raw_br = 'HTTP/2 200\r\n\r\n{"sha":"abcdef1234567890","html_url":"https://github.com/acme/gw/commit/abcdef1234567890","commit":{"committer":{"date":"2026-12-25T11:00:00Z"}}}'
        with mock.patch.object(bot_ext, "_load_project_update_env", return_value=env_br), \
             mock.patch.object(bot_ext, "_load_installed_env", return_value={"VPNPI_INSTALLED_SHA": "abcdef123456"}), \
             mock.patch.object(bot_ext, "_bin_update_proxy_candidates", return_value=[None]), \
             mock.patch.object(bot_ext, "_run_curl_sub_bounded", return_value=(0, raw_br, "")):
            rb = bot_ext.check_project_update(force=True)
        self.assertEqual(rb["status"], "up_to_date")
        self.assertEqual(rb["latest_sha"], "abcdef123456")

        # HTTP 401/403/404/429 stop immediately with readable errors
        for code in (401, 403, 404, 429):
            with mock.patch.object(bot_ext, "_bin_update_proxy_candidates", return_value=[None, "socks5h://127.0.0.1:10808"]), \
                 mock.patch.object(bot_ext, "_run_curl_sub_bounded", return_value=(0, f"HTTP/2 {code}\r\n\r\n{{}}", "")) as m_c:
                er = bot_ext._fetch_github_json("https://api.github.com/repos/acme/gw/releases/latest")
            self.assertFalse(er["ok"])
            self.assertIn(str(code), er["error"])
            self.assertEqual(m_c.call_count, 1)

    def test_prepare_apply_ttl_and_pop_result(self):
        with tempfile.TemporaryDirectory() as td:
            tar_p = os.path.join(td, "upd.tar.gz")
            ext_d = os.path.join(td, "upd")
            prep_f = os.path.join(td, "prep.json")
            res_f = os.path.join(td, "res.json")

            def fake_dl(_url, dst, token="", timeout=60):
                _make_tar_gz(dst, [
                    ("acme-gw-v2.1.0/", "d", "", 0o755),
                    ("acme-gw-v2.1.0/update.sh", "r", "#!/bin/bash\necho plan\n", 0o755),
                    ("acme-gw-v2.1.0/VERSION", "r", "2.1.0\n", 0o644),
                    ("acme-gw-v2.1.0/versions.env", "r", "ADGUARD_VERSION=v1.0.4\nXRAY_VERSION=v26.12.22\n", 0o644),
                ])
                return True, ""

            def fake_write(path, content, mode=0o600, root_own=True):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(content)

            fake_cfg = {
                "configured": True, "repo": "acme/gw", "mode": "releases", "ref": "main",
                "token": "", "error": "", "installed_version": "2.0.0", "installed_sha": None,
            }
            fake_upd = {
                "configured": True, "mode": "releases", "repo": "acme/gw", "ref": "v2.1.0",
                "latest_version": "v2.1.0", "latest_sha": "", "status": "update_available",
            }
            with mock.patch.object(bot_ext, "PROJECT_UPD_TARBALL", tar_p), \
                 mock.patch.object(bot_ext, "PROJECT_UPD_DIR", ext_d), \
                 mock.patch.object(bot_ext, "PROJECT_PREP_FILE", prep_f), \
                 mock.patch.object(bot_ext, "PROJECT_RESULT_FILE", res_f), \
                 mock.patch.object(bot_ext, "_load_project_update_config", return_value=fake_cfg), \
                 mock.patch.object(bot_ext, "check_project_update", return_value=fake_upd), \
                 mock.patch.object(bot_ext, "_download_github_tarball", side_effect=fake_dl), \
                 mock.patch.object(bot_ext, "_get_local_agh_version", return_value="v1.0.3"), \
                 mock.patch.object(bot_ext, "_get_local_xray_version", return_value="v26.12.22"), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=fake_write), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="Planned changes:\n  [UPDATE] /opt/bot_ext.py\n")):
                prep = bot_ext.prepare_project_update()
            self.assertTrue(prep["ok"])
            self.assertTrue(prep["bins_changed"])
            self.assertIn("Planned changes", prep["preview"])
            self.assertTrue(os.path.isfile(prep_f))

            # Apply invokes systemd-run with --unit=vpnpi-self-update --collect --no-block
            sr_cmds = []
            with mock.patch.object(bot_ext, "PROJECT_UPD_TARBALL", tar_p), \
                 mock.patch.object(bot_ext, "PROJECT_UPD_DIR", ext_d), \
                 mock.patch.object(bot_ext, "PROJECT_PREP_FILE", prep_f), \
                 mock.patch.object(bot_ext, "PROJECT_RESULT_FILE", res_f), \
                 mock.patch.object(bot_ext.shutil, "which", return_value="/usr/bin/systemd-run"), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=lambda cmd, **_kw: (sr_cmds.append(cmd), mock.Mock(returncode=0, stdout="", stderr=""))[1]):
                ap = bot_ext.apply_prepared_project_update(upgrade_bins=True)
            self.assertTrue(ap["ok"])
            self.assertIn("--unit=vpnpi-self-update", sr_cmds[0])
            self.assertIn("--collect", sr_cmds[0])
            self.assertIn("--no-block", sr_cmds[0])
            self.assertIn("--setenv=VPNPI_INSTALL_VERSION=v2.1.0", sr_cmds[0])
            self.assertEqual(sr_cmds[0][-1], "1")

            # Expired prep package is rejected and cleaned up
            with open(prep_f, encoding="utf-8") as f:
                stale = json.load(f)
            stale["prepared_at"] = int(time.time()) - 2000
            with open(prep_f, "w", encoding="utf-8") as f:
                json.dump(stale, f)
            with mock.patch.object(bot_ext, "PROJECT_UPD_TARBALL", tar_p), \
                 mock.patch.object(bot_ext, "PROJECT_UPD_DIR", ext_d), \
                 mock.patch.object(bot_ext, "PROJECT_PREP_FILE", prep_f), \
                 mock.patch.object(bot_ext.shutil, "which", return_value="/usr/bin/systemd-run"):
                exp = bot_ext.apply_prepared_project_update(upgrade_bins=False)
            self.assertFalse(exp["ok"])
            self.assertFalse(os.path.exists(prep_f))

            # pop_self_update_result returns escaped HTML and removes file atomically
            with open(res_f, "w", encoding="utf-8") as f:
                json.dump({"ok": False, "rc": 1, "version": "v2.1.0", "sha": "", "upgrade_bins": False, "output_tail": "<boom>"}, f)
            with mock.patch.object(bot_ext, "PROJECT_RESULT_FILE", res_f):
                rep = bot_ext.pop_self_update_result()
                rep2 = bot_ext.pop_self_update_result()
            self.assertIn("автооткат", rep)
            self.assertIn("&lt;boom&gt;", rep)
            self.assertNotIn("<boom>", rep)
            self.assertIsNone(rep2)
            self.assertFalse(os.path.exists(res_f))

    def test_bin_updates_tick_deduplicates_project_alert(self):
        with tempfile.TemporaryDirectory() as td:
            nf = os.path.join(td, "notified.json")

            def fake_write(path, content, mode=0o600, root_own=True):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(content)

            bin_ok = {
                "checked_at": 1700000000, "cached": False, "cooldown": False,
                "adguard": {"status": "up_to_date"}, "xray": {"status": "up_to_date"},
            }
            p1 = {
                "configured": True, "mode": "branch", "repo": "acme/gw", "ref": "main",
                "installed_sha": "1111111", "latest_sha": "2222222", "status": "update_available",
                "url": "https://github.com/acme/gw/commit/2222222", "published_at": "2026-12-25", "error": "",
            }
            p2 = dict(p1, latest_sha="3333333", url="https://github.com/acme/gw/commit/3333333")
            with mock.patch.object(bot_ext, "BIN_UPDATE_NOTIFIED_FILE", nf), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=fake_write), \
                 mock.patch.object(bot_ext, "check_bin_updates", return_value=bin_ok), \
                 mock.patch.object(bot_ext, "check_project_update", side_effect=[p1, p1, p2]):
                a1 = bot_ext.bin_updates_tick()
                a2 = bot_ext.bin_updates_tick()
                a3 = bot_ext.bin_updates_tick()
            self.assertIn("2222222", a1)
            self.assertIsNone(a2)
            self.assertIn("3333333", a3)

    def test_dash_api_and_bot_callbacks(self):
        # Demo GET /api/updates returns project stub without network calls
        pi_dash.DASH_HTTP_DEMO = True
        with mock.patch.object(bot_ext, "check_project_update") as m_proj:
            st, data = _dash_call("GET", "/api/updates", is_tls=False)
        self.assertEqual(st, 200)
        self.assertEqual(data["project"]["status"], "unconfigured")
        self.assertFalse(data["project"]["configured"])
        m_proj.assert_not_called()

        # Normal GET/POST sanitize project URL strictly
        pi_dash.DASH_HTTP_DEMO = False
        fake_bin = {"checked_at": 100, "cached": False, "cooldown": False, "adguard": {"status": "up_to_date"}, "xray": {"status": "up_to_date"}}
        fake_proj = {
            "configured": True, "mode": "releases", "repo": "acme/gw", "ref": "v2.1.0",
            "installed_version": "2.0.0", "installed_sha": None, "latest_version": "v2.1.0", "latest_sha": None,
            "status": "update_available", "url": "https://evil.example/acme/gw/releases/tag/v2.1.0",
            "published_at": "2026-12-25", "error": "",
        }
        with mock.patch.object(bot_ext, "check_bin_updates", return_value=fake_bin), \
             mock.patch.object(bot_ext, "check_project_update", return_value=fake_proj):
            st2, d2 = _dash_call("GET", "/api/updates", is_tls=True)
            st3, d3 = _dash_call("POST", "/api/updates/check", headers={"X-Auth-Token": "654321"}, body={})
        self.assertEqual(st2, 200)
        self.assertEqual(st3, 200)
        self.assertEqual(d2["project"]["latest_version"], "v2.1.0")
        self.assertEqual(d2["project"]["url"], "")
        self.assertEqual(d3["project"]["status"], "update_available")

        # Manage menu remains 6 rows and bot callbacks handle prep/apply/cancel
        _, mgr_kb = tg_bot.manage_menu_data()
        self.assertEqual(len(mgr_kb), 6)

        edits = []
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: edits.append((mid, t, inline_kb))), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(bot_ext, "prepare_project_update", return_value={"ok": True, "version": "v2.1.0", "preview": "ok", "bins_changed": False}), \
             mock.patch.object(bot_ext, "apply_prepared_project_update", return_value={"ok": True, "version": "v2.1.0", "unit": "vpnpi-self-update"}) as m_ap, \
             mock.patch.object(bot_ext, "cancel_prepared_project_update") as m_cn:
            tg_bot.handle_callback({"id": "1", "from": {"id": tg_bot.ADM}, "data": "act:selfupd:prep", "message": {"message_id": 10}})
            cbs = [b["callback_data"] for row in edits[-1][2] for b in row]
            self.assertEqual(cbs, ["act:selfupd:apply:code", "act:selfupd:apply:bins", "act:selfupd:cancel"])
            tg_bot.handle_callback({"id": "2", "from": {"id": tg_bot.ADM}, "data": "act:selfupd:apply:bins", "message": {"message_id": 10}})
            m_ap.assert_called_once_with(upgrade_bins=True)
            tg_bot.handle_callback({"id": "3", "from": {"id": tg_bot.ADM}, "data": "act:selfupd:cancel", "message": {"message_id": 10}})
            m_cn.assert_called_once()


if __name__ == "__main__":
    unittest.main()
