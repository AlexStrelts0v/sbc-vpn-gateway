import importlib.util
import io
import json
import os
import shutil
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

        # Tarball download streams via Popen, keeps token out of argv, uses O_CREAT|O_EXCL 0600, and enforces hard byte limit
        tar_seen = {}
        with tempfile.TemporaryDirectory() as td:
            dst = os.path.join(td, "pkg.tar.gz")

            class _FakeProc:
                def __init__(self, cmd, payload, hdr_bytes=b"HTTP/2 200\r\n\r\n"):
                    tar_seen["cmd"] = list(cmd)
                    self.stdin = io.BytesIO()
                    self.stdin.close = lambda: tar_seen.setdefault("stdin", self.stdin.getvalue())
                    self.stdout = io.BytesIO(payload)
                    self.stderr = io.BytesIO(b"")
                    self.killed = False
                    if "-D" in cmd:
                        hdr_p = cmd[cmd.index("-D") + 1]
                        with open(hdr_p, "wb") as hf:
                            hf.write(hdr_bytes)

                def kill(self):
                    self.killed = True

                def wait(self, timeout=None):
                    return 0

            with mock.patch.object(bot_ext, "_bin_update_proxy_candidates", return_value=[None]), \
                 mock.patch.object(bot_ext.sp, "Popen", side_effect=lambda cmd, **_kw: _FakeProc(cmd, b"fake-tar")):
                ok_dl, _err = bot_ext._download_github_tarball(
                    "https://api.github.com/repos/acme/gw/tarball/v2.1.0", dst, token=secret
                )
            self.assertTrue(ok_dl)
            self.assertIn("-K", tar_seen["cmd"])
            self.assertIn("-D", tar_seen["cmd"])
            self.assertNotIn(secret, " ".join(tar_seen["cmd"]))
            self.assertIn(secret.encode("utf-8"), tar_seen["stdin"])

            # Oversized stream exceeding _PROJECT_TARBALL_MAX_BYTES is killed and removed
            dst_big = os.path.join(td, "big.tar.gz")
            big_proc = []
            with mock.patch.object(bot_ext, "_bin_update_proxy_candidates", return_value=[None]), \
                 mock.patch.object(bot_ext, "_PROJECT_TARBALL_MAX_BYTES", 100), \
                 mock.patch.object(
                     bot_ext.sp, "Popen",
                     side_effect=lambda cmd, **_kw: (big_proc.append(_FakeProc(cmd, b"A" * 500)), big_proc[-1])[1],
                 ):
                ok_big, err_big = bot_ext._download_github_tarball(
                    "https://api.github.com/repos/acme/gw/tarball/v2.1.0", dst_big, token=secret
                )
            self.assertFalse(ok_big)
            self.assertTrue(big_proc[0].killed)
            self.assertIn("15 МБ", err_big)
            self.assertFalse(os.path.exists(dst_big))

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
                ("rel_symlink", [("acme-gw-1/upd", "s", "update.sh", 0o777)]),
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
            # Hardlink is also forbidden
            hl_p = os.path.join(td, "hardlink.tar.gz")
            with tarfile.open(hl_p, "w:gz") as tf:
                ti = tarfile.TarInfo(name="acme-gw-1/update.sh")
                raw = b"#!/bin/bash\n"
                ti.size = len(raw)
                tf.addfile(ti, io.BytesIO(raw))
                hl = tarfile.TarInfo(name="acme-gw-1/link.sh")
                hl.type = tarfile.LNKTYPE
                hl.linkname = "acme-gw-1/update.sh"
                tf.addfile(hl)
            with self.assertRaises(ValueError, msg="hardlink"):
                bot_ext._safe_extract_github_tarball(hl_p, out_dir)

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
        self.assertEqual(rb["latest_sha"], "abcdef1234567890")
        self.assertIn("abcdef123456", bot_ext.format_project_update_html(rb))
        self.assertNotIn("abcdef1234567890", bot_ext.format_project_update_html(rb))

        # HTTP 401/404 stop immediately; 403/429 try next proxy candidate
        for code, exp_calls in ((401, 1), (404, 1), (403, 2), (429, 2)):
            with mock.patch.object(bot_ext, "_bin_update_proxy_candidates", return_value=[None, "socks5h://127.0.0.1:10808"]), \
                 mock.patch.object(bot_ext, "_run_curl_sub_bounded", return_value=(0, f"HTTP/2 {code}\r\n\r\n{{}}", "")) as m_c:
                er = bot_ext._fetch_github_json("https://api.github.com/repos/acme/gw/releases/latest")
            self.assertFalse(er["ok"])
            self.assertIn(str(code), er["error"])
            self.assertEqual(m_c.call_count, exp_calls)

        # Error cache TTL is 60s (not 900s), token_fp invalidates cache, and status is recomputed on hit
        with bot_ext._project_update_lock:
            bot_ext._project_update_cache = None
            bot_ext._project_update_cache_ts = 0.0
            bot_ext._project_update_last_force_ts = 0.0
        with mock.patch.object(bot_ext, "_load_project_update_env", return_value=env_rel), \
             mock.patch.object(bot_ext, "_load_installed_env", return_value=inst_rel), \
             mock.patch.object(bot_ext, "_bin_update_proxy_candidates", return_value=[None]), \
             mock.patch.object(bot_ext, "_run_curl_sub_bounded", return_value=(0, "HTTP/2 500\r\n\r\n{}", "")) as m_err, \
             mock.patch.object(bot_ext.time, "monotonic", side_effect=[100.0, 100.0, 130.0, 165.0, 165.0]):
            e1 = bot_ext.check_project_update(force=False)
            self.assertEqual(e1["status"], "unknown")
            e2 = bot_ext.check_project_update(force=False)
            self.assertTrue(e2["cached"])
            self.assertEqual(m_err.call_count, 1)
            e3 = bot_ext.check_project_update(force=False)
            self.assertFalse(e3["cached"])
            self.assertEqual(m_err.call_count, 2)

        # Cache hit recomputes status when installed_version changes on disk
        with bot_ext._project_update_lock:
            bot_ext._project_update_cache = None
            bot_ext._project_update_cache_ts = 0.0
            bot_ext._project_update_last_force_ts = 0.0
        with mock.patch.object(bot_ext, "_bin_update_proxy_candidates", return_value=[None]), \
             mock.patch.object(bot_ext, "_run_curl_sub_bounded", return_value=(0, raw_rel, "")) as m_hit, \
             mock.patch.object(bot_ext.time, "monotonic", return_value=500.0):
            with mock.patch.object(bot_ext, "_load_project_update_env", return_value=env_rel), \
                 mock.patch.object(bot_ext, "_load_installed_env", return_value={"VPNPI_INSTALLED_VERSION": "2.0.0"}):
                h1 = bot_ext.check_project_update(force=False)
            with mock.patch.object(bot_ext, "_load_project_update_env", return_value=env_rel), \
                 mock.patch.object(bot_ext, "_load_installed_env", return_value={"VPNPI_INSTALLED_VERSION": "2.1.0"}):
                h2 = bot_ext.check_project_update(force=False)
            with mock.patch.object(bot_ext, "_load_project_update_env", return_value=dict(env_rel, VPNPI_GIT_TOKEN="ghp_OTHER")), \
                 mock.patch.object(bot_ext, "_load_installed_env", return_value={"VPNPI_INSTALLED_VERSION": "2.1.0"}):
                h3 = bot_ext.check_project_update(force=False)
        self.assertEqual(h1["status"], "update_available")
        self.assertTrue(h2["cached"])
        self.assertEqual(h2["status"], "up_to_date")
        self.assertFalse(h3["cached"])
        self.assertEqual(m_hit.call_count, 2)

        # Invalid tag_name returns error without fallback to cfg["ref"]
        raw_bad_tag = 'HTTP/2 200\r\n\r\n{"tag_name":"v2.1.0;evil","html_url":"https://github.com/acme/gw/releases/tag/v2.1.0"}'
        with mock.patch.object(bot_ext, "_load_project_update_env", return_value=env_rel), \
             mock.patch.object(bot_ext, "_load_installed_env", return_value=inst_rel), \
             mock.patch.object(bot_ext, "_bin_update_proxy_candidates", return_value=[None]), \
             mock.patch.object(bot_ext, "_run_curl_sub_bounded", return_value=(0, raw_bad_tag, "")):
            bt = bot_ext.check_project_update(force=True)
        self.assertEqual(bt["status"], "unknown")
        self.assertIn("tag_name", bt["error"])

    def test_prepare_apply_ttl_and_pop_result(self):
        with tempfile.TemporaryDirectory() as td:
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

            def fake_sp_prep(cmd, **_kw):
                if cmd[:2] == ["systemctl", "is-active"]:
                    return mock.Mock(returncode=3, stdout="", stderr="")
                return mock.Mock(returncode=0, stdout="Planned changes:\n  [UPDATE] /opt/bot_ext.py\n")

            fake_cfg = {
                "configured": True, "repo": "acme/gw", "mode": "releases", "ref": "main",
                "token": "", "error": "", "installed_version": "2.0.0", "installed_sha": None,
            }
            fake_upd = {
                "configured": True, "mode": "releases", "repo": "acme/gw", "ref": "v2.1.0",
                "latest_version": "v2.1.0", "latest_sha": "", "status": "update_available",
            }
            with mock.patch.object(bot_ext, "_project_upd_root", return_value=os.path.realpath(td)), \
                 mock.patch.object(bot_ext, "PROJECT_PREP_FILE", prep_f), \
                 mock.patch.object(bot_ext, "PROJECT_RESULT_FILE", res_f), \
                 mock.patch.object(bot_ext, "_load_project_update_config", return_value=fake_cfg), \
                 mock.patch.object(bot_ext, "check_project_update", return_value=fake_upd), \
                 mock.patch.object(bot_ext, "_download_github_tarball", side_effect=fake_dl), \
                 mock.patch.object(bot_ext, "_get_local_agh_version", return_value="v1.0.3"), \
                 mock.patch.object(bot_ext, "_get_local_xray_version", return_value="v26.12.22"), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=fake_write), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_sp_prep):
                prep = bot_ext.prepare_project_update()
            self.assertTrue(prep["ok"], prep)
            self.assertTrue(prep["bins_changed"])
            self.assertIn("Planned changes", prep["preview"])
            self.assertTrue(os.path.isfile(prep_f))
            with open(prep_f, encoding="utf-8") as f:
                prep_meta = json.load(f)
            self.assertTrue(os.path.basename(prep_meta["stage_dir"]).startswith("vpnpi-upd-"))

            # prepare_project_update refuses immediately when update status is not update_available
            with mock.patch.object(bot_ext, "PROJECT_PREP_FILE", prep_f), \
                 mock.patch.object(bot_ext, "_load_project_update_config", return_value=fake_cfg), \
                 mock.patch.object(bot_ext, "check_project_update", return_value={"configured": True, "status": "up_to_date", "error": ""}), \
                 mock.patch.object(bot_ext, "_self_update_active", return_value=False), \
                 mock.patch.object(bot_ext, "_download_github_tarball") as m_no_dl:
                no_upd = bot_ext.prepare_project_update()
            self.assertFalse(no_upd["ok"])
            m_no_dl.assert_not_called()

            # Nonce mismatch is rejected without calling systemd-run
            with mock.patch.object(bot_ext, "_project_upd_root", return_value=os.path.realpath(td)), \
                 mock.patch.object(bot_ext, "PROJECT_PREP_FILE", prep_f), \
                 mock.patch.object(bot_ext, "_self_update_active", return_value=False), \
                 mock.patch.object(bot_ext.shutil, "which", return_value="/usr/bin/systemd-run"), \
                 mock.patch.object(bot_ext.sp, "run") as m_bad_sr:
                bad_nonce = bot_ext.apply_prepared_project_update(upgrade_bins=False, expected_prepared_at=prep["prepared_at"] + 9)
            self.assertFalse(bad_nonce["ok"])
            m_bad_sr.assert_not_called()

            # systemd-run failure restores PROJECT_PREP_FILE and removes runner script
            runner_expected = os.path.join(os.path.realpath(prep_meta["stage_dir"]), "vpnpi-self-update-runner.sh")
            with mock.patch.object(bot_ext, "_project_upd_root", return_value=os.path.realpath(td)), \
                 mock.patch.object(bot_ext, "PROJECT_PREP_FILE", prep_f), \
                 mock.patch.object(bot_ext, "_self_update_active", return_value=False), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=fake_write), \
                 mock.patch.object(bot_ext.shutil, "which", return_value="/usr/bin/systemd-run"), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=1, stdout="", stderr="boom")):
                fail_ap = bot_ext.apply_prepared_project_update(upgrade_bins=False, expected_prepared_at=prep["prepared_at"])
            self.assertFalse(fail_ap["ok"])
            self.assertTrue(os.path.isfile(prep_f))
            self.assertFalse(os.path.exists(runner_expected))

            # Apply writes 0700 runner script file (no inline -c, zero '$' in systemd-run argv)
            sr_cmds = []
            prep_exists_during_sr = []
            runner_snapshot = {}

            def fake_sr(cmd, **_kw):
                prep_exists_during_sr.append(os.path.exists(prep_f))
                sr_cmds.append(cmd)
                idx = cmd.index("/bin/bash")
                rp = cmd[idx + 1]
                runner_snapshot["path"] = rp
                runner_snapshot["exists"] = os.path.isfile(rp) and not os.path.islink(rp)
                with open(rp, "rb") as rf:
                    runner_snapshot["raw"] = rf.read()
                runner_snapshot["mode"] = os.stat(rp).st_mode & 0o777
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(bot_ext, "_project_upd_root", return_value=os.path.realpath(td)), \
                 mock.patch.object(bot_ext, "PROJECT_PREP_FILE", prep_f), \
                 mock.patch.object(bot_ext, "PROJECT_RESULT_FILE", res_f), \
                 mock.patch.object(bot_ext, "_self_update_active", return_value=False), \
                 mock.patch.object(bot_ext.shutil, "which", return_value="/usr/bin/systemd-run"), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_sr):
                ap = bot_ext.apply_prepared_project_update(upgrade_bins=True, expected_prepared_at=prep["prepared_at"])
            self.assertTrue(ap["ok"])
            self.assertEqual(prep_exists_during_sr, [False])
            self.assertFalse(os.path.exists(prep_f))
            cmd0 = sr_cmds[0]
            self.assertIn("--unit=vpnpi-self-update", cmd0)
            self.assertIn("--collect", cmd0)
            self.assertIn("--no-block", cmd0)
            self.assertIn("--setenv=VPNPI_INSTALL_VERSION=v2.1.0", cmd0)
            self.assertNotIn("-c", cmd0)
            self.assertFalse(any("$" in arg for arg in cmd0), f"Unexpected '$' in systemd-run argv: {cmd0}")
            self.assertTrue(runner_snapshot["exists"])
            self.assertNotIn(b"\r", runner_snapshot["raw"])
            self.assertTrue(runner_snapshot["raw"].startswith(b"#!/bin/bash\n"))
            if os.name != "nt":
                self.assertEqual(runner_snapshot["mode"], 0o700)
            bash_idx = cmd0.index("/bin/bash")
            self.assertEqual(
                cmd0[bash_idx:],
                [
                    "/bin/bash",
                    runner_expected,
                    runner_expected,
                    os.path.realpath(prep_meta["stage_dir"]),
                    os.path.realpath(prep_meta["dir"]),
                    res_f,
                    "v2.1.0",
                    "",
                    "1",
                ],
            )
            # Clean up snapshot file left by mocked systemd-run before next test step
            self.assertTrue(os.path.isfile(runner_expected))
            os.unlink(runner_expected)

            # Active self-update refuses prepare/apply/cancel
            with mock.patch.object(bot_ext, "_self_update_active", return_value=True):
                self.assertFalse(bot_ext.prepare_project_update()["ok"])
                self.assertFalse(bot_ext.apply_prepared_project_update()["ok"])
                self.assertFalse(bot_ext.cancel_prepared_project_update())

            # Expired prep package is rejected and cleaned up
            stale = dict(prep_meta, prepared_at=int(time.time()) - 2000)
            with open(prep_f, "w", encoding="utf-8") as f:
                json.dump(stale, f)
            with mock.patch.object(bot_ext, "_project_upd_root", return_value=os.path.realpath(td)), \
                 mock.patch.object(bot_ext, "PROJECT_PREP_FILE", prep_f), \
                 mock.patch.object(bot_ext, "_self_update_active", return_value=False), \
                 mock.patch.object(bot_ext.shutil, "which", return_value="/usr/bin/systemd-run"):
                exp = bot_ext.apply_prepared_project_update(upgrade_bins=False)
            self.assertFalse(exp["ok"])
            self.assertFalse(os.path.exists(prep_f))
            self.assertFalse(os.path.exists(prep_meta["stage_dir"]))

            # pop_self_update_result returns escaped & redacted HTML and removes file atomically
            with open(res_f, "w", encoding="utf-8") as f:
                json.dump({
                    "ok": False, "rc": 1, "version": "v2.1.0", "sha": "abcdef1234567890",
                    "upgrade_bins": False, "output_tail": "<boom> ghp_GITSECRET99 123456:TEST_TOKEN",
                }, f)
            with mock.patch.object(bot_ext, "PROJECT_RESULT_FILE", res_f), \
                 mock.patch.object(bot_ext, "_load_project_update_env", return_value={"VPNPI_GIT_TOKEN": "ghp_GITSECRET99"}), \
                 mock.patch.object(bot_ext, "_load_log_redact_context", return_value=({}, ["ghp_GITSECRET99", "123456:TEST_TOKEN"])):
                rep = bot_ext.pop_self_update_result()
                rep2 = bot_ext.pop_self_update_result()
            self.assertIn("автооткат", rep)
            self.assertIn("abcdef123456", rep)
            self.assertNotIn("abcdef1234567890", rep)
            self.assertIn("&lt;boom&gt;", rep)
            self.assertNotIn("ghp_GITSECRET99", rep)
            self.assertNotIn("123456:TEST_TOKEN", rep)
            self.assertIsNone(rep2)
            self.assertFalse(os.path.exists(res_f))

    def test_runner_script_executes_update_sh_writes_result_and_cleans_up(self):
        bash_bin = shutil.which("bash")
        if not bash_bin:
            for cand in (r"C:\Program Files\Git\bin\bash.exe", "/bin/bash", "/usr/bin/bash"):
                if os.path.exists(cand):
                    bash_bin = cand
                    break
        if not bash_bin:
            self.skipTest("bash binary not installed")

        with tempfile.TemporaryDirectory() as td:
            root_real = os.path.realpath(td)
            stage_dir = os.path.join(root_real, "vpnpi-upd-inttest")
            upd_dir = os.path.join(stage_dir, "src")
            os.makedirs(upd_dir, exist_ok=True)
            prep_f = os.path.join(root_real, "prep.json")
            res_f = os.path.join(root_real, "res.json")
            record_f = os.path.join(root_real, "recorded.json")
            fake_bin = os.path.join(root_real, "fakebin")
            os.makedirs(fake_bin, exist_ok=True)
            # Ensure python3 is callable inside Git Bash / minimal PATH
            if os.name == "nt":
                py_fwd = sys.executable.replace("\\", "/")
                py3_shim = os.path.join(fake_bin, "python3")
                with open(py3_shim, "w", encoding="utf-8", newline="\n") as sf:
                    sf.write(f'#!/bin/bash\nexec "{py_fwd}" "$@"\n')
                os.chmod(py3_shim, 0o755)
            else:
                os.symlink(sys.executable, os.path.join(fake_bin, "python3"))

            rec_posix = record_f.replace("\\", "/")
            fake_update = os.path.join(upd_dir, "update.sh")
            with open(fake_update, "w", encoding="utf-8", newline="\n") as uf:
                uf.write(
                    "#!/bin/bash\n"
                    f'python3 - "{rec_posix}" "$VPNPI_INSTALL_SHA" "$VPNPI_INSTALL_REF" "$VPNPI_INSTALL_VERSION" "$@" <<\'PY\'\n'
                    "import json, os, sys\n"
                    "with open(sys.argv[1], 'w', encoding='utf-8') as out:\n"
                    "    json.dump({'cwd': os.getcwd(), 'sha': sys.argv[2], 'ref': sys.argv[3], 'ver': sys.argv[4], 'args': sys.argv[5:]}, out)\n"
                    "PY\n"
                    'echo "update OK token=ghp_FAKEINTEGRATION99"\n'
                )
            os.chmod(fake_update, 0o755)

            meta = {
                "repo": "acme/gw",
                "mode": "releases",
                "ref": "v2.1.0",
                "version": "v2.1.0",
                "sha": "a" * 40,
                "stage_dir": stage_dir,
                "dir": upd_dir,
                "prepared_at": int(time.time()),
            }
            with open(prep_f, "w", encoding="utf-8") as pf:
                json.dump(meta, pf)

            captured = []

            def fake_sr(cmd, **_kw):
                captured.append(cmd)
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(bot_ext, "_project_upd_root", return_value=root_real), \
                 mock.patch.object(bot_ext, "PROJECT_PREP_FILE", prep_f), \
                 mock.patch.object(bot_ext, "PROJECT_RESULT_FILE", res_f), \
                 mock.patch.object(bot_ext, "_self_update_active", return_value=False), \
                 mock.patch.object(bot_ext.shutil, "which", return_value="/usr/bin/systemd-run"), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_sr):
                ap = bot_ext.apply_prepared_project_update(upgrade_bins=True, expected_prepared_at=meta["prepared_at"])

            self.assertTrue(ap["ok"], ap)
            cmd = captured[0]
            self.assertNotIn("-c", cmd)
            self.assertFalse(any("$" in a for a in cmd), cmd)

            env = dict(os.environ)
            env["PATH"] = fake_bin + os.pathsep + env.get("PATH", "")
            for tok in cmd:
                if tok.startswith("--setenv="):
                    k, v = tok[len("--setenv="):].split("=", 1)
                    env[k] = v
            env["VPNPI_GIT_TOKEN"] = "ghp_FAKEINTEGRATION99"

            bash_idx = cmd.index("/bin/bash")
            run_args = [a.replace("\\", "/") for a in cmd[bash_idx + 1:]]
            runner_path = cmd[bash_idx + 1]
            self.assertTrue(os.path.isfile(runner_path))
            proc = sp.run([bash_bin, *run_args], env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

            # Verify update.sh received exact cwd, flags, and VPNPI_INSTALL_* env vars
            with open(record_f, encoding="utf-8") as rf:
                rec = json.load(rf)
            self.assertEqual(os.path.realpath(rec["cwd"]), os.path.realpath(upd_dir))
            self.assertEqual(rec["args"], ["--yes", "--upgrade-bins"])
            self.assertEqual(rec["sha"], "a" * 40)
            self.assertEqual(rec["ref"], "v2.1.0")
            self.assertEqual(rec["ver"], "v2.1.0")

            # Verify result JSON written cleanly and secret redacted
            self.assertTrue(os.path.isfile(res_f))
            with open(res_f, encoding="utf-8") as rf:
                res = json.load(rf)
            self.assertTrue(res["ok"])
            self.assertEqual(res["rc"], 0)
            self.assertEqual(res["version"], "v2.1.0")
            self.assertEqual(res["sha"], "a" * 40)
            self.assertTrue(res["upgrade_bins"])
            self.assertIn("update OK", res["output_tail"])
            self.assertNotIn("ghp_FAKEINTEGRATION99", res["output_tail"])

            # Verify runner script, staging dir, and temp log were all cleaned up
            self.assertFalse(os.path.exists(runner_path))
            self.assertFalse(os.path.exists(stage_dir))
            leftover_logs = [n for n in os.listdir(root_real) if n.startswith("vpnpi-self-update-log.")]
            self.assertEqual(leftover_logs, [])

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

        # Normal GET before check returns never_checked without calling network; POST populates cache and sanitizes URL
        pi_dash.DASH_HTTP_DEMO = False
        pi_dash._updates_cache = None
        pi_dash._updates_cache_ts = 0.0
        fake_bin = {"checked_at": 100, "cached": False, "cooldown": False, "adguard": {"status": "up_to_date"}, "xray": {"status": "up_to_date"}}
        fake_proj = {
            "configured": True, "mode": "releases", "repo": "acme/gw", "ref": "v2.1.0",
            "installed_version": "2.0.0", "installed_sha": None, "latest_version": "v2.1.0", "latest_sha": None,
            "status": "update_available", "url": "https://evil.example/acme/gw/releases/tag/v2.1.0",
            "published_at": "2026-12-25", "error": "",
        }
        with mock.patch.object(bot_ext, "check_bin_updates", return_value=fake_bin) as m_b, \
             mock.patch.object(bot_ext, "check_project_update", return_value=fake_proj) as m_p:
            st0, d0 = _dash_call("GET", "/api/updates", is_tls=True)
            m_b.assert_not_called()
            m_p.assert_not_called()
            st3, d3 = _dash_call("POST", "/api/updates/check", headers={"X-Auth-Token": "654321"}, body={})
            st2, d2 = _dash_call("GET", "/api/updates", is_tls=True)
        self.assertEqual(st0, 200)
        self.assertTrue(d0["never_checked"])
        self.assertEqual(st2, 200)
        self.assertEqual(st3, 200)
        self.assertEqual(d2["project"]["latest_version"], "v2.1.0")
        self.assertEqual(d2["project"]["url"], "")
        self.assertTrue(d2["cached"])
        self.assertEqual(d3["project"]["status"], "update_available")

        # System menu is 4 rows and bot callbacks handle prep/apply/cancel
        _, mgr_kb = tg_bot.manage_menu_data()
        self.assertEqual(len(mgr_kb), 4)

        edits = []
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: edits.append((mid, t, inline_kb))), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(bot_ext, "prepare_project_update", return_value={"ok": True, "version": "v2.1.0", "preview": "ok", "bins_changed": False, "prepared_at": 1700001234}), \
             mock.patch.object(bot_ext, "apply_prepared_project_update", return_value={"ok": True, "version": "v2.1.0", "unit": "vpnpi-self-update"}) as m_ap, \
             mock.patch.object(bot_ext, "cancel_prepared_project_update", return_value=True) as m_cn:
            tg_bot.handle_callback({"id": "1", "from": {"id": tg_bot.ADM}, "data": "act:selfupd:prep", "message": {"message_id": 10}})
            cbs = [b["callback_data"] for row in edits[-1][2] for b in row]
            self.assertEqual(cbs, ["act:selfupd:apply:code:1700001234", "act:selfupd:cancel"])
            tg_bot.handle_callback({"id": "2", "from": {"id": tg_bot.ADM}, "data": "act:selfupd:apply:code:1700001234", "message": {"message_id": 10}})
            m_ap.assert_called_once_with(upgrade_bins=False, expected_prepared_at=1700001234)
            tg_bot.handle_callback({"id": "3", "from": {"id": tg_bot.ADM}, "data": "act:selfupd:cancel", "message": {"message_id": 10}})
            m_cn.assert_called_once()

        # When bins_changed=True, bins button appears with prepared_at nonce; cancel respects _ctl_selfupd_lock
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: edits.append((mid, t, inline_kb))), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(bot_ext, "prepare_project_update", return_value={"ok": True, "version": "v2.1.0", "preview": "ok", "bins_changed": True, "bins_summary": "Xray", "prepared_at": 1700005678}), \
             mock.patch.object(bot_ext, "cancel_prepared_project_update", return_value=True) as m_cn2:
            tg_bot.handle_callback({"id": "4", "from": {"id": tg_bot.ADM}, "data": "act:selfupd:prep", "message": {"message_id": 10}})
            cbs2 = [b["callback_data"] for row in edits[-1][2] for b in row]
            self.assertEqual(cbs2, ["act:selfupd:apply:code:1700005678", "act:selfupd:apply:bins:1700005678", "act:selfupd:cancel"])
            tg_bot._ctl_selfupd_lock.acquire()
            try:
                tg_bot.handle_callback({"id": "5", "from": {"id": tg_bot.ADM}, "data": "act:selfupd:cancel", "message": {"message_id": 10}})
            finally:
                tg_bot._ctl_selfupd_lock.release()
            m_cn2.assert_not_called()

    def test_batch5a_tg_bot_ux_and_confirm_fixes(self):
        # _format_ai_status_line has no leading lightning bolt (no double lightning in get_status_text)
        with mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_best_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="DE-1"), \
             mock.patch.object(bot_ext, "ai_best_is_limited", return_value=False):
            self.assertEqual(tg_bot._format_ai_status_line(), "Xray (DE-1)")

        # _format_fast_scan_report Back button returns to ai:node:status
        _, f_kb_ok = tg_bot._format_fast_scan_report(True, {"chosen": {"remark": "KZ", "mbps": 20.0, "ms": 100}, "elapsed": 5})
        _, f_kb_err = tg_bot._format_fast_scan_report(False, {"err": "fail"})
        self.assertIn("ai:node:status", [b["callback_data"] for r in f_kb_ok for b in r])
        self.assertIn("ai:node:status", [b["callback_data"] for r in f_kb_err for b in r])

        # net_top_data honors back parameter ("probe" -> st:probe, "diag" -> st:diag)
        with mock.patch.object(bot_ext, "get_net_top", return_value=[]):
            _, nt_probe = tg_bot.net_top_data(back="probe")
            _, nt_diag = tg_bot.net_top_data(back="diag")
        self.assertEqual([b["callback_data"] for r in nt_probe for b in r], ["st:nettop:probe", "st:probe", "st:refresh"])
        self.assertEqual([b["callback_data"] for r in nt_diag for b in r], ["st:nettop", "st:diag", "st:refresh"])

        # ai_menu_data disambiguated labels
        with mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="DE"), \
             mock.patch.object(bot_ext, "ai_best_is_limited", return_value=False), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=False), \
             mock.patch.object(bot_ext, "ai_sub_status", return_value={}), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(bot_ext, "ai_tg_meta", return_value={}):
            _, ai_kb = tg_bot.ai_menu_data()
        labels = [b["text"] for r in ai_kb for b in r]
        self.assertIn("📡 Тест узлов", labels)
        self.assertIn("📥 Подписка", labels)
        self.assertIn("🔄 Обновить", labels)

        # vpn:xall:confirm:on does NOT overwrite auto flag when xray-all is already active
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "xray_all_is_auto", return_value=True), \
             mock.patch.object(bot_ext, "xray_all_set_mode") as m_set, \
             mock.patch.object(tg_bot, "net_menu_data", return_value=("NET", [])), \
             mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg") as m_ed, \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"):
            tg_bot.handle_callback({
                "id": "x1", "from": {"id": tg_bot.ADM}, "data": "vpn:xall:confirm:on",
                "message": {"message_id": 12, "date": int(time.time())},
            })
        m_set.assert_not_called()
        self.assertIn("уже активен", m_ed.call_args.args[1])

        # подписка сброс and подписка доп сброс require explicit confirmation
        sent = []
        with mock.patch.object(tg_bot, "api", return_value={"ok": True}), \
             mock.patch.object(tg_bot, "msg", side_effect=lambda t, **_k: sent.append(t)), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(bot_ext, "set_ai_sub_url") as m_rst_main, \
             mock.patch.object(bot_ext, "clear_ai_sub_extra_urls") as m_rst_extra:
            tg_bot.handle_text("подписка сброс", mid=1)
            tg_bot.handle_text("подписка доп сброс", mid=2)
        m_rst_main.assert_not_called()
        m_rst_extra.assert_not_called()
        self.assertTrue(any("подписка сброс подтвердить" in s for s in sent))
        self.assertTrue(any("подписка доп сброс подтвердить" in s for s in sent))

        # Busy scan edits target_mid instead of sending new msg
        with mock.patch.object(bot_ext, "ai_scan_nodes", return_value=(False, {"busy": True, "err": "busy"})), \
             mock.patch.object(tg_bot, "edit_msg") as m_ed2, \
             mock.patch.object(tg_bot, "msg") as m_msg2:
            tg_bot._run_ai_scan_and_reply(99)
        m_msg2.assert_not_called()
        m_ed2.assert_called_once()

    def test_runner_script_masks_short_4_and_5_char_dash_pin(self):
        bash_bin = shutil.which("bash")
        if not bash_bin:
            for cand in (r"C:\Program Files\Git\bin\bash.exe", "/bin/bash", "/usr/bin/bash"):
                if os.path.exists(cand):
                    bash_bin = cand
                    break
        if not bash_bin:
            self.skipTest("bash binary not installed")

        for pin_val, sample_line, bad_sub, good_sub in (
            ("4821", "err pin=4821 id=948210 end 4821", "pin=4821", "948210"),
            ("59317", "err pin=59317 id=1593179 end", "pin=59317", "1593179"),
        ):
            with tempfile.TemporaryDirectory() as td:
                root_real = os.path.realpath(td)
                stage_dir = os.path.join(root_real, f"vpnpi-upd-pin{len(pin_val)}")
                upd_dir = os.path.join(stage_dir, "src")
                os.makedirs(upd_dir, exist_ok=True)
                prep_f = os.path.join(root_real, "prep.json")
                res_f = os.path.join(root_real, "res.json")
                env_f = os.path.join(root_real, "pi-dash.env")
                fake_bin = os.path.join(root_real, "fakebin")
                os.makedirs(fake_bin, exist_ok=True)
                if os.name == "nt":
                    py_fwd = sys.executable.replace("\\", "/")
                    py3_shim = os.path.join(fake_bin, "python3")
                    with open(py3_shim, "w", encoding="utf-8", newline="\n") as sf:
                        sf.write(f'#!/bin/bash\nexec "{py_fwd}" "$@"\n')
                    os.chmod(py3_shim, 0o755)
                else:
                    os.symlink(sys.executable, os.path.join(fake_bin, "python3"))

                with open(env_f, "w", encoding="utf-8", newline="\n") as ef:
                    ef.write(f"DASH_PIN={pin_val}\n")

                fake_update = os.path.join(upd_dir, "update.sh")
                with open(fake_update, "w", encoding="utf-8", newline="\n") as uf:
                    uf.write(f'#!/bin/bash\necho "{sample_line}"\n')
                os.chmod(fake_update, 0o755)

                meta = {
                    "repo": "acme/gw",
                    "mode": "releases",
                    "ref": "v2.1.0",
                    "version": "v2.1.0",
                    "sha": "b" * 40,
                    "stage_dir": stage_dir,
                    "dir": upd_dir,
                    "prepared_at": int(time.time()),
                }
                with open(prep_f, "w", encoding="utf-8") as pf:
                    json.dump(meta, pf)

                captured = []

                def _fake_write(path, content, _env_f=env_f):
                    patched = content.replace('"/etc/default/pi-dash"', json.dumps(_env_f))
                    with open(path, "w", encoding="utf-8", newline="\n") as rf:
                        rf.write(patched)
                    os.chmod(path, 0o755)

                def _fake_sr(cmd, **_kw):
                    captured.append(cmd)
                    return mock.Mock(returncode=0, stdout="", stderr="")

                with mock.patch.object(bot_ext, "_project_upd_root", return_value=root_real), \
                     mock.patch.object(bot_ext, "PROJECT_PREP_FILE", prep_f), \
                     mock.patch.object(bot_ext, "PROJECT_RESULT_FILE", res_f), \
                     mock.patch.object(bot_ext, "_self_update_active", return_value=False), \
                     mock.patch.object(bot_ext.shutil, "which", return_value="/usr/bin/systemd-run"), \
                     mock.patch.object(bot_ext, "_write_self_update_runner", side_effect=_fake_write), \
                     mock.patch.object(bot_ext.sp, "run", side_effect=_fake_sr):
                    ap = bot_ext.apply_prepared_project_update(upgrade_bins=False, expected_prepared_at=meta["prepared_at"])

                self.assertTrue(ap["ok"], ap)
                cmd = captured[0]
                env_sh = dict(os.environ)
                env_sh["PATH"] = fake_bin + os.pathsep + env_sh.get("PATH", "")
                bash_idx = cmd.index("/bin/bash")
                run_args = [a.replace("\\", "/") for a in cmd[bash_idx + 1:]]
                proc = sp.run([bash_bin, *run_args], env=env_sh, capture_output=True, text=True, timeout=15)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                with open(res_f, "r", encoding="utf-8") as rf:
                    tail = json.load(rf)["output_tail"]
                self.assertNotIn(bad_sub, tail)
                self.assertIn("pin=***", tail)
                self.assertIn(good_sub, tail)


if __name__ == "__main__":
    unittest.main()
