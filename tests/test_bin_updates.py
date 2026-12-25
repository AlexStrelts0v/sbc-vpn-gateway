import importlib.util
import json
import os
import subprocess as sp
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

import bot_ext  # noqa: E402


def _load_tg_bot():
    path = os.path.join(OPT_DIR, "tg-bot.py")
    spec = importlib.util.spec_from_file_location("tg_bot_updates_mod", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tg_bot = _load_tg_bot()


class TestBinUpdatesCore(unittest.TestCase):
    def setUp(self):
        with bot_ext._bin_update_lock:
            bot_ext._bin_update_cache = None
            bot_ext._bin_update_cache_ts = 0.0
            bot_ext._bin_update_last_force_ts = 0.0
            bot_ext._bin_update_notified_mem = {}

    def test_parse_ver_tuple_and_numeric_comparison(self):
        self.assertEqual(bot_ext._parse_ver_tuple("v1.0.3"), (1, 0, 3))
        self.assertEqual(bot_ext._parse_ver_tuple("1.0.10"), (1, 0, 10))
        self.assertEqual(bot_ext._parse_ver_tuple("V26.12.22-rc1"), (26, 12, 22))
        self.assertIsNone(bot_ext._parse_ver_tuple(""))
        self.assertIsNone(bot_ext._parse_ver_tuple("unknown"))

        self.assertGreater(bot_ext._cmp_ver_tuples((1, 0, 10), (1, 0, 3)), 0)
        self.assertGreater(bot_ext._cmp_ver_tuples((26, 12, 22), (26, 11, 9)), 0)
        self.assertEqual(bot_ext._cmp_ver_tuples((1, 0), (1, 0, 0)), 0)
        self.assertLess(bot_ext._cmp_ver_tuples((1, 0, 3), (1, 0, 10)), 0)

    def test_local_version_parsers_and_errors(self):
        with mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="AdGuard Home, version v1.0.3\n", stderr="")):
            self.assertEqual(bot_ext._get_local_agh_version(), "v1.0.3")
        with mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="Xray 26.12.22 (Xray, Penetrates Everything.)\nGo version go1.24.0\n", stderr="")):
            self.assertEqual(bot_ext._get_local_xray_version(), "v26.12.22")
        with mock.patch.object(bot_ext.sp, "run", side_effect=FileNotFoundError("no binary")):
            self.assertIsNone(bot_ext._get_local_agh_version())
            self.assertIsNone(bot_ext._get_local_xray_version())
        with mock.patch.object(bot_ext.sp, "run", side_effect=sp.TimeoutExpired("xray", 5)):
            self.assertIsNone(bot_ext._get_local_xray_version())
        with mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=1, stdout="v1.0.3", stderr="err")):
            self.assertIsNone(bot_ext._get_local_agh_version())

    def test_validate_github_release_url(self):
        agh_pref = "https://github.com/AdguardTeam/AdGuardHome/releases/"
        xray_pref = "https://github.com/XTLS/Xray-core/releases/"
        self.assertEqual(
            bot_ext._validate_github_release_url("https://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.4", agh_pref),
            "https://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.4",
        )
        self.assertEqual(
            bot_ext._validate_github_release_url("https://github.com/XTLS/Xray-core/releases/tag/v26.12.25", xray_pref),
            "https://github.com/XTLS/Xray-core/releases/tag/v26.12.25",
        )
        for bad in (
            "http://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.4",
            "https://evil.example/AdguardTeam/AdGuardHome/releases/tag/v1.0.4",
            "https://github.com/XTLS/Xray-core/releases/tag/v1.0.4",
            "https://user:pass@github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.4",
            "javascript:alert(1)",
            "",
        ):
            self.assertEqual(bot_ext._validate_github_release_url(bad, agh_pref), "", msg=bad)

    def test_fetch_github_release_rate_limit_bad_json_and_proxy_fallback(self):
        api_url = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
        pref = "https://github.com/XTLS/Xray-core/releases/"
        seen_cmds = []

        # 1) Valid response with bad html_url stripped and tag normalized
        body_ok = json.dumps({
            "tag_name": "26.12.25",
            "html_url": "https://evil.example/phish",
            "published_at": "2026-12-25T10:00:00Z",
        })
        raw_ok = f"HTTP/2 200\r\ncontent-type: application/json\r\n\r\n{body_ok}"
        with mock.patch.object(bot_ext, "_bin_update_proxy_candidates", return_value=[None]), \
             mock.patch.object(bot_ext, "_run_curl_sub_bounded", side_effect=lambda cmd, *_a, **_kw: (seen_cmds.append(cmd), (0, raw_ok, ""))[1]):
            res = bot_ext._fetch_github_latest_release(api_url, pref, timeout=10)
        self.assertTrue(res["ok"])
        self.assertEqual(res["latest"], "v26.12.25")
        self.assertEqual(res["url"], "")
        self.assertEqual(res["published_at"], "2026-12-25T10:00:00Z")
        cmd = seen_cmds[0]
        self.assertIn("--max-filesize", cmd)
        self.assertIn("262144", cmd)
        self.assertIn("--proto", cmd)
        self.assertIn("=https", cmd)
        self.assertIn("Accept: application/vnd.github+json", cmd)
        self.assertIn("sbc-vpn-gateway", cmd)

        # 2) HTTP 403 / 429 rate limit tries next proxy candidate before returning rate_limited error
        for code in (403, 429):
            raw_rl = f"HTTP/2 {code}\r\n\r\n{{\"message\":\"rate limit\"}}"
            with mock.patch.object(bot_ext, "_bin_update_proxy_candidates", return_value=[None, "socks5h://127.0.0.1:10808"]), \
                 mock.patch.object(bot_ext, "_run_curl_sub_bounded", return_value=(0, raw_rl, "")) as m_curl:
                rl = bot_ext._fetch_github_latest_release(api_url, pref)
            self.assertFalse(rl["ok"])
            self.assertTrue(rl["rate_limited"])
            self.assertIn(str(code), rl["error"])
            self.assertEqual(m_curl.call_count, 2)

        # 3) Corrupt JSON
        raw_bad = "HTTP/2 200\r\n\r\n{broken"
        with mock.patch.object(bot_ext, "_bin_update_proxy_candidates", return_value=[None]), \
             mock.patch.object(bot_ext, "_run_curl_sub_bounded", return_value=(0, raw_bad, "")):
            bad = bot_ext._fetch_github_latest_release(api_url, pref)
        self.assertFalse(bad["ok"])
        self.assertIn("JSON", bad["error"])

        # 4) Direct failure falls back to Xray SOCKS5 proxy
        calls = []
        raw_good = 'HTTP/2 200\r\n\r\n{"tag_name":"v26.12.25","html_url":"https://github.com/XTLS/Xray-core/releases/tag/v26.12.25"}'

        def fake_curl(cmd, *_a, **_kw):
            calls.append(cmd)
            if len(calls) == 1:
                return (28, "", "timed out")
            return (0, raw_good, "")

        with mock.patch.object(bot_ext, "_bin_update_proxy_candidates", return_value=[None, "socks5h://127.0.0.1:10808"]), \
             mock.patch.object(bot_ext, "_run_curl_sub_bounded", side_effect=fake_curl):
            fb = bot_ext._fetch_github_latest_release(api_url, pref)
        self.assertTrue(fb["ok"])
        self.assertEqual(len(calls), 2)
        self.assertIn("--proxy", calls[1])

    def test_cache_ttl_and_force_cooldown(self):
        fetch_calls = []

        def fake_fetch(api_url, _pref, timeout=10):
            fetch_calls.append(api_url)
            tag = "v1.0.10" if "AdGuardHome" in api_url else "v26.12.22"
            return {"ok": True, "rate_limited": False, "latest": tag, "url": "", "published_at": "2026-12-25", "error": ""}

        with mock.patch.object(bot_ext, "_get_local_agh_version", return_value="v1.0.3"), \
             mock.patch.object(bot_ext, "_get_local_xray_version", return_value="v26.12.22"), \
             mock.patch.object(bot_ext, "_fetch_github_latest_release", side_effect=fake_fetch), \
             mock.patch.object(bot_ext.time, "monotonic", return_value=1000.0):
            r1 = bot_ext.check_bin_updates(force=False)
            self.assertFalse(r1["cached"])
            self.assertEqual(r1["adguard"]["status"], "update_available")
            self.assertEqual(r1["xray"]["status"], "up_to_date")
            self.assertEqual(len(fetch_calls), 2)

            # Second non-force call within TTL hits cache
            r2 = bot_ext.check_bin_updates(force=False)
            self.assertTrue(r2["cached"])
            self.assertFalse(r2["cooldown"])
            self.assertEqual(len(fetch_calls), 2)

            # First force=True call refreshes
            r3 = bot_ext.check_bin_updates(force=True)
            self.assertFalse(r3["cached"])
            self.assertEqual(len(fetch_calls), 4)

            # Second force=True call within 60s returns cached with cooldown=True
            r4 = bot_ext.check_bin_updates(force=True)
            self.assertTrue(r4["cached"])
            self.assertTrue(r4["cooldown"])
            self.assertEqual(len(fetch_calls), 4)

    def test_bin_updates_tick_deduplicates_via_run_file(self):
        with tempfile.TemporaryDirectory() as td:
            nf = os.path.join(td, "vpnpi-update-notified.json")

            def fake_write(path, content, mode=0o600, root_own=True):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(content)

            res_v104 = {
                "adguard": {"name": "AdGuard Home", "installed": "v1.0.3", "latest": "v1.0.4", "status": "update_available", "url": "https://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.4", "published_at": "2026-12-25", "error": ""},
                "xray": {"name": "Xray-core", "installed": "v26.12.22", "latest": "v26.12.22", "status": "up_to_date", "url": "", "published_at": "", "error": ""},
                "checked_at": 1700000000,
                "cached": False,
                "cooldown": False,
            }
            res_v105 = json.loads(json.dumps(res_v104))
            res_v105["adguard"]["latest"] = "v1.0.5"
            res_v105["adguard"]["url"] = "https://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.5"

            with mock.patch.object(bot_ext, "BIN_UPDATE_NOTIFIED_FILE", nf), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=fake_write), \
                 mock.patch.object(bot_ext, "check_bin_updates", side_effect=[res_v104, res_v104, res_v105]):
                a1 = bot_ext.bin_updates_tick()
                self.assertIsNotNone(a1)
                self.assertIn("v1.0.4", a1)
                # Same version must NOT alert again
                self.assertIsNone(bot_ext.bin_updates_tick())
                # Newer version alerts again
                a3 = bot_ext.bin_updates_tick()
                self.assertIsNotNone(a3)
                self.assertIn("v1.0.5", a3)

            with open(nf, encoding="utf-8") as f:
                saved = json.load(f)
            self.assertEqual(saved["adguard"], "v1.0.5")

    def test_format_html_escaping_and_bot_integration(self):
        bad_res = {
            "adguard": {
                "name": "AdGuard <Home>",
                "installed": "v1.0.3",
                "latest": "v1.0.4&<b>",
                "status": "update_available",
                "url": 'https://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.4"x',
                "published_at": "2026-12-25",
                "error": "",
            },
            "xray": {
                "name": "Xray-core",
                "installed": "v26.12.22",
                "latest": None,
                "status": "unknown",
                "url": "",
                "published_at": "",
                "error": "<script>err</script>",
            },
            "checked_at": 1700000000,
            "cached": False,
            "cooldown": False,
        }
        html_out = bot_ext.format_bin_updates_html(bad_res)
        self.assertNotIn("<Home>", html_out)
        self.assertNotIn("<script>", html_out)
        self.assertIn("&lt;Home&gt;", html_out)
        self.assertIn("&lt;b&gt;", html_out)
        self.assertIn("&lt;script&gt;err&lt;/script&gt;", html_out)
        self.assertIn("versions.env", html_out)
        self.assertIn("update.sh --upgrade-bins", html_out)

        # When project self-update is configured, do not advise manual sudo ./update.sh --upgrade-bins
        cfg_res = dict(bad_res)
        cfg_res["project"] = {
            "configured": True,
            "mode": "releases",
            "repo": "owner/repo",
            "installed_version": "v2.0.0",
            "latest_version": "v2.1.0",
            "status": "update_available",
            "url": "https://github.com/owner/repo/releases/tag/v2.1.0",
            "published_at": "2026-12-01T00:00:00Z",
            "error": "",
        }
        html_cfg = bot_ext.format_bin_updates_html(cfg_res)
        self.assertNotIn("sudo ./update.sh --upgrade-bins", html_cfg)
        self.assertIn("О релизе", html_cfg)
        self.assertNotIn("Release Notes", html_cfg)

        # Button in manage menu & command in BOT_COMMANDS
        _, mgr_kb = tg_bot.manage_menu_data()
        cbs = [b["callback_data"] for row in mgr_kb for b in row]
        self.assertIn("act:updates", cbs)
        self.assertIn("updates", [c["command"] for c in tg_bot.BOT_COMMANDS])

        # Callback runs in _HEAVY_POOL and supports force refresh button
        edits = []
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: edits.append((mid, t, inline_kb))), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)) as m_hv, \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(bot_ext, "check_bin_updates", return_value=bad_res) as m_chk:
            tg_bot.handle_callback({"id": "1", "from": {"id": tg_bot.ADM}, "data": "act:updates:force", "message": {"message_id": 77}})
        m_hv.assert_called_once()
        m_chk.assert_called_once_with(force=True)
        self.assertIn("act:updates:force", [b["callback_data"] for row in edits[-1][2] for b in row])


if __name__ == "__main__":
    unittest.main()
