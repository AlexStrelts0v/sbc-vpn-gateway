import base64
import importlib.util
import io
import json
import os
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

os.environ.setdefault("TG_BOT_TOKEN", "123456:TEST_TOKEN_BATCH4_SECRET")
os.environ.setdefault("TG_ADMIN_ID", "99999999")

import bot_ext  # noqa: E402


def _load_tg_bot():
    path = os.path.join(OPT_DIR, "tg-bot.py")
    spec = importlib.util.spec_from_file_location("tg_bot_batch4_mod", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tg_bot = _load_tg_bot()


def _win_write(path, content, mode=None, root_own=False):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)


class TestEternalHubAndTgBotFixes(unittest.TestCase):
    def setUp(self):
        tg_bot._hub_mid = None
        with tg_bot.del_cv:
            tg_bot.del_heap.clear()
            tg_bot.del_deadlines.clear()
        tg_bot.reset_tg_conn_pool()

    def tearDown(self):
        tg_bot._hub_mid = None
        with tg_bot.del_cv:
            tg_bot.del_heap.clear()
            tg_bot.del_deadlines.clear()
        tg_bot.reset_tg_conn_pool()

    def test_eternal_hub_persists_replaces_and_never_autodeletes(self):
        with tempfile.TemporaryDirectory() as td:
            hub_file = os.path.join(td, "tg-hub.mid")
            api_calls = []
            seq = [500]

            def fake_api(method, data=None):
                api_calls.append((method, dict(data or {})))
                if method == "sendMessage":
                    seq[0] += 1
                    return {"ok": True, "result": {"message_id": seq[0]}}
                return {"ok": True, "result": {}}

            with mock.patch.object(tg_bot, "HUB_MID_FILE", hub_file), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_win_write), \
                 mock.patch.object(tg_bot, "get_status_text", return_value="<b>HUB</b>"), \
                 mock.patch.object(tg_bot, "api", side_effect=fake_api):
                mid1 = tg_bot._send_or_replace_status_hub(remove_kb=False)
                self.assertEqual(mid1, 501)
                self.assertNotIn(501, tg_bot.del_deadlines)
                with open(hub_file, encoding="utf-8") as f:
                    self.assertEqual(f.read().strip(), "501")

                # dl() refuses to schedule deletion for hub_mid
                tg_bot.dl(501, delay=10)
                self.assertNotIn(501, tg_bot.del_deadlines)

                # edit_msg() cancels dl instead of scheduling it
                tg_bot.del_deadlines[501] = (9999.0, 1, None)
                tg_bot.edit_msg(501, "<b>HUB2</b>", inline_kb=tg_bot.status_kb())
                self.assertNotIn(501, tg_bot.del_deadlines)

                # Simulate restart: clear memory cache, load from /run/tg-hub.mid and replace old hub
                tg_bot._hub_mid = None
                mid2 = tg_bot._send_or_replace_status_hub(remove_kb=False)
                self.assertEqual(mid2, 502)
                self.assertIn(("deleteMessage", {"chat_id": tg_bot.ADM, "message_id": 501}), api_calls)
                self.assertNotIn(502, tg_bot.del_deadlines)

    def test_high1_no_direct_leak_in_xray_all(self):
        with mock.patch.object(tg_bot, "_ProxyHTTPSConnection") as m_proxy, \
             mock.patch.object(tg_bot, "_open_direct_tg_conn") as m_direct:
            m_proxy.return_value.connect.side_effect = OSError("proxy down")
            with self.assertRaises(OSError):
                tg_bot._open_tg_conn(use_proxy=True, allow_direct=False)
            m_direct.assert_not_called()

        with mock.patch.object(tg_bot, "_open_direct_tg_conn") as m_direct:
            with self.assertRaises(RuntimeError):
                tg_bot._open_tg_conn(use_proxy=False, allow_direct=False)
            m_direct.assert_not_called()

        with mock.patch.object(bot_ext, "ProxyHTTPSConnection") as m_px, \
             mock.patch.object(bot_ext, "IPv4HTTPSConnection") as m_ip4:
            m_px.return_value.connect.side_effect = OSError("proxy down")
            with self.assertRaises(OSError):
                bot_ext._open_tg_https_conn(use_proxy=True, allow_direct=False)
            m_ip4.assert_not_called()

        seen_calls = []

        def fake_open(handshake_timeout=10.0, use_proxy=True, allow_direct=True):
            seen_calls.append((use_proxy, allow_direct))
            raise OSError("boom")

        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(tg_bot, "_open_tg_conn", side_effect=fake_open), \
             mock.patch("time.sleep"):
            tg_bot.api("sendMessage", {"chat_id": "1", "text": "x"})
            tg_bot.api("getUpdates", {"timeout": 1})
        self.assertTrue(seen_calls)
        self.assertTrue(all(u is True and a is False for u, a in seen_calls))

        doc_calls = []

        def fake_doc_open(handshake_timeout=10.0, use_proxy=True, allow_direct=True):
            doc_calls.append((use_proxy, allow_direct))
            raise OSError("proxy down")

        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(tg_bot, "api", return_value={"ok": True, "result": {"file_path": "f.conf"}}), \
             mock.patch.object(tg_bot, "_open_tg_conn", side_effect=fake_doc_open), \
             mock.patch.object(tg_bot, "msg"), \
             mock.patch("time.sleep"):
            tg_bot.handle_document({"file_id": "fid", "file_size": 100})
        self.assertEqual(doc_calls, [(True, False), (True, False)])

    def test_high2_m6_m7_m8_html_escaping_and_edit_fallback(self):
        # _check_new_devices: <3 uses is_html=True without double-escaping; >=3 escapes all fields
        captured = []

        def fake_alert(text, k=True, inline_kb=None, silent=False, is_html=False):
            captured.append((text, is_html))

        leases_3 = {
            f"d8:bb:c1:00:00:0{i}": {"mac": f"d8:bb:c1:00:00:0{i}", "ip": f"192.168.0.1{i}", "hostname": f"<b>dev{i}&</b>"}
            for i in (1, 2, 3)
        }
        with mock.patch.object(bot_ext, "new_devices_muted", return_value=False), \
             mock.patch.object(tg_bot, "load_devices", return_value={}), \
             mock.patch.object(bot_ext, "_read_agh_leases", return_value=leases_3), \
             mock.patch.object(bot_ext, "read_ip_neigh", return_value=[]), \
             mock.patch.object(bot_ext, "lookup_vendor_name", return_value="<V>"), \
             mock.patch.object(bot_ext, "save_devices_updates"), \
             mock.patch.object(bot_ext, "get_bypass_macs", return_value=set()):
            tg_bot._check_new_devices(False, {}, notify_fn=fake_alert, now_int=100, now_m=100.0)
        self.assertEqual(len(captured), 1)
        self.assertTrue(captured[0][1])
        self.assertNotIn("<b>dev1&</b>", captured[0][0])
        self.assertIn("&lt;b&gt;dev1&amp;&lt;/b&gt;", captured[0][0])

        # _run_tg_health_check escapes info
        sent = []
        tg_bot._tg_fail_alert_ts = 0.0
        with mock.patch.object(bot_ext, "ai_tg_health_step", return_value=("fail", "<bad>&info")), \
             mock.patch.object(tg_bot, "msg", side_effect=lambda t, **kw: sent.append(t)):
            tg_bot._run_tg_health_check()
        self.assertIn("&lt;bad&gt;&amp;info", sent[0])

        # pause_ag escapes err_ipt
        edits = []
        with mock.patch.object(tg_bot, "_pause_ag_core", return_value=(False, "<ipt>&err", 0)), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, **kw: edits.append(t)):
            self.assertFalse(tg_bot.pause_ag(300, mid=11))
        self.assertIn("&lt;ipt&gt;&amp;err", edits[0])

        # logs_menu_data never slices escaped HTML entity
        huge_entries = [{"ts": 1734940800, "unit": "tg-bot", "level": "warn", "msg": "<>&\"" * 1500}]
        with mock.patch.object(bot_ext, "get_journal_entries", return_value=(True, huge_entries, "")):
            ltxt, _ = tg_bot.logs_menu_data()
        code_inner = ltxt.split("<code>", 1)[1].split("</code>", 1)[0]
        self.assertFalse(code_inner.startswith(("lt;", "gt;", "amp;", "quot;", ";")))
        self.assertNotIn("<>&", code_inner)

        # edit_msg fallback on 400 "can't parse entities" omits parse_mode and does NOT re-send broken HTML
        calls = []

        def fake_edit_api(method, data=None):
            calls.append((method, dict(data or {})))
            if len(calls) == 1:
                return {"ok": False, "error_code": 400, "description": "Bad Request: can't parse entities"}
            return {"ok": True, "result": {"message_id": 77}}

        with mock.patch.object(tg_bot, "api", side_effect=fake_edit_api):
            tg_bot.edit_msg(77, "<b>broken", inline_kb=[[{"text": "OK", "callback_data": "noop"}]])
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0][0], "editMessageText")
        self.assertEqual(calls[1][0], "editMessageText")
        self.assertNotIn("parse_mode", calls[1][1])
        self.assertIn("reply_markup", calls[1][1])

        # edit_msg with >1 chunks attaches inline_kb to the FINAL chunk
        multi_calls = []

        def fake_multi_api(method, data=None):
            multi_calls.append((method, dict(data or {})))
            return {"ok": True, "result": {"message_id": 80 + len(multi_calls)}}

        long_html = "line " * 1200
        kb = [[{"text": "Final", "callback_data": "noop"}]]
        with mock.patch.object(tg_bot, "api", side_effect=fake_multi_api):
            tg_bot.edit_msg(55, long_html, inline_kb=kb)
        self.assertGreater(len(multi_calls), 1)
        self.assertNotIn("reply_markup", multi_calls[0][1])
        self.assertIn("reply_markup", multi_calls[-1][1])

    def test_m9_speed_accepts_rc28_and_non_dict_ip_api(self):
        edits = []

        def fake_run(cmd, **kw):
            url = cmd[-1]
            if "ip-api.com" in url:
                return mock.Mock(returncode=0, stdout="[1, 2, 3]")
            if "dns.google" in url:
                return mock.Mock(returncode=0, stdout="200 0.05")
            return mock.Mock(returncode=28, stdout="200 5000000")

        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(tg_bot, "msg", return_value=99), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, **kw: edits.append(t)), \
             mock.patch.object(tg_bot.subprocess, "run", side_effect=fake_run):
            tg_bot.speed()
        self.assertIn("40.0 Мбит/с", edits[-1])

    def test_m10_do_tg_post_caps_read_and_parse_truncates_raw(self):
        fake_resp = mock.Mock(status=200, will_close=False)
        fake_resp.read.return_value = b"x" * (1048577)
        fake_conn = mock.Mock(sock=mock.Mock())
        fake_conn.getresponse.return_value = fake_resp
        st, will_close, raw = tg_bot._do_tg_post(fake_conn, "/botx/getMe", b"", 5.0)
        self.assertEqual(st, 200)
        self.assertTrue(will_close)
        self.assertEqual(len(raw), 1048576)
        fake_resp.read.assert_called_once_with(1048577)

        import contextlib
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            tg_bot._parse_api_response("sendMessage", 502, "E" * 2000)
        self.assertLess(len(err_buf.getvalue()), 650)

    def test_callback_chat_id_sub_tabs_and_lock_release_before_edit(self):
        # chat.id mismatch rejected
        ans = []
        with mock.patch.object(tg_bot, "api", side_effect=lambda m, d=None: ans.append((m, d))), \
             mock.patch.object(tg_bot, "edit_msg") as m_ed:
            tg_bot.handle_callback({
                "id": "c1",
                "from": {"id": tg_bot.ADM},
                "data": "st:refresh",
                "message": {"message_id": 10, "chat": {"id": "111111"}},
            })
        m_ed.assert_not_called()
        self.assertEqual(ans[-1][1]["text"], "Доступ запрещен")

        # подписка\t and /sub@bot delete immediately before putting task into _HEAVY_POOL
        for cmd in ("подписка\thttps://sub.example/a", "/sub@mybot https://sub.example/b", "/sub@mybot"):
            dels = []
            with mock.patch.object(tg_bot, "api", side_effect=lambda m, d=None: dels.append((m, d)) or {"ok": True}), \
                 mock.patch.object(tg_bot, "msg"), \
                 mock.patch.object(tg_bot, "_heavy"):
                res = tg_bot.handle_text(cmd, mid=777)
            self.assertTrue(res)
            self.assertEqual(dels[0], ("deleteMessage", {"chat_id": tg_bot.ADM, "message_id": 777}))

        # vpn:xall:toggle releases _ctl_xray_all_lock BEFORE final edit_msg
        lock_locked_during_edit = []

        def fake_edit(mid, txt, **kw):
            if "OK_XALL" in txt:
                lock_locked_during_edit.append(tg_bot._ctl_xray_all_lock.locked())

        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=fake_edit), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(tg_bot, "manage_menu_data", return_value=("MGR", [])), \
             mock.patch.object(tg_bot, "reset_tg_conn_pool"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "xray_all_set_mode", return_value=(True, "OK_XALL")):
            tg_bot.handle_callback({"id": "c2", "from": {"id": tg_bot.ADM}, "data": "vpn:xall:toggle", "message": {"message_id": 15}})
        self.assertEqual(lock_locked_during_edit, [False])

        # vpn:restart resets TG connection pool
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg"), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(tg_bot, "manage_menu_data", return_value=("MGR", [])), \
             mock.patch.object(tg_bot, "get_wg", return_value="WG"), \
             mock.patch.object(tg_bot, "reset_tg_conn_pool") as m_rst, \
             mock.patch.object(tg_bot.time, "sleep"), \
             mock.patch.object(bot_ext, "_wg_file_lock", mock.MagicMock()), \
             mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=0, stderr="")):
            tg_bot.handle_callback({"id": "c3", "from": {"id": tg_bot.ADM}, "data": "vpn:restart", "message": {"message_id": 16}})
        m_rst.assert_called_once()


class TestBotExtBatch4SecurityAndReliability(unittest.TestCase):
    def test_high3_dns_pinning_stream_oom_and_curl_config(self):
        # DNS fail-closed on OSError
        with mock.patch.object(bot_ext.socket, "getaddrinfo", side_effect=OSError("dns down")):
            ok, ip_v, err = bot_ext._check_sub_dns_not_private("https://sub.example.org/a")
        self.assertFalse(ok)
        self.assertEqual(ip_v, "")
        self.assertTrue(err)

        # DNS rejects if ANY returned IP is private
        infos = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443)),
        ]
        with mock.patch.object(bot_ext.socket, "getaddrinfo", return_value=infos):
            ok, _, _ = bot_ext._check_sub_dns_not_private("https://dual.example.org/a")
        self.assertFalse(ok)

        # IPv4 literal accepted directly if public
        ok_lit, ip_lit, _ = bot_ext._check_sub_dns_not_private("https://8.8.8.8/sub")
        self.assertTrue(ok_lit)
        self.assertEqual(ip_lit, "8.8.8.8")

        # _build_curl_stdin_config rejects ctrl chars before strip, userinfo, backslash
        for bad_url in (
            "\nhttps://sub.example.org/a",
            "https://sub.example.org/a\r",
            "https://user:pass@sub.example.org/a",
            "https://sub.example.org/a\\b",
        ):
            with self.assertRaises(ValueError, msg=bad_url):
                bot_ext._build_curl_stdin_config(bad_url)

        # extra_headers formatted safely via stdin -K - and reject CRLF
        hdr_cfg = bot_ext._format_curl_header_lines({"x-hwid": "abc123"})
        self.assertEqual(hdr_cfg, 'header = "x-hwid: abc123"\n')
        with self.assertRaises(ValueError):
            bot_ext._format_curl_header_lines({"x-bad": "a\r\nb"})

        # _split_http_headers_and_body skips 100 Continue
        code, loc, body = bot_ext._split_http_headers_and_body(
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nvless://ok"
        )
        self.assertEqual((code, loc, body), (200, "", "vless://ok"))

        # _fetch_sub_text rejects 3xx without Location
        def fake_302_noloc(cmd, **kw):
            p = mock.Mock()
            p.stdin = io.BytesIO()
            p.stdout = io.BytesIO(b"HTTP/1.1 302 Found\r\n\r\n")
            p.stderr = io.BytesIO(b"")
            p.wait.return_value = 0
            return p

        with mock.patch.object(bot_ext, "_check_sub_dns_not_private", return_value=(True, "93.184.216.34", "")), \
             mock.patch.object(bot_ext.sp, "Popen", side_effect=fake_302_noloc):
            ok3, err3 = bot_ext._fetch_sub_text("https://sub.example.org/a")
        self.assertFalse(ok3)
        self.assertIn("Location", err3)

        # _fetch_sub_text blocks HTTPS -> HTTP downgrade on 301/302/303/307/308 and narrows --proto-redir to =https
        for status_code in (301, 302, 303, 307, 308):
            seen_cmds = []

            def fake_downgrade(cmd, **kw):
                seen_cmds.append(cmd)
                p = mock.Mock()
                p.stdin = io.BytesIO()
                p.stdout = io.BytesIO(f"HTTP/1.1 {status_code} Redirect\r\nLocation: http://sub.example.org/b\r\n\r\n".encode("ascii"))
                p.stderr = io.BytesIO(b"")
                p.wait.return_value = 0
                return p

            with mock.patch.object(bot_ext, "_check_sub_dns_not_private", return_value=(True, "93.184.216.34", "")), \
                 mock.patch.object(bot_ext.sp, "Popen", side_effect=fake_downgrade):
                ok_dg, err_dg = bot_ext._fetch_sub_text("https://sub.example.org/a")
            self.assertFalse(ok_dg, msg=status_code)
            self.assertEqual(err_dg, "Запрещён downgrade HTTPS -> HTTP при редиректе подписки", msg=status_code)
            self.assertEqual(len(seen_cmds), 1, msg=status_code)
            idx_pr = seen_cmds[0].index("--proto-redir")
            self.assertEqual(seen_cmds[0][idx_pr + 1], "=https", msg=status_code)

        # _fetch_sub_text allows HTTPS -> HTTPS redirect
        hop_calls = []

        def fake_https_redir(cmd, **kw):
            hop_calls.append(cmd)
            p = mock.Mock()
            p.stdin = io.BytesIO()
            if len(hop_calls) == 1:
                p.stdout = io.BytesIO(b"HTTP/1.1 302 Found\r\nLocation: https://sub2.example.org/b\r\n\r\n")
            else:
                p.stdout = io.BytesIO(b"HTTP/1.1 200 OK\r\n\r\nvless://ok")
            p.stderr = io.BytesIO(b"")
            p.wait.return_value = 0
            return p

        with mock.patch.object(bot_ext, "_check_sub_dns_not_private", return_value=(True, "93.184.216.34", "")), \
             mock.patch.object(bot_ext.sp, "Popen", side_effect=fake_https_redir):
            ok_hr, body_hr = bot_ext._fetch_sub_text("https://sub.example.org/a")
        self.assertTrue(ok_hr)
        self.assertEqual(body_hr, "vless://ok")
        self.assertEqual(len(hop_calls), 2)

        # _fetch_sub_text strips extra_headers (e.g. x-hwid) when redirecting to another host or port
        for loc in ("https://other.example.org/b", "https://sub.example.org:8443/b"):
            seen_stdin = []

            def fake_cross_host_redir(cmd, cfg_stdin, **kw):
                seen_stdin.append(cfg_stdin)
                if len(seen_stdin) == 1:
                    return 0, f"HTTP/1.1 302 Found\r\nLocation: {loc}\r\n\r\n", ""
                return 0, "HTTP/1.1 200 OK\r\n\r\nvless://ok", ""

            with mock.patch.object(bot_ext, "_check_sub_dns_not_private", return_value=(True, "93.184.216.34", "")), \
                 mock.patch.object(bot_ext, "_run_curl_sub_bounded", side_effect=fake_cross_host_redir):
                ok_xh, body_xh = bot_ext._fetch_sub_text(
                    "https://sub.example.org/a",
                    extra_headers={"x-hwid": "SECRET-HWID-123"},
                )
            self.assertTrue(ok_xh, msg=loc)
            self.assertEqual(body_xh, "vless://ok", msg=loc)
            self.assertEqual(len(seen_stdin), 2, msg=loc)
            self.assertIn("SECRET-HWID-123", seen_stdin[0], msg=loc)
            self.assertNotIn("SECRET-HWID-123", seen_stdin[1], msg=loc)
            self.assertNotIn("x-hwid", seen_stdin[1].lower(), msg=loc)

        # Same host+port redirect keeps extra_headers
        same_stdin = []

        def fake_same_host_redir(cmd, cfg_stdin, **kw):
            same_stdin.append(cfg_stdin)
            if len(same_stdin) == 1:
                return 0, "HTTP/1.1 302 Found\r\nLocation: https://SUB.EXAMPLE.ORG/b\r\n\r\n", ""
            return 0, "HTTP/1.1 200 OK\r\n\r\nvless://ok", ""

        with mock.patch.object(bot_ext, "_check_sub_dns_not_private", return_value=(True, "93.184.216.34", "")), \
             mock.patch.object(bot_ext, "_run_curl_sub_bounded", side_effect=fake_same_host_redir):
            ok_sh, _ = bot_ext._fetch_sub_text(
                "https://sub.example.org/a",
                extra_headers={"x-hwid": "SECRET-HWID-123"},
            )
        self.assertTrue(ok_sh)
        self.assertIn("SECRET-HWID-123", same_stdin[0])
        self.assertIn("SECRET-HWID-123", same_stdin[1])

        # _run_curl_sub_bounded kills process on > 2 MiB stdout
        big_proc = mock.Mock()
        big_proc.stdin = io.BytesIO()
        big_proc.stdout = io.BytesIO(b"A" * (bot_ext._SUB_MAX_BYTES + 131072))
        big_proc.stderr = io.BytesIO(b"")
        big_proc.wait.return_value = -9
        with mock.patch.object(bot_ext.sp, "Popen", return_value=big_proc):
            rc, out, err = bot_ext._run_curl_sub_bounded(["curl"], "url = x\n", max_bytes=bot_ext._SUB_MAX_BYTES, timeout=5.0)
        self.assertEqual(rc, -1)
        self.assertEqual(out, "")
        self.assertIn("2 МиБ", err)
        big_proc.kill.assert_called()

        # _decode_vless_links caps at 4 MiB and 1000 nodes
        huge_b64 = base64.b64encode(b"vless://" + b"A" * (4 * 1024 * 1024 + 500)).decode("ascii")
        self.assertEqual(bot_ext._decode_vless_links(huge_b64), [])
        many_links = "\n".join(f"vless://11111111-1111-1111-1111-111111111111@8.8.8.8:443#N{i}" for i in range(1200))
        self.assertEqual(len(bot_ext._decode_vless_links(many_links)), 1000)

        # _curl_speed_probe enforces https-only + max-redirs 3
        seen = []
        with mock.patch.object(bot_ext.sp, "run", side_effect=lambda cmd, **kw: (seen.append(cmd), mock.Mock(returncode=0, stdout="200 1000 0.1"))[1]):
            bot_ext._curl_speed_probe()
        self.assertIn("--proto", seen[0])
        self.assertIn("=https", seen[0])
        self.assertIn("--proto-redir", seen[0])
        self.assertIn("--max-redirs", seen[0])

        # add_ai_sub_extra_url enforces limit <= 20
        with tempfile.TemporaryDirectory() as td:
            env_p = os.path.join(td, "ai-sub")
            with open(env_p, "w", encoding="utf-8") as f:
                for i in range(1, 21):
                    f.write(f"AI_SUB_URL_EXTRA_{i}=https://s{i}.example.org/sub\n")
            with mock.patch.object(bot_ext, "AI_SUB_ENV", env_p), \
                 mock.patch.object(bot_ext, "_ai_sub_file_lock", mock.MagicMock()):
                ok_lim, msg_lim = bot_ext.add_ai_sub_extra_url("https://s21.example.org/sub")
            self.assertFalse(ok_lim)
            self.assertIn("20", msg_lim)

    def test_high4_high6_json_sanitizer_nat64_6to4_and_temp_xray_ssrf(self):
        # NAT64, 6to4, non-global IPs blocked
        for ip in ("64:ff9b::127.0.0.1", "2002:7f00:0001::", "203.0.113.10", "198.51.100.5", "240.0.0.1", "10.0.0.1"):
            self.assertTrue(bot_ext._is_disallowed_vless_ip(ip), ip)
        self.assertFalse(bot_ext._is_disallowed_vless_ip("8.8.8.8"))

        # Case-insensitive duplicate security key rejected
        dup_json = '{"remarks":"X","outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"8.8.8.8","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111"}]}]},"streamSettings":{"security":"tls","SECURITY":"none"}}]}'
        self.assertEqual(bot_ext._extract_xray_json_nodes(dup_json), [])

        # domainsocket / non-whitelisted network rejected; dsSettings/proxySettings/sendThrough stripped
        with self.assertRaises(ValueError):
            bot_ext._sanitize_stream_settings({"streamSettings": {"network": "domainsocket", "security": "tls"}})
        self.assertIsNone(bot_ext._parse_vless_uri("vless://11111111-1111-1111-1111-111111111111@8.8.8.8:443?type=domainsocket&security=tls#Bad"))
        san_ob = bot_ext._sanitize_outbound({
            "protocol": "vless",
            "proxySettings": {"tag": "evil"},
            "sendThrough": "127.0.0.1",
            "streamSettings": {"network": "tcp", "security": "tls", "dsSettings": {"path": "/tmp/s"}},
        })
        self.assertNotIn("proxySettings", san_ob)
        self.assertNotIn("sendThrough", san_ob)
        self.assertNotIn("dsSettings", san_ob["streamSettings"])

        # downloadSettings requires tls/reality and depth <= 1
        self.assertIsNone(bot_ext._sanitize_download_settings({"address": "8.8.8.8", "port": 443, "security": "none"}))
        self.assertIsNone(bot_ext._sanitize_download_settings({"address": "8.8.8.8", "port": 443, "security": "tls", "network": "domainsocket"}))
        nested_ds = {
            "address": "8.8.8.8", "port": 443, "security": "tls",
            "extra": {"downloadSettings": {
                "address": "1.1.1.1", "port": 443, "security": "reality",
                "extra": {"downloadSettings": {"address": "8.8.4.4", "port": 443, "security": "tls"}},
            }},
        }
        cleaned_ds = bot_ext._sanitize_download_settings(nested_ds)
        self.assertEqual(cleaned_ds["sockopt"], {"mark": 255})
        inner = cleaned_ds["extra"]["downloadSettings"]
        self.assertEqual(inner["sockopt"], {"mark": 255})
        self.assertNotIn("downloadSettings", inner.get("extra", {}))

        # Deep nesting raises ValueError in _strip_dangerous_stream_keys and is safely skipped in _extract_xray_json_nodes
        deep = {"a": {}}
        cur = deep["a"]
        for _ in range(25):
            nxt = {}
            cur["x"] = nxt
            cur = nxt
        with self.assertRaises(ValueError):
            bot_ext._strip_dangerous_stream_keys(deep)
        deep_json = json.dumps({
            "outbounds": [{
                "protocol": "vless",
                "settings": {"vnext": [{"address": "8.8.8.8", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111"}]}]},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": deep},
            }]
        })
        self.assertEqual(bot_ext._extract_xray_json_nodes(deep_json), [])

        # _start_temp_xray includes block outbound + SSRF IP & local domain block rules
        written_cfgs = []

        def fake_popen(cmd, **kw):
            cpath = cmd[cmd.index("-c") + 1]
            with open(cpath, encoding="utf-8") as f:
                written_cfgs.append(json.load(f))
            p = mock.Mock()
            p.poll.return_value = 0
            return p

        with mock.patch.object(bot_ext, "_alloc_local_ports", return_value=[39123]), \
             mock.patch.object(bot_ext.os, "fchmod", create=True), \
             mock.patch.object(bot_ext.sp, "Popen", side_effect=fake_popen), \
             mock.patch.object(bot_ext.socket, "create_connection", return_value=mock.MagicMock()):
            proc, tmp_cfg, _ = bot_ext._start_temp_xray([{"tag": "n1", "protocol": "vless"}])
            bot_ext._stop_temp_xray(proc, tmp_cfg)
        self.assertTrue(any(o.get("tag") == "block" and o.get("protocol") == "blackhole" for o in written_cfgs[0]["outbounds"]))
        rules = written_cfgs[0]["routing"]["rules"]
        self.assertEqual(rules[0]["outboundTag"], "block")
        self.assertIn("127.0.0.0/8", rules[0]["ip"])
        self.assertEqual(rules[1]["outboundTag"], "block")
        self.assertIn("domain:local", rules[1]["domain"])

    def test_m5_utf16_chunks_redaction_and_low_fixes(self):
        # UTF-16 chunking with emoji (2 UTF-16 code units each)
        emoji_doc = ("😀" * 1500) + "\n" + ("<b>" + "🌍" * 1200 + "</b>")
        chunks = bot_ext._split_tg_chunks(emoji_doc, limit=2000)
        self.assertGreater(len(chunks), 1)
        for ch in chunks:
            self.assertLessEqual(bot_ext._utf16_len(ch), 4096)
            self.assertEqual(ch.count("<b>"), ch.count("</b>"))

        # Extended secret redaction
        sample = (
            "trojan://pass@host:443#A ss://abc@1.2.3.4:8388 vmess://eyJ= hysteria2://pw@h:443 "
            "PrivateKey = SUPERSECRETKEY= /bot12345%3AABCDEFGHIJKL/getUpdates TOKVAL123 PIN=4829"
        )
        redacted = bot_ext._redact_sub_secrets(sample, extra_secrets=("TOKVAL123", "4829"))
        for leak in ("trojan://", "ss://", "vmess://", "hysteria2://", "SUPERSECRETKEY=", "ABCDEFGHIJKL", "TOKVAL123", "4829"):
            self.assertNotIn(leak, redacted)

        # mac_from_hex12 rejects zero/broadcast/multicast
        self.assertEqual(bot_ext.mac_from_hex12("000000000000"), "")
        self.assertEqual(bot_ext.mac_from_hex12("ffffffffffff"), "")
        self.assertEqual(bot_ext.mac_from_hex12("01005e000001"), "")
        self.assertEqual(bot_ext.mac_from_hex12("aabbccddeeff"), "aa:bb:cc:dd:ee:ff")

        # _sanitize_ctrl removes C1 controls and LRM/RLM
        self.assertEqual(bot_ext._sanitize_ctrl("A\x85\x9b\u200e\u200fB"), "AB")

        # format_ru_zone_age reports "файл пуст" for empty fresh file
        with tempfile.TemporaryDirectory() as td:
            rz = os.path.join(td, "ru.zone")
            with open(rz, "w", encoding="utf-8") as f:
                f.write("")
            with mock.patch.object(bot_ext, "RU_ZONE_FILE", rz), \
                 mock.patch.object(bot_ext, "RU_ZONE_STATUS_FILE", os.path.join(td, "missing")):
                h = bot_ext.ru_zone_health()
            self.assertTrue(h["empty"])
            age_s = bot_ext.format_ru_zone_age(h)
            self.assertIn("файл пуст", age_s)
            self.assertNotIn(">14 дн.!", age_s)

        # clean_wg strips ListenPort
        wg_raw = "[Interface]\nPrivateKey = A=\nListenPort = 51820\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = B=\nEndpoint = 8.8.8.8:51820\n"
        self.assertNotIn("listenport", bot_ext.clean_wg(wg_raw).lower())

        # Corrupt devices.json is backed up to .corrupt
        with tempfile.TemporaryDirectory() as td:
            dev_p = os.path.join(td, "devices.json")
            with open(dev_p, "w", encoding="utf-8") as f:
                f.write("{broken json")
            with mock.patch.object(bot_ext, "DEVICES_JSON", dev_p):
                self.assertEqual(bot_ext._load_devices_unlocked(), {})
            self.assertTrue(os.path.exists(dev_p + ".corrupt"))

    def test_vpn_route_sh_mac_filter_ru_preserve_and_agh_example_ratelimit(self):
        vr_path = os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh")
        with open(vr_path, encoding="utf-8") as f:
            vr = f.read()
        self.assertIn('m != "00:00:00:00:00:00"', vr)
        self.assertIn('m != "ff:ff:ff:ff:ff:ff"', vr)
        self.assertIn("substr(m, 2, 1) ~ /[02468ace]/", vr)
        self.assertIn('ru_entries=$(ipset -t list ru_zone', vr)
        self.assertIn('сохраняем текущий непустой ipset ru_zone', vr)

        bash_bin = shutil.which("bash") or r"C:\Program Files\Git\bin\bash.exe"
        if os.path.exists(bash_bin):
            awk_cmd = (
                "printf '00:00:00:00:00:00\\nff:ff:ff:ff:ff:ff\\n01:00:5e:00:00:01\\n"
                "33:33:00:00:00:01\\n02:aa:bb:cc:dd:ee\\nAA:BB:CC:11:22:33\\n' | "
                "awk '{sub(/#.*/, \"\"); gsub(/[[:space:]]/, \"\"); m=tolower($0); "
                "if (m ~ /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/ && m != \"00:00:00:00:00:00\" "
                "&& m != \"ff:ff:ff:ff:ff:ff\" && substr(m, 2, 1) ~ /[02468ace]/ && !seen[m]++) print m}'"
            )
            res = sp.run([bash_bin, "-c", awk_cmd], capture_output=True, text=True, timeout=5)
            self.assertEqual(res.returncode, 0)
            self.assertEqual(res.stdout.strip().splitlines(), ["02:aa:bb:cc:dd:ee", "aa:bb:cc:11:22:33"])

        ex_yaml = os.path.join(REPO_ROOT, "opt", "AdGuardHome", "AdGuardHome.example.yaml")
        if os.path.exists(ex_yaml):
            with open(ex_yaml, encoding="utf-8") as f:
                agh_ex = f.read()
            self.assertIn("ratelimit_subnet_len_ipv4: 32", agh_ex)
            self.assertNotIn("ratelimit_subnet_len_ipv4: 24", agh_ex)

    def test_backup_returns_bool_checks_ok_and_handles_429(self):
        self.assertFalse(bot_ext.backup(tok="", adm=""))
        # HTTP 200 with ok=false must return False
        fake_conn = mock.Mock()
        fake_conn.getresponse.return_value = mock.Mock(status=200, read=lambda *a: b'{"ok":false,"description":"bad"}')

        def fake_tar(cmd, **kw):
            if cmd[:2] == ["crontab", "-l"]:
                return mock.Mock(returncode=1, stdout="", stderr="")
            if cmd[0] == "tar":
                with open(cmd[2], "wb") as f:
                    f.write(b"fake-tar")
                return mock.Mock(returncode=0, stdout="", stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as td, \
             mock.patch("tempfile.TemporaryDirectory", return_value=mock.MagicMock(__enter__=lambda s: td, __exit__=lambda s, *a: False)), \
             mock.patch("os.path.exists", side_effect=lambda p: p == "/etc/sysctl.d/98-low-mem.conf"), \
             mock.patch("glob.glob", return_value=[]), \
             mock.patch.object(bot_ext.sp, "run", side_effect=fake_tar), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext, "send_tg_alert"), \
             mock.patch.object(bot_ext, "_open_tg_https_conn", return_value=fake_conn):
            self.assertFalse(bot_ext.backup(tok="123:ABC", adm="999"))

        # HTTP 429 then 200 ok=true retries respecting Retry-After
        r1 = mock.Mock(status=429, read=lambda *a: b'{"ok":false,"parameters":{"retry_after":2}}')
        r2 = mock.Mock(status=200, read=lambda *a: b'{"ok":true}')
        c1, c2 = mock.Mock(), mock.Mock()
        c1.getresponse.return_value = r1
        c2.getresponse.return_value = r2
        sleeps = []
        with tempfile.TemporaryDirectory() as td, \
             mock.patch("tempfile.TemporaryDirectory", return_value=mock.MagicMock(__enter__=lambda s: td, __exit__=lambda s, *a: False)), \
             mock.patch("os.path.exists", side_effect=lambda p: p == "/etc/sysctl.d/98-low-mem.conf"), \
             mock.patch("glob.glob", return_value=[]), \
             mock.patch.object(bot_ext.sp, "run", side_effect=fake_tar), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext.time, "sleep", side_effect=sleeps.append), \
             mock.patch.object(bot_ext, "_open_tg_https_conn", side_effect=[c1, c2]):
            self.assertTrue(bot_ext.backup(tok="123:ABC", adm="999"))
        self.assertEqual(sleeps, [2])

    def test_xray_all_emergency_disable_with_corrupt_cfg_and_single_validate_on_install(self):
        with tempfile.TemporaryDirectory() as td:
            flag = os.path.join(td, "xray-all.flag")
            aflag = os.path.join(td, "xray-all-auto.flag")
            xcfg = os.path.join(td, "config.json")
            with open(flag, "w", encoding="utf-8") as f:
                f.write("1\n")
            with open(aflag, "w", encoding="utf-8") as f:
                f.write("1\n")
            with open(xcfg, "w", encoding="utf-8") as f:
                f.write("{corrupt")
            with mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag), \
                 mock.patch.object(bot_ext, "XRAY_ALL_AUTO_FLAG", aflag), \
                 mock.patch.object(bot_ext, "XRAY_CFG", xcfg), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_fsync_dir"), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stderr="")):
                ok, info = bot_ext.xray_all_set_mode(False)
            self.assertTrue(ok)
            self.assertFalse(os.path.exists(flag))
            self.assertFalse(os.path.exists(aflag))
            self.assertIn("повреждён", info)

    def test_remaining_batch4_contracts(self):
        # 1) ai_install_best_candidate: single xray -test + rollback ai-best-meta.json when ai-tg-meta.json write fails
        with tempfile.TemporaryDirectory() as td:
            cfg_p = os.path.join(td, "config.json")
            best_m = os.path.join(td, "best.json")
            tg_m = os.path.join(td, "tg.json")
            scan_p = os.path.join(td, "scan.json")
            with open(os.path.join(REPO_ROOT, "etc", "xray", "config.example.json"), encoding="utf-8") as f:
                base_cfg = json.load(f)
            with open(cfg_p, "w", encoding="utf-8") as f:
                json.dump(base_cfg, f)
            with open(best_m, "w", encoding="utf-8") as f:
                f.write('{"remark":"OLD_BEST"}\n')
            new_ob = json.loads(json.dumps(base_cfg["outbounds"][0]))
            new_ob["settings"]["vnext"][0]["address"] = "8.8.8.8"
            tg_ob = json.loads(json.dumps(new_ob))
            tg_ob["settings"]["vnext"][0]["address"] = "1.1.1.1"
            with open(scan_p, "w", encoding="utf-8") as f:
                json.dump({
                    "ts": 9999999999,
                    "candidates": [{"idx": 1, "remark": "NEW_BEST", "outbound": new_ob}],
                    "tg_candidates": [{"remark": "TG1", "outbound": tg_ob}],
                }, f)
            val_calls = []

            def fake_write(p, c, **_kw):
                if p == tg_m:
                    raise OSError("disk full")
                _win_write(p, c)

            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_p), \
                 mock.patch.object(bot_ext, "AI_BEST_META_FILE", best_m), \
                 mock.patch.object(bot_ext, "AI_TG_META_FILE", tg_m), \
                 mock.patch.object(bot_ext, "AI_SCAN_CANDIDATES_FILE", scan_p), \
                 mock.patch.object(bot_ext.time, "time", return_value=9999999999), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
                 mock.patch.object(bot_ext, "_sync_ai_mangle_direct", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "_sync_ai_nat_redirect", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "_validate_xray_cfg_text", side_effect=lambda t: (val_calls.append(1), (True, ""))[1]), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=fake_write), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
                ok_i, info_i = bot_ext.ai_install_best_candidate(1)
            self.assertFalse(ok_i)
            self.assertIn("откат", info_i)
            self.assertEqual(len(val_calls), 1)
            with open(best_m, encoding="utf-8") as f:
                self.assertIn("OLD_BEST", f.read())

        # 2) rollback_wg writes cleaned config (no ListenPort/PostUp) and fails if restart fails
        with tempfile.TemporaryDirectory() as td:
            wg_p = os.path.join(td, "wg0.conf")
            bak_p = wg_p + ".bak"
            with open(wg_p, "w", encoding="utf-8") as f:
                f.write("[Interface]\nPrivateKey = OLD\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = P\nEndpoint = 8.8.8.8:51820\n")
            with open(bak_p, "w", encoding="utf-8") as f:
                f.write("[Interface]\nPrivateKey = BAK\nListenPort = 51820\nPostUp = echo evil\nAddress = 10.0.0.3/32\n[Peer]\nPublicKey = P2\nEndpoint = 1.1.1.1:51820\nAllowedIPs = 0.0.0.0/0\n")
            written = []
            with mock.patch.object(bot_ext, "WG_CONF", wg_p), \
                 mock.patch.object(bot_ext, "_wg_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=lambda p, c, **_k: (written.append((p, c)), _win_write(p, c))), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=1, stderr="fail")):
                ok_rb, msg_rb = bot_ext.rollback_wg()
            self.assertFalse(ok_rb)
            self.assertIn("Не удалось перезапустить", msg_rb)
            self.assertNotIn("listenport", written[0][1].lower())
            self.assertNotIn("echo evil", written[0][1].lower())

        # 3) refresh_sub_fingerprint does NOT overwrite ai-sub-fp.json on partial fetch error
        jobs = [{"url": "https://a.example/s", "src_label": "A", "sub_keys": ["AI_SUB_URL"]},
                {"url": "https://b.example/s", "src_label": "B", "sub_keys": ["AI_SUB_URL_EXTRA_1"]}]
        good_node = [{"remark": "N1", "address": "8.8.8.8", "sni": "sni.test", "outbound": {"settings": {"vnext": [{"address": "8.8.8.8", "port": 443}]}, "streamSettings": {"network": "tcp"}}}]
        with mock.patch.object(bot_ext, "_collect_all_sub_jobs", return_value=jobs), \
             mock.patch.object(bot_ext, "_fetch_sub_nodes", side_effect=[(True, good_node, ""), (False, [], "timeout")]), \
             mock.patch.object(bot_ext, "_save_sub_fingerprint_if_changed") as m_fp:
            ok_fp, chg_fp, _, _, err_fp = bot_ext.refresh_sub_fingerprint(env={})
        self.assertTrue(ok_fp)
        self.assertFalse(chg_fp)
        self.assertIn("Частичный сбой", err_fp)
        m_fp.assert_not_called()

        # 4) get_logs_tail masks DASH_PIN from /etc/default/pi-dash
        def fake_env(path="/etc/default/tg-bot"):
            if path == bot_ext.PI_DASH_ENV:
                return {"DASH_PIN": "7391"}
            if path == bot_ext.TG_BOT_ENV:
                return {"TG_BOT_TOKEN": "999:REAL_BOT_SECRET"}
            return {}

        with mock.patch.object(bot_ext, "load_env_file", side_effect=fake_env), \
             mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="pi-dash pin=7391 tok=999:REAL_BOT_SECRET", stderr="")):
            ok_l, masked_l = bot_ext.get_logs_tail(lines=10)
        self.assertTrue(ok_l)
        self.assertNotIn("7391", masked_l)
        self.assertNotIn("REAL_BOT_SECRET", masked_l)

        # 5) Heavy commands are submitted to _HEAVY_POOL, not _UI_POOL
        hv = []
        ui = []
        with mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: hv.append(getattr(fn, "__name__", str(fn)))), \
             mock.patch.object(tg_bot, "_ui", side_effect=lambda fn, *a: ui.append(getattr(fn, "__name__", str(fn)))), \
             mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg"), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(bot_ext, "ai_best_exists", return_value=True):
            tg_bot.handle_callback({"id": "1", "from": {"id": tg_bot.ADM}, "data": "ai:node:best", "message": {"message_id": 1}})
            tg_bot.handle_callback({"id": "2", "from": {"id": tg_bot.ADM}, "data": "tg:mode:wg0", "message": {"message_id": 1}})
            tg_bot.handle_callback({"id": "3", "from": {"id": tg_bot.ADM}, "data": "ag:pause:900", "message": {"message_id": 1}})
            self.assertTrue(tg_bot._ctl_ag_pause_lock.locked())
            tg_bot._ctl_ag_pause_lock.release()
            tg_bot.handle_callback({"id": "4", "from": {"id": tg_bot.ADM}, "data": "ag:resume", "message": {"message_id": 1}})
            self.assertTrue(tg_bot._ctl_ag_pause_lock.locked())
            tg_bot._ctl_ag_pause_lock.release()
            tg_bot.handle_text("удалить устр 192.168.0.55")
        self.assertEqual(len(hv), 5)
        self.assertEqual(ui, [])


if __name__ == "__main__":
    unittest.main()
