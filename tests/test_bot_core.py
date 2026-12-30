import base64
import contextlib
import errno
import importlib.util
import io
import json
import os
import re
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from unittest import mock

from _helpers import OPT_DIR, REPO_ROOT, load_tg_bot, win_atomic_write as _win_write

os.environ.setdefault("TG_BOT_TOKEN", "123456:TEST_TOKEN_BOT_CORE_SECRET")
os.environ.setdefault("TG_ADMIN_ID", "99999999")

import bot_ext  # noqa: E402

tg_bot = load_tg_bot("tg_bot_core_merged_mod")


def _vless_ob(tag, address, uid="11111111-2222-3333-4444-555555555555"):
    return {
        "tag": tag,
        "protocol": "vless",
        "settings": {
            "address": address,
            "port": 443,
            "id": uid,
            "encryption": "none",
        },
    }


class _FakeConn:
    def __init__(self, via_proxy, fail_on_post=False, resp_body='{"ok":true,"result":[]}'):
        self._via_proxy = via_proxy
        self.fail_on_post = fail_on_post
        self.resp_body = resp_body
        self.sock = mock.Mock()
        self.timeout = None
        self.closed = False

    def close(self):
        self.closed = True
        self.sock = None

    def request(self, method, path, body=None, headers=None):
        if self.fail_on_post:
            raise OSError("idle pool disconnect")

    def getresponse(self):
        resp = mock.Mock()
        resp.status = 200
        resp.will_close = False
        resp.read.return_value = self.resp_body.encode("utf-8")
        return resp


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
        self.assertEqual(ans[-1][1]["text"], "Доступ запрещён")
        self.assertTrue(ans[-1][1].get("show_alert"))

        # подписка\t and /sub@bot delete immediately before putting task into _HEAVY_POOL
        for cmd in ("подписка\thttps://sub.example/a", "/sub@mybot https://sub.example/b", "/sub@mybot"):
            dels = []
            with mock.patch.object(tg_bot, "api", side_effect=lambda m, d=None: dels.append((m, d)) or {"ok": True}), \
                 mock.patch.object(tg_bot, "msg"), \
                 mock.patch.object(tg_bot, "_heavy"):
                res = tg_bot.handle_text(cmd, mid=777)
            self.assertTrue(res)
            self.assertEqual(dels[0], ("deleteMessage", {"chat_id": tg_bot.ADM, "message_id": 777}))

        # vpn:xall:confirm:on releases _ctl_xray_all_lock BEFORE final edit_msg
        lock_locked_during_edit = []

        def fake_edit(mid, txt, **kw):
            if "OK_XALL" in txt:
                lock_locked_during_edit.append(tg_bot._ctl_xray_all_lock.locked())

        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=fake_edit), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(tg_bot, "net_menu_data", return_value=("NET", [])), \
             mock.patch.object(tg_bot, "reset_tg_conn_pool"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "xray_all_set_mode", return_value=(True, "OK_XALL")):
            tg_bot.handle_callback({"id": "c2", "from": {"id": tg_bot.ADM}, "data": "vpn:xall:confirm:on", "message": {"message_id": 15, "date": int(tg_bot.time.time())}})
        self.assertEqual(lock_locked_during_edit, [False])

        # vpn:restart resets TG connection pool
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg"), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(tg_bot, "net_menu_data", return_value=("NET", [])), \
             mock.patch.object(tg_bot, "get_wg", return_value="WG"), \
             mock.patch.object(tg_bot, "reset_tg_conn_pool") as m_rst, \
             mock.patch.object(tg_bot.time, "sleep"), \
             mock.patch.object(bot_ext, "_try_wg_file_lock", return_value=mock.MagicMock(__enter__=lambda s: True, __exit__=lambda s, *a: False)), \
             mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=0, stderr="")):
            tg_bot.handle_callback({"id": "c3", "from": {"id": tg_bot.ADM}, "data": "vpn:restart", "message": {"message_id": 16, "date": int(tg_bot.time.time())}})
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
        dup_json = '{"remarks":"X","outbounds":[{"protocol":"vless","settings":{"address":"8.8.8.8","port":443,"id":"11111111-1111-1111-1111-111111111111","encryption":"none"},"streamSettings":{"security":"tls","SECURITY":"none"}}]}'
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
                "settings": {"address": "8.8.8.8", "port": 443, "id": "11111111-1111-1111-1111-111111111111", "encryption": "none"},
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
        self.assertTrue(any(
            o.get("tag") == "block"
            and o.get("protocol") == "freedom"
            and o.get("settings", {}).get("firewall") == [{"action": "block", "delay": 0, "logLevel": "none"}]
            for o in written_cfgs[0]["outbounds"]
        ))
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
            new_ob["settings"]["address"] = "8.8.8.8"
            tg_ob = json.loads(json.dumps(new_ob))
            tg_ob["settings"]["address"] = "1.1.1.1"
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

            with contextlib.ExitStack() as stack:
                for p in (
                    mock.patch.object(bot_ext, "XRAY_CFG", cfg_p),
                    mock.patch.object(bot_ext, "AI_BEST_META_FILE", best_m),
                    mock.patch.object(bot_ext, "AI_TG_META_FILE", tg_m),
                    mock.patch.object(bot_ext, "AI_SCAN_CANDIDATES_FILE", scan_p),
                    mock.patch.object(bot_ext.time, "time", return_value=9999999999),
                    mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()),
                    mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()),
                    mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()),
                    mock.patch.object(bot_ext, "ai_service_active", return_value=True),
                    mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False),
                    mock.patch.object(bot_ext, "_sync_ai_mangle_direct", return_value=(True, "")),
                    mock.patch.object(bot_ext, "_sync_ai_nat_redirect", return_value=(True, "")),
                    mock.patch.object(bot_ext, "_validate_xray_cfg_text", side_effect=lambda t: (val_calls.append(1), (True, ""))[1]),
                    mock.patch.object(bot_ext, "_atomic_write", side_effect=fake_write),
                    mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")),
                ):
                    stack.enter_context(p)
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
        good_node = [{"remark": "N1", "address": "8.8.8.8", "sni": "sni.test", "outbound": {"settings": {"address": "8.8.8.8", "port": 443}, "streamSettings": {"network": "tcp"}}}]
        with mock.patch.object(bot_ext, "_collect_all_sub_jobs", return_value=jobs), \
             mock.patch.object(bot_ext, "_fetch_sub_nodes", side_effect=[(True, good_node, ""), (False, [], "timeout")]), \
             mock.patch.object(bot_ext, "_save_sub_fingerprint_if_changed") as m_fp:
            ok_fp, chg_fp, _, _, err_fp = bot_ext.refresh_sub_fingerprint(env={})
        self.assertTrue(ok_fp)
        self.assertFalse(chg_fp)
        self.assertIn("Частичный сбой", err_fp)
        m_fp.assert_not_called()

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


class TestBotExtAuditFixes(unittest.TestCase):

    def test_xray_all_timeout_rolls_back_and_manual_protected_from_auto(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            flag_path = os.path.join(tmpdir, "xray-all.flag")
            auto_path = os.path.join(tmpdir, "xray-all-auto.flag")
            cfg_path = os.path.join(tmpdir, "config.json")
            with open(os.path.join(REPO_ROOT, "etc", "xray", "config.example.json"), encoding="utf-8") as f:
                cfg = json.load(f)
            for ob in cfg["outbounds"]:
                if ob.get("tag") in ("best", "fast"):
                    ob["settings"]["address"] = "203.0.113.10"
                    ob["settings"]["id"] = "11111111-2222-3333-4444-555555555555"
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg, f)

            def _write(p, c, **_k):
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(c)

            # Manual flag must not be overwritten by auto=True
            with open(flag_path, "w", encoding="utf-8") as f:
                f.write("1\n")
            with mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag_path), \
                 mock.patch.object(bot_ext, "XRAY_ALL_AUTO_FLAG", auto_path), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()):
                ok_ov, msg_ov = bot_ext.xray_all_set_mode(True, auto=True)
            self.assertFalse(ok_ov)
            self.assertIn("вручную", msg_ov)
            self.assertFalse(os.path.exists(auto_path))
            os.unlink(flag_path)

            # Timeout on vpn-route.sh must roll back flags
            with mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag_path), \
                 mock.patch.object(bot_ext, "XRAY_ALL_AUTO_FLAG", auto_path), \
                 mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_sync_xray_observatory_unlocked", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_write), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=sp.TimeoutExpired("/etc/wireguard/vpn-route.sh", 45)):
                ok_to, msg_to = bot_ext.xray_all_set_mode(True, auto=True)

            self.assertFalse(ok_to)
            self.assertIn("Таймаут", msg_to)
            self.assertFalse(os.path.exists(flag_path))
            self.assertFalse(os.path.exists(auto_path))

    def test_timeout_rollbacks_agh_xray_bypass_and_ai_check(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # _apply_xray_cfg_unlocked TimeoutExpired rollback
            cfg_path = os.path.join(tmpdir, "config.json")
            written = {}

            def _cap_write(p, c, **_k):
                written[p] = c

            xr_calls = []

            def fake_xr_run(cmd, **kw):
                xr_calls.append(cmd)
                if len(xr_calls) == 1:
                    raise sp.TimeoutExpired(cmd, 20)
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "_validate_xray_cfg_text", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_cap_write), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_xr_run):
                ok_xr, msg_xr = bot_ext._apply_xray_cfg_unlocked('{"old":1}', '{"new":2}')
            self.assertFalse(ok_xr)
            self.assertIn("откат", msg_xr)
            self.assertEqual(written[cfg_path], '{"old":1}')
            self.assertEqual(len(xr_calls), 2)

            # _sync_agh_after_ag_ipset_change_unlocked TimeoutExpired
            with mock.patch.object(bot_ext.sp, "run", side_effect=sp.TimeoutExpired("systemctl", 20)):
                ok_s, _ = bot_ext._sync_agh_after_ag_ipset_change_unlocked()
            self.assertFalse(ok_s)

            # _sync_bypass_mac_iptables TimeoutExpired
            with mock.patch.object(bot_ext.sp, "run", side_effect=sp.TimeoutExpired("iptables", 10)):
                ok_bm, _ = bot_ext._sync_bypass_mac_iptables("00:11:22:33:44:55", True)
            self.assertFalse(ok_bm)

            # ai_check TimeoutExpired must not crash
            alerts = []
            with mock.patch.object(bot_ext, "t_ai", 0.0), \
                 mock.patch.object(bot_ext, "_ai_alert_ts", -2000.0), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=False), \
                 mock.patch.object(bot_ext.time, "sleep"), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=sp.TimeoutExpired("systemctl", 15)):
                bot_ext.ai_check(alerts.append)
            self.assertEqual(len(alerts), 1)

    def test_tg_set_mode_wg0_blocked_in_xray_all(self):
        with mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True):
            ok, msg_txt = bot_ext.tg_set_mode("wg0")
        self.assertFalse(ok)
        self.assertIn("Всё через Xray", msg_txt)

    def test_sanitize_allow_insecure_case_insensitive(self):
        raw_ob = {
            "protocol": "vless",
            "settings": {"address": "8.8.8.8", "port": 443, "id": "11111111-2222-3333-4444-555555555555", "encryption": "none"},
            "streamsettings": {
                "network": "tcp",
                "security": "tls",
                "tlssettings": {"serverName": "vpn.example.com", "allowinsecure": True},
                "SockOpt": {"mark": 0},
            },
        }
        clean = bot_ext._sanitize_outbound(raw_ob, tag="best")
        self.assertNotIn("streamsettings", clean)
        self.assertIn("streamSettings", clean)
        tls_cfg = clean["streamSettings"]["tlsSettings"]
        self.assertFalse(any(k.lower() == "allowinsecure" for k in tls_cfg))
        self.assertEqual(clean["streamSettings"]["sockopt"], {"mark": 255})

        extracted = bot_ext._extract_xray_json_nodes(json.dumps({"remarks": "Node1", "outbounds": [raw_ob]}))
        self.assertEqual(len(extracted), 1)
        ex_ss = extracted[0]["outbound"]["streamSettings"]
        self.assertFalse(any(k.lower() == "allowinsecure" for k in ex_ss["tlsSettings"]))
        self.assertEqual(ex_ss["sockopt"], {"mark": 255})

        # Case-insensitive duplicate keys must be rejected
        dup_ob = {
            "protocol": "vless",
            "settings": {"address": "8.8.8.8", "port": 443, "id": "11111111-2222-3333-4444-555555555555", "encryption": "none"},
            "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"allowinsecure": True, "AllowInsecure": True}},
        }
        with self.assertRaises(ValueError):
            bot_ext._sanitize_outbound(dup_ob, tag="best")
        self.assertEqual(bot_ext._extract_xray_json_nodes(json.dumps({"remarks": "Dup", "outbounds": [dup_ob]})), [])

    def test_curl_limits_and_backup_streaming_multipart(self):
        import io
        seen_cmds = []

        def fake_popen(cmd, **kw):
            seen_cmds.append(cmd)
            p = mock.Mock()
            p.stdin = io.BytesIO()
            p.stdout = io.BytesIO(b"HTTP/1.1 200 OK\r\n\r\nok")
            p.stderr = io.BytesIO(b"")
            p.wait.return_value = 0
            p.kill.return_value = None
            return p

        with mock.patch.object(bot_ext, "_check_sub_dns_not_private", return_value=(True, "93.184.216.34", "")), \
             mock.patch.object(bot_ext.sp, "Popen", side_effect=fake_popen):
            bot_ext._fetch_sub_text("https://sub.example.org/list")
            bot_ext._probe_chatgpt(timeout=5)

        self.assertEqual(len(seen_cmds), 2)
        for idx, max_sz in ((0, "2097152"), (1, "65536")):
            cmd = seen_cmds[idx]
            self.assertIn("--proto", cmd)
            self.assertIn("=http,https", cmd)
            self.assertIn("--proto-redir", cmd)
            self.assertIn("--max-filesize", cmd)
            self.assertIn(max_sz, cmd)
        self.assertIn("--resolve", seen_cmds[0])

        # Backup streams multipart directly to socket without creating multipart.body
        sent_chunks = []
        fake_conn = mock.Mock()
        fake_conn.send.side_effect = lambda data: sent_chunks.append(bytes(data))
        fake_conn.getresponse.return_value = mock.Mock(status=200, read=lambda *a: b'{"ok":true}')

        def fake_tar(cmd, **kw):
            if cmd[:2] == ["crontab", "-l"]:
                return mock.Mock(returncode=1, stdout="", stderr="")
            if cmd[0] == "tar":
                with open(cmd[2], "wb") as f:
                    f.write(b"fake-archive-bytes" * 100)
                return mock.Mock(returncode=0, stdout="", stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmpdir, \
             mock.patch("tempfile.TemporaryDirectory", return_value=mock.MagicMock(__enter__=lambda s: tmpdir, __exit__=lambda s, *a: False)), \
             mock.patch("os.path.exists", side_effect=lambda p: p == "/etc/sysctl.d/98-low-mem.conf"), \
             mock.patch("glob.glob", return_value=[]), \
             mock.patch.object(bot_ext.sp, "run", side_effect=fake_tar), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext, "_open_tg_https_conn", return_value=fake_conn) as m_open:
            self.assertTrue(bot_ext.backup(tok="123:ABC", adm="999"))
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "multipart.body")))
        self.assertGreaterEqual(len(sent_chunks), 3)
        self.assertIn(b"fake-archive-bytes", b"".join(sent_chunks))
        fake_conn.putrequest.assert_called_once()
        fake_conn.endheaders.assert_called_once()
        m_open.assert_called_once_with(use_proxy=True, timeout=30.0, allow_direct=False)

    def test_temp_xray_cleanup_and_probe_lock(self):
        proc = mock.Mock()
        proc.wait.side_effect = [sp.TimeoutExpired("xray", 3), 0]
        bot_ext._stop_temp_xray(proc, "")
        proc.kill.assert_called_once()
        self.assertEqual(proc.wait.call_count, 2)

        lock_held = []

        def fake_val(_txt):
            acquired = bot_ext._ai_probe_lock.acquire(blocking=False)
            lock_held.append(not acquired)
            if acquired:
                bot_ext._ai_probe_lock.release()
            return True, ""

        item = {"node": {"outbound": {"protocol": "vless", "streamSettings": {}}}}
        with mock.patch.object(bot_ext, "_validate_xray_cfg_text", side_effect=fake_val):
            res = bot_ext._filter_valid_xray_batch([item])
        self.assertEqual(len(res), 1)
        self.assertEqual(lock_held, [True])

    def test_del_rule_protects_ai_ips_and_skips_noop(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ag_path = os.path.join(tmpdir, "ag-ipset.txt")
            with open(ag_path, "w", encoding="utf-8") as f:
                f.write("gemini.google.com/ai_ips\nshared.example.org/vpn_ips\n")
            with mock.patch.object(bot_ext, "AG_IPSET_FILE", ag_path), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_sync_agh_after_ag_ipset_change_unlocked") as m_sync:
                self.assertFalse(bot_ext.del_rule("gemini.google.com"))
                self.assertFalse(bot_ext.del_rule("missing.example.org"))
                m_sync.assert_not_called()

            cmds = []

            def fake_run(cmd, **kw):
                cmds.append(cmd)
                if cmd[:2] == ["ipset", "test"]:
                    return mock.Mock(returncode=0 if cmd[2] in ("ai_ips", "vpn_ips") else 1, stdout="", stderr="")
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(bot_ext, "AG_IPSET_FILE", ag_path), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_resolve_ipv4s", return_value=["93.184.216.34"]), \
                 mock.patch.object(bot_ext, "_sync_agh_after_ag_ipset_change_unlocked", return_value=(False, "fail")), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
                self.assertFalse(bot_ext.del_rule("shared.example.org"))
            self.assertNotIn(["ipset", "del", "ai_ips", "93.184.216.34"], cmds)
            self.assertIn(["ipset", "add", "vpn_ips", "93.184.216.34", "-exist"], cmds)
            self.assertIn(["ipset", "add", "ai_ips", "93.184.216.34", "-exist"], cmds)

    def test_candidate_ready_sub_tick_and_tg_health_reread(self):
        with mock.patch.object(bot_ext, "ai_fast_exists", return_value=True), \
             mock.patch.object(bot_ext, "_probe_fast_outbound_alive", return_value=False), \
             mock.patch.object(bot_ext, "ai_best_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_service_active", return_value=False), \
             mock.patch.object(bot_ext, "_probe_outbound_tag_temp", return_value=True) as m_tmp:
            self.assertTrue(bot_ext.xray_all_candidate_ready())
        m_tmp.assert_called_once_with("best", timeout=5)

        # ai_sub_tick: failed update must NOT advance _t_ai_sub and must wait 6h cooldown
        alerts = []
        with mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "_t_ai_sub", 0.0), \
             mock.patch.object(bot_ext, "_ai_sub_err_ts", 0.0), \
             mock.patch.object(bot_ext, "ai_sub_update", return_value=(False, False, "boom")) as m_upd, \
             mock.patch.object(bot_ext.time, "monotonic", return_value=1000.0):
            bot_ext.ai_sub_tick(lambda m, **_k: alerts.append(m))
            self.assertEqual(bot_ext._t_ai_sub, 0.0)
            self.assertEqual(bot_ext._ai_sub_err_ts, 1000.0)
            # Second tick within 6h must skip
            bot_ext.ai_sub_tick(lambda m, **_k: alerts.append(m))
            self.assertEqual(m_upd.call_count, 1)

        # ai_tg_health_step: re-reads config after sleep
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = os.path.join(tmpdir, "config.json")
            cfg1 = {"outbounds": [{"tag": "tg1", "protocol": "vless"}, {"tag": "tg2", "protocol": "vless"}]}
            cfg2 = {"outbounds": [{"tag": "tg1", "protocol": "vless"}, {"tag": "tg2", "protocol": "vless"}]}
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg1, f)
            probe_calls = []

            def fake_sleep(_s):
                cfg2["outbounds"][1]["settings"] = {"updated": True}
                with open(cfg_path, "w", encoding="utf-8") as f:
                    json.dump(cfg2, f)

            def fake_probe(obs, timeout=6):
                probe_calls.append(obs)
                if len(probe_calls) == 1:
                    return {"tg1": {"ok": True}, "tg2": {"ok": False}}
                return {"tg2": {"ok": True}}

            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
                 mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
                 mock.patch.object(bot_ext, "_probe_tg_slots_temp", side_effect=fake_probe):
                st, _ = bot_ext.ai_tg_health_step(retry_delay=1, sleep_fn=fake_sleep)
            self.assertEqual(st, "ok")
            self.assertEqual(probe_calls[1][0].get("settings"), {"updated": True})

        # ai_install_tg_candidates must read ai_tg_meta inside ai_node_file_lock
        lock_state = {"held": False}
        meta_inside = []

        import contextlib
        @contextlib.contextmanager
        def track_lock():
            lock_state["held"] = True
            try:
                yield
            finally:
                lock_state["held"] = False

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = os.path.join(tmpdir, "config.json")
            with open(os.path.join(REPO_ROOT, "etc", "xray", "config.example.json"), encoding="utf-8") as f:
                ex_cfg = json.load(f)
            with open(cfg_path, "w", encoding="utf-8") as out_f:
                json.dump(ex_cfg, out_f)
            cand = [{"remark": "TG-1", "outbound": {"protocol": "vless", "settings": {"vnext": []}, "streamSettings": {}}}]
            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", track_lock), \
                 mock.patch.object(bot_ext, "ai_tg_meta", side_effect=lambda: (meta_inside.append(lock_state["held"]), {})[1]), \
                 mock.patch.object(bot_ext, "_apply_xray_cfg_unlocked", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "_atomic_write"):
                bot_ext.ai_install_tg_candidates(cand, target_tags=["tg1"])
        self.assertEqual(meta_inside, [True])


class TestTgBotAuditFixes(unittest.TestCase):
    def test_restart_wg_failure_and_pool_reset_not_blocked_by_poll(self):
        state = tg_bot._new_wg_guard_state()
        alerts = []
        with mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=1, stderr="unit failed")):
            res = tg_bot._restart_wg_with_alert(state, 1000.0, alerts.append, reason="fail=2")
        self.assertFalse(res)
        self.assertEqual(len(alerts), 1)
        self.assertNotIn("VPN перезапущен!", alerts[0])
        self.assertIn("не удалось", alerts[0])

        with mock.patch.object(tg_bot.subprocess, "run", side_effect=sp.TimeoutExpired("systemctl", 35)):
            res_to = tg_bot._restart_wg_with_alert(state, 2000.0, alerts.append, reason="fail=6")
        self.assertFalse(res_to)
        self.assertEqual(len(alerts), 2)
        self.assertNotIn("VPN перезапущен!", alerts[1])

        # _POLL_LOCK must not block reset_tg_conn_pool() while getUpdates is waiting
        entered = threading.Event()
        release = threading.Event()
        done_reset = threading.Event()

        def slow_post(conn, path, body, read_to):
            entered.set()
            release.wait(timeout=2.0)
            return 200, False, '{"ok":true,"result":[]}'

        fake_conn = mock.Mock(sock=mock.Mock(), _via_proxy=True)
        with mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(tg_bot, "_open_tg_conn", return_value=fake_conn), \
             mock.patch.object(tg_bot, "_do_tg_post", side_effect=slow_post):
            t_poll = threading.Thread(target=lambda: tg_bot.api("getUpdates", {"timeout": 25}))
            t_poll.start()
            self.assertTrue(entered.wait(timeout=1.0))
            t_rst = threading.Thread(target=lambda: (tg_bot.reset_tg_conn_pool(), done_reset.set()))
            t_rst.start()
            self.assertTrue(done_reset.wait(timeout=0.5))
            release.set()
            t_poll.join(timeout=2.0)
            t_rst.join(timeout=1.0)
        # Old poll connection must be closed instead of put back into _POLL_CONN
        fake_conn.close.assert_called()

    def test_pool_task_masks_token_on_exception(self):
        err_buf = io.StringIO()

        def boom():
            raise RuntimeError(f"leaked {tg_bot.TOK}")

        with mock.patch("sys.stderr", err_buf):
            tg_bot._run_pool_task("bot-ui", boom, ())
        out = err_buf.getvalue()
        self.assertNotIn(tg_bot.TOK, out)
        self.assertIn("***", out)


class TestBotExtAndTgBotExtraAudit(unittest.TestCase):
    def test_p2_privacy_parsers_bak_yaml_and_resilience(self):
        # 1) OUI-only sent to api.macvendors.com; network error (None) not cached; TTL/size respected
        seen_ouis = []

        def fake_mv(oui, timeout=3.0):
            seen_ouis.append(oui)
            return None if len(seen_ouis) == 1 else "Acme Corp"

        with mock.patch.dict(bot_ext._vendor_cache, {}, clear=True), \
             mock.patch.object(bot_ext, "_fetch_macvendor_api", side_effect=fake_mv):
            self.assertEqual(bot_ext.lookup_vendor_name("00:11:22:33:44:55"), "")
            self.assertEqual(bot_ext.lookup_vendor_name("00:11:22:66:77:88"), "Acme")
            self.assertEqual(bot_ext.lookup_vendor_name("00:11:22:99:aa:bb"), "Acme")
        self.assertEqual(seen_ouis, ["00:11:22", "00:11:22"])

        # 2) Empty remark must not leak raw server IP/domain into metadata
        js_node = json.dumps({
            "outbounds": [{
                "protocol": "vless",
                "settings": {"address": "8.8.8.8", "port": 443, "id": "11111111-2222-3333-4444-555555555555", "encryption": "none"},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "vpn.example.com"}},
            }]
        })
        nodes = bot_ext._extract_xray_json_nodes(js_node)
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0]["remark"], "VLESS node")
        self.assertNotIn("8.8.8.8", nodes[0]["remark"])

        # 3) security=none and RFC1918/loopback/CGNAT/link-local/TEST-NET filtered
        bad_uris = (
            "vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?type=tcp&security=none#NoTls",
            "vless://11111111-2222-3333-4444-555555555555@192.168.1.10:443?type=tcp&security=tls#Lan",
            "vless://11111111-2222-3333-4444-555555555555@100.64.0.5:443?type=tcp&security=tls#Cgnat",
            "vless://11111111-2222-3333-4444-555555555555@127.0.0.1:443?type=tcp&security=tls#Loopback",
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.55:443?type=tcp&security=tls#TestNet",
        )
        for u in bad_uris:
            self.assertIsNone(bot_ext._parse_vless_uri(u), f"must reject {u}")
        self.assertIsNotNone(bot_ext._parse_vless_uri(
            "vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?type=tcp&security=tls#Ok"
        ))

        # 4) Control chars rejected in _build_curl_stdin_config and stripped in _sanitize_ctrl
        for bad_u in ("https://sub.example.org/\x07bad", "https://sub.example.org/\x7fbad", "https://sub.example.org/a\nb"):
            with self.assertRaises(ValueError):
                bot_ext._build_curl_stdin_config(bad_u)
        self.assertEqual(bot_ext._sanitize_ctrl("Phone\r\n\x1b[31m\u202eEvil\x00"), "PhoneEvil")

        # 5) Corrupt meta JSON count/ms/mbps do not crash
        with mock.patch.object(bot_ext, "ai_fast_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_fast_meta", return_value={"remark": "F1", "ms": "bad", "mbps": "bad"}):
            self.assertEqual(bot_ext.ai_fast_summary(), "F1")
        with mock.patch.object(bot_ext, "_load_sub_fingerprint", return_value={"hash": "h", "count": "bad"}), \
             mock.patch.object(bot_ext, "_save_sub_fingerprint"):
            self.assertEqual(bot_ext._save_sub_fingerprint_if_changed("h", 3), ("h", 0))

        # 6) _ai_set_mode_unlocked("dns") is rejected after removing malw.link
        ok_vo, err_vo = bot_ext._ai_set_mode_unlocked("dns")
        self.assertFalse(ok_vo)
        self.assertIn("Неизвестный режим", err_vo)

        # 7) ai_install_best_candidate preserves OLD config in config.json.bak
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = os.path.join(tmpdir, "config.json")
            bak_path = cfg_path + ".bak"
            best_meta = os.path.join(tmpdir, "best.json")
            with open(os.path.join(REPO_ROOT, "etc", "xray", "config.example.json"), encoding="utf-8") as f:
                old_cfg = json.load(f)
            old_cfg["outbounds"][0]["settings"]["address"] = "198.51.100.1"
            old_text = json.dumps(old_cfg, indent=2, ensure_ascii=False) + "\n"
            with open(cfg_path, "w", encoding="utf-8") as f:
                f.write(old_text)
            cand_file = os.path.join(tmpdir, "cands.json")
            new_ob = json.loads(json.dumps(old_cfg["outbounds"][0]))
            new_ob["settings"]["address"] = "203.0.113.2"
            with open(cand_file, "w", encoding="utf-8") as f:
                json.dump({"ts": time.time(), "candidates": [{"idx": 1, "remark": "NewNode", "outbound": new_ob}], "tg_candidates": []}, f)

            def _w(p, c, **_k):
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(c)

            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "AI_BEST_META_FILE", best_meta), \
                 mock.patch.object(bot_ext, "AI_SCAN_CANDIDATES_FILE", cand_file), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
                 mock.patch.object(bot_ext, "_validate_xray_cfg_text", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "_sync_ai_mangle_direct", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "_sync_ai_nat_redirect", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_w), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
                ok_inst, _ = bot_ext.ai_install_best_candidate(1)
            self.assertTrue(ok_inst)
            with open(bak_path, encoding="utf-8") as f:
                bak_txt = f.read()
            self.assertIn("198.51.100.1", bak_txt)
            self.assertNotIn("203.0.113.2", bak_txt)

    def test_p2_tg_bot_edit_429_pause_ag_and_guard_throttle(self):
        # 1) edit_msg on 429 must NOT fallback to msg()
        with mock.patch.object(tg_bot, "api", return_value={"ok": False, "error_code": 429, "description": "Too Many Requests"}), \
             mock.patch.object(tg_bot, "msg") as m_msg:
            tg_bot.edit_msg(42, "hello")
        m_msg.assert_not_called()

        # 2) _nat_pause_insert_pos returns None when BYPASS_MAC_DNS is missing -> pause_ag refuses (never pos 1)
        with mock.patch.object(bot_ext, "_run_out", return_value="-A PREROUTING -i eth0 -p udp --dport 53 -j REDIRECT --to-ports 53\n"):
            self.assertIsNone(tg_bot._nat_pause_insert_pos())
        with mock.patch.object(bot_ext, "_lan_if_name", return_value="eth0"), \
             mock.patch.object(bot_ext, "_run_out", return_value="-A PREROUTING -i eth0 -p udp --dport 53 -j REDIRECT --to-ports 53\n"), \
             mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=1, stderr="")), \
             mock.patch.object(tg_bot, "edit_msg") as m_ed:
            self.assertFalse(tg_bot.pause_ag(300, mid=10))
        m_ed.assert_called_once()
        self.assertIn("BYPASS_MAC_DNS", m_ed.call_args[0][1])

        # 3) _nat_pause_insert_pos inserts strictly after BYPASS_MAC_DNS with -i lan_if
        ipt_cmds = []

        def fake_ipt(cmd, **kw):
            ipt_cmds.append(cmd)
            if "-C" in cmd:
                return mock.Mock(returncode=1, stderr="")
            return mock.Mock(returncode=0, stderr="")

        with mock.patch.object(bot_ext, "_lan_if_name", return_value="eth0"), \
             mock.patch.object(bot_ext, "_run_out", return_value="-A PREROUTING -i eth0 -j BYPASS_MAC_DNS\n-A PREROUTING -i eth0 -p udp --dport 53 -j REDIRECT --to-ports 53\n"), \
             mock.patch.object(tg_bot.subprocess, "run", side_effect=fake_ipt):
            ok_p, _ = tg_bot._ensure_ag_pause_iptables()
        self.assertTrue(ok_p)
        ins_cmds = [c for c in ipt_cmds if "-I" in c]
        self.assertEqual(len(ins_cmds), 2)
        for c in ins_cmds:
            self.assertEqual(c[c.index("-I") + 2], "2")
            self.assertIn("-i", c)
            self.assertIn("eth0", c)

        # 4) _is_ascii_digits rejects Unicode superscript digits
        self.assertFalse(tg_bot._is_ascii_digits("²"))
        self.assertTrue(tg_bot._is_ascii_digits("12"))

        # 5) _guard_wg_step throttles wg_ok() during auto_waiting
        wg_state = tg_bot._new_wg_guard_state()
        wg_state["auto_since"] = 100.0
        wg_state["auto_down_ticks"] = 1
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "xray_all_is_auto", return_value=True), \
             mock.patch.object(bot_ext, "gateway_ok", return_value=True), \
             mock.patch.object(bot_ext, "wg_ok", side_effect=AssertionError("should be throttled")):
            self.assertEqual(tg_bot._guard_wg_step(wg_state, 120.0, notify_fn=lambda *a, **k: None), "auto_waiting")
        self.assertEqual(wg_state["auto_down_ticks"], 2)

    def test_ag_pause_write_failure_rolls_back_and_resume_keeps_flag_if_rule_remains(self):
        ipt_cmds = []

        def fake_ipt_insert(cmd, **kw):
            ipt_cmds.append(cmd)
            return mock.Mock(returncode=0, stderr="")

        with mock.patch.object(bot_ext, "vpn_route_file_lock", return_value=contextlib.nullcontext()), \
             mock.patch.object(bot_ext, "_lan_if_name", return_value="eth0"), \
             mock.patch.object(tg_bot, "_ensure_ag_pause_iptables", side_effect=lambda inserted_out=None: (inserted_out.extend([["-i", "eth0", "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", "8.8.8.8:53"]]) if inserted_out is not None else None, (True, ""))[1]), \
             mock.patch.object(bot_ext, "_atomic_write", side_effect=OSError("disk full")), \
             mock.patch.object(tg_bot.subprocess, "run", side_effect=fake_ipt_insert), \
             mock.patch.object(tg_bot, "_spawn_ag_resume_timer") as m_timer, \
             mock.patch.object(tg_bot.sys, "stderr", io.StringIO()):
            ok_p, err_p, until_p = tg_bot._pause_ag_core(300)
        self.assertFalse(ok_p)
        self.assertEqual(until_p, 0)
        self.assertIn("disk full", err_p)
        m_timer.assert_not_called()
        self.assertTrue(any("-D" in c and "8.8.8.8:53" in c for c in ipt_cmds))

        with tempfile.TemporaryDirectory() as tmpdir:
            pf = os.path.join(tmpdir, "ag-pause.ts")
            with open(pf, "w", encoding="utf-8") as f:
                f.write("9999999999\n")
            with mock.patch.object(tg_bot, "AG_PAUSE_FILE", pf), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", return_value=contextlib.nullcontext()), \
                 mock.patch.object(bot_ext, "_lan_if_name", return_value="eth0"), \
                 mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=1, stderr="")), \
                 mock.patch.object(tg_bot, "_has_ag_pause_rules", return_value=True), \
                 mock.patch.object(tg_bot, "send_alert") as m_alert, \
                 mock.patch.object(tg_bot.sys, "stderr", io.StringIO()):
                res_ok = tg_bot.resume_ag(notify=True)
            self.assertFalse(res_ok)
            self.assertTrue(os.path.exists(pf))
            m_alert.assert_called_once()
            self.assertIn("iptables", m_alert.call_args[0][0])


class TestBotExtAuditReportFixes(unittest.TestCase):
    def test_h2_xhttp_extra_download_settings_sanitized(self):
        extra = {
            "downloadSettings": {
                "address": "127.0.0.1",
                "port": 22,
                "security": "tls",
                "tlsSettings": {"allowInsecure": True},
                "sockopt": {"mark": 0},
            },
            "nested": {"AllowInsecure": True, "sockopt": {"mark": 1}},
        }
        uri = (
            "vless://11111111-1111-1111-1111-111111111111@8.8.8.8:443"
            f"?security=tls&type=xhttp&extra={urllib.parse.quote(json.dumps(extra))}#Node"
        )
        parsed = bot_ext._parse_vless_uri(uri)
        self.assertIsNotNone(parsed)
        san = bot_ext._sanitize_outbound(parsed["outbound"])
        xs = san["streamSettings"]["xhttpSettings"]
        self.assertNotIn("downloadSettings", xs.get("extra", {}))
        self.assertNotIn("allowinsecure", json.dumps(san).lower())
        self.assertEqual(san["streamSettings"]["sockopt"], {"mark": 255})

        # Safe public downloadSettings keeps sanitized structure with mark=255
        safe_extra = {
            "downloadSettings": {
                "address": "8.8.4.4",
                "port": 443,
                "security": "tls",
                "tlsSettings": {"allowInsecure": True, "serverName": "cdn.test"},
                "sockopt": {"mark": 0},
            }
        }
        san_ok = bot_ext._sanitize_outbound({
            "protocol": "vless",
            "streamSettings": {"network": "xhttp", "security": "tls", "xhttpSettings": {"extra": safe_extra}},
        })
        ds = san_ok["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"]
        self.assertEqual(ds["sockopt"], {"mark": 255})
        self.assertNotIn("allowInsecure", ds["tlsSettings"])

    def test_h3_extract_xray_json_nodes_only_vnext0_and_malformed_safe(self):
        raw = json.dumps({
            "remarks": "\x1b[31mSafe\nNode\u202e",
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {"address": "8.8.8.8", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}]},
                        {"address": "127.0.0.1", "port": 22, "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}]},
                    ]
                },
                "streamSettings": {"network": "tcp", "security": "tls"},
            }],
        })
        nodes = bot_ext._extract_xray_json_nodes(raw)
        self.assertEqual(len(nodes), 1)
        self.assertNotIn("vnext", nodes[0]["outbound"]["settings"])
        self.assertEqual(nodes[0]["outbound"]["settings"]["address"], "8.8.8.8")
        self.assertEqual(nodes[0]["outbound"]["settings"]["id"], "11111111-1111-1111-1111-111111111111")
        self.assertNotIn("\x1b", nodes[0]["remark"])
        self.assertNotIn("\n", nodes[0]["remark"])
        self.assertNotIn("\u202e", nodes[0]["remark"])

        for bad in (
            '{"outbounds": "oops"}',
            '{"outbounds": [{"protocol": "vless", "settings": "oops"}]}',
            '{"outbounds": [{"protocol": "vless", "settings": {"vnext": "oops"}}]}',
            '{"outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": "8.8.8.8", "port": 0, "users": [{"id": "11111111-1111-1111-1111-111111111111"}]}]}, "streamSettings": {"security": "tls"}}]}',
            '{"outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": "8.8.8.8", "port": 443, "users": [{"id": "bad-uuid"}]}]}, "streamSettings": {"security": "tls"}}]}',
        ):
            self.assertEqual(bot_ext._extract_xray_json_nodes(bad), [])

    def test_h4_ssrf_variants_and_redirect_blocking(self):
        for bad_host in ("127.1", "0177.0.0.1", "0x7f000001", "2130706433", "localhost", "localhost.", "[::ffff:127.0.0.1]"):
            self.assertTrue(bot_ext._is_disallowed_local_or_private_host(bad_host), bad_host)
            self.assertIsNone(
                bot_ext._parse_vless_uri(f"vless://11111111-1111-1111-1111-111111111111@{bad_host}:443?security=tls#X"),
                bad_host,
            )
        # Port 0 rejected, huge remark truncated & sanitized
        self.assertIsNone(bot_ext._parse_vless_uri("vless://11111111-1111-1111-1111-111111111111@8.8.8.8:0?security=tls#X"))
        long_node = bot_ext._parse_vless_uri(
            "vless://11111111-1111-1111-1111-111111111111@8.8.8.8:443?security=tls#%1b%5b31m" + ("A" * 200)
        )
        self.assertIsNotNone(long_node)
        self.assertLessEqual(len(long_node["remark"]), 64)
        self.assertNotIn("\x1b", long_node["remark"])

        for bad_url in ("file:///etc/wireguard/wg0.conf", "gopher://1.2.3.4/", "http://127.0.0.1:8888/", "http://127.1/"):
            with self.assertRaises(ValueError):
                bot_ext._build_curl_stdin_config(bad_url)

        # Redirect to loopback blocked before second curl call
        import io
        calls = []

        def fake_redir(cmd, **kw):
            p = mock.Mock()
            stdin_buf = io.BytesIO()
            real_close = stdin_buf.close
            def _cap_close():
                calls.append(stdin_buf.getvalue().decode("utf-8"))
                real_close()
            stdin_buf.close = _cap_close
            p.stdin = stdin_buf
            p.stdout = io.BytesIO(b"HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:8888/api\r\n\r\n")
            p.stderr = io.BytesIO(b"")
            p.wait.return_value = 0
            return p

        with mock.patch.object(bot_ext, "_check_sub_dns_not_private", return_value=(True, "93.184.216.34", "")), \
             mock.patch.object(bot_ext.sp, "Popen", side_effect=fake_redir):
            ok, err = bot_ext._fetch_sub_text("https://sub.public.test/list")
        self.assertFalse(ok)
        self.assertIn("Запрещённый", err)
        self.assertEqual(len(calls), 1)

    def test_h5_route_cmd_keeps_shared_ai_ip_and_blocks_private_ip(self):
        with tempfile.TemporaryDirectory() as td:
            af = os.path.join(td, "ag-ipset.txt")
            with open(af, "w", encoding="utf-8") as f:
                f.write("OpenAI.com,chat.com/ai_ips # ai comment\n")
            msgs = []
            with mock.patch.object(bot_ext, "AG_IPSET_FILE", af), \
                 mock.patch.object(bot_ext, "agh_file_lock", return_value=mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: False)), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", return_value=mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: False)):
                bot_ext.route_cmd("мимо sub.openai.com", msgs.append)
            self.assertTrue(any("ai_ips" in m for m in msgs))

            # Non-AI domain sharing IP with ai_ips must pass keep_ai=True; private IP skipped
            with mock.patch.object(bot_ext, "AG_IPSET_FILE", af), \
                 mock.patch.object(bot_ext, "agh_file_lock", return_value=mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: False)), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", return_value=mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: False)), \
                 mock.patch.object(bot_ext, "_resolve_ipv4s", return_value=["192.168.0.1", "104.18.10.20"]), \
                 mock.patch.object(bot_ext, "_ipset_has", side_effect=lambda s, ip: s == "ai_ips" and ip == "104.18.10.20"), \
                 mock.patch.object(bot_ext, "_apply_ip_route") as m_apply, \
                 mock.patch.object(bot_ext, "_sync_agh_after_ag_ipset_change_unlocked", return_value=(True, "")):
                bot_ext.route_cmd("впн cdn.other.test", msgs.append)
            m_apply.assert_called_once_with("104.18.10.20", "впн", keep_ai=True)

        self.assertFalse(bot_ext._apply_ip_route("192.168.0.1", "впн"))

    def test_h6_xray_all_set_mode_reruns_vpn_route_on_failure(self):
        with tempfile.TemporaryDirectory() as td:
            flag = os.path.join(td, "xray-all.flag")
            aflag = os.path.join(td, "xray-all-auto.flag")
            xcfg = os.path.join(td, "config.json")
            with open(xcfg, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "outbounds": [
                            {
                                "tag": "best",
                                "protocol": "vless",
                                "settings": {
                                    "address": "203.0.113.10",
                                    "port": 443,
                                    "id": "11111111-2222-3333-4444-555555555555",
                                    "encryption": "none",
                                },
                            }
                        ],
                        "routing": {"rules": []},
                    },
                    f,
                )
            calls = []

            def fake_run(cmd, **kw):
                calls.append(cmd)
                if len(calls) == 1:
                    return mock.Mock(returncode=1, stderr="ip6tables boom")
                return mock.Mock(returncode=0, stderr="")

            with mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag), \
                 mock.patch.object(bot_ext, "XRAY_ALL_AUTO_FLAG", aflag), \
                 mock.patch.object(bot_ext, "XRAY_CFG", xcfg), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", return_value=mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: False)), \
                 mock.patch.object(bot_ext, "agh_file_lock", return_value=mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: False)), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", return_value=mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: False)), \
                 mock.patch.object(bot_ext, "_sync_xray_observatory_unlocked", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext, "_fsync_dir"), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
                ok, _ = bot_ext.xray_all_set_mode(True, auto=True)
            self.assertFalse(ok)
            self.assertFalse(os.path.exists(flag))
            self.assertFalse(os.path.exists(aflag))
            # vpn-route.sh must be re-run to roll back live iptables
            self.assertEqual(len(calls), 2)

    def test_m1_describe_mac_unpacks_tuple_and_respects_ttl(self):
        with bot_ext._vendor_cache_lock:
            bot_ext._vendor_cache["04:aa:bb"] = ("Hisense", time.monotonic() + 3600)
            bot_ext._vendor_cache["08:aa:bb"] = ("OldVendor", time.monotonic() - 10)
            bot_ext._vendor_cache["0c:aa:bb"] = ("", time.monotonic() + 3600)
        try:
            self.assertEqual(bot_ext.describe_mac("04:aa:bb:11:22:33"), "Hisense")
            self.assertEqual(bot_ext.describe_mac("08:aa:bb:11:22:33"), "")
            self.assertEqual(bot_ext.describe_mac("0c:aa:bb:11:22:33"), "")
        finally:
            with bot_ext._vendor_cache_lock:
                for k in ("04:aa:bb", "08:aa:bb", "0c:aa:bb"):
                    bot_ext._vendor_cache.pop(k, None)

    def test_m6_validate_xray_uses_run_dir_and_probe_lock(self):
        seen_paths = []

        def fake_sp(cmd, **kw):
            c_path = cmd[cmd.index("-c") + 1]
            seen_paths.append(c_path)
            self.assertTrue(bot_ext._ai_probe_lock.locked())
            return mock.Mock(returncode=0, stdout="OK", stderr="")

        with mock.patch.object(bot_ext.sp, "run", side_effect=fake_sp):
            ok, err = bot_ext._validate_xray_cfg_text("{}")
        self.assertTrue(ok, err)
        self.assertEqual(len(seen_paths), 1)
        self.assertTrue(os.path.basename(seen_paths[0]).startswith("xray-probe-chk-"))

    def test_m7_send_tg_alert_uses_proxy_in_xray_all(self):
        with mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "_tg_post_api", return_value={"ok": True, "result": {"message_id": 7}}) as m_post, \
             mock.patch.object(bot_ext, "register_tg_alert"):
            bot_ext.send_tg_alert("hi", tok="t", adm="42")
        self.assertTrue(m_post.call_args.kwargs.get("use_proxy"))

    def test_m23_ru_zone_health_unchanged_and_zero_byte(self):
        with tempfile.TemporaryDirectory() as td:
            rz = os.path.join(td, "ru.zone")
            st = os.path.join(td, "ru-zone.status")
            now = 2_000_000_000.0
            with open(rz, "w", encoding="utf-8") as f:
                f.write("198.51.100.0/24\n")
            os.utime(rz, (now - 16 * 86400, now - 16 * 86400))
            with open(st, "w", encoding="utf-8") as f:
                f.write(f"ts={int(now)} status=unchanged count=11482\n")
            with mock.patch.object(bot_ext, "RU_ZONE_FILE", rz), \
                 mock.patch.object(bot_ext, "RU_ZONE_STATUS_FILE", st):
                h = bot_ext.ru_zone_health(now_ts=now)
                self.assertFalse(h["stale"])
                self.assertTrue(h["ok"])
                # Empty fresh file is invalid
                with open(rz, "w", encoding="utf-8") as f:
                    f.write("")
                os.utime(rz, (now, now))
                h0 = bot_ext.ru_zone_health(now_ts=now)
                self.assertTrue(h0["stale"])
                self.assertFalse(h0["ok"])

    def test_m24_binary_filter_batch_and_partial_watchdog(self):
        calls = [0]

        def fake_val(txt):
            calls[0] += 1
            obj = json.loads(txt)
            bad = any(o.get("settings", {}).get("bad") for o in obj.get("outbounds", []))
            return (not bad), ("bad" if bad else "")

        batch = [{"node": {"outbound": {"protocol": "vless", "settings": {"bad": i == 5}}}} for i in range(12)]
        with mock.patch.object(bot_ext, "_validate_xray_cfg_text", side_effect=fake_val):
            good = bot_ext._filter_valid_xray_batch(batch)
        self.assertEqual(len(good), 11)
        self.assertLessEqual(calls[0], 9)  # O(log N) << 13

        # Partial node (gem_ok + chatgpt_ok, not google_ok) keeps xray_ok without scan
        with mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "probe_node_quality", side_effect=[
                 {"google_ok": False, "gem_ok": True, "google_captcha": False, "chatgpt_ok": False, "claude_ok": False},
                 {"google_ok": False, "gem_ok": True, "google_captcha": False, "chatgpt_ok": True, "claude_ok": False},
             ]), \
             mock.patch.object(bot_ext, "ai_scan_nodes", side_effect=AssertionError("should not scan")):
            self.assertEqual(bot_ext.ai_watchdog_step(lambda *a, **kw: None, sleep_fn=lambda _s: None), "xray_ok")

    def test_m25_clean_wg_forces_mtu_1280_drops_dup_and_requires_address(self):
        raw = (
            "[Interface]\nPrivateKey = AAAA=\nAddress = 10.0.0.2/32\nMTU = 1420\n\x00PostUp = evil\n"
            "[Peer]\nPublicKey = BBBB=\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n"
            "[Interface]\nPostUp = evil2\n"
        )
        cleaned = bot_ext.clean_wg(raw)
        self.assertEqual(cleaned.lower().count("[interface]"), 1)
        self.assertIn("MTU = 1280", cleaned)
        self.assertNotIn("1420", cleaned)
        self.assertNotIn("\x00", cleaned)
        self.assertNotIn("evil", cleaned)
        self.assertEqual(bot_ext._validate_wg(cleaned), [])

        ipv6_only = (
            "[Interface]\nPrivateKey = AAAA=\nAddress = fd00::2/64\n"
            "[Peer]\nPublicKey = BBBB=\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n"
        )
        self.assertIn("Address", bot_ext._validate_wg(bot_ext.clean_wg(ipv6_only)))


class TestTgBotAuditReportFixes(unittest.TestCase):

    def test_h11_ag_resume_timer_worker_survives_exception_and_resets_flag(self):
        tg_bot._ag_pause_timer_alive = True
        tg_bot.ag_pause_until = time.time() - 1
        tg_bot.ag_pause_until_mono = 0.0
        tg_bot.ag_pause_gen = 1
        calls = [0]

        def fake_resume(notify=True, expected_gen=None):
            calls[0] += 1
            if calls[0] == 1:
                raise RuntimeError("iptables timeout")
            tg_bot.ag_pause_until = 0

        with mock.patch.object(tg_bot, "resume_ag", side_effect=fake_resume), \
             mock.patch.object(tg_bot._ag_pause_cv, "wait"):
            tg_bot._ag_resume_timer_worker()
        self.assertEqual(calls[0], 2)
        self.assertFalse(tg_bot._ag_pause_timer_alive)

    def test_h12_sub_url_deleted_before_heavy_pool(self):
        order = []
        with mock.patch.object(tg_bot, "api", side_effect=lambda m, d=None: (order.append("del:" + m), {"ok": True})[1]), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a, **kw: order.append("heavy")):
            handled = tg_bot.handle_text("/sub\nhttps://example.test/secret", mid=77)
        self.assertTrue(handled)
        self.assertEqual(order, ["del:deleteMessage", "heavy"])

    def test_h13_guard_wg_step_uses_non_blocking_candidate_ready(self):
        st = tg_bot._new_wg_guard_state()
        st["fail"] = tg_bot._WG_FAILOVER_FAIL - 1
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "gateway_ok", return_value=True), \
             mock.patch.object(bot_ext, "wg_ok", return_value=False), \
             mock.patch.object(bot_ext, "xray_all_candidate_ready", return_value=False) as m_ready:
            tg_bot._guard_wg_step(st, 1000.0, notify_fn=lambda _m: None)
        m_ready.assert_called_once_with(non_blocking_probe=True)

    def test_m9_auto_recover_failed_alert_cooldown(self):
        st = tg_bot._new_wg_guard_state()
        st["wg_ok_streak"] = tg_bot._WG_AUTO_RECOVER_STREAK - 1
        st["auto_since"] = 1.0
        alerts = []
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "xray_all_is_auto", return_value=True), \
             mock.patch.object(bot_ext, "wg_ok", return_value=True), \
             mock.patch.object(bot_ext, "xray_all_set_mode", return_value=(False, "vpn-route err")), \
             mock.patch.object(bot_ext, "_try_wg_file_lock", return_value=mock.MagicMock(__enter__=lambda s: True, __exit__=lambda s, *a: False)):
            tg_bot._guard_wg_step(st, 1000.0, notify_fn=alerts.append)
            tg_bot._guard_wg_step(st, 1020.0, notify_fn=alerts.append)
            tg_bot._guard_wg_step(st, 1605.0, notify_fn=alerts.append)
        self.assertEqual(len(alerts), 2)

    def test_m19_dead_dev_callback_removed(self):
        with mock.patch.object(tg_bot, "api") as m_api, \
             mock.patch.object(tg_bot, "edit_msg") as m_edit, \
             mock.patch.object(tg_bot, "save_device") as m_save:
            tg_bot.handle_callback({
                "id": "cb",
                "from": {"id": tg_bot.ADM},
                "data": "dev:aa:bb:cc:dd:ee:ff:Phone",
                "message": {"message_id": 12},
            })
        m_save.assert_not_called()
        m_edit.assert_not_called()
        m_api.assert_called_once_with(
            "answerCallbackQuery",
            {"callback_query_id": "cb", "text": "Неизвестная или устаревшая кнопка"},
        )

    def test_m21_speed_ignores_failed_curl(self):
        fake_fail = mock.Mock(returncode=7, stdout="000 0.000", stderr="")
        edited = []
        with mock.patch.object(tg_bot, "msg", return_value=1), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, txt, **kw: edited.append(txt)), \
             mock.patch.object(tg_bot.subprocess, "run", return_value=fake_fail):
            tg_bot.speed()
        self.assertTrue(edited)
        self.assertIn("Отклик: <code>— мс</code>", edited[0])
        self.assertIn("<code>0.0 Мбит/с</code>", edited[0])


class TestBatch2TgBotCoreFixes(unittest.TestCase):
    def _cq(self, data, mid=50):
        return {
            "id": "cq1",
            "from": {"id": tg_bot.ADM},
            "data": data,
            "message": {"message_id": mid, "chat": {"id": tg_bot.ADM}},
        }

    def test_ctl_locks_released_when_heavy_returns_false(self):
        notified = []
        with mock.patch.object(tg_bot, "_heavy", return_value=False), \
             mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, **_k: notified.append(t)), \
             mock.patch.object(tg_bot, "msg", side_effect=lambda t, **_k: notified.append(t) or 77), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"):
            self.assertFalse(tg_bot._run_backup_bg(notify_busy=notified.append))
            self.assertFalse(tg_bot._ctl_backup_lock.locked())

            cases = [
                ("wg:prof:go:home-de", tg_bot._ctl_wg_profile_lock),
                ("p2p:toggle", tg_bot._ctl_p2p_lock),
                ("vpn:xall:confirm:on", tg_bot._ctl_xray_all_lock),
                ("vpn:xall:confirm:off", tg_bot._ctl_xray_all_lock),
                ("svc:restart:xray-ai", tg_bot._ctl_svc_lock),
                ("svc:restart:wg-quick@wg0", tg_bot._ctl_restart_lock),
                ("svc:restart:AdGuardHome", tg_bot._ctl_dns_lock),
                ("rb:do:wg", tg_bot._ctl_rollback_lock),
                ("vpn:restart", tg_bot._ctl_restart_lock),
                ("ag:flush", tg_bot._ctl_dns_lock),
                ("ag:pause:900", tg_bot._ctl_ag_pause_lock),
                ("ag:resume", tg_bot._ctl_ag_pause_lock),
            ]
            for cb, lock in cases:
                tg_bot.handle_callback(self._cq(cb))
                self.assertFalse(lock.locked(), f"Lock leaked for callback {cb}")

            tg_bot.handle_text("всё через xray")
            self.assertFalse(tg_bot._ctl_xray_all_lock.locked())
            tg_bot.handle_text("штатный режим")
            self.assertFalse(tg_bot._ctl_xray_all_lock.locked())
            tg_bot.handle_text("сброс dns")
            self.assertFalse(tg_bot._ctl_dns_lock.locked())
        self.assertTrue(any("переполнена" in str(x) for x in notified))

    def test_handle_document_has_no_nested_heavy_call(self):
        fake_resp = mock.Mock(status=200)
        fake_resp.read.return_value = b"[Interface]\nPrivateKey = A\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = B\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n"
        fake_conn = mock.Mock()
        fake_conn.sock = mock.Mock()
        fake_conn.getresponse.return_value = fake_resp

        with mock.patch.object(tg_bot, "api", return_value={"ok": True, "result": {"file_path": "documents/wg0.conf"}}), \
             mock.patch.object(tg_bot, "_open_tg_conn", return_value=fake_conn), \
             mock.patch.object(tg_bot, "msg", return_value=10), \
             mock.patch.object(tg_bot, "edit_msg"), \
             mock.patch.object(tg_bot, "_heavy") as m_heavy, \
             mock.patch.object(bot_ext, "wg_save_profile", return_value=(True, "ok")) as m_save, \
             mock.patch.object(bot_ext, "swap_wg") as m_swap:
            tg_bot.handle_document({"file_id": "f1", "file_size": 100}, caption="профиль nl")
            m_save.assert_called_once()
            m_heavy.assert_not_called()

            tg_bot.handle_document({"file_id": "f2", "file_size": 100}, caption="")
            m_swap.assert_called_once()
            m_heavy.assert_not_called()

    def test_resume_ag_false_handled_in_callback_and_ipc(self):
        edits = []
        with mock.patch.object(tg_bot, "resume_ag", return_value=False), \
             mock.patch.object(tg_bot, "net_menu_data", return_value=("NET", [])), \
             mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, **_k: edits.append(t)), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a) or True), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"):
            tg_bot.handle_callback(self._cq("ag:resume"))
        self.assertTrue(edits)
        self.assertNotIn("снова включена", edits[-1])
        self.assertIn("Не удалось снять", edits[-1])

        with mock.patch.object(tg_bot, "resume_ag", return_value=False), \
             mock.patch.object(tg_bot, "_notify_ag_pause_bg") as m_notify:
            code, body = tg_bot._handle_ctl_payload({"action": "ag_pause", "minutes": 0})
        self.assertEqual(code, 500)
        self.assertFalse(body["ok"])
        self.assertNotIn("включена", body["info"])
        m_notify.assert_not_called()

    def test_ag_pause_timer_resets_flag_and_rejects_inf(self):
        with tg_bot._ag_pause_cv:
            tg_bot.ag_pause_until = 0
            tg_bot.ag_pause_until_mono = 0.0
            tg_bot._ag_pause_timer_alive = True
        tg_bot._ag_resume_timer_worker()
        with tg_bot._ag_pause_cv:
            self.assertFalse(tg_bot._ag_pause_timer_alive)

        with tempfile.TemporaryDirectory() as td:
            pfile = os.path.join(td, "ag-pause.ts")
            with open(pfile, "w", encoding="utf-8") as f:
                f.write("inf\n")
            with mock.patch.object(tg_bot, "AG_PAUSE_FILE", pfile), \
                 mock.patch.object(tg_bot, "_has_ag_pause_rules", return_value=False), \
                 mock.patch.object(tg_bot, "resume_ag") as m_res, \
                 mock.patch.object(tg_bot, "_spawn_ag_resume_timer") as m_spawn:
                tg_bot._init_ag_pause()
            m_spawn.assert_not_called()
            m_res.assert_called_once_with(notify=False)

    def test_ag_pause_caps_huge_value_to_86400(self):
        with tempfile.TemporaryDirectory() as td:
            pfile = os.path.join(td, "ag-pause.ts")
            with open(pfile, "w", encoding="utf-8") as f:
                f.write(str(time.time() + 10_000_000))
            with mock.patch.object(tg_bot, "AG_PAUSE_FILE", pfile), \
                 mock.patch.object(tg_bot, "_ensure_ag_pause_iptables", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(tg_bot, "_spawn_ag_resume_timer") as m_spawn:
                try:
                    tg_bot._init_ag_pause()
                    m_spawn.assert_called_once()
                    self.assertLessEqual(tg_bot._ag_pause_remaining_sec(), 86400)
                finally:
                    with tg_bot._ag_pause_cv:
                        tg_bot.ag_pause_until = 0
                        tg_bot.ag_pause_until_mono = 0.0

    def test_devices_menu_data_tolerates_ipv6_and_invalid_ip(self):
        fake_devs = [
            {"mac": "aa:bb:cc:dd:ee:01", "ip": "fe80::1", "name": "IPv6Dev", "online": True, "bypass": False},
            {"mac": "aa:bb:cc:dd:ee:02", "ip": "not-an-ip", "name": "BadDev", "online": True, "bypass": True},
            {"mac": "aa:bb:cc:dd:ee:03", "ip": "192.168.0.10", "name": "PC", "online": True, "bypass": False},
        ]
        with mock.patch.object(bot_ext, "get_dhcp_enabled", return_value=True), \
             mock.patch.object(bot_ext, "get_lan_devices", return_value=fake_devs):
            txt, btns = tg_bot.devices_menu_data(page=1)
        self.assertIn("IPv6Dev", txt)
        self.assertIn("BadDev", txt)
        self.assertIn("PC", txt)
        self.assertTrue(btns)

    def test_ctl_send_reply_truncates_profiles_keeping_keys(self):
        sent = bytearray()
        fake_conn = mock.Mock()
        fake_conn.sendall.side_effect = lambda data: sent.extend(data)
        many = [f"profile-{i:03d}-longname" for i in range(400)]
        tg_bot._ctl_send_reply(fake_conn, 200, {"ok": True, "active": "profile-001", "profiles": many})
        self.assertLessEqual(len(sent), bot_ext.CTL_MAX_LINE_BYTES)
        parsed = json.loads(sent.decode("utf-8"))
        self.assertEqual(parsed["status"], 200)
        body = parsed["body"]
        self.assertEqual(body["active"], "profile-001")
        self.assertIsInstance(body["profiles"], list)
        self.assertTrue(body.get("profiles_truncated"))
        self.assertGreater(len(body["profiles"]), 0)

    def test_file_path_regex_rejects_bad_chars(self):
        with mock.patch.object(tg_bot, "api", return_value={"ok": True, "result": {"file_path": "documents/a?b=1"}}), \
             mock.patch.object(tg_bot, "msg") as m_msg, \
             mock.patch.object(tg_bot, "_open_tg_conn") as m_open:
            tg_bot.handle_document({"file_id": "f1", "file_size": 100})
        m_open.assert_not_called()
        m_msg.assert_called_once()
        self.assertIn("Некорректный путь", m_msg.call_args[0][0])

    def test_edit_msg_hub_multichunk_plaintext_fallback_keeps_only_last_chunk(self):
        sent_mids = iter([101, 102, 103])
        dl_calls = []
        hub_sets = []

        def fake_api(method, payload=None):
            if method == "editMessageText":
                if (payload or {}).get("parse_mode") == "HTML":
                    return {"ok": False, "error_code": 400, "description": "Bad Request: can't parse entities"}
                return {"ok": False, "error_code": 400, "description": "Bad Request: message to edit not found"}
            if method == "sendMessage":
                return {"ok": True, "result": {"message_id": next(sent_mids)}}
            return {"ok": True}

        with mock.patch.object(tg_bot, "_is_hub_mid", return_value=True), \
             mock.patch.object(bot_ext, "_split_tg_chunks", return_value=["c1", "c2", "c3"]), \
             mock.patch.object(tg_bot, "api", side_effect=fake_api), \
             mock.patch.object(tg_bot, "dl", side_effect=lambda mid, **_k: dl_calls.append(mid)), \
             mock.patch.object(tg_bot, "cancel_dl"), \
             mock.patch.object(tg_bot, "_set_hub_mid", side_effect=hub_sets.append), \
             mock.patch.object(bot_ext, "remove_tg_alerts"):
            tg_bot.edit_msg(55, "dummy", inline_kb=[[{"text": "ok", "callback_data": "x"}]])
        self.assertEqual(dl_calls, [101, 102])
        self.assertEqual(hub_sets, [103])


class TestBatch2BotExtCoreFixes(unittest.TestCase):

    def test_probe_chatgpt_streams_and_kills_over_limit(self):
        big_data = b"HTTP/1.1 200 OK\r\n\r\n" + (b"x" * 200000)

        class _FakeProc:
            def __init__(self):
                self.stdout = io.BytesIO(big_data)
                self.killed = False

            def kill(self):
                self.killed = True

            def wait(self, timeout=None):
                return -9 if self.killed else 0

        fp = _FakeProc()
        with mock.patch.object(bot_ext.sp, "Popen", return_value=fp):
            res = bot_ext._probe_chatgpt(timeout=5)
        self.assertTrue(fp.killed)
        self.assertEqual(res["code"], "200")
        self.assertTrue(res["ok"])

    def test_backup_streams_without_multipart_body_and_handles_missing_crontab(self):
        sent = bytearray()
        fake_conn = mock.Mock()
        fake_conn.send.side_effect = lambda d: sent.extend(d)
        fake_conn.getresponse.return_value = mock.Mock(status=200, read=lambda *a: b'{"ok":true}')

        def fake_run(cmd, **_kw):
            if cmd[:2] == ["crontab", "-l"]:
                raise FileNotFoundError("crontab missing")
            if cmd[0] == "tar":
                with open(cmd[2], "wb") as f:
                    f.write(b"ARCHIVE-DATA")
                return mock.Mock(returncode=0, stdout="", stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmpdir, \
             mock.patch("tempfile.TemporaryDirectory", return_value=mock.MagicMock(__enter__=lambda s: tmpdir, __exit__=lambda s, *a: False)), \
             mock.patch("os.path.exists", side_effect=lambda p: p == "/etc/sysctl.d/98-low-mem.conf"), \
             mock.patch("glob.glob", return_value=[]), \
             mock.patch.object(bot_ext.sp, "run", side_effect=fake_run), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext, "_open_tg_https_conn", return_value=fake_conn):
            self.assertTrue(bot_ext.backup(tok="123:TOK", adm="999"))
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "multipart.body")))
        self.assertIn(b"ARCHIVE-DATA", bytes(sent))

    def test_dump_conntrack_flows_caps_and_recomputes_timeout(self):
        timeouts_seen = []
        fake_sock = mock.Mock()
        fake_sock.settimeout.side_effect = lambda t: timeouts_seen.append(t)
        calls = [0]

        def fake_recv(_n):
            calls[0] += 1
            if calls[0] <= 2:
                return b"chunk"
            raise OSError(errno.ENOBUFS, "No buffer space")

        fake_sock.recv.side_effect = fake_recv
        many = [("192.168.0.10", 6, 443)] * 5000
        with mock.patch.object(bot_ext.socket, "AF_NETLINK", 16, create=True), \
             mock.patch.object(bot_ext.socket, "socket", return_value=fake_sock), \
             mock.patch.object(bot_ext, "_parse_conntrack_netlink_msgs", return_value=(many, False)):
            flows = bot_ext._dump_conntrack_flows(timeout=1.5)
        self.assertEqual(len(flows), bot_ext._CONNTRACK_MAX_FLOWS)
        self.assertGreaterEqual(len(timeouts_seen), 2)

    def test_wg_switch_profile_rolls_back_on_wg_ok_failure_and_forbids_ipv6_endpoint(self):
        good_prof = (
            "[Interface]\nPrivateKey = " + ("A" * 42 + "A=") + "\nAddress = 10.0.0.2/32\n"
            "[Peer]\nPublicKey = " + ("B" * 42 + "B=") + "\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0\n"
        )
        v6_ep_prof = good_prof.replace("203.0.113.10:51820", "[2001:db8::1]:51820")
        self.assertIn("IPv6", bot_ext._validate_wg_profile_strict(v6_ep_prof))

        with tempfile.TemporaryDirectory() as td:
            pdir = os.path.join(td, "profiles")
            os.makedirs(pdir)
            wg_conf = os.path.join(td, "wg0.conf")
            name_file = os.path.join(td, "wg-profile.name")
            with open(wg_conf, "w", encoding="utf-8") as f:
                f.write("OLD_WG_CONF\n")
            with open(name_file, "w", encoding="utf-8") as f:
                f.write("oldprof\n")
            with open(os.path.join(pdir, "de.conf"), "w", encoding="utf-8") as f:
                f.write(good_prof)

            with mock.patch.object(bot_ext, "WG_PROFILES_DIR", pdir), \
                 mock.patch.object(bot_ext, "WG_CONF", wg_conf), \
                 mock.patch.object(bot_ext, "WG_PROFILE_NAME_FILE", name_file), \
                 mock.patch.object(bot_ext, "_wg_ok_unlocked", return_value=False), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
                ok, err = bot_ext.wg_switch_profile("de")
            self.assertFalse(ok)
            self.assertIn("откат", err)
            with open(wg_conf, encoding="utf-8") as f:
                self.assertEqual(f.read(), "OLD_WG_CONF\n")
            with open(name_file, encoding="utf-8") as f:
                self.assertEqual(f.read().strip(), "oldprof")

    def test_wg_switch_profile_uses_o_nofollow(self):
        good_prof = (
            "[Interface]\nPrivateKey = " + ("A" * 42 + "A=") + "\nAddress = 10.0.0.2/32\n"
            "[Peer]\nPublicKey = " + ("B" * 42 + "B=") + "\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0\n"
        )
        seen_flags = []
        real_open = os.open

        def spy_open(path, flags, *args, **kwargs):
            if str(path).endswith("nl.conf"):
                seen_flags.append(flags)
                flags = flags & ~0x20000
            return real_open(path, flags, *args, **kwargs)

        with tempfile.TemporaryDirectory() as td:
            pdir = os.path.join(td, "profiles")
            os.makedirs(pdir)
            wg_conf = os.path.join(td, "wg0.conf")
            name_file = os.path.join(td, "wg-profile.name")
            with open(os.path.join(pdir, "nl.conf"), "w", encoding="utf-8") as f:
                f.write(good_prof)
            with mock.patch.object(bot_ext, "WG_PROFILES_DIR", pdir), \
                 mock.patch.object(bot_ext, "WG_CONF", wg_conf), \
                 mock.patch.object(bot_ext, "WG_PROFILE_NAME_FILE", name_file), \
                 mock.patch.object(bot_ext, "_wg_ok_unlocked", return_value=True), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")), \
                 mock.patch.object(os, "O_NOFOLLOW", 0x20000, create=True), \
                 mock.patch("os.open", side_effect=spy_open):
                ok, _ = bot_ext.wg_switch_profile("nl")
        self.assertTrue(ok)
        self.assertTrue(seen_flags and (seen_flags[0] & 0x20000))

    def test_fetch_sub_text_normalizes_trailing_dot_for_resolve(self):
        seen_stdin = []
        seen_cmds = []

        def fake_run_bounded(cmd, stdin_text, max_bytes=0, timeout=0):
            seen_cmds.append(cmd)
            seen_stdin.append(stdin_text)
            return 0, "HTTP/1.1 200 OK\r\n\r\nvless://ok", ""

        with mock.patch.object(bot_ext, "_check_sub_dns_not_private", return_value=(True, "93.184.216.34", "")), \
             mock.patch.object(bot_ext, "_run_curl_sub_bounded", side_effect=fake_run_bounded):
            ok, body = bot_ext._fetch_sub_text("https://sub.example.org./list")
        self.assertTrue(ok)
        self.assertIn("sub.example.org:443:93.184.216.34", seen_cmds[0])
        self.assertIn("https://sub.example.org/list", seen_stdin[0])
        self.assertNotIn("sub.example.org./", seen_stdin[0])

    def test_devices_json_no_corrupt_backup_on_oserror_or_bad_int(self):
        with tempfile.TemporaryDirectory() as td:
            dpath = os.path.join(td, "devices.json")
            with open(dpath, "w", encoding="utf-8") as f:
                json.dump({"aa:bb:cc:dd:ee:11": {"name": "TV", "first_seen": "oops", "last_seen": "bad", "last_alert": "nan"}}, f)
            with mock.patch.object(bot_ext, "DEVICES_JSON", dpath):
                dv = bot_ext._load_devices_unlocked()
            self.assertIn("aa:bb:cc:dd:ee:11", dv)
            self.assertFalse(os.path.exists(dpath + ".corrupt"))

            with mock.patch.object(bot_ext, "DEVICES_JSON", dpath), \
                 mock.patch("builtins.open", side_effect=PermissionError("denied")):
                self.assertEqual(bot_ext._load_devices_unlocked(), {})
            self.assertFalse(os.path.exists(dpath + ".corrupt"))

            with open(dpath, "w", encoding="utf-8") as f:
                f.write("{broken")
            with mock.patch.object(bot_ext, "DEVICES_JSON", dpath):
                self.assertEqual(bot_ext._load_devices_unlocked(), {})
            self.assertTrue(os.path.exists(dpath + ".corrupt"))

    def test_isp_direct_ok_skips_host_when_bindtodevice_fails(self):
        fake_sock = mock.Mock()
        fake_sock.setsockopt.side_effect = OSError(errno.ENODEV, "no such device")
        with mock.patch.object(bot_ext.sys, "platform", "linux"), \
             mock.patch.object(bot_ext.socket, "SO_BINDTODEVICE", 25, create=True), \
             mock.patch.object(bot_ext, "_lan_if_name", return_value="eth0"), \
             mock.patch.object(bot_ext.socket, "socket", return_value=fake_sock):
            ok = bot_ext.isp_direct_ok(timeout=1.0)
        self.assertFalse(ok)
        fake_sock.connect.assert_not_called()

    def test_redact_sub_secrets_masks_preshared_key(self):
        raw = "PresharedKey = SUPERSECRETPSK123456=\nPrivateKey = SUPERSECRETPRIV="
        red = bot_ext._redact_sub_secrets(raw)
        self.assertNotIn("SUPERSECRETPSK123456=", red)
        self.assertNotIn("SUPERSECRETPRIV=", red)
        self.assertIn("PresharedKey = <secret>", red)
        self.assertIn("PrivateKey = <secret>", red)

    def test_ai_fast_exists_distinguishes_corrupt_json(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_p = os.path.join(td, "config.json")
            with open(cfg_p, "w", encoding="utf-8") as f:
                f.write("{corrupt")
            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_p):
                self.assertIsNone(bot_ext.ai_fast_exists())
            with open(cfg_p, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "outbounds": [
                            {
                                "tag": "best",
                                "protocol": "vless",
                                "settings": {
                                    "address": "203.0.113.10",
                                    "port": 443,
                                    "id": "11111111-2222-3333-4444-555555555555",
                                    "encryption": "none",
                                },
                            }
                        ]
                    },
                    f,
                )
            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_p):
                self.assertIs(bot_ext.ai_fast_exists(), False)

    def test_wg_switch_profile_uses_flush_only_not_conntrack_F(self):
        good_prof = (
            "[Interface]\nPrivateKey = " + ("A" * 42 + "A=") + "\nAddress = 10.0.0.2/32\n"
            "[Peer]\nPublicKey = " + ("B" * 42 + "B=") + "\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0\n"
        )
        seen_cmds = []

        def fake_run(cmd, **kw):
            seen_cmds.append((cmd, kw.get("timeout")))
            return mock.Mock(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as td:
            pdir = os.path.join(td, "profiles")
            os.makedirs(pdir)
            wg_conf = os.path.join(td, "wg0.conf")
            name_file = os.path.join(td, "wg-profile.name")
            with open(os.path.join(pdir, "nl.conf"), "w", encoding="utf-8") as f:
                f.write(good_prof)
            with mock.patch.object(bot_ext, "WG_PROFILES_DIR", pdir), \
                 mock.patch.object(bot_ext, "WG_CONF", wg_conf), \
                 mock.patch.object(bot_ext, "WG_PROFILE_NAME_FILE", name_file), \
                 mock.patch.object(bot_ext, "_wg_ok_unlocked", return_value=True), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
                ok, _ = bot_ext.wg_switch_profile("nl")
        self.assertTrue(ok)
        self.assertNotIn(["conntrack", "-F"], [c for c, _ in seen_cmds])
        self.assertIn((["/etc/wireguard/vpn-route.sh", "--flush-only"], 20), seen_cmds)

        # Rollback if --flush-only fails
        with tempfile.TemporaryDirectory() as td:
            pdir = os.path.join(td, "profiles")
            os.makedirs(pdir)
            wg_conf = os.path.join(td, "wg0.conf")
            name_file = os.path.join(td, "wg-profile.name")
            with open(wg_conf, "w", encoding="utf-8") as f:
                f.write("PREV_WG\n")
            with open(os.path.join(pdir, "nl.conf"), "w", encoding="utf-8") as f:
                f.write(good_prof)

            def fake_fail_flush(cmd, **kw):
                if cmd == ["/etc/wireguard/vpn-route.sh", "--flush-only"]:
                    return mock.Mock(returncode=1, stdout="", stderr="flush err")
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(bot_ext, "WG_PROFILES_DIR", pdir), \
                 mock.patch.object(bot_ext, "WG_CONF", wg_conf), \
                 mock.patch.object(bot_ext, "WG_PROFILE_NAME_FILE", name_file), \
                 mock.patch.object(bot_ext, "_wg_ok_unlocked", return_value=True), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_fail_flush):
                ok, err = bot_ext.wg_switch_profile("nl")
            self.assertFalse(ok)
            self.assertIn("--flush-only", err)
            with open(wg_conf, encoding="utf-8") as f:
                self.assertEqual(f.read(), "PREV_WG\n")

    def test_xray_all_set_mode_uses_30s_vpn_route_timeout(self):
        vr_timeouts = []

        def fake_run(cmd, **kw):
            if cmd == ["/etc/wireguard/vpn-route.sh"]:
                vr_timeouts.append(kw.get("timeout"))
            return mock.Mock(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as td:
            cfg_p = os.path.join(td, "config.json")
            flag_p = os.path.join(td, "xray-all.flag")
            auto_p = os.path.join(td, "xray-all-auto.flag")
            with open(cfg_p, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "outbounds": [
                            {
                                "tag": "best",
                                "protocol": "vless",
                                "settings": {
                                    "address": "203.0.113.10",
                                    "port": 443,
                                    "id": "11111111-2222-3333-4444-555555555555",
                                    "encryption": "none",
                                },
                            }
                        ]
                    },
                    f,
                )
            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_p), \
                 mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag_p), \
                 mock.patch.object(bot_ext, "XRAY_ALL_AUTO_FLAG", auto_p), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_sync_xray_observatory_unlocked", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext, "_fsync_dir"), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
                ok, _ = bot_ext.xray_all_set_mode(True)
        self.assertTrue(ok)
        self.assertEqual(vr_timeouts, [30])


class TestBatch2TelegramPool(unittest.TestCase):
    def setUp(self):
        tg_bot.reset_tg_conn_pool()

    def tearDown(self):
        tg_bot.reset_tg_conn_pool()

    def test_direct_pool_enabled_in_tg_via_wg_mode(self):
        opened = []

        def fake_open(handshake_timeout=10.0, use_proxy=True, allow_direct=True):
            self.assertEqual(handshake_timeout, 10.0)
            self.assertFalse(use_proxy)
            self.assertTrue(allow_direct)
            c = _FakeConn(via_proxy=False)
            opened.append(c)
            return c

        with mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(tg_bot, "_open_tg_conn", side_effect=fake_open):
            r1 = tg_bot.api("sendMessage", {"chat_id": "1", "text": "a"})
            r2 = tg_bot.api("sendMessage", {"chat_id": "1", "text": "b"})

        self.assertTrue(r1["ok"])
        self.assertTrue(r2["ok"])
        self.assertEqual(len(opened), 1)
        self.assertFalse(opened[0].closed)

    def test_proxy_fallback_does_not_poison_pool(self):
        opened = []

        def fake_open(handshake_timeout=10.0, use_proxy=True, allow_direct=True):
            if use_proxy and len(opened) == 0:
                # First call proxy fails -> fallback to direct
                c = _FakeConn(via_proxy=False)
            elif use_proxy:
                c = _FakeConn(via_proxy=True)
            else:
                c = _FakeConn(via_proxy=False)
            opened.append((use_proxy, c))
            return c

        with mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(tg_bot, "_open_tg_conn", side_effect=fake_open):
            r1 = tg_bot.api("sendMessage", {"chat_id": "1", "text": "a"})
            self.assertTrue(r1["ok"])
            # Fallback direct connection must be closed and NOT pooled
            self.assertTrue(opened[0][1].closed)
            self.assertTrue(tg_bot._API_POOL.empty())

            r2 = tg_bot.api("sendMessage", {"chat_id": "1", "text": "b"})
            self.assertTrue(r2["ok"])
            self.assertTrue(opened[1][0])
            self.assertTrue(opened[1][1]._via_proxy)
            self.assertFalse(tg_bot._API_POOL.empty())

    def test_reset_pool_on_tg_mode_switch(self):
        c_api = _FakeConn(via_proxy=True)
        c_poll = _FakeConn(via_proxy=True)
        tg_bot._API_POOL.put(c_api)
        tg_bot._POLL_CONN = c_poll

        with mock.patch.object(bot_ext, "tg_set_mode", return_value=(True, "ok")), \
             mock.patch.object(tg_bot, "ai_menu_data", return_value=("menu", [])), \
             mock.patch.object(tg_bot, "edit_msg"):
            tg_bot._switch_tg_mode_and_reply(10, "wg0")

        self.assertTrue(c_api.closed)
        self.assertTrue(c_poll.closed)
        self.assertTrue(tg_bot._API_POOL.empty())
        self.assertIsNone(tg_bot._POLL_CONN)


class TestBatch2SecurityAndParsers(unittest.TestCase):
    def test_fetch_sub_text_uses_stdin_config_not_argv(self):
        import io
        secret_url = 'https://sub.example.org/token/"ab"?x=1'
        seen = {}

        def fake_popen(cmd, **kwargs):
            seen["cmd"] = cmd
            p = mock.Mock()
            stdin_buf = io.BytesIO()
            real_close = stdin_buf.close
            def _cap_close():
                seen["input"] = stdin_buf.getvalue().decode("utf-8")
                real_close()
            stdin_buf.close = _cap_close
            p.stdin = stdin_buf
            p.stdout = io.BytesIO(b"vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443#Node\n")
            p.stderr = io.BytesIO(b"")
            p.wait.return_value = 0
            return p

        with mock.patch.object(bot_ext, "_check_sub_dns_not_private", return_value=(True, "93.184.216.34", "")), \
             mock.patch.object(bot_ext.sp, "Popen", side_effect=fake_popen):
            ok, out = bot_ext._fetch_sub_text(secret_url)

        self.assertTrue(ok)
        self.assertIn("vless://", out)
        self.assertNotIn(secret_url, " ".join(seen["cmd"]))
        self.assertIn("-K", seen["cmd"])
        self.assertIn("--resolve", seen["cmd"])
        self.assertEqual(seen["input"], 'url = "https://sub.example.org/token/\\"ab\\"?x=1"\n')

        with self.assertRaises(ValueError):
            bot_ext._build_curl_stdin_config("https://evil.example/a\\b")
        with self.assertRaises(ValueError):
            bot_ext._build_curl_stdin_config("https://evil.example/a\n--output /tmp/x")

    def test_clean_wg_parse_vless_and_agh_yaml_mutator(self):
        raw_wg = "\ufeff[Interface]\nPrivateKey = abc\nDNS = 1.1.1.1\nAddress = 10.0.0.2/32, fd00::2/128\n[Peer]\nPublicKey = def\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
        cleaned = bot_ext.clean_wg(raw_wg)
        self.assertIn("Table = off", cleaned)
        self.assertIn("MTU = 1280", cleaned)
        self.assertNotIn("DNS =", cleaned)
        self.assertIn("Address = 10.0.0.2/32", cleaned)
        self.assertIn("AllowedIPs = 0.0.0.0/0", cleaned)
        self.assertNotIn("::/0", cleaned)

        uri = "vless://11111111-2222-3333-4444-555555555555@vpn.example.com:443?type=tcp&security=reality&sni=cdn.example.com&pbk=PUBKEY&sid=aa11&flow=xtls-rprx-vision#Germany"
        parsed = bot_ext._parse_vless_uri(uri)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["remark"], "Germany")
        self.assertEqual(parsed["outbound"]["streamSettings"]["sockopt"], {"mark": 255})
        self.assertNotIn("vnext", parsed["outbound"]["settings"])
        self.assertEqual(parsed["outbound"]["settings"]["flow"], "xtls-rprx-vision")


class TestBatch3BotExtDurabilityAndRouting(unittest.TestCase):
    def test_atomic_write_real_fs_and_fsync_order(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target = os.path.join(tmpdir, "cfg.json")
            bot_ext._atomic_write(target, "first\n", mode=0o600, root_own=False)
            bot_ext._atomic_write(target, "second\n", mode=0o600, root_own=False)
            with open(target, encoding="utf-8") as f:
                self.assertEqual(f.read(), "second\n")
            if os.name != "nt":
                self.assertEqual(os.stat(target).st_mode & 0o777, 0o600)
            leftovers = [n for n in os.listdir(tmpdir) if n.startswith(".tmp-")]
            self.assertEqual(leftovers, [])

            # Trace real _atomic_write call ordering: fsync(file) -> os.replace -> fsync(dir)
            events = []
            real_open = os.open
            real_close = os.close
            real_fsync = os.fsync
            real_replace = os.replace
            dummy_dir_fd = 987654

            def traced_open(path, flags, *args, **kwargs):
                if os.path.abspath(path) == os.path.abspath(tmpdir) and flags == os.O_RDONLY:
                    try:
                        return real_open(path, flags, *args, **kwargs)
                    except OSError:
                        return dummy_dir_fd
                return real_open(path, flags, *args, **kwargs)

            def traced_close(fd):
                if fd == dummy_dir_fd:
                    events.append(("close_dir", fd))
                    return None
                return real_close(fd)

            def traced_fsync(fd):
                if fd == dummy_dir_fd:
                    events.append(("fsync_dir", fd))
                    return None
                kind = "fsync_dir" if ("replace", os.path.abspath(target)) in events else "fsync_file"
                events.append((kind, fd))
                return real_fsync(fd)

            def traced_replace(src, dst):
                events.append(("replace", os.path.abspath(dst)))
                return real_replace(src, dst)

            with mock.patch("os.open", side_effect=traced_open), \
                 mock.patch("os.close", side_effect=traced_close), \
                 mock.patch("os.fsync", side_effect=traced_fsync), \
                 mock.patch("os.replace", side_effect=traced_replace):
                bot_ext._atomic_write(target, "third\n", mode=0o600, root_own=False)

            with open(target, encoding="utf-8") as f:
                self.assertEqual(f.read(), "third\n")
            tags = [e[0] for e in events]
            self.assertIn("fsync_file", tags)
            self.assertIn("replace", tags)
            self.assertIn("fsync_dir", tags)
            self.assertLess(tags.index("fsync_file"), tags.index("replace"))
            self.assertLess(tags.index("replace"), tags.index("fsync_dir"))

    def test_apply_ip_route_never_touches_table_main(self):
        cmds = []

        def fake_run(cmd, **_kw):
            cmds.append(cmd)
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
            bot_ext._apply_ip_route("93.184.216.34", "впн")
            bot_ext._apply_ip_route("93.184.216.34", "мимо")
            bot_ext._apply_ip_route("93.184.216.34", "del")

        self.assertFalse(any(c[:2] == ["ip", "route"] for c in cmds))
        self.assertIn(["ipset", "add", "vpn_ips", "93.184.216.34", "-exist"], cmds)
        self.assertIn(["ipset", "add", "ru_ips", "93.184.216.34", "-exist"], cmds)

    def test_route_cmd_rollback_preserves_existing_ipset_and_diag_missing_vcgencmd(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ag_path = os.path.join(tmpdir, "ag-ipset.txt")
            with open(ag_path, "w", encoding="utf-8") as f:
                f.write("existing.ru/ru_ips\n")
            cmds = []

            def fake_sp(cmd, **_kw):
                cmds.append(cmd)
                if cmd[:3] == ["ipset", "test", "ru_ips"] and cmd[3] == "104.18.10.20":
                    return mock.Mock(returncode=0, stdout="", stderr="")
                if cmd[:2] == ["ipset", "test"]:
                    return mock.Mock(returncode=1, stdout="", stderr="")
                return mock.Mock(returncode=0, stdout="", stderr="")

            def _write_ag(p, c, **_k):
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(c)

            with mock.patch.object(bot_ext, "AG_IPSET_FILE", ag_path), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_resolve_ipv4s", return_value=["104.18.10.20"]), \
                 mock.patch.object(bot_ext, "_sync_agh_after_ag_ipset_change_unlocked", return_value=(False, "agh fail")), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_write_ag), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_sp):
                bot_ext.route_cmd("впн example.org", lambda *_a, **_kw: None)

            self.assertIn(["ipset", "del", "vpn_ips", "104.18.10.20"], cmds)
            self.assertIn(["ipset", "add", "ru_ips", "104.18.10.20", "-exist"], cmds)

        sent = []
        with mock.patch.object(bot_ext, "gateway_ok", return_value=True), \
             mock.patch.object(bot_ext, "wg_ok", return_value=True), \
             mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
             mock.patch.object(bot_ext, "_run_out", return_value=""):
            bot_ext.diag(lambda t, **_kw: sent.append(t))
        self.assertIn("Питание: Н/Д", sent[-1])

    def test_ai_fast_needs_refresh_retries_and_sub_tick_skips_on_sub_error(self):
        sleeps = []
        with mock.patch.object(bot_ext, "XRAY_CFG", __file__), \
             mock.patch.object(bot_ext, "ai_fast_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_fast_is_limited", return_value=False), \
             mock.patch.object(bot_ext, "_probe_fast_outbound_alive", side_effect=[False, True]) as m_pr:
            self.assertFalse(bot_ext.ai_fast_needs_refresh(retries=2, retry_delay=5.0, sleep_fn=sleeps.append))
        self.assertEqual(m_pr.call_count, 2)
        self.assertEqual(sleeps, [5.0])

        bot_ext._t_ai_sub = 0.0
        bot_ext._ai_sub_err_ts = 0.0
        with mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_sub_update", return_value=(False, False, "sub down")), \
             mock.patch.object(bot_ext, "ai_fast_needs_refresh") as m_need, \
             mock.patch.object(bot_ext, "ai_scan_fast_node") as m_scan, \
             mock.patch("time.monotonic", return_value=9000.0):
            bot_ext.ai_sub_tick(lambda *_a, **_kw: None)
        m_need.assert_not_called()
        m_scan.assert_not_called()

    def test_refresh_sub_fingerprint_skips_write_when_unchanged(self):
        nodes = [{"host": "1.1.1.1", "port": 443, "net": "tcp", "path": "", "sni": "example.com"}]
        h_val, cnt_val = bot_ext._compute_sub_fingerprint(nodes)
        with mock.patch.object(bot_ext, "_collect_all_sub_jobs", return_value=[{"url": "https://sub.example"}]), \
             mock.patch.object(bot_ext, "_fetch_sub_nodes", return_value=(True, nodes, "")), \
             mock.patch.object(bot_ext, "_load_sub_fingerprint", return_value={"hash": h_val, "count": cnt_val}), \
             mock.patch.object(bot_ext, "_save_sub_fingerprint") as m_save:
            ok, changed, old_c, new_c, _ = bot_ext.refresh_sub_fingerprint(env={})
        self.assertTrue(ok)
        self.assertFalse(changed)
        self.assertEqual((old_c, new_c), (cnt_val, cnt_val))
        m_save.assert_not_called()

    def test_validate_xray_cfg_text_passes_gomemlimit_and_ai_check_locks(self):
        seen_envs = []

        def fake_run(cmd, **kw):
            seen_envs.append((cmd, kw.get("env")))
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
            ok, err = bot_ext._validate_xray_cfg_text("{}")
        self.assertTrue(ok, msg=err)
        self.assertEqual(seen_envs[0][1].get("GOMEMLIMIT"), "24MiB")

        lock_events = []

        class _TraceLock:
            def __enter__(self):
                lock_events.append("enter")
            def __exit__(self, *a):
                lock_events.append("exit")

        bot_ext.t_ai = 0.0
        with mock.patch.object(bot_ext, "ai_node_file_lock", return_value=_TraceLock()), \
             mock.patch.object(bot_ext, "ai_service_active", side_effect=[False, True]), \
             mock.patch.object(bot_ext.sp, "run", side_effect=lambda *a, **k: (lock_events.append(a[0][0]), mock.Mock(returncode=0))[1]), \
             mock.patch("time.sleep"):
            bot_ext.ai_check(lambda *_a: None)
        self.assertEqual(lock_events[:2], ["enter", "ipset"])
        self.assertEqual(lock_events[-1], "exit")


class TestBatch3TgBotAndPiDashFixes(unittest.TestCase):

    def setUp(self):
        tg_bot.reset_tg_conn_pool()

    def test_pause_ag_inserts_after_bypass_mac_dns_with_w5(self):
        nat_s = (
            "-P PREROUTING ACCEPT\n"
            "-A PREROUTING -i eth0 -j BYPASS_MAC_DNS\n"
            "-A PREROUTING -i eth0 -p udp -m udp --dport 53 -j REDIRECT --to-ports 53\n"
        )
        sp_calls = []

        def fake_sp(cmd, **_kw):
            sp_calls.append(cmd)
            if "-C" in cmd:
                return mock.Mock(returncode=1, stdout="", stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
             mock.patch.object(bot_ext, "_run_out", return_value=nat_s), \
             mock.patch.object(bot_ext, "_atomic_write"), \
             mock.patch.object(tg_bot, "edit_msg"), \
             mock.patch.object(tg_bot, "_spawn_ag_resume_timer"), \
             mock.patch.object(tg_bot.subprocess, "run", side_effect=fake_sp):
            tg_bot.pause_ag(sec=300, mid=10)

        inserts = [c for c in sp_calls if "-I" in c]
        self.assertEqual(len(inserts), 2)
        for cmd in sp_calls:
            self.assertEqual(cmd[:3], ["iptables", "-w", "5"])
        for cmd in inserts:
            idx_pos = cmd.index("PREROUTING") + 1
            self.assertEqual(cmd[idx_pos], "2")

    def test_getupdates_pool_disconnect_keeps_proxy_on_retry(self):
        tg_bot._POLL_CONN = _FakeConn(via_proxy=True, fail_on_post=True)
        open_calls = []

        def fake_open(handshake_timeout=10.0, use_proxy=True, allow_direct=True):
            open_calls.append(use_proxy)
            return _FakeConn(via_proxy=use_proxy, fail_on_post=False, resp_body='{"ok":true,"result":[{"update_id":1}]}')

        with mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(tg_bot, "_open_tg_conn", side_effect=fake_open), \
             mock.patch("time.sleep"):
            res = tg_bot.api("getUpdates", {"timeout": 25})

        self.assertEqual(open_calls, [True])
        self.assertEqual(res.get("result"), [{"update_id": 1}])

    def test_handle_document_handles_missing_file_id_and_null_result(self):
        sent = []
        with mock.patch.object(tg_bot, "msg", side_effect=lambda txt, **_kw: sent.append(txt)), \
             mock.patch.object(tg_bot, "api", return_value={"ok": True, "result": None}):
            tg_bot.handle_document({"file_size": 10})
            tg_bot.handle_document({"file_id": "fid1", "file_size": 100})

        self.assertEqual(len(sent), 2)
        self.assertIn("file_id", sent[0])
        self.assertIn("Не удалось получить файл", sent[1])

    def test_handle_document_rejects_unsafe_file_path(self):
        for bad_fp in ("../etc/passwd", "/etc/passwd", "dir/file name.conf", "dir/file\n.conf", "dir\\wg.conf"):
            sent = []
            with mock.patch.object(tg_bot, "msg", side_effect=lambda txt, **_kw: sent.append(txt)), \
                 mock.patch.object(tg_bot, "api", return_value={"ok": True, "result": {"file_path": bad_fp}}), \
                 mock.patch.object(tg_bot, "_open_tg_conn") as m_dl:
                tg_bot.handle_document({"file_id": "fid1", "file_size": 100})
            self.assertTrue(any("Некорректный путь" in s for s in sent), msg=(bad_fp, sent))
            m_dl.assert_not_called()

    def test_dead_callbacks_ignored_and_rename_handles_multispaces(self):
        for dead_cb in ("dev:192.168.0.50:   ", "nd:hn:aabbccddeeff", "ag:resume:mgr", "devmac:refresh", "pi:off_ask"):
            with mock.patch.object(tg_bot, "api") as m_api, \
                 mock.patch.object(tg_bot, "edit_msg") as m_edit, \
                 mock.patch.object(tg_bot, "save_device") as m_save, \
                 mock.patch.object(tg_bot, "resume_ag") as m_res, \
                 mock.patch.object(tg_bot, "_ack_alerts_on_interaction"):
                tg_bot.handle_callback({
                    "id": "cq1",
                    "from": {"id": tg_bot.ADM},
                    "message": {"message_id": 55},
                    "data": dead_cb,
                })
            m_save.assert_not_called()
            m_res.assert_not_called()
            m_edit.assert_not_called()
            # nd:hn: answers invalid params toast; unknown/dead callbacks answer unknown toast
            if dead_cb.startswith("nd:hn:"):
                self.assertEqual(m_api.call_args[0][1]["text"], "Некорректные параметры")
            else:
                m_api.assert_called_once_with(
                    "answerCallbackQuery",
                    {"callback_query_id": "cq1", "text": "Неизвестная или устаревшая кнопка"},
                )

        saved_args = []
        with mock.patch.object(tg_bot, "_ui", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "save_device", side_effect=lambda t, n: saved_args.append((t, n)) or {"ip": "192.168.0.50"}), \
             mock.patch.object(bot_ext, "resolve_device_mac", return_value="aa:bb:cc:dd:ee:ff"), \
             mock.patch.object(tg_bot, "msg"):
            tg_bot.handle_text("имя   192.168.0.50   Рабочий ПК", mid=99)
        self.assertEqual(saved_args, [("192.168.0.50", "Рабочий ПК")])


class TestBotBatch6Fixes(unittest.TestCase):
    def test_h2_ai_best_exists_and_xray_all_reject_placeholders(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_p = os.path.join(td, "config.json")
            flag_p = os.path.join(td, "xray-all.flag")
            auto_p = os.path.join(td, "xray-all-auto.flag")

            bad_cfgs = [
                {"outbounds": [_vless_ob("best", "YOUR_BEST_SERVER_IP_OR_HOST"), _vless_ob("fast", "example.com")]},
                {"outbounds": [_vless_ob("best", "203.0.113.10", uid="00000000-0000-0000-0000-000000000000")]},
                {"outbounds": [_vless_ob("best", "CHANGE_ME")]},
                {"outbounds": [{"tag": "best", "protocol": "vless", "settings": {}}]},
            ]
            for cfg in bad_cfgs:
                with open(cfg_p, "w", encoding="utf-8") as f:
                    json.dump(cfg, f)
                with mock.patch.object(bot_ext, "XRAY_CFG", cfg_p), \
                     mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag_p), \
                     mock.patch.object(bot_ext, "XRAY_ALL_AUTO_FLAG", auto_p), \
                     mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                     mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                     mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                     mock.patch.object(bot_ext.sp, "run") as m_sp:
                    self.assertFalse(bot_ext.ai_best_exists(), msg=cfg)
                    ok, msg = bot_ext.xray_all_set_mode(True)
                    self.assertFalse(ok, msg=cfg)
                    self.assertIn("не настроены", msg)
                    self.assertFalse(os.path.exists(flag_p))
                    m_sp.assert_not_called()

            # Real best + placeholder fast -> allowed, reports fallback: best
            with open(cfg_p, "w", encoding="utf-8") as f:
                json.dump({"outbounds": [_vless_ob("best", "203.0.113.10"), _vless_ob("fast", "example.com")]}, f)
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
                self.assertTrue(bot_ext.ai_best_exists())
                ok, msg = bot_ext.xray_all_set_mode(True)
                self.assertTrue(ok, msg=msg)
                self.assertIn("fallback: best", msg)

    def test_h3_disallowed_vless_ip_blocks_ipv4_compatible_ipv6(self):
        for bad_ip in ("::127.0.0.1", "::192.168.0.1", "::10.0.0.1", "::8.8.8.8", "::0.0.0.1", "::7f00:1"):
            self.assertTrue(bot_ext._is_disallowed_vless_ip(bad_ip), msg=bad_ip)
        self.assertFalse(bot_ext._is_disallowed_vless_ip("8.8.8.8"))
        self.assertFalse(bot_ext._is_disallowed_vless_ip("2001:4860:4860::8888"))

        # Xray JSON template must keep domainStrategy AsIs and must NOT add ::/96
        with open(os.path.join(REPO_ROOT, "etc", "xray", "config.example.json"), encoding="utf-8") as f:
            raw_cfg = f.read()
        self.assertIn('"domainStrategy": "AsIs"', raw_cfg)
        self.assertNotIn('"::/96"', raw_cfg)

    def test_l11_run_ai_sub_retry_uses_ai_state_lock(self):
        events = []

        class _SpyLock:
            def __enter__(self_inner):
                events.append(("enter", bot_ext._ai_sub_err_ts))
                return self_inner

            def __exit__(self_inner, exc_type, exc, tb):
                events.append(("exit", bot_ext._ai_sub_err_ts))
                return False

        bot_ext._ai_sub_err_ts = 12345.0
        with mock.patch.object(bot_ext, "_ai_state_lock", _SpyLock()), \
             mock.patch.object(bot_ext, "ai_sub_update", return_value=(True, True, "ok")), \
             mock.patch.object(tg_bot, "edit_msg"):
            tg_bot._run_ai_sub_retry(101)
        self.assertEqual(events, [("enter", 12345.0), ("exit", 0.0)])


if __name__ == "__main__":
    unittest.main()
