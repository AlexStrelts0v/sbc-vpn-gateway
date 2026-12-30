import contextlib
import io
import json
import os
import threading
import time
import unittest
from unittest import mock

from _helpers import load_module

_ENV_PATCH = {
    "TG_BOT_TOKEN": "123456:TEST_TOKEN:WAVEB_SECRET",
    "TG_ADMIN_ID": "42",
    "DASH_PIN": "654321",
}

import bot_ext  # noqa: E402

pi_dash = load_module("pi_dash_wave_b_test", "pi-dash.py", env=_ENV_PATCH)
tg_bot = load_module("tg_bot_wave_b_test", "tg-bot.py", env=_ENV_PATCH)


def _mk_dash_post(path, body_bytes=b"{}", headers=None):
    hdr = {
        "Host": "pi.example.ts.net",
        "X-Auth-Token": pi_dash._get_dash_pin(),
        "Content-Length": str(len(body_bytes)),
    }
    if headers:
        hdr.update(headers)
    h = pi_dash.H.__new__(pi_dash.H)
    h.command = "POST"
    h.path = path
    h.headers = hdr
    h.rfile = io.BytesIO(body_bytes)
    h.wfile = io.BytesIO()
    h.client_address = ("127.0.0.1", 12345)
    h.request_version = "HTTP/1.1"
    h.close_connection = False
    h._status = None
    h._resp_headers = {}

    def _send_response(code, _msg=None):
        h._status = code

    def _send_header(k, v):
        h._resp_headers[k] = v

    def _end_headers():
        pass

    h.send_response = _send_response
    h.send_header = _send_header
    h.end_headers = _end_headers
    h.log_message = lambda *_a, **_kw: None
    h._is_tls_request = lambda: True
    return h


def _mk_fake_popen(lines=()):
    proc = mock.Mock()
    proc.stdout = io.BytesIO("".join(lines).encode("utf-8"))
    proc.stderr = io.BytesIO(b"")
    proc.wait.return_value = 0
    proc.kill.return_value = None
    return proc


class TestWaveBJournalSince(unittest.TestCase):
    def test_get_journal_entries_since_allowlist(self):
        cases = (
            (None, None, None),
            ("all", None, None),
            ("1h", "--since", "1 hour ago"),
            ("12h", "--since", "12 hours ago"),
            ("24h", "--since", "24 hours ago"),
            ("boot", "-b", None),
            ("-24h", "--since", "24 hours ago"),
            ("bogus", "--since", "24 hours ago"),
            (123, "--since", "24 hours ago"),
        )
        for since_val, expected_flag, expected_arg in cases:
            captured = []

            def _fake_popen(cmd, **_kw):
                captured.append(list(cmd))
                return _mk_fake_popen(lines=["-- No entries --\n"])

            with mock.patch.object(bot_ext.sp, "Popen", side_effect=_fake_popen):
                ok, entries, err = bot_ext.get_journal_entries(
                    unit="pi-dash", level="warn", limit=20, since=since_val,
                )
            self.assertTrue(ok, msg=f"since={since_val!r}: {err}")
            self.assertEqual(entries, [])
            cmd = captured[0]
            if expected_flag is None:
                self.assertNotIn("--since", cmd, msg=f"since={since_val!r}")
                self.assertNotIn("-b", cmd, msg=f"since={since_val!r}")
            else:
                self.assertIn(expected_flag, cmd, msg=f"since={since_val!r}")
                if expected_arg is not None:
                    idx = cmd.index(expected_flag)
                    self.assertEqual(cmd[idx + 1], expected_arg, msg=f"since={since_val!r}")

    def test_api_logs_since_defaults_validation_and_cache(self):
        prev_tls = pi_dash._tls_active
        prev_demo = pi_dash.DASH_HTTP_DEMO
        pi_dash._tls_active = True
        pi_dash.DASH_HTTP_DEMO = False
        with pi_dash._logs_cache_lock:
            pi_dash._logs_cache.clear()
        try:
            with mock.patch.object(bot_ext, "get_journal_entries", return_value=(True, [], "")) as m_get:
                h_warn = _mk_dash_post("/api/logs", b'{"unit":"all","level":"warn"}')
                h_warn.do_POST()
                self.assertEqual(h_warn._status, 200)
                self.assertEqual(json.loads(h_warn.wfile.getvalue())["since"], "24h")
                self.assertEqual(m_get.call_args.kwargs["since"], "24h")

                h_boot = _mk_dash_post("/api/logs", b'{"unit":"all","level":"warn","since":"boot"}')
                h_boot.do_POST()
                self.assertEqual(h_boot._status, 200)
                self.assertEqual(json.loads(h_boot.wfile.getvalue())["since"], "boot")
                self.assertEqual(m_get.call_count, 2)
                self.assertEqual(m_get.call_args.kwargs["since"], "boot")

                h_info = _mk_dash_post("/api/logs", b'{"unit":"all","level":"info"}')
                h_info.do_POST()
                self.assertEqual(h_info._status, 200)
                self.assertEqual(json.loads(h_info.wfile.getvalue())["since"], "all")
                self.assertEqual(m_get.call_args.kwargs["since"], "all")

                # Cache hit for same (unit, level, limit, since)
                h_boot_cached = _mk_dash_post("/api/logs", b'{"unit":"all","level":"warn","since":"boot"}')
                h_boot_cached.do_POST()
                self.assertEqual(h_boot_cached._status, 200)
                self.assertEqual(m_get.call_count, 3)

            for bad in (b'{"since":"bogus"}', b'{"since":"-24h"}', b'{"since":123}', b'{"since":true}'):
                h_bad = _mk_dash_post("/api/logs", bad)
                h_bad.do_POST()
                self.assertEqual(h_bad._status, 400, msg=bad)
        finally:
            pi_dash._tls_active = prev_tls
            pi_dash.DASH_HTTP_DEMO = prev_demo
            with pi_dash._logs_cache_lock:
                pi_dash._logs_cache.clear()

    def test_bot_logs_menu_cycle_and_callback_compat(self):
        with mock.patch.object(bot_ext, "get_journal_entries", return_value=(True, [], "")) as m_j:
            txt_w, kb_w = tg_bot.logs_menu_data(unit="all", level="warn")
        self.assertEqual(m_j.call_args.kwargs["since"], "24h")
        self.assertIn("за 24 ч", txt_w)
        btns_w = {b["text"]: b["callback_data"] for r in kb_w for b in r}
        self.assertEqual(btns_w["🕒 24ч"], "sys:logs:all:warn:boot")

        with mock.patch.object(bot_ext, "get_journal_entries", return_value=(True, [], "")) as m_b:
            txt_b, kb_b = tg_bot.logs_menu_data(unit="all", level="warn", since="boot")
        self.assertEqual(m_b.call_args.kwargs["since"], "boot")
        self.assertIn("с загрузки", txt_b)
        btns_b = {b["text"]: b["callback_data"] for r in kb_b for b in r}
        self.assertEqual(btns_b["🕒 Запуск"], "sys:logs:all:warn:all")

        with mock.patch.object(bot_ext, "get_journal_entries", return_value=(True, [], "")) as m_a:
            txt_a, kb_a = tg_bot.logs_menu_data(unit="all", level="info")
        self.assertEqual(m_a.call_args.kwargs["since"], "all")
        self.assertIn("за всё время", txt_a)
        btns_a = {b["text"]: b["callback_data"] for r in kb_a for b in r}
        self.assertEqual(btns_a["🕒 Всё"], "sys:logs:all:info:24h")

        seen = []
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg"), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a) or True), \
             mock.patch.object(tg_bot, "logs_menu_data", side_effect=lambda unit="all", level="warn", since=None: (seen.append((unit, level, since)) or ("T", []))):
            tg_bot._cb_sys_logs("cq1", 1, {}, "sys:logs:xray-ai:warn")
            tg_bot._cb_sys_logs("cq2", 1, {}, "sys:logs:xray-ai:warn:boot")
            tg_bot._cb_sys_logs("cq3", 1, {}, "sys:logs")
        self.assertEqual(seen, [("xray-ai", "warn", None), ("xray-ai", "warn", "boot"), ("all", "warn", None)])


class TestWaveBBotFixes(unittest.TestCase):
    def test_p3_01_ag_resume_worker_waits_and_throttles_alerts(self):
        notify_flags = []
        waits = []
        mono_vals = [1000.0, 1030.0, 1060.0]
        mono_idx = [0]

        def _fake_mono():
            i = min(mono_idx[0], len(mono_vals) - 1)
            mono_idx[0] += 1
            return mono_vals[i]

        def _fake_resume(notify=True, expected_gen=None):
            notify_flags.append(notify)
            if len(notify_flags) >= 3:
                with tg_bot._ag_pause_cv:
                    tg_bot.ag_pause_until = 0
                    tg_bot.ag_pause_until_mono = 0.0
            return False

        def _fake_wait(timeout=None):
            waits.append(timeout)

        with tg_bot._ag_pause_cv:
            tg_bot.ag_pause_until = time.time() - 5
            tg_bot.ag_pause_until_mono = 0.0
            tg_bot.ag_pause_gen = 7
            tg_bot._ag_pause_timer_alive = True
        with mock.patch.object(tg_bot, "resume_ag", side_effect=_fake_resume), \
             mock.patch.object(tg_bot.time, "monotonic", side_effect=_fake_mono), \
             mock.patch.object(tg_bot._ag_pause_cv, "wait", side_effect=_fake_wait):
            tg_bot._ag_resume_timer_worker()
        self.assertEqual(notify_flags, [True, False, False])
        self.assertTrue(len(waits) >= 2)
        self.assertTrue(all(w == tg_bot._AG_RESUME_RETRY_SEC for w in waits))
        self.assertFalse(tg_bot._ag_pause_timer_alive)

    def test_p3_02_resume_ag_releases_vpn_lock_before_telegram_calls(self):
        held = [False]
        events = []

        @contextlib.contextmanager
        def _fake_lock():
            held[0] = True
            try:
                yield
            finally:
                held[0] = False

        # Failure path
        with mock.patch.object(bot_ext, "vpn_route_file_lock", _fake_lock), \
             mock.patch.object(bot_ext, "_lan_if_name", return_value="eth0"), \
             mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=1)), \
             mock.patch.object(tg_bot, "_has_ag_pause_rules", return_value=True), \
             mock.patch.object(tg_bot, "send_alert", side_effect=lambda _t: events.append(("err_alert", held[0]))), \
             mock.patch.object(tg_bot.sys, "stderr", io.StringIO()):
            self.assertFalse(tg_bot.resume_ag(notify=True))

        # Success path
        with mock.patch.object(bot_ext, "vpn_route_file_lock", _fake_lock), \
             mock.patch.object(bot_ext, "_lan_if_name", return_value="eth0"), \
             mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=1)), \
             mock.patch.object(tg_bot, "_has_ag_pause_rules", return_value=False), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda _m, _t, **_k: events.append(("ok_edit", held[0]))):
            self.assertTrue(tg_bot.resume_ag(notify=True, mid=5))

        self.assertEqual(events, [("err_alert", False), ("ok_edit", False)])

    def test_p3_04_get_updates_epoch_change_keeps_proxy_and_rereads_route(self):
        open_calls = []

        class _FakeConn:
            def __init__(self, via_proxy):
                self._via_proxy = via_proxy
                self.sock = object()

            def close(self):
                self.sock = None

        def _fake_open(handshake_timeout=10.0, use_proxy=False, allow_direct=True):
            open_calls.append((use_proxy, allow_direct))
            if len(open_calls) == 1:
                with tg_bot._POLL_LOCK:
                    tg_bot._POLL_EPOCH += 1
            return _FakeConn(via_proxy=use_proxy)

        xall_seq = [False, True]
        with mock.patch.object(bot_ext, "xray_all_get_mode", side_effect=lambda: xall_seq.pop(0) if xall_seq else True), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(tg_bot, "_open_tg_conn", side_effect=_fake_open), \
             mock.patch.object(tg_bot, "_do_tg_post", return_value=(200, True, '{"ok":true,"result":[]}')), \
             mock.patch.object(tg_bot.time, "sleep"):
            with tg_bot._POLL_LOCK:
                tg_bot._POLL_CONN = None
                tg_bot._POLL_ACTIVE_CONN = None
            res = tg_bot.api("getUpdates", {"offset": 0, "timeout": 1})
        self.assertTrue(res.get("ok"))
        self.assertEqual(open_calls, [(True, True), (True, False)])

    def test_p3_06_txt_scanners_lock_and_heavy_full_feedback(self):
        edited = []
        sent = []
        with mock.patch.object(bot_ext, "_ai_scan_lock", mock.Mock(locked=mock.Mock(return_value=False))), \
             mock.patch.object(tg_bot, "msg", return_value=99), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, **_k: edited.append((mid, t))), \
             mock.patch.object(tg_bot, "_heavy", return_value=False):
            for fn in (tg_bot._txt_ai_scan, tg_bot._txt_fast_scan, tg_bot._txt_tg_scan):
                fn("cmd", "cmd", 1)
                self.assertFalse(tg_bot._ctl_ai_scan_lock.locked())
        self.assertEqual(len(edited), 3)
        self.assertTrue(all("переполнена" in t for _, t in edited))

        with mock.patch.object(tg_bot, "api", return_value={"ok": True}), \
             mock.patch.object(tg_bot, "msg", side_effect=lambda t, **_k: sent.append(t) or 100), \
             mock.patch.object(tg_bot, "_heavy", return_value=False):
            self.assertTrue(tg_bot._txt_sub_cmd("/sub https://example.test/s", "/sub https://example.test/s", 55))
        self.assertTrue(any("переполнена" in t for t in sent))

    def test_p3_07_isp_recovery_alert_debounced(self):
        st = tg_bot._new_wg_guard_state()
        alerts = []
        env = {"isp": False}
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "wg_ok", return_value=False), \
             mock.patch.object(bot_ext, "gateway_ok", return_value=True), \
             mock.patch.object(bot_ext, "isp_direct_ok", side_effect=lambda: env["isp"]), \
             mock.patch.object(bot_ext, "wg_handshake_age_sec", return_value=None), \
             mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
            env["isp"] = False
            tg_bot._guard_wg_step(st, 1000.0, notify_fn=alerts.append)
            env["isp"] = True
            tg_bot._guard_wg_step(st, 1020.0, notify_fn=alerts.append)
            self.assertEqual(sum("Провайдер ожил" in a for a in alerts), 1)
            # Flapping False -> True inside 300s cooldown must not send duplicate recovery alert
            env["isp"] = False
            tg_bot._guard_wg_step(st, 1040.0, notify_fn=alerts.append)
            env["isp"] = True
            tg_bot._guard_wg_step(st, 1060.0, notify_fn=alerts.append)
            self.assertEqual(sum("Провайдер ожил" in a for a in alerts), 1)
            # After 300s cooldown, a new recovery alert is sent
            env["isp"] = False
            tg_bot._guard_wg_step(st, 1340.0, notify_fn=alerts.append)
            env["isp"] = True
            tg_bot._guard_wg_step(st, 1360.0, notify_fn=alerts.append)
            self.assertEqual(sum("Провайдер ожил" in a for a in alerts), 2)

    def test_p3_08_callback_will_edit_msg_lock_and_validation_sync(self):
        fresh_msg = {"message_id": 10, "date": int(time.time())}
        tg_bot._ctl_nd_mute_lock.acquire()
        try:
            self.assertFalse(tg_bot._callback_will_edit_msg("nd:mute:toggle", fresh_msg))
            self.assertFalse(tg_bot._callback_will_edit_msg("nd:mute:toggle:2", fresh_msg))
        finally:
            tg_bot._ctl_nd_mute_lock.release()
        self.assertTrue(tg_bot._callback_will_edit_msg("nd:mute:toggle:2", fresh_msg))

        tg_bot._ctl_xray_all_lock.acquire()
        try:
            self.assertFalse(tg_bot._callback_will_edit_msg("vpn:xall:toggle", fresh_msg))
        finally:
            tg_bot._ctl_xray_all_lock.release()
        self.assertTrue(tg_bot._callback_will_edit_msg("vpn:xall:toggle", fresh_msg))

        self.assertFalse(tg_bot._callback_will_edit_msg("ag:pause:abc", fresh_msg))
        self.assertFalse(tg_bot._callback_will_edit_msg("rule:del:bad..dom:1", fresh_msg))
        self.assertFalse(tg_bot._callback_will_edit_msg("ai:node:invalid", fresh_msg))
        with mock.patch.object(tg_bot, "_is_ai_pick_valid", return_value=(False, "old")):
            self.assertFalse(tg_bot._callback_will_edit_msg("ai:scan:tg", fresh_msg))
            self.assertFalse(tg_bot._callback_will_edit_msg("ai:pick:1", fresh_msg))
        with mock.patch.object(tg_bot.os.path, "exists", return_value=False):
            self.assertFalse(tg_bot._callback_will_edit_msg("rb:ask:wg", fresh_msg))

    def test_p3_09_10_13_14_misc_fixes(self):
        # P3-09 malformed & unknown callbacks still call answerCallbackQuery
        answers = []
        with mock.patch.object(tg_bot, "api", side_effect=lambda m, d=None: answers.append((m, d))), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"):
            for bad_data in ("route:only", "rule:bad", "devmac:swp:1", "nd:bad", "unknown:cb"):
                cq = {"id": f"id-{bad_data}", "from": {"id": int(tg_bot.ADM)}, "message": {"message_id": 1, "chat": {"id": int(tg_bot.ADM)}}, "data": bad_data}
                tg_bot.handle_callback(cq)
        self.assertEqual(len(answers), 5)
        self.assertTrue(all(m == "answerCallbackQuery" for m, _ in answers))

        # P3-13 _mask_tok hides both raw and URL-encoded token
        enc_tok = tg_bot.TOK.replace(":", "%3A")
        enc_tok_low = tg_bot.TOK.replace(":", "%3a")
        self.assertNotIn(tg_bot.TOK, tg_bot._mask_tok(f"err {tg_bot.TOK}"))
        self.assertNotIn(enc_tok, tg_bot._mask_tok(f"err {enc_tok}"))
        self.assertNotIn(enc_tok_low, tg_bot._mask_tok(f"err {enc_tok_low}"))

        # P3-13 _cb_ag_pause rejects fullwidth digits
        ans_ag = []
        with mock.patch.object(tg_bot, "api", side_effect=lambda m, d=None: ans_ag.append(d)):
            tg_bot._cb_ag_pause("cq-ag", 1, {}, "ag:pause:１５")
        self.assertEqual(len(ans_ag), 1)
        self.assertTrue(ans_ag[0].get("show_alert"))

        # P3-14 IPC ag_pause minutes=0 does not notify when not paused
        with mock.patch.object(tg_bot, "_ag_pause_remaining_sec", return_value=0), \
             mock.patch.object(tg_bot.os.path, "exists", return_value=False), \
             mock.patch.object(tg_bot, "resume_ag", return_value=True), \
             mock.patch.object(tg_bot, "_notify_ag_pause_bg") as m_notif:
            code, body = tg_bot._handle_ctl_payload({"action": "ag_pause", "minutes": 0})
        self.assertEqual(code, 200)
        self.assertTrue(body["ok"])
        m_notif.assert_not_called()

        # P3-10 handle_document resets TG conn pool after swap_wg
        with mock.patch.object(tg_bot, "api", return_value={"ok": True, "result": {"file_path": "documents/a.conf"}}), \
             mock.patch.object(tg_bot, "_open_tg_conn") as m_conn, \
             mock.patch.object(tg_bot, "msg", return_value=7), \
             mock.patch.object(bot_ext, "swap_wg") as m_swap, \
             mock.patch.object(tg_bot, "reset_tg_conn_pool") as m_rst:
            fake_c = mock.Mock()
            fake_c.sock = mock.Mock()
            fake_resp = mock.Mock(status=200)
            fake_resp.read.return_value = b"[Interface]\nPrivateKey = AAAA=\n"
            fake_c.getresponse.return_value = fake_resp
            m_conn.return_value = fake_c
            tg_bot.handle_document({"file_id": "fid", "file_size": 32})
        m_swap.assert_called_once()
        m_rst.assert_called_once()


class TestWaveBDashFixes(unittest.TestCase):
    def test_p2_02_read_json_body_restores_sock_timeout(self):
        timeouts = []

        class _FakeSock:
            def settimeout(self, val):
                timeouts.append(val)

        class _ChunkedReader:
            def __init__(self, data):
                self._data = data
                self._pos = 0

            def read1(self, n):
                if self._pos >= len(self._data):
                    return b""
                chunk = self._data[self._pos:self._pos + min(3, n)]
                self._pos += len(chunk)
                return chunk

        body = b'{"ok":true}'
        h = _mk_dash_post("/api/logs", body)
        sock = _FakeSock()
        h.connection = sock
        h.request = sock
        h.rfile = _ChunkedReader(body)
        parsed = h._read_json_body(max_bytes=1024, timeout=2.0)
        self.assertEqual(parsed, {"ok": True})
        self.assertEqual(timeouts[-1], 5.0)

    def test_p2_01_updates_check_caches_result_after_504_timeout(self):
        release = threading.Event()
        prev_tls = pi_dash._tls_active
        prev_ts = pi_dash._updates_last_attempt_ts
        prev_to = pi_dash._UPDATES_CHECK_TIMEOUT_SEC
        pi_dash._tls_active = True
        pi_dash._updates_last_attempt_ts = 0.0
        pi_dash._UPDATES_CHECK_TIMEOUT_SEC = 0.05
        with pi_dash._updates_cache_lock:
            prev_cache = pi_dash._updates_cache
            prev_cache_ts = pi_dash._updates_cache_ts
            pi_dash._updates_cache = None
            pi_dash._updates_cache_ts = 0.0

        def _slow_bin(force=True):
            release.wait(timeout=2.0)
            return {
                "checked_at": 1700000000,
                "adguard": {"current": "v1.0.0", "latest": "v1.0.1", "status": "update_available"},
                "xray": {"current": "v26.1.1", "latest": "v26.1.1", "status": "up_to_date"},
            }

        def _fast_proj(force=True):
            return {"configured": False, "status": "unconfigured"}

        try:
            with mock.patch.object(bot_ext, "check_bin_updates", side_effect=_slow_bin), \
                 mock.patch.object(bot_ext, "check_project_update", side_effect=_fast_proj):
                h = _mk_dash_post("/api/updates/check", b"{}")
                h.do_POST()
                self.assertEqual(h._status, 504)
                release.set()
                deadline = time.monotonic() + 2.0
                while pi_dash._updates_lock.locked() and time.monotonic() < deadline:
                    time.sleep(0.01)
            self.assertFalse(pi_dash._updates_lock.locked())
            cached = pi_dash._read_cached_updates_payload()
            self.assertFalse(cached.get("never_checked"))
            self.assertEqual(cached["adguard"]["latest"], "v1.0.1")
        finally:
            release.set()
            pi_dash._tls_active = prev_tls
            pi_dash._updates_last_attempt_ts = prev_ts
            pi_dash._UPDATES_CHECK_TIMEOUT_SEC = prev_to
            with pi_dash._updates_cache_lock:
                pi_dash._updates_cache = prev_cache
                pi_dash._updates_cache_ts = prev_cache_ts

    def test_p2_03_reset_delayed_action_state_checks_scheduled_ts(self):
        prev_r = pi_dash._self_restart_last_ts
        prev_b = pi_dash._sys_reboot_last_ts
        prev_sh = pi_dash._shutdown_scheduled
        try:
            pi_dash._sys_reboot_last_ts = 200.0
            pi_dash.H._set_shutdown_scheduled(True)
            pi_dash._reset_delayed_action_state("reboot", scheduled_ts=100.0)
            self.assertEqual(pi_dash._sys_reboot_last_ts, 200.0)
            self.assertTrue(pi_dash._shutdown_scheduled)
            pi_dash._reset_delayed_action_state("reboot", scheduled_ts=200.0)
            self.assertEqual(pi_dash._sys_reboot_last_ts, 0.0)
            self.assertFalse(pi_dash._shutdown_scheduled)

            pi_dash._self_restart_last_ts = 400.0
            pi_dash.H._set_shutdown_scheduled(True)
            pi_dash._reset_delayed_action_state("restart", target="pi-dash", scheduled_ts=300.0)
            self.assertEqual(pi_dash._self_restart_last_ts, 400.0)
            self.assertTrue(pi_dash._shutdown_scheduled)
            pi_dash._reset_delayed_action_state("restart", target="pi-dash", scheduled_ts=400.0)
            self.assertEqual(pi_dash._self_restart_last_ts, 0.0)
            self.assertFalse(pi_dash._shutdown_scheduled)
        finally:
            pi_dash._self_restart_last_ts = prev_r
            pi_dash._sys_reboot_last_ts = prev_b
            pi_dash.H._set_shutdown_scheduled(prev_sh)

    def test_p2_14_and_p3_03_ping_double_dash_and_wg_switch_timeout(self):
        with mock.patch.object(pi_dash.sp, "run", return_value=mock.Mock(returncode=0, stdout="time=12.3 ms")) as m_run:
            self.assertEqual(pi_dash._ping_once("1.1.1.1", iface="wg0"), 12.3)
        cmd = m_run.call_args[0][0]
        self.assertEqual(cmd[-2:], ["--", "1.1.1.1"])

        prev_tls = pi_dash._tls_active
        pi_dash._tls_active = True
        try:
            with mock.patch.object(bot_ext, "ctl_request", return_value=(200, {"ok": True, "active": "eu1"})) as m_ctl:
                h = _mk_dash_post("/wg_profile", b'{"name":"eu1"}')
                h.do_POST()
            self.assertEqual(h._status, 200)
            m_ctl.assert_called_once_with({"action": "wg_switch", "name": "eu1"}, timeout=120.0)
        finally:
            pi_dash._tls_active = prev_tls


if __name__ == "__main__":
    unittest.main()
