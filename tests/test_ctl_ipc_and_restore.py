import importlib.util
import io
import json
import os
import socket
import struct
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
os.environ.setdefault("DASH_PIN", "1234")

import bot_ext  # noqa: E402


def _load_mod(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(OPT_DIR, filename))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tg_bot = _load_mod("tg_bot_ctl_ipc_test", "tg-bot.py")
pi_dash = _load_mod("pi_dash_ctl_ipc_test", "pi-dash.py")


class TestCtlSocketIPCAndFallback(unittest.TestCase):
    def _make_post_handler(self, path, body=b""):
        h = pi_dash.H.__new__(pi_dash.H)
        h.path = path
        h.client_address = ("192.168.0.100", 54321)
        h.headers = {
            "Host": "192.168.0.2:8888",
            "X-Auth-Token": pi_dash._get_dash_pin(),
            "Content-Length": str(len(body)),
        }
        h.rfile = io.BytesIO(body)
        h.wfile = io.BytesIO()
        h._status = None
        h.send_response = lambda code: setattr(h, "_status", code)
        h.send_header = lambda k, v: None
        h.end_headers = lambda: None
        return h

    def test_ctl_payload_handlers_and_busy_409(self):
        with mock.patch.object(bot_ext, "xray_all_set_mode", return_value=(True, "ON")), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(tg_bot, "reset_tg_conn_pool") as m_rst:
            st, body = tg_bot._handle_ctl_payload({"action": "xray_all", "enable": True})
        self.assertEqual(st, 200)
        self.assertTrue(body["ok"])
        self.assertTrue(body["xray_all"])
        m_rst.assert_called_once()

        # Non-bool enable rejected with 400
        st_bad, _ = tg_bot._handle_ctl_payload({"action": "xray_all", "enable": "yes"})
        self.assertEqual(st_bad, 400)

        # Unknown action rejected with 400
        st_unk, _ = tg_bot._handle_ctl_payload({"action": "unknown"})
        self.assertEqual(st_unk, 400)

        # Busy lock returns 409 for routes
        tg_bot._ctl_routes_lock.acquire()
        try:
            st_409, body_409 = tg_bot._handle_ctl_payload({"action": "routes"})
        finally:
            tg_bot._ctl_routes_lock.release()
        self.assertEqual(st_409, 409)
        self.assertFalse(body_409["ok"])

        # Successful dns, routes, restart via mocks
        with mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
             mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=0, stderr="")), \
             mock.patch.object(bot_ext, "_wait_agh_port_53", return_value=True):
            self.assertEqual(tg_bot._handle_ctl_payload({"action": "dns"})[0], 200)

        with mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=0, stderr="")):
            self.assertEqual(tg_bot._handle_ctl_payload({"action": "routes"})[0], 200)

        with mock.patch.object(bot_ext, "_try_wg_file_lock", return_value=mock.MagicMock(__enter__=lambda s: True, __exit__=lambda s, *a: False)), \
             mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=0, stderr="")), \
             mock.patch.object(tg_bot, "reset_tg_conn_pool") as m_rst2:
            self.assertEqual(tg_bot._handle_ctl_payload({"action": "restart"})[0], 200)
        m_rst2.assert_called_once()

        # Busy WG lock returns 409 immediately without invoking systemctl
        with mock.patch.object(bot_ext, "_try_wg_file_lock", return_value=mock.MagicMock(__enter__=lambda s: False, __exit__=lambda s, *a: False)), \
             mock.patch.object(tg_bot.subprocess, "run") as m_sp_busy:
            st_wb, body_wb = tg_bot._handle_ctl_payload({"action": "restart"})
        self.assertEqual(st_wb, 409)
        self.assertFalse(body_wb["ok"])
        m_sp_busy.assert_not_called()

        # ag_pause validation, lock 409, success 0 & 15, failure 500 (no Telegram spam)
        for bad_min in (None, True, "15", 5, -1, 120):
            st_m, _ = tg_bot._handle_ctl_payload({"action": "ag_pause", "minutes": bad_min})
            self.assertEqual(st_m, 400, msg=f"bad_min={bad_min!r}")

        tg_bot._ctl_ag_pause_lock.acquire()
        try:
            self.assertEqual(tg_bot._handle_ctl_payload({"action": "ag_pause", "minutes": 15})[0], 409)
        finally:
            tg_bot._ctl_ag_pause_lock.release()

        with mock.patch.object(tg_bot, "_pause_ag_core", return_value=(True, "", 1800000900)) as m_pc, \
             mock.patch.object(tg_bot, "_ui", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "send_alert") as m_alert, \
             mock.patch.object(tg_bot, "edit_msg") as m_em, \
             mock.patch.object(tg_bot, "msg") as m_msg:
            st_p, body_p = tg_bot._handle_ctl_payload({"action": "ag_pause", "minutes": 15})
        self.assertEqual(st_p, 200)
        self.assertEqual(body_p["ag_pause_until"], 1800000900)
        m_pc.assert_called_once_with(sec=900)
        m_em.assert_not_called()
        m_msg.assert_not_called()
        m_alert.assert_called_once()
        alert_txt = m_alert.call_args[0][0]
        self.assertIn("15 мин", alert_txt)
        self.assertIn("из дашборда", alert_txt)
        self.assertIn("до ", alert_txt)
        kb = m_alert.call_args.kwargs.get("inline_kb") or []
        self.assertTrue(any(b.get("callback_data") == "ag:resume" for row in kb for b in row))

        with mock.patch.object(tg_bot, "resume_ag") as m_res, \
             mock.patch.object(tg_bot, "_ui", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "send_alert") as m_alert0:
            st_r, body_r = tg_bot._handle_ctl_payload({"action": "ag_pause", "minutes": 0})
        self.assertEqual(st_r, 200)
        self.assertEqual(body_r["ag_pause_until"], 0)
        m_res.assert_called_once_with(notify=False)
        m_alert0.assert_called_once()
        self.assertIn("AdGuard", m_alert0.call_args[0][0])
        self.assertIn("из дашборда", m_alert0.call_args[0][0])

        # Telegram failure (send_alert or _ui raising) must NOT break 200 OK IPC and must mask token
        err_buf = io.StringIO()
        tok = tg_bot.TOK
        with mock.patch.object(tg_bot, "_pause_ag_core", return_value=(True, "", 1800000900)), \
             mock.patch.object(tg_bot, "_ui", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "send_alert", side_effect=RuntimeError(f"TG down {tok}")), \
             mock.patch.object(tg_bot.sys, "stderr", err_buf):
            st_ok1, body_ok1 = tg_bot._handle_ctl_payload({"action": "ag_pause", "minutes": 15})
        self.assertEqual(st_ok1, 200)
        self.assertTrue(body_ok1["ok"])
        self.assertNotIn(tok, err_buf.getvalue())
        self.assertIn("Ошибка уведомления Telegram", err_buf.getvalue())

        with mock.patch.object(tg_bot, "resume_ag"), \
             mock.patch.object(tg_bot, "_ui", side_effect=RuntimeError(f"pool closed {tok}")), \
             mock.patch.object(tg_bot.sys, "stderr", io.StringIO()) as err2:
            st_ok2, body_ok2 = tg_bot._handle_ctl_payload({"action": "ag_pause", "minutes": 0})
        self.assertEqual(st_ok2, 200)
        self.assertTrue(body_ok2["ok"])
        self.assertNotIn(tok, err2.getvalue())

        with mock.patch.object(tg_bot, "_pause_ag_core", return_value=(False, "BYPASS_MAC_DNS missing", 0)), \
             mock.patch.object(tg_bot, "send_alert") as m_no_alert:
            st_e, body_e = tg_bot._handle_ctl_payload({"action": "ag_pause", "minutes": 30})
        self.assertEqual(st_e, 500)
        self.assertIn("BYPASS_MAC_DNS", body_e["info"])
        m_no_alert.assert_not_called()

    @unittest.skipIf(not hasattr(socket, "AF_UNIX"), "AF_UNIX not available")
    def test_ctl_unix_socket_roundtrip_and_size_limit(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sock_path = os.path.join(tmpdir, "vpnpi-ctl.sock")
            srv_thread = tg_bot.start_ctl_server(sock_path=sock_path)
            if srv_thread is None:
                self.skipTest("AF_UNIX bind unavailable in this environment")
            try:
                with mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=0, stderr="")):
                    st, body = bot_ext.ctl_request({"action": "routes"}, timeout=5.0, sock_path=sock_path)
                self.assertEqual(st, 200)
                self.assertTrue(body["ok"])

                # Oversized message rejected client-side
                with self.assertRaises(ValueError):
                    bot_ext.ctl_request({"action": "routes", "pad": "x" * 5000}, sock_path=sock_path)

                # Oversized message rejected server-side with 413
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    s.settimeout(3.0)
                    s.connect(sock_path)
                    s.sendall(b"x" * (bot_ext.CTL_MAX_LINE_BYTES + 20) + b"\n")
                    resp = json.loads(s.recv(4096).decode("utf-8"))
                finally:
                    s.close()
                self.assertEqual(resp["status"], 413)
            finally:
                tg_bot.stop_ctl_server()
                self.assertFalse(os.path.exists(sock_path))

    def test_pi_dash_uses_ctl_socket_and_fails_closed_when_missing(self):
        # 1) IPC succeeds -> returns status/body directly without local fallback
        h_ipc = self._make_post_handler("/xray_all", body=b'{"enable":true}')
        with mock.patch.object(bot_ext, "ctl_request", return_value=(200, {"ok": True, "xray_all": True, "info": "via ipc"})) as m_ctl, \
             mock.patch.object(bot_ext, "xray_all_set_mode") as m_local:
            h_ipc.do_POST()
        self.assertEqual(h_ipc._status, 200)
        m_ctl.assert_called_once()
        m_local.assert_not_called()
        self.assertEqual(json.loads(h_ipc.wfile.getvalue().decode())["info"], "via ipc")

        # 2) Socket missing -> fail-closed 503 JSON, no local execution
        self.assertFalse(hasattr(pi_dash, "_run_bg_action"))
        h_fb = self._make_post_handler("/routes")
        with mock.patch.object(bot_ext, "ctl_request", side_effect=FileNotFoundError("no sock")), \
             mock.patch.object(pi_dash.sp, "run") as m_sp:
            h_fb.do_POST()
        self.assertEqual(h_fb._status, 503)
        body_fb = json.loads(h_fb.wfile.getvalue().decode("utf-8"))
        self.assertFalse(body_fb["ok"])
        self.assertEqual(body_fb["info"], "Фоновый сервис управления (tg-bot) сейчас недоступен.")
        self.assertNotIn("/run/vpnpi-ctl.sock", body_fb["info"])
        m_sp.assert_not_called()

        # 3) TimeoutError -> 504 without running duplicate local fallback
        h_to = self._make_post_handler("/dns")
        with mock.patch.object(bot_ext, "ctl_request", side_effect=TimeoutError("slow")), \
             mock.patch.object(pi_dash.sp, "run") as m_sp2:
            h_to.do_POST()
        self.assertEqual(h_to._status, 504)
        m_sp2.assert_not_called()

    def test_vpn_route_sh_atomic_restore_modes(self):
        with open(os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh"), encoding="utf-8") as f:
            vr = f.read()
        for tok in (
            "sysctl -q -w net.ipv6.conf.all.forwarding=0 net.ipv6.conf.default.forwarding=0",
            "*mangle", "*nat", "*filter",
            ":VPN_INPUT - [0:0]", ":TS_ISOLATE - [0:0]", ":VPN_FORWARD - [0:0]", ":VPN_POSTROUTING - [0:0]",
            ":BYPASS_MAC_DNS - [0:0]", ":BYPASS_MAC - [0:0]",
            ":VPN_FORWARD6 - [0:0]",
            "-F VPN_FORWARD6",
            "-A VPN_FORWARD6 -i ${LAN_IF} -j REJECT --reject-with icmp6-adm-prohibited",
            "-A VPN_FORWARD6 -i tailscale+ -j REJECT --reject-with icmp6-adm-prohibited",
            "-j VPN_FORWARD6",
            "iptables-restore -w 5 --test --noflush",
            "iptables-restore -w 5 --noflush",
            "ip6tables-restore -w 5 --test --noflush",
            "ip6tables-restore -w 5 --noflush",
            "-j VPN_POSTROUTING",
            "-j VPN_INPUT",
            "-F PREROUTING",
            "-F OUTPUT",
            "-F POSTROUTING",
            "-D FORWARD -j TS_ISOLATE6",
        ):
            self.assertIn(tok, vr)
        self.assertIn("/etc/wireguard/custom.sh", vr)

    def test_ctl_long_stderr_utf8_truncation_fits_limit(self):
        # Direct UTF-8 clipping must never break multibyte sequences or exceed max_bytes
        long_utf8 = ("Ошибка🔥" * 500)
        clipped = tg_bot._ctl_clip_utf8(long_utf8, 1600)
        self.assertTrue(clipped.endswith("... [truncated]"))
        self.assertLessEqual(len(clipped.encode("utf-8")), 1600)

        # Simulate huge stderr (including JSON-escaped chars) across routes, dns, restart, xray_all
        huge_err = ("Ошибка🔥\\\"\n" * 1000)

        class _FakeConn:
            def __init__(self):
                self.sent = b""

            def sendall(self, data):
                self.sent += data

        cases = [
            (
                {"action": "routes"},
                [mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=1, stderr=huge_err))],
            ),
            (
                {"action": "dns"},
                [
                    mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()),
                    mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=1, stderr=huge_err)),
                ],
            ),
            (
                {"action": "restart"},
                [
                    mock.patch.object(bot_ext, "_try_wg_file_lock", return_value=mock.MagicMock(__enter__=lambda s: True, __exit__=lambda s, *a: False)),
                    mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=1, stderr=huge_err)),
                ],
            ),
            (
                {"action": "xray_all", "enable": True},
                [
                    mock.patch.object(bot_ext, "xray_all_set_mode", return_value=(False, huge_err)),
                    mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False),
                ],
            ),
        ]
        for payload, patches in cases:
            with mock.patch.multiple(tg_bot, reset_tg_conn_pool=mock.DEFAULT):
                from contextlib import ExitStack
                with ExitStack() as stack:
                    for p in patches:
                        stack.enter_context(p)
                    st, body = tg_bot._handle_ctl_payload(payload)
            conn = _FakeConn()
            tg_bot._ctl_send_reply(conn, st, body)
            self.assertTrue(conn.sent.endswith(b"\n"))
            self.assertLessEqual(len(conn.sent), bot_ext.CTL_MAX_LINE_BYTES)
            parsed = json.loads(conn.sent[:-1].decode("utf-8"))
            self.assertEqual(parsed["status"], st)
            self.assertLess(len(conn.sent[:-1]), bot_ext.CTL_MAX_LINE_BYTES)

        # Even if caller passes oversized extra fields, _ctl_send_reply still enforces wire limit
        conn_extra = _FakeConn()
        tg_bot._ctl_send_reply(conn_extra, 500, {"ok": False, "info": huge_err, "extra": "Z" * 6000})
        self.assertLessEqual(len(conn_extra.sent), bot_ext.CTL_MAX_LINE_BYTES)
        parsed_extra = json.loads(conn_extra.sent[:-1].decode("utf-8"))
        self.assertEqual(parsed_extra["status"], 500)

    def test_pi_dash_ipc_fail_closed_policy_and_dns_timeout(self):
        # /dns must pass timeout >= 55.0 (covers 35s restart + 12s port 53 wait)
        h_dns_ok = self._make_post_handler("/dns")
        with mock.patch.object(bot_ext, "ctl_request", return_value=(200, {"ok": True, "info": "ok"})) as m_ctl:
            h_dns_ok.do_POST()
        self.assertEqual(h_dns_ok._status, 200)
        self.assertEqual(m_ctl.call_args[0][0], {"action": "dns"})
        self.assertGreaterEqual(m_ctl.call_args.kwargs.get("timeout", 0), 55.0)

        endpoints = [
            ("/restart", b""),
            ("/routes", b""),
            ("/dns", b""),
            ("/xray_all", b'{"enable":true}'),
        ]
        # Pre-send socket-unavailable errors MUST fail closed with 503 and NO local execution
        for pre_err in (FileNotFoundError("no sock"), ConnectionRefusedError("refused"), PermissionError("denied")):
            for path, body in endpoints:
                h = self._make_post_handler(path, body=body)
                with mock.patch.object(bot_ext, "ctl_request", side_effect=pre_err), \
                     mock.patch.object(pi_dash.sp, "run") as m_sp, \
                     mock.patch.object(bot_ext, "xray_all_set_mode") as m_xa:
                    h.do_POST()
                m_sp.assert_not_called()
                m_xa.assert_not_called()
                self.assertEqual(h._status, 503, msg=f"{path} on {type(pre_err).__name__}")
                resp = json.loads(h.wfile.getvalue().decode("utf-8"))
                self.assertEqual(resp, {"ok": False, "info": "Фоновый сервис управления (tg-bot) сейчас недоступен."})

        # Post-send / reply errors must NOT trigger fallback and must release locks cleanly
        post_cases = [
            (TimeoutError("slow"), 504),
            (ConnectionResetError("reset"), 502),
            (BrokenPipeError("broken"), 502),
            (json.JSONDecodeError("bad", "", 0), 502),
        ]
        for exc, exp_status in post_cases:
            for path, body in endpoints:
                h = self._make_post_handler(path, body=body)
                with mock.patch.object(bot_ext, "ctl_request", side_effect=exc), \
                     mock.patch.object(pi_dash.sp, "run") as m_sp, \
                     mock.patch.object(bot_ext, "xray_all_set_mode") as m_xa:
                    h.do_POST()
                self.assertEqual(h._status, exp_status, msg=f"{path} on {type(exc).__name__}")
                m_sp.assert_not_called()
                m_xa.assert_not_called()

        # Locks must all be released after errors (no sticky 409)
        for lk in (pi_dash._restart_wg_lock, pi_dash._routes_lock, pi_dash._dns_lock, pi_dash._xray_all_lock):
            self.assertTrue(lk.acquire(blocking=False))
            lk.release()

    def test_ctl_overload_503_sets_timeout_before_send(self):
        events = []

        class _FakeClientConn:
            def settimeout(self, val):
                events.append(("settimeout", val))

            def sendall(self, data):
                events.append(("sendall", data))

            def close(self):
                events.append(("close", None))

        fake_conn = _FakeClientConn()

        class _FakeServerSock:
            def __init__(self, *_a, **_kw):
                self._accepted = False

            def bind(self, _path):
                pass

            def listen(self, _n):
                pass

            def settimeout(self, _val):
                pass

            def accept(self):
                if not self._accepted:
                    self._accepted = True
                    return fake_conn, None
                tg_bot._ctl_stop_event.set()
                raise OSError("stop")

            def close(self):
                pass

        class _FakeSocketMod:
            AF_UNIX = 1
            SOCK_STREAM = 1
            timeout = TimeoutError
            socket = _FakeServerSock

        acquired = 0
        while tg_bot._ctl_sem.acquire(blocking=False):
            acquired += 1
        try:
            with mock.patch.object(tg_bot, "socket", _FakeSocketMod), \
                 mock.patch.object(tg_bot.os, "chmod"), \
                 mock.patch.object(tg_bot.os, "chown", create=True), \
                 mock.patch.object(tg_bot.os, "unlink"), \
                 mock.patch.object(tg_bot.os.path, "exists", return_value=False):
                t = tg_bot.start_ctl_server(sock_path="/tmp/fake-vpnpi-ctl.sock")
                self.assertIsNotNone(t)
                t.join(timeout=2.0)
                self.assertFalse(t.is_alive())
                tg_bot.stop_ctl_server()
        finally:
            for _ in range(acquired):
                tg_bot._ctl_sem.release()
            tg_bot._ctl_stop_event.clear()

        self.assertGreaterEqual(len(events), 3)
        self.assertEqual(events[0], ("settimeout", 0.1))
        self.assertEqual(events[1][0], "sendall")
        self.assertEqual(json.loads(events[1][1].decode("utf-8"))["status"], 503)
        self.assertEqual(events[-1], ("close", None))

    def test_ctl_serve_conn_total_read_deadline(self):
        chunks = [b"{", b'"action":', b'"routes"}']
        sent = []
        closed = []

        class _SlowConn:
            def getsockopt(self, level, optname, buflen=0):
                if level == socket.SOL_SOCKET and optname == getattr(socket, "SO_PEERCRED", None):
                    uid = os.geteuid() if hasattr(os, "geteuid") else 0
                    gid = os.getegid() if hasattr(os, "getegid") else 0
                    return struct.pack("3i", os.getpid(), uid, gid)
                raise OSError(f"unexpected getsockopt({level}, {optname}, {buflen})")

            def settimeout(self, _v):
                pass

            def recv(self, _n):
                return chunks.pop(0) if chunks else b""

            def sendall(self, data):
                sent.append(data)

            def close(self):
                closed.append(True)

        self.assertTrue(tg_bot._ctl_sem.acquire(blocking=False))
        # deadline=5.0, then iter1=0.0 (rem=5), iter2=2.0 (rem=3), iter3=4.0 (rem=1), iter4=5.5 (expired)
        with mock.patch.object(tg_bot.time, "monotonic", side_effect=[0.0, 0.0, 2.0, 4.0, 5.5]), \
             mock.patch.object(tg_bot, "_handle_ctl_payload") as m_handle:
            tg_bot._serve_ctl_conn(_SlowConn())
        m_handle.assert_not_called()
        self.assertEqual(closed, [True])
        self.assertEqual(len(sent), 1)
        self.assertEqual(json.loads(sent[0].decode("utf-8"))["status"], 408)
        # Semaphore must be released back
        self.assertTrue(tg_bot._ctl_sem.acquire(blocking=False))
        tg_bot._ctl_sem.release()

    def test_vpn_xall_toggle_and_text_share_ctl_xray_all_lock(self):
        # When IPC holds _ctl_xray_all_lock, both callback and text handlers must skip without calling xray_all_set_mode
        tg_bot._ctl_xray_all_lock.acquire()
        try:
            with mock.patch.object(tg_bot, "api") as m_api, \
                 mock.patch.object(tg_bot, "edit_msg"), \
                 mock.patch.object(tg_bot, "msg") as m_msg, \
                 mock.patch.object(tg_bot, "_heavy") as m_heavy, \
                 mock.patch.object(bot_ext, "xray_all_set_mode") as m_set:
                tg_bot.handle_callback({"id": "cb1", "from": {"id": tg_bot.ADM}, "data": "vpn:xall:toggle", "message": {"message_id": 10}})
                tg_bot.handle_text("всё через xray")
            m_set.assert_not_called()
            m_heavy.assert_not_called()
            self.assertIn("выполняется", m_api.call_args[0][1]["text"])
            self.assertIn("выполняется", m_msg.call_args[0][0])
        finally:
            tg_bot._ctl_xray_all_lock.release()

        # Once lock is free, confirmation callback runs and releases _ctl_xray_all_lock afterwards
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg"), \
             mock.patch.object(tg_bot, "net_menu_data", return_value=("menu", [])), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a, **kw: fn(*a, **kw)), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "xray_all_set_mode", return_value=(True, "ON")) as m_set2:
            tg_bot.handle_callback({"id": "cb2", "from": {"id": tg_bot.ADM}, "data": "vpn:xall:confirm:on", "message": {"message_id": 11, "date": int(tg_bot.time.time())}})
        m_set2.assert_called_once_with(True)
        self.assertTrue(tg_bot._ctl_xray_all_lock.acquire(blocking=False))
        tg_bot._ctl_xray_all_lock.release()

    def test_service_restart_ipc_whitelist_and_wg_lock(self):
        # Reject unknown service / non-string
        for bad in ("sshd", "tailscaled", "", None, 123):
            st, body = tg_bot._handle_ctl_payload({"action": "service_restart", "service": bad})
            self.assertEqual(st, 400)
            self.assertFalse(body["ok"])

        # wg-quick@wg0 goes through non-blocking _try_wg_file_lock and resets TG pool
        with mock.patch.object(bot_ext, "_try_wg_file_lock", return_value=mock.MagicMock(__enter__=lambda s: True, __exit__=lambda s, *a: False)) as m_lk, \
             mock.patch.object(tg_bot, "reset_tg_conn_pool") as m_rst, \
             mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=0, stderr="")):
            st, body = tg_bot._handle_ctl_payload({"action": "service_restart", "service": "wg-quick@wg0"})
        self.assertEqual(st, 200)
        self.assertTrue(body["ok"])
        m_lk.assert_called_once()
        m_rst.assert_called_once()

        # Busy WG lock on service_restart(wg-quick@wg0) returns 409 immediately
        with mock.patch.object(bot_ext, "_try_wg_file_lock", return_value=mock.MagicMock(__enter__=lambda s: False, __exit__=lambda s, *a: False)), \
             mock.patch.object(tg_bot.subprocess, "run") as m_sp_sr_busy:
            st_sb, body_sb = tg_bot._handle_ctl_payload({"action": "service_restart", "service": "wg-quick@wg0"})
        self.assertEqual(st_sb, 409)
        self.assertFalse(body_sb["ok"])
        self.assertEqual(body_sb["service"], "wg-quick@wg0")
        m_sp_sr_busy.assert_not_called()

        # xray-ai calls bot_ext.restart_service and resets TG pool
        with mock.patch.object(bot_ext, "restart_service", return_value=(True, "OK")) as m_rs, \
             mock.patch.object(tg_bot, "reset_tg_conn_pool") as m_rst2:
            st, body = tg_bot._handle_ctl_payload({"action": "service_restart", "service": "xray-ai"})
        self.assertEqual(st, 200)
        m_rs.assert_called_once_with("xray-ai")
        m_rst2.assert_called_once()

        # AdGuardHome calls _restart_agh_and_wait
        with mock.patch.object(tg_bot, "_restart_agh_and_wait", return_value=(True, "")) as m_ag:
            st, body = tg_bot._handle_ctl_payload({"action": "service_restart", "service": "AdGuardHome"})
        self.assertEqual(st, 200)
        m_ag.assert_called_once()

        # tg-bot schedules delayed restart
        with mock.patch.object(tg_bot, "_spawn_power_cmd") as m_sp:
            st, body = tg_bot._handle_ctl_payload({"action": "service_restart", "service": "tg-bot"})
        self.assertEqual(st, 200)
        m_sp.assert_called_once()
        self.assertEqual(m_sp.call_args.args[0], "sleep 1 && systemctl restart tg-bot")
        self.assertIn("on_done", m_sp.call_args.kwargs)
        if tg_bot._ctl_svc_lock.locked():
            tg_bot._ctl_svc_lock.release()



class TestBackupManifest(unittest.TestCase):
    def test_backup_includes_tailscale_state_sysctl_98_and_00_no_password(self):
        expected_present = {
            "/etc/wireguard",
            "/etc/xray",
            "/opt/AdGuardHome/AdGuardHome.yaml",
            "/opt/AdGuardHome/data/leases.json",
            "/etc/sysctl.d/98-low-mem.conf",
            "/etc/sysctl.d/99-net-tune.conf",
            "/etc/systemd/system.conf.d/10-watchdog.conf",
            "/etc/vpnpi/install.env",
            "/etc/vpnpi-installed.env",
            "/etc/systemd/system/tailscaled.service.d",
            "/etc/systemd/system/wg-quick@wg0.service.d",
            "/etc/ssh/sshd_config.d/00-no-password.conf",
            "/etc/ssl/vpnpi",
            "/var/lib/tailscale/tailscaled.state",
        }
        tar_calls = []

        def fake_sp_run(cmd, **kwargs):
            if cmd[:2] == ["crontab", "-l"]:
                return mock.Mock(returncode=1, stdout="", stderr="")
            if cmd[0] == "tar":
                tar_calls.append(cmd)
                # Touch output archive so os.chmod and open(..., "rb") succeed
                with open(cmd[2], "wb") as f:
                    f.write(b"fake-tar")
                return mock.Mock(returncode=0, stdout="", stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")

        fake_conn = mock.Mock()
        fake_conn.sock = mock.Mock()
        fake_conn.getresponse.return_value = mock.Mock(status=200, read=lambda *a: b'{"ok":true}')

        with tempfile.TemporaryDirectory() as tmpdir, \
             mock.patch("tempfile.TemporaryDirectory", return_value=mock.MagicMock(__enter__=lambda s: tmpdir, __exit__=lambda s, *a: False)), \
             mock.patch("os.path.exists", side_effect=lambda p: p in expected_present), \
             mock.patch("glob.glob", return_value=[]), \
             mock.patch.object(bot_ext.sp, "run", side_effect=fake_sp_run), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext, "IPv4HTTPSConnection", return_value=fake_conn):
            bot_ext.backup(tok="123:ABC", adm="999")

        self.assertEqual(len(tar_calls), 1)
        tar_args = tar_calls[0]
        self.assertIn("/var/lib/tailscale/tailscaled.state", tar_args)
        self.assertIn("/etc/sysctl.d/98-low-mem.conf", tar_args)
        self.assertIn("/etc/systemd/system.conf.d/10-watchdog.conf", tar_args)
        self.assertIn("/etc/vpnpi/install.env", tar_args)
        self.assertIn("/etc/vpnpi-installed.env", tar_args)
        self.assertIn("/etc/systemd/system/tailscaled.service.d", tar_args)
        self.assertIn("/etc/systemd/system/wg-quick@wg0.service.d", tar_args)
        self.assertIn("/etc/ssh/sshd_config.d/00-no-password.conf", tar_args)
        self.assertIn("/etc/ssl/vpnpi", tar_args)
        self.assertNotIn("/etc/ssh/sshd_config.d/99-no-password.conf", tar_args)

    def test_backup_picks_up_arbitrary_nmconnection_via_glob(self):
        custom_nm = "/etc/NetworkManager/system-connections/lan-static.nmconnection"
        tar_calls = []

        def fake_glob(pattern):
            if pattern == "/etc/NetworkManager/system-connections/*.nmconnection":
                return [custom_nm]
            return []

        def fake_sp_run(cmd, **kwargs):
            if cmd[:2] == ["crontab", "-l"]:
                return mock.Mock(returncode=1, stdout="", stderr="")
            if cmd[0] == "tar":
                tar_calls.append(cmd)
                with open(cmd[2], "wb") as f:
                    f.write(b"fake-tar")
                return mock.Mock(returncode=0, stdout="", stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")

        fake_conn = mock.Mock()
        fake_conn.sock = mock.Mock()
        fake_conn.getresponse.return_value = mock.Mock(status=200, read=lambda *a: b'{"ok":true}')

        with tempfile.TemporaryDirectory() as tmpdir, \
             mock.patch("tempfile.TemporaryDirectory", return_value=mock.MagicMock(__enter__=lambda s: tmpdir, __exit__=lambda s, *a: False)), \
             mock.patch("os.path.exists", side_effect=lambda p: p == custom_nm), \
             mock.patch("glob.glob", side_effect=fake_glob), \
             mock.patch.object(bot_ext.sp, "run", side_effect=fake_sp_run), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext, "IPv4HTTPSConnection", return_value=fake_conn):
            bot_ext.backup(tok="123:ABC", adm="999")

        self.assertEqual(len(tar_calls), 1)
        self.assertIn(custom_nm, tar_calls[0])

    def test_secret_env_pop_and_sanitized_vpn_route_env(self):
        # 1) tg-bot.py pops TG_BOT_TOKEN and VPNPI_GIT_TOKEN from os.environ on import
        env_in = {
            "TG_BOT_TOKEN": "987654:POP_TEST_TOKEN",
            "VPNPI_GIT_TOKEN": "ghp_POP_GIT_TOKEN",
            "DASH_PIN": "4321",
            "TG_ADMIN_ID": "42",
        }
        with mock.patch.dict(os.environ, env_in, clear=False):
            mod = _load_mod("tg_bot_pop_test", "tg-bot.py")
            self.assertEqual(mod.TOK, "987654:POP_TEST_TOKEN")
            self.assertNotIn("TG_BOT_TOKEN", os.environ)
            self.assertNotIn("VPNPI_GIT_TOKEN", os.environ)

        # 2) _sanitized_subprocess_env removes all secret keys while preserving extra
        with mock.patch.dict(os.environ, {
            "TG_BOT_TOKEN": "tok-secret",
            "VPNPI_GIT_TOKEN": "git-secret",
            "DASH_PIN": "1234",
            "PATH": "/usr/bin:/bin",
        }, clear=False):
            san = bot_ext._sanitized_subprocess_env({"SKIP_RU_DOWNLOAD": "1"})
            for k in ("TG_BOT_TOKEN", "VPNPI_GIT_TOKEN", "DASH_PIN"):
                self.assertNotIn(k, san)
            self.assertEqual(san.get("SKIP_RU_DOWNLOAD"), "1")
            self.assertEqual(san.get("PATH"), "/usr/bin:/bin")

            # 3) _sync_bypass_mac_iptables passes sanitized env to vpn-route.sh
            captured = []

            def fake_run(cmd, **kw):
                if cmd[0] == "iptables":
                    return mock.Mock(returncode=1, stderr="")
                if cmd[0] == "/etc/wireguard/vpn-route.sh":
                    captured.append(kw.get("env") or {})
                    return mock.Mock(returncode=0, stderr="")
                return mock.Mock(returncode=0, stderr="")

            with mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
                ok_b, _ = bot_ext._sync_bypass_mac_iptables("aa:bb:cc:dd:ee:ff", True)
            self.assertTrue(ok_b)
            self.assertEqual(len(captured), 1)
            for k in ("TG_BOT_TOKEN", "VPNPI_GIT_TOKEN", "DASH_PIN"):
                self.assertNotIn(k, captured[0])

            # 4) p2p_block_set passes sanitized env to vpn-route.sh
            captured.clear()
            with tempfile.TemporaryDirectory() as td:
                flag = os.path.join(td, "p2p-block.flag")
                with mock.patch.object(bot_ext, "P2P_BLOCK_FLAG", flag), \
                     mock.patch.object(bot_ext, "vpn_route_file_lock", return_value=mock.MagicMock()), \
                     mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
                    ok_p, _ = bot_ext.p2p_block_set(True)
            self.assertTrue(ok_p)
            self.assertEqual(len(captured), 1)
            for k in ("TG_BOT_TOKEN", "VPNPI_GIT_TOKEN", "DASH_PIN"):
                self.assertNotIn(k, captured[0])

            # 5) xray_all_set_mode passes sanitized env to vpn-route.sh
            captured.clear()
            with tempfile.TemporaryDirectory() as td:
                flag = os.path.join(td, "xray-all.flag")
                auto_flag = os.path.join(td, "xray-all-auto.flag")
                cfg_p = os.path.join(td, "config.json")
                with open(cfg_p, "w", encoding="utf-8") as cf:
                    json.dump({
                        "outbounds": [{
                            "tag": "best",
                            "protocol": "vless",
                            "settings": {
                                "address": "198.51.100.10",
                                "port": 443,
                                "id": "11111111-2222-3333-4444-555555555555",
                                "encryption": "none",
                            },
                        }],
                    }, cf)
                with mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag), \
                     mock.patch.object(bot_ext, "XRAY_ALL_AUTO_FLAG", auto_flag), \
                     mock.patch.object(bot_ext, "XRAY_CFG", cfg_p), \
                     mock.patch.object(bot_ext, "ai_node_file_lock", return_value=mock.MagicMock()), \
                     mock.patch.object(bot_ext, "agh_file_lock", return_value=mock.MagicMock()), \
                     mock.patch.object(bot_ext, "vpn_route_file_lock", return_value=mock.MagicMock()), \
                     mock.patch.object(bot_ext, "_sync_xray_observatory_unlocked", return_value=(True, "")), \
                     mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                     mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
                    ok_x, _ = bot_ext.xray_all_set_mode(True)
            self.assertTrue(ok_x)
            self.assertEqual(len(captured), 1)
            for k in ("TG_BOT_TOKEN", "VPNPI_GIT_TOKEN", "DASH_PIN"):
                self.assertNotIn(k, captured[0])

            # 6) _handle_ctl_payload(routes) passes sanitized env to vpn-route.sh
            captured.clear()
            with mock.patch.object(tg_bot.subprocess, "run", side_effect=fake_run):
                st_rt, _ = tg_bot._handle_ctl_payload({"action": "routes"})
            self.assertEqual(st_rt, 200)
            self.assertEqual(len(captured), 1)
            for k in ("TG_BOT_TOKEN", "VPNPI_GIT_TOKEN", "DASH_PIN"):
                self.assertNotIn(k, captured[0])


if __name__ == "__main__":
    unittest.main()
