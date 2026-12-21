import importlib.util
import io
import json
import os
import socket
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
            "X-Auth-Token": os.environ["DASH_PIN"],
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

        with mock.patch.object(bot_ext, "_wg_file_lock", mock.MagicMock()), \
             mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=0, stderr="")), \
             mock.patch.object(tg_bot, "reset_tg_conn_pool") as m_rst2:
            self.assertEqual(tg_bot._handle_ctl_payload({"action": "restart"})[0], 200)
        m_rst2.assert_called_once()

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

    def test_pi_dash_uses_ctl_socket_and_falls_back_when_missing(self):
        # 1) IPC succeeds -> returns status/body directly without local fallback
        h_ipc = self._make_post_handler("/xray_all", body=b'{"enable":true}')
        with mock.patch.object(bot_ext, "ctl_request", return_value=(200, {"ok": True, "xray_all": True, "info": "via ipc"})) as m_ctl, \
             mock.patch.object(bot_ext, "xray_all_set_mode") as m_local:
            h_ipc.do_POST()
        self.assertEqual(h_ipc._status, 200)
        m_ctl.assert_called_once()
        m_local.assert_not_called()
        self.assertEqual(json.loads(h_ipc.wfile.getvalue().decode())["info"], "via ipc")

        # 2) Socket missing -> emergency local fallback runs
        h_fb = self._make_post_handler("/routes")
        with mock.patch.object(bot_ext, "ctl_request", side_effect=FileNotFoundError("no sock")), \
             mock.patch.object(pi_dash, "_run_bg_action") as m_bg:
            h_fb.do_POST()
        self.assertEqual(h_fb._status, 204)
        m_bg.assert_called_once()

        # 3) TimeoutError -> 504 without running duplicate local fallback
        h_to = self._make_post_handler("/dns")
        with mock.patch.object(bot_ext, "ctl_request", side_effect=TimeoutError("slow")), \
             mock.patch.object(pi_dash, "_run_bg_action") as m_bg2:
            h_to.do_POST()
        self.assertEqual(h_to._status, 504)
        m_bg2.assert_not_called()

    def test_vpn_route_sh_atomic_restore_modes(self):
        with open(os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh"), encoding="utf-8") as f:
            vr = f.read()
        for tok in (
            "*mangle", "*nat", "*filter",
            ":VPN_INPUT - [0:0]", ":TS_ISOLATE - [0:0]", ":VPN_FORWARD - [0:0]", ":VPN_POSTROUTING - [0:0]",
            ":BYPASS_MAC_DNS - [0:0]", ":BYPASS_MAC - [0:0]",
            "iptables-restore -w 5 --test --noflush",
            "iptables-restore -w 5 --noflush",
            "ip6tables-restore -w 5 --test --noflush",
            "ip6tables-restore -w 5 --noflush",
            "-j VPN_POSTROUTING",
            "-j VPN_INPUT",
            "-F PREROUTING",
            "-F OUTPUT",
            "-F POSTROUTING",
            "-F TS_ISOLATE6",
        ):
            self.assertIn(tok, vr)
        self.assertIn("/etc/wireguard/custom.sh", vr)


if __name__ == "__main__":
    unittest.main()
