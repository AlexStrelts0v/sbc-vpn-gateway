import importlib.util
import io
import json
import os
import sys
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
    path = os.path.join(OPT_DIR, filename)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tg_bot = _load_mod("tg_bot_batch2_mod", "tg-bot.py")
pi_dash = _load_mod("pi_dash_batch2_mod", "pi-dash.py")


class _FakeConn:
    def __init__(self, via_proxy, fail_on_post=False, resp_body='{"ok":true,"result":{}}'):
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
            raise OSError("proxy down")

    def getresponse(self):
        resp = mock.Mock()
        resp.status = 200
        resp.will_close = False
        resp.read.return_value = self.resp_body.encode("utf-8")
        return resp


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


class TestBatch2PiDashLocksAndLimit(unittest.TestCase):
    def _make_handler(self, path):
        h = pi_dash.H.__new__(pi_dash.H)
        h.path = path
        h.client_address = ("192.168.0.100", 55555)
        h.headers = {"Host": "192.168.0.2:8888", "X-Auth-Token": pi_dash._get_dash_pin()}
        h.wfile = io.BytesIO()
        h._status = None
        h.send_response = lambda code: setattr(h, "_status", code)
        h.send_header = lambda k, v: None
        h.end_headers = lambda: None
        return h

    def test_restart_and_routes_return_409_when_locked(self):
        pi_dash._restart_wg_lock.acquire()
        try:
            h = self._make_handler("/restart")
            h.do_POST()
            self.assertEqual(h._status, 409)
            body = json.loads(h.wfile.getvalue().decode("utf-8"))
            self.assertFalse(body["ok"])
        finally:
            pi_dash._restart_wg_lock.release()

        pi_dash._routes_lock.acquire()
        try:
            h2 = self._make_handler("/routes")
            h2.do_POST()
            self.assertEqual(h2._status, 409)
            body2 = json.loads(h2.wfile.getvalue().decode("utf-8"))
            self.assertFalse(body2["ok"])
        finally:
            pi_dash._routes_lock.release()

    def test_server_semaphore_returns_503_when_exhausted(self):
        srv = pi_dash.ThreadedDashServer.__new__(pi_dash.ThreadedDashServer)
        req = mock.Mock()
        srv.shutdown_request = mock.Mock()
        acquired = [pi_dash.ThreadedDashServer._req_sem.acquire(blocking=False) for _ in range(8)]
        try:
            self.assertTrue(all(acquired))
            srv.process_request(req, ("192.168.0.100", 12345))
            req.sendall.assert_called_once()
            self.assertIn(b"503 Service Unavailable", req.sendall.call_args[0][0])
            srv.shutdown_request.assert_called_once_with(req)
        finally:
            for ok in acquired:
                if ok:
                    pi_dash.ThreadedDashServer._req_sem.release()


if __name__ == "__main__":
    unittest.main()
