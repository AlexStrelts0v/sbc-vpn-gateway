import http.client
import importlib.util
import io
import json
import os
import pathlib
import sys
import tempfile
import threading
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

def _load_module(name, filename):
    env_patch = {
        "TG_BOT_TOKEN": "123456:TEST_TOKEN_SECRET_XYZ",
        "TG_ADMIN_ID": "42",
        "DASH_PIN": "5678",
    }
    with mock.patch.dict(os.environ, env_patch):
        spec = importlib.util.spec_from_file_location(name, os.path.join(OPT_DIR, filename))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


import bot_ext  # noqa: E402

pi_dash = _load_module("pi_dash_journal_test", "pi-dash.py")
tg_bot = _load_module("tg_bot_journal_test", "tg-bot.py")


class TestJournalEntries(unittest.TestCase):
    def test_parse_json_bytes_filter_order_and_redaction(self):
        ru_bytes = list("Ошибка pin=7391 vless://abc@1.2.3.4:443 PrivateKey = SUPERPRIVKEY".encode("utf-8"))
        lines = [
            json.dumps({
                "__REALTIME_TIMESTAMP": "1700000001000000",
                "PRIORITY": "6",
                "_SYSTEMD_UNIT": "tailscaled.service",
                "SYSLOG_IDENTIFIER": "tailscaled",
                "MESSAGE": "info tok=999:REAL_BOT_SECRET /bot999:REAL_BOT_SECRET sub=https://sub.example.com/secret-path",
            }),
            json.dumps({
                "__REALTIME_TIMESTAMP": "1700000002000000",
                "PRIORITY": "4",
                "_SYSTEMD_UNIT": "init.scope",
                "SYSLOG_IDENTIFIER": "ru-zone",
                "MESSAGE": "warning extra=EXTRASEC42",
            }),
            json.dumps({
                "__REALTIME_TIMESTAMP": "1700000003000000",
                "PRIORITY": "3",
                "_SYSTEMD_UNIT": "wg-quick@wg0.service",
                "SYSLOG_IDENTIFIER": "wg-quick",
                "MESSAGE": ru_bytes,
            }),
            "not-json-line",
        ]
        captured_cmds = []

        def fake_popen(cmd, **_kw):
            captured_cmds.append(cmd)
            p = mock.Mock()
            p.stdout = io.BytesIO(("\n".join(lines) + "\n").encode("utf-8"))
            p.stderr = io.BytesIO(b"")
            p.wait.return_value = 0
            p.kill.return_value = None
            return p

        def fake_env(path="/etc/default/tg-bot"):
            if path == bot_ext.PI_DASH_ENV:
                return {"DASH_PIN": "7391"}
            if path == bot_ext.TG_BOT_ENV:
                return {"TG_BOT_TOKEN": "999:REAL_BOT_SECRET"}
            if path == bot_ext.AI_SUB_ENV:
                return {"AI_SUB_URL": "https://sub.example.com/secret-path"}
            return {}

        with mock.patch.object(bot_ext, "load_env_file", side_effect=fake_env), \
             mock.patch.object(bot_ext.sp, "Popen", side_effect=fake_popen):
            ok, entries, err = bot_ext.get_journal_entries(
                unit="all",
                level="info",
                limit=500,
                extra_secrets=("EXTRASEC42",),
            )

        self.assertTrue(ok)
        self.assertEqual(err, "")
        self.assertEqual(len(entries), 3)
        # Newest to oldest
        self.assertEqual([e["ts"] for e in entries], [1700000003, 1700000002, 1700000001])
        self.assertEqual([e["level"] for e in entries], ["err", "warn", "info"])
        self.assertEqual([e["unit"] for e in entries], ["wg-quick@wg0", "ru-zone", "tailscaled"])
        # Byte array decoded & secrets masked
        self.assertIn("Ошибка", entries[0]["msg"])
        for secret in ("7391", "SUPERPRIVKEY", "vless://", "EXTRASEC42", "REAL_BOT_SECRET", "secret-path"):
            for e in entries:
                self.assertNotIn(secret, e["msg"])
        self.assertIn("<secret>", entries[0]["msg"])
        self.assertIn("<url>", entries[0]["msg"])
        # Command uses clamped limit=100, info..emerg, + OR clauses for services + ru-zone + vpnpi-cert
        cmd = captured_cmds[0]
        self.assertEqual(cmd[cmd.index("-n") + 1], "100")
        self.assertEqual(cmd[cmd.index("-p") + 1], "info..emerg")
        self.assertIn("+", cmd)
        self.assertIn("SYSLOG_IDENTIFIER=ru-zone", cmd)
        self.assertIn("SYSLOG_IDENTIFIER=vpnpi-cert", cmd)
        self.assertIn("_SYSTEMD_UNIT=pi-dash.service", cmd)

    def test_unit_level_validation_and_single_unit_clamp(self):
        with mock.patch.object(bot_ext.sp, "Popen") as m_popen:
            self.assertFalse(bot_ext.get_journal_entries(unit="sshd", level="warn")[0])
            self.assertFalse(bot_ext.get_journal_entries(unit="all", level="debug")[0])
            self.assertFalse(bot_ext.get_journal_entries(unit=123, level="warn")[0])
            self.assertFalse(bot_ext.get_journal_entries(unit="all", level="warn", limit=True)[0])
            m_popen.assert_not_called()

        def fake_empty_popen(cmd, **_kw):
            p = mock.Mock()
            p.stdout = io.BytesIO(b"")
            p.stderr = io.BytesIO(b"")
            p.wait.return_value = 0
            p.kill.return_value = None
            return p

        with mock.patch.object(bot_ext, "load_env_file", return_value={}), \
             mock.patch.object(bot_ext.sp, "Popen", side_effect=fake_empty_popen) as m_popen:
            ok, entries, err = bot_ext.get_journal_entries(unit="pi-dash", level="warn", limit=2)
        self.assertTrue(ok)
        self.assertEqual(entries, [])
        self.assertEqual(err, "")
        cmd = m_popen.call_args[0][0]
        self.assertEqual(cmd[cmd.index("-n") + 1], "10")
        self.assertEqual(cmd[cmd.index("-p") + 1], "warning..emerg")
        self.assertEqual(cmd[cmd.index("-u") + 1], "pi-dash")
        self.assertNotIn("+", cmd)

        # Syslog tags (ru-zone, vpnpi-cert) filter via SYSLOG_IDENTIFIER instead of -u
        for tag in ("ru-zone", "vpnpi-cert"):
            with mock.patch.object(bot_ext, "load_env_file", return_value={}), \
                 mock.patch.object(bot_ext.sp, "Popen", side_effect=fake_empty_popen) as m_popen:
                ok_t, entries_t, err_t = bot_ext.get_journal_entries(unit=tag, level="info", limit=20)
            self.assertTrue(ok_t)
            self.assertEqual(entries_t, [])
            self.assertEqual(err_t, "")
            t_cmd = m_popen.call_args[0][0]
            self.assertIn(f"SYSLOG_IDENTIFIER={tag}", t_cmd)
            self.assertNotIn("-u", t_cmd)


class TestPiDashApiLogsAndCsp(unittest.TestCase):
    def setUp(self):
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()

    def _mk_handler(self, path, headers=None, body=b"", is_tls=False):
        h = pi_dash.H.__new__(pi_dash.H)
        h.command = "POST"
        h.path = path
        h.client_address = ("100.64.0.10", 51234)
        h.request_version = "HTTP/1.1"
        h.close_connection = False
        msg = http.client.HTTPMessage()
        for k, v in (headers or {"Host": "pi.example.ts.net"}).items():
            msg.add_header(k, v)
        if body and msg.get("Content-Length") is None:
            msg.add_header("Content-Length", str(len(body)))
        h.headers = msg
        h.rfile = io.BytesIO(body)
        h.wfile = io.BytesIO()
        h._status = None
        h._resp_headers = {}
        h.send_response = lambda code, msg=None: setattr(h, "_status", code)
        h.send_header = lambda k, v: h._resp_headers.__setitem__(k.lower(), v)
        h.end_headers = lambda: None
        h._is_tls_request = lambda: is_tls
        return h

    def _resp_json(self, h):
        return json.loads(h.wfile.getvalue().decode("utf-8"))

    def test_api_logs_auth_tls_validation_and_success(self):
        prev_tls = pi_dash._tls_active
        try:
            pi_dash._tls_active = True
            # 1) HTTP under active TLS -> 403 HTTPS Required
            h_http = self._mk_handler(
                "/api/logs",
                headers={"Host": "192.168.0.2:8888", "X-Auth-Token": pi_dash._get_dash_pin()},
                body=b'{"unit":"all","level":"warn"}',
                is_tls=False,
            )
            h_http.do_POST()
            self.assertEqual(h_http._status, 403)
            self.assertEqual(self._resp_json(h_http).get("error"), "HTTPS Required")

            # 2) TLS without PIN -> 401
            h_unauth = self._mk_handler(
                "/api/logs",
                headers={"Host": "pi.example.ts.net"},
                body=b"{}",
                is_tls=True,
            )
            h_unauth.do_POST()
            self.assertEqual(h_unauth._status, 401)

            # 3) Invalid unit / level / limit -> 400
            for bad_body in (
                b'{"unit":"sshd","level":"warn"}',
                b'{"unit":"all","level":"trace"}',
                b'{"unit":"all","level":"warn","limit":true}',
                b'{"unit":"all","level":"warn","limit":"20"}',
            ):
                h_bad = self._mk_handler(
                    "/api/logs",
                    headers={"Host": "pi.example.ts.net", "X-Auth-Token": pi_dash._get_dash_pin()},
                    body=bad_body,
                    is_tls=True,
                )
                h_bad.do_POST()
                self.assertEqual(h_bad._status, 400, msg=bad_body)

            # 4) Valid PIN over TLS -> 200 with entries
            sample = [{"ts": 1700000005, "unit": "pi-dash", "level": "warn", "msg": "test warn"}]
            with mock.patch.object(bot_ext, "get_journal_entries", return_value=(True, sample, "")) as m_get:
                h_ok = self._mk_handler(
                    "/api/logs",
                    headers={"Host": "pi.example.ts.net", "X-Auth-Token": pi_dash._get_dash_pin()},
                    body=b'{"unit":"pi-dash","level":"info","limit":30}',
                    is_tls=True,
                )
                h_ok.do_POST()
            self.assertEqual(h_ok._status, 200)
            payload = self._resp_json(h_ok)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["unit"], "pi-dash")
            self.assertEqual(payload["level"], "info")
            self.assertEqual(payload["entries"], sample)
            m_get.assert_called_once_with(
                unit="pi-dash",
                level="info",
                limit=30,
                extra_secrets=(pi_dash._get_dash_pin(),),
            )
        finally:
            pi_dash._tls_active = prev_tls

    def test_preencoded_p_bytes_and_system_journal_ui(self):
        self.assertEqual(pi_dash.P_BYTES, pi_dash.P.encode("utf-8"))
        self.assertIn("Системный журнал", pi_dash.P)
        self.assertNotIn("Журнал сессии", pi_dash.P)


class TestOptimizationsAndMemoryBounds(unittest.TestCase):
    def test_last_alert_mem_ttl_and_cap(self):
        cache = {}
        now_m = 100000.0
        # 1) Expired entry removed
        cache["00:11:22:33:44:01"] = now_m - tg_bot._ALERT_COOLDOWN - 10.0
        # 2) More than 512 fresh entries capped to 512 keeping newest
        for i in range(600):
            cache[f"02:00:00:00:{i // 256:02x}:{i % 256:02x}"] = now_m - (600 - i)
        tg_bot._prune_last_alert_mem(cache, now_m=now_m)
        self.assertNotIn("00:11:22:33:44:01", cache)
        self.assertEqual(len(cache), tg_bot._LAST_ALERT_MEM_MAX)
        self.assertNotIn("02:00:00:00:00:00", cache)
        self.assertIn("02:00:00:00:02:57", cache)

    def test_pool_bounded_pending_limit(self):
        gate = threading.Event()
        started = threading.Event()
        ran = []
        max_q = 4
        sem = threading.BoundedSemaphore(max_q)

        class _FakePool:
            def __init__(self):
                self.fns = []

            def submit(self, fn):
                self.fns.append(fn)

        fake_pool = _FakePool()
        results = [tg_bot._submit_bounded(fake_pool, sem, "test", lambda: (started.set(), gate.wait(1), ran.append(1)), ()) for _ in range(6)]
        self.assertEqual(results, [True, True, True, True, False, False])
        self.assertEqual(len(fake_pool.fns), 4)
        # Drain queued tasks -> semaphores released
        gate.set()
        for fn in fake_pool.fns:
            fn()
        self.assertEqual(len(ran), 4)
        self.assertTrue(tg_bot._submit_bounded(fake_pool, sem, "test", lambda: None, ()))
        fake_pool.fns[-1]()
        self.assertEqual(tg_bot._UI_MAX_PENDING, 32)
        self.assertEqual(tg_bot._HEAVY_MAX_PENDING, 16)

    def test_shared_helpers_and_single_default_route_call(self):
        self.assertEqual(pi_dash.AG_PAUSE_FILE, bot_ext.AG_PAUSE_FILE)
        self.assertEqual(tg_bot.AG_PAUSE_FILE, bot_ext.AG_PAUSE_FILE)
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as tf:
            tf.write("90061.5 100.0\n")
            up_path = tf.name
        try:
            self.assertEqual(bot_ext.read_uptime(up_path), "1 д 1 ч 1 мин")
        finally:
            os.unlink(up_path)
        with mock.patch.object(bot_ext, "read_mem_metrics", return_value=(415, 50, 215, 130, 200, 414, 102, 312, 48.2)):
            self.assertEqual(tg_bot._read_mem_mb(), ("200", "415"))
            self.assertEqual(pi_dash._read_mem_metrics()[4], 200)
        with mock.patch.object(bot_ext, "_lan_default_route", return_value=("eth0", "192.168.0.1")) as m_dr, \
             mock.patch.object(bot_ext, "_run_out", return_value="192.168.0.10 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"):
            rows = bot_ext.read_ip_neigh(include_gateway=False)
        self.assertEqual(len(rows), 1)
        m_dr.assert_called_once()
        bot_ext_src = pathlib.Path(os.path.join(OPT_DIR, "bot_ext.py")).read_text(encoding="utf-8")
        self.assertNotIn("json.loads(json.dumps(", bot_ext_src)

    def test_get_journal_entries_counts_oversized_lines_and_guards_stderr_close(self):
        class _FakeStdout:
            def __init__(self, chunks):
                self._chunks = list(chunks)
                self.reads = 0

            def readline(self, _n=-1):
                self.reads += 1
                if not self._chunks:
                    return b""
                return self._chunks.pop(0)

            def close(self):
                pass

        class _FakeStderr:
            def __init__(self, block_evt):
                self._block_evt = block_evt
                self.closed = False

            def read(self, _n=-1):
                self._block_evt.wait(timeout=2.5)
                return b""

            def close(self):
                self.closed = True

        # 1) Oversized lines count toward _JOURNAL_MAX_TOTAL_BYTES (stops well before reading all 200 lines)
        oversized = (b"X" * 70000) + b"\n"
        fake_out = _FakeStdout([oversized] * 200)
        done_err = threading.Event()
        done_err.set()
        fake_err = _FakeStderr(done_err)
        fake_proc = mock.Mock(stdout=fake_out, stderr=fake_err)
        fake_proc.wait.return_value = 0
        with mock.patch.object(bot_ext.sp, "Popen", return_value=fake_proc):
            ok, entries, _err = bot_ext.get_journal_entries("all", "info", limit=50)
        self.assertTrue(ok)
        self.assertEqual(entries, [])
        self.assertLess(fake_out.reads, 20)
        self.assertTrue(fake_err.closed)

        # 2) stderr is NOT closed while drain thread is still alive
        stuck_err = threading.Event()
        fake_err2 = _FakeStderr(stuck_err)
        fake_out2 = _FakeStdout([b""])
        fake_proc2 = mock.Mock(stdout=fake_out2, stderr=fake_err2)
        fake_proc2.wait.return_value = 0
        try:
            with mock.patch.object(bot_ext.sp, "Popen", return_value=fake_proc2):
                ok2, entries2, _err2 = bot_ext.get_journal_entries("all", "info", limit=10)
            self.assertTrue(ok2)
            self.assertEqual(entries2, [])
            self.assertFalse(fake_err2.closed)
        finally:
            stuck_err.set()


if __name__ == "__main__":
    unittest.main()
