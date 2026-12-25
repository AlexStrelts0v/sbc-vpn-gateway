import base64
import hashlib
import http.client
import importlib.util
import io
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

os.environ["DASH_PIN"] = "1234"
import bot_ext  # noqa: E402


def _load_pi_dash(name="pi_dash_audit_z2"):
    os.environ["DASH_PIN"] = "1234"
    spec = importlib.util.spec_from_file_location(name, os.path.join(OPT_DIR, "pi-dash.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pi_dash = _load_pi_dash()


class _SlowChunkReader:
    def __init__(self, chunks, clock):
        self._chunks = list(chunks)
        self._clock = clock

    def read1(self, n):
        self._clock["t"] += 3.0
        return self._chunks.pop(0) if self._chunks else b""

    def read(self, n):
        return self.read1(n)


class TestPiDashAuditRound2(unittest.TestCase):
    def _mk_handler(self, method, path, headers=None, body=b""):
        h = pi_dash.H.__new__(pi_dash.H)
        h.command = method
        h.path = path
        h.client_address = ("192.168.0.105", 50123)
        h.request_version = "HTTP/1.1"
        h.close_connection = False
        if isinstance(headers, http.client.HTTPMessage):
            h.headers = headers
        else:
            msg = http.client.HTTPMessage()
            for k, v in (headers or {"Host": "192.168.0.2:8888"}).items():
                msg.add_header(k, v)
            h.headers = msg
        if body and h.headers.get("Content-Length") is None:
            h.headers.add_header("Content-Length", str(len(body)))
        h.rfile = io.BytesIO(body)
        h.wfile = io.BytesIO()
        h._status = None
        h._resp_headers = {}
        h.send_response = lambda code, msg=None: setattr(h, "_status", code)
        h.send_header = lambda k, v: h._resp_headers.__setitem__(k.lower(), v)
        h.end_headers = lambda: None
        return h

    def test_m1_dash_pin_popped_and_startup_validated(self):
        # DASH_PIN must not leak to os.environ after module import
        self.assertNotIn("DASH_PIN", os.environ)
        self.assertEqual(pi_dash._get_dash_pin(), "1234")

        for bad_pin in ("12", "a'b", "bad pin", "your_pin_here"):
            ok, _ = pi_dash._validate_new_pin(bad_pin)
            self.assertFalse(ok, msg=bad_pin)
            env = dict(os.environ)
            env["DASH_PIN"] = bad_pin
            proc = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    (
                        f"import sys, importlib.util; sys.path.insert(0, {OPT_DIR!r}); "
                        f"s=importlib.util.spec_from_file_location('pd_bad_pin', {os.path.join(OPT_DIR, 'pi-dash.py')!r}); "
                        "m=importlib.util.module_from_spec(s); s.loader.exec_module(m)"
                    ),
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(proc.returncode, 0, msg=bad_pin)
            self.assertNotIn(bad_pin, proc.stderr + proc.stdout)

    def test_m2_slow_body_deadline_returns_408_and_closes(self):
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()
        hdrs = http.client.HTTPMessage()
        hdrs.add_header("Host", "192.168.0.2:8888")
        hdrs.add_header("X-Auth-Token", pi_dash._get_dash_pin())
        hdrs.add_header("Content-Length", "20")
        h = self._mk_handler("POST", "/xray_all", headers=hdrs)
        clock = {"t": 100.0}
        h.rfile = _SlowChunkReader([b'{"en', b'able":', b"true}"], clock)
        with mock.patch.object(pi_dash.time, "monotonic", side_effect=lambda: clock["t"]):
            h.do_POST()
        self.assertEqual(h._status, 408)
        self.assertTrue(h.close_connection)

    def test_m4_csp_script_sha256_and_no_unsafe_inline_or_inline_handlers(self):
        csp = pi_dash._CSP_HEADER
        self.assertIn("base-uri 'none'", csp)
        self.assertIn("form-action 'self'", csp)
        script_src = re.search(r"script-src ([^;]+)", csp).group(1)
        self.assertNotIn("'unsafe-inline'", script_src)

        scripts = re.findall(r"<script>(.*?)</script>", pi_dash.P, re.S)
        self.assertEqual(len(scripts), 2)
        for body in scripts:
            digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii")
            self.assertIn(f"'sha256-{digest}'", script_src)

        # Ensure no inline event handlers or dangerous DOM sinks exist
        html_no_scripts = re.sub(r"<script>.*?</script>", "", pi_dash.P, flags=re.S)
        self.assertIsNone(re.search(r"\son[a-z]+\s*=", html_no_scripts, re.I))
        for sink in ("innerHTML", "outerHTML", "document.write"):
            self.assertNotIn(sink, pi_dash.P)
        self.assertNotIn('getElementById("devmsg")', pi_dash.P)
        self.assertIn("«Проверка связи»", pi_dash.P)
        self.assertIn("else if(savedNodes)restoreChildren(btn,savedNodes);", pi_dash.P)

    def test_duplicate_origin_sec_fetch_site_and_auth_token_rejected(self):
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()

        for hdr_name, vals in (
            ("Origin", ("http://192.168.0.2:8888", "http://evil.example")),
            ("Sec-Fetch-Site", ("same-origin", "cross-site")),
        ):
            msg = http.client.HTTPMessage()
            msg.add_header("Host", "192.168.0.2:8888")
            msg.add_header("X-Auth-Token", pi_dash._get_dash_pin())
            for v in vals:
                msg.add_header(hdr_name, v)
            h = self._mk_handler("POST", "/xray_all", headers=msg)
            h.do_POST()
            self.assertEqual(h._status, 403, msg=hdr_name)

        msg_tok = http.client.HTTPMessage()
        msg_tok.add_header("Host", "192.168.0.2:8888")
        msg_tok.add_header("X-Auth-Token", pi_dash._get_dash_pin())
        msg_tok.add_header("X-Auth-Token", "9999")
        h_tok = self._mk_handler("POST", "/xray_all", headers=msg_tok)
        h_tok.do_POST()
        self.assertEqual(h_tok._status, 400)

    def test_history_single_long_bucket_fallback_and_ram_max(self):
        hc = pi_dash.HistoryCollector(window_ticks=1, maxlen=120, long_bucket_size=5, long_maxlen=288)
        for i in range(5):
            hc.push(cpu=10.0, temp=45.0, ram=40.0 + i * 3.0, ts=1000 + i * 30)
        # 1 long bucket -> falls back to raw points (step 30)
        self.assertEqual(hc.query("6h")[:2], ("6h", 30))
        self.assertEqual(len(hc.query("6h")[2]), 5)
        self.assertEqual(hc.query("24h")[:2], ("24h", 30))
        for i in range(5):
            hc.push(cpu=12.0, temp=46.0, ram=30.0 + i, ts=1150 + i * 30)
        # 2 long buckets -> switches to 300s buckets with max(ram)
        rng, step, pts = hc.query("24h")
        self.assertEqual((rng, step, len(pts)), ("24h", 300, 2))
        self.assertEqual(pts[0]["ram"], 52.0)
        self.assertEqual(pts[1]["ram"], 34.0)

    def test_post_xray_all_without_body_omits_enable_in_ipc(self):
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()
        hdr = {"Host": "192.168.0.2:8888", "X-Auth-Token": pi_dash._get_dash_pin()}
        with mock.patch.object(bot_ext, "ctl_request", return_value=(200, {"ok": True, "xray_all": True})) as m_ctl:
            h = self._mk_handler("POST", "/xray_all", headers=hdr, body=b"")
            h.do_POST()
        self.assertEqual(h._status, 200)
        m_ctl.assert_called_once_with({"action": "xray_all"}, timeout=65.0)

        with mock.patch.object(bot_ext, "ctl_request", return_value=(200, {"ok": True, "xray_all": False})) as m_ctl2:
            h2 = self._mk_handler("POST", "/xray_all", headers=hdr, body=b'{"enable":false}')
            h2.do_POST()
        self.assertEqual(h2._status, 200)
        m_ctl2.assert_called_once_with({"action": "xray_all", "enable": False}, timeout=65.0)

    def test_503_includes_pragma_no_cache_and_501_no_reflection(self):
        srv = pi_dash.ThreadedDashServer.__new__(pi_dash.ThreadedDashServer)
        srv._req_sem = mock.MagicMock()
        srv._req_sem.acquire.return_value = False
        sock = mock.MagicMock()
        srv.process_request(sock, ("192.168.0.50", 1234))
        sent = b"".join(c.args[0] for c in sock.sendall.call_args_list)
        self.assertIn(b"503 Service Unavailable", sent)
        self.assertIn(b"Pragma: no-cache", sent)

        h = self._mk_handler("PROPFIND", "/")
        h.rfile = io.BytesIO(b"WEIRDCMD / HTTP/1.1\r\nHost: 192.168.0.2:8888\r\n\r\n")
        captured = []
        h.send_error = lambda code, msg=None: captured.append((code, msg))
        h.handle_one_request()
        self.assertEqual(captured, [(501, "Unsupported method")])

    def test_bypass_enable_fails_closed_when_gateway_mac_empty(self):
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()
        hdr = {"Host": "192.168.0.2:8888", "X-Auth-Token": pi_dash._get_dash_pin()}
        with mock.patch.object(pi_dash, "_get_gateway_mac", return_value="") as m_gw, \
             mock.patch.object(bot_ext, "set_bypass_mac") as m_set:
            h = self._mk_handler("POST", "/bypass", headers=hdr, body=b'{"mac":"d8:bb:c1:00:00:11","enable":true}')
            h.do_POST()
        self.assertEqual(h._status, 503)
        m_gw.assert_called_once_with(refresh=True)
        m_set.assert_not_called()

    def test_probe_dns_random_txid_and_wg0_budget(self):
        sent_txids = []

        class _FakeSock:
            def __init__(self, *a, **kw):
                pass

            def settimeout(self, t):
                pass

            def sendto(self, data, addr):
                sent_txids.append(data[:2])

            def recvfrom(self, n):
                tx = sent_txids[-1]
                return (tx + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00", ("127.0.0.1", 53))

            def close(self):
                pass

        with mock.patch.object(pi_dash.socket, "socket", _FakeSock), \
             mock.patch.object(pi_dash.os, "urandom", side_effect=[b"\x12\x34", b"\xab\xcd"]):
            ok1, _, _ = pi_dash._probe_dns_udp()
            ok2, _, _ = pi_dash._probe_dns_udp()
        self.assertTrue(ok1 and ok2)
        self.assertEqual(sent_txids, [b"\x12\x34", b"\xab\xcd"])

        wg_calls = []

        def fake_wg_out(cmd, timeout=None):
            wg_calls.append(timeout)
            return "interface: wg0\n  latest handshake: 10 seconds ago\n"

        with mock.patch.object(pi_dash.bot_ext, "_run_out", side_effect=fake_wg_out), \
             mock.patch.object(pi_dash, "_tcp_rtt_ms", return_value=12.0) as m_tcp:
            ok_w, ms_w, _ = pi_dash._probe_wg0_circuit()
        self.assertTrue(ok_w)
        self.assertEqual(ms_w, 12.0)
        self.assertEqual(wg_calls, [1])
        self.assertLessEqual(m_tcp.call_args.kwargs.get("timeout", 99), 2.5)

    def test_trigger_cache_refresh_resets_flag_on_thread_start_error(self):
        with pi_dash._cache_bg_lock:
            pi_dash._cache_bg_running = False
        fake_thread = mock.Mock()
        fake_thread.start.side_effect = RuntimeError("can't start new thread")
        with mock.patch.object(pi_dash.threading, "Thread", return_value=fake_thread):
            with self.assertRaises(RuntimeError):
                pi_dash._trigger_cache_refresh_bg()
        with pi_dash._cache_bg_lock:
            self.assertFalse(pi_dash._cache_bg_running)
        self.assertFalse(hasattr(pi_dash, "_run_popen_group"))

    def test_tailscale_host_and_origin_validation(self):
        for good in (
            "vpnpi.tail1234.ts.net",
            "vpnpi.tail1234.ts.net:443",
            "vpnpi.tail1234.ts.net:8888",
            "a.ts.net",
            "my-node-1.sub-tail.ts.net",
        ):
            self.assertTrue(pi_dash._is_allowed_host(good), msg=good)
        for bad in (
            "evil.ts.net.bad",
            "ts.net",
            ".vpnpi.ts.net",
            "vpnpi.ts.net.",
            "vpnpi..ts.net",
            "-vpnpi.ts.net",
            "vpnpi-.ts.net",
            "vpnpi.tail1234.ts.net:8080",
            "192.168.0.2:443",
            "vpnpi.tail1234.ts.net@evil.com",
        ):
            self.assertFalse(pi_dash._is_allowed_host(bad), msg=bad)

        # Same-origin accepts https://*.ts.net against Host with/without :443 on TLS listener
        for host_h, orig_h in (
            ("vpnpi.tail1234.ts.net", "https://vpnpi.tail1234.ts.net"),
            ("vpnpi.tail1234.ts.net:443", "https://vpnpi.tail1234.ts.net"),
            ("vpnpi.tail1234.ts.net", "https://vpnpi.tail1234.ts.net:443"),
        ):
            h_ok = self._mk_handler("POST", "/xray_all", headers={"Host": host_h, "Origin": orig_h})
            h_ok.server = mock.Mock(spec=pi_dash.ThreadedTLSServer)
            self.assertTrue(h_ok._check_same_origin(), msg=(host_h, orig_h))
        h_bad = self._mk_handler("POST", "/xray_all", headers={"Host": "vpnpi.tail1234.ts.net", "Origin": "https://other.tail1234.ts.net"})
        h_bad.server = mock.Mock(spec=pi_dash.ThreadedTLSServer)
        self.assertFalse(h_bad._check_same_origin())
        self.assertEqual(h_bad._status, 403)
        # Reject http Origin on TLS listener and https Origin on HTTP listener
        h_sch_tls = self._mk_handler("POST", "/xray_all", headers={"Host": "vpnpi.tail1234.ts.net", "Origin": "http://vpnpi.tail1234.ts.net"})
        h_sch_tls.server = mock.Mock(spec=pi_dash.ThreadedTLSServer)
        self.assertFalse(h_sch_tls._check_same_origin())
        self.assertEqual(h_sch_tls._status, 403)
        h_sch_http = self._mk_handler("POST", "/xray_all", headers={"Host": "vpnpi.tail1234.ts.net", "Origin": "https://vpnpi.tail1234.ts.net"})
        h_sch_http.server = mock.Mock(spec=pi_dash.ThreadedDashServer)
        self.assertFalse(h_sch_http._check_same_origin())
        self.assertEqual(h_sch_http._status, 403)

    def test_pwa_endpoints_html_meta_and_mobile_tabs(self):
        # manifest.webmanifest
        hm = self._mk_handler("GET", "/manifest.webmanifest")
        hm.do_GET()
        self.assertEqual(hm._status, 200)
        self.assertIn("application/manifest+json", hm._resp_headers.get("content-type", ""))
        man = json.loads(hm.wfile.getvalue().decode("utf-8"))
        self.assertEqual((man["name"], man["short_name"], man["start_url"], man["scope"], man["display"]), ("vpnpi", "vpnpi", "/", "/", "standalone"))
        self.assertEqual(man["background_color"], "#05070e")
        self.assertEqual(man["theme_color"], "#05070e")
        icon_map = {ic["src"]: ic for ic in man["icons"]}
        self.assertEqual(icon_map["/icon-192.png"]["sizes"], "192x192")
        self.assertEqual(icon_map["/icon-512.png"]["sizes"], "512x512")
        self.assertEqual(icon_map["/icon-512.png"].get("purpose"), "any maskable")

        # icons (valid PNG magic + cache header)
        for path, exp_size in (("/icon-192.png", 192), ("/icon-512.png", 512)):
            hi = self._mk_handler("GET", path)
            hi.do_GET()
            self.assertEqual(hi._status, 200, msg=path)
            self.assertEqual(hi._resp_headers.get("content-type"), "image/png")
            self.assertEqual(hi._resp_headers.get("cache-control"), "public, max-age=86400")
            raw = hi.wfile.getvalue()
            self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n"), msg=path)
            w = int.from_bytes(raw[16:20], "big")
            h_px = int.from_bytes(raw[20:24], "big")
            self.assertEqual((w, h_px), (exp_size, exp_size))

        # sw.js
        hs = self._mk_handler("GET", "/sw.js")
        hs.do_GET()
        self.assertEqual(hs._status, 200)
        self.assertIn("application/javascript", hs._resp_headers.get("content-type", ""))
        self.assertEqual(hs._resp_headers.get("cache-control"), "no-cache")
        sw = hs.wfile.getvalue().decode("utf-8")
        self.assertIn("skipWaiting", sw)
        self.assertIn("clients.claim", sw)
        self.assertNotIn("caches.open", sw)
        self.assertIn('e.request.method!=="GET"', sw)
        self.assertIn('pathname.startsWith("/api")', sw)

        # HTML meta, theme-color dynamic update, SW registration, mobile tab fix, safe-area
        for needle in (
            'rel="manifest" href="/manifest.webmanifest"',
            'rel="icon" type="image/png" sizes="192x192" href="/icon-192.png"',
            'rel="apple-touch-icon" href="/icon-192.png"',
            'name="theme-color" content="#05070e"',
            'name="mobile-web-app-capable" content="yes"',
            'navigator.serviceWorker.register("/sw.js")',
            "padding-top:env(safe-area-inset-top)",
            "@media (max-width:480px)",
            "flex-direction:column",
            "overflow-x:hidden",
            "#e9eff8",
        ):
            self.assertIn(needle, pi_dash.P, msg=needle)

        # CSP still matches both inline scripts after SW registration
        scripts = re.findall(r"<script>(.*?)</script>", pi_dash.P, re.S)
        self.assertEqual(len(scripts), 2)
        script_src = re.search(r"script-src ([^;]+)", pi_dash._CSP_HEADER).group(1)
        self.assertNotIn("'unsafe-inline'", script_src)
        for body in scripts:
            d = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii")
            self.assertIn(f"'sha256-{d}'", script_src)

    def test_tls_server_missing_cert_handshake_and_ts_net_origin(self):
        self.assertEqual(pi_dash.DASH_TLS_PORT, 443)
        self.assertNotIn("Strict-Transport-Security", pi_dash.P)
        with open(os.path.join(OPT_DIR, "pi-dash.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertNotIn("Strict-Transport-Security", src)

        # Missing cert/key must not fail and must not instantiate ThreadedTLSServer
        with tempfile.TemporaryDirectory() as tmp:
            missing_cert = os.path.join(tmp, "missing-cert.pem")
            missing_key = os.path.join(tmp, "missing-key.pem")
            with mock.patch.object(pi_dash, "ThreadedTLSServer") as m_srv:
                self.assertIsNone(pi_dash._start_tls_server_if_configured(missing_cert, missing_key))
            m_srv.assert_not_called()

            # Existing readable files, but ThreadedTLSServer raises OSError -> logs to stderr, returns None
            with open(missing_cert, "w", encoding="utf-8") as fc:
                fc.write("dummy")
            with open(missing_key, "w", encoding="utf-8") as fk:
                fk.write("dummy")
            err_buf = io.StringIO()
            with mock.patch.object(pi_dash, "ThreadedTLSServer", side_effect=OSError(98, "Address already in use")), \
                 mock.patch.object(pi_dash.sys, "stderr", err_buf):
                self.assertIsNone(pi_dash._start_tls_server_if_configured(missing_cert, missing_key, port=443))
            self.assertIn("HTTPS :443", err_buf.getvalue())

        # SSLContext uses TLSv1.2 minimum and loads provided cert/key paths
        fake_ctx = mock.MagicMock()
        with mock.patch.object(pi_dash.ssl, "SSLContext", return_value=fake_ctx) as m_ctx_cls:
            srv = pi_dash.ThreadedTLSServer(
                ("127.0.0.1", 0),
                pi_dash.H,
                cert_file="/etc/ssl/vpnpi/cert.pem",
                key_file="/etc/ssl/vpnpi/key.pem",
                bind_and_activate=False,
            )
        m_ctx_cls.assert_called_once_with(ssl.PROTOCOL_TLS_SERVER)
        self.assertEqual(fake_ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
        fake_ctx.load_cert_chain.assert_called_once_with(
            certfile="/etc/ssl/vpnpi/cert.pem",
            keyfile="/etc/ssl/vpnpi/key.pem",
        )

        # get_request wraps socket with do_handshake_on_connect=False
        raw_conn = mock.MagicMock()
        wrapped_conn = mock.MagicMock()
        fake_ctx.wrap_socket.return_value = wrapped_conn
        with mock.patch.object(pi_dash.ThreadedDashServer, "get_request", return_value=(raw_conn, ("127.0.0.1", 5555))):
            got_conn, got_addr = srv.get_request()
        fake_ctx.wrap_socket.assert_called_once_with(
            raw_conn,
            server_side=True,
            do_handshake_on_connect=False,
        )
        self.assertIs(got_conn, wrapped_conn)
        self.assertEqual(got_addr, ("127.0.0.1", 5555))

        # get_request closes raw_conn if wrap_socket raises
        raw_conn2 = mock.MagicMock()
        fake_ctx.wrap_socket.side_effect = ssl.SSLError("wrap failed")
        with mock.patch.object(pi_dash.ThreadedDashServer, "get_request", return_value=(raw_conn2, ("127.0.0.1", 5556))):
            with self.assertRaises(ssl.SSLError):
                srv.get_request()
        raw_conn2.close.assert_called_once()

        # _start_tls_server_if_configured logs warning when cert/key unreadable
        stderr_buf = io.StringIO()
        with mock.patch.object(pi_dash, "_tls_files_readable", return_value=False), \
             mock.patch.object(pi_dash.sys, "stderr", stderr_buf):
            self.assertIsNone(pi_dash._start_tls_server_if_configured("/missing/c.pem", "/missing/k.pem"))
        self.assertIn("Предупреждение", stderr_buf.getvalue())

        # process_request_thread uses non-blocking do_handshake + select loop with 5.0s deadline and releases _req_sem once
        srv._req_sem = threading.BoundedSemaphore(8)
        srv.shutdown_request = mock.MagicMock()
        bad_tls_sock = mock.MagicMock()
        bad_tls_sock.do_handshake.side_effect = ssl.SSLError("bad handshake")
        self.assertTrue(srv._req_sem.acquire(blocking=False))
        srv.process_request_thread(bad_tls_sock, ("127.0.0.1", 6000))
        bad_tls_sock.setblocking.assert_called_once_with(False)
        bad_tls_sock.do_handshake.assert_called_once_with()
        srv.shutdown_request.assert_called_once_with(bad_tls_sock)
        self.assertEqual(srv._req_sem._value, 8)

        # SSLWantReadError waits on select and times out cleanly if peer stalls (TLS Slowloris)
        stall_sock = mock.MagicMock()
        stall_sock.do_handshake.side_effect = ssl.SSLWantReadError()
        self.assertTrue(srv._req_sem.acquire(blocking=False))
        with mock.patch.object(pi_dash.select, "select", return_value=([], [], [])) as m_sel:
            srv.process_request_thread(stall_sock, ("127.0.0.1", 6002))
        m_sel.assert_called_once()
        srv.shutdown_request.assert_called_with(stall_sock)
        self.assertEqual(srv._req_sem._value, 8)

        # Successful handshake (with WantWrite -> ok) restores blocking mode and 5.0s timeout
        ok_tls_sock = mock.MagicMock()
        ok_tls_sock.do_handshake.side_effect = [ssl.SSLWantWriteError(), None]
        self.assertTrue(srv._req_sem.acquire(blocking=False))
        with mock.patch.object(pi_dash.select, "select", return_value=([], [ok_tls_sock], [])), \
             mock.patch.object(pi_dash.http.server.ThreadingHTTPServer, "process_request_thread") as m_base:
            srv.process_request_thread(ok_tls_sock, ("127.0.0.1", 6001))
        self.assertEqual(ok_tls_sock.setblocking.call_args_list, [mock.call(False), mock.call(True)])
        ok_tls_sock.settimeout.assert_called_once_with(5.0)
        self.assertEqual(ok_tls_sock.do_handshake.call_count, 2)
        m_base.assert_called_once_with(srv, ok_tls_sock, ("127.0.0.1", 6001))
        self.assertEqual(srv._req_sem._value, 8)

        # Host/Origin checks for https://node.tail1234.ts.net (with and without :443) and foreign Origin rejection
        for host_h in ("node.tail1234.ts.net", "node.tail1234.ts.net:443"):
            self.assertTrue(pi_dash._is_allowed_host(host_h, is_tls=True), msg=host_h)
            for orig_h in ("https://node.tail1234.ts.net", "https://node.tail1234.ts.net:443"):
                h_ok = self._mk_handler("POST", "/xray_all", headers={"Host": host_h, "Origin": orig_h})
                h_ok.server = mock.Mock(spec=pi_dash.ThreadedTLSServer)
                self.assertTrue(h_ok._check_same_origin(), msg=(host_h, orig_h))
        for bad_orig in ("https://evil.example", "https://other.tail1234.ts.net", "https://node.tail1234.ts.net:8888", "http://node.tail1234.ts.net"):
            h_bad = self._mk_handler("POST", "/xray_all", headers={"Host": "node.tail1234.ts.net", "Origin": bad_orig})
            h_bad.server = mock.Mock(spec=pi_dash.ThreadedTLSServer)
            self.assertFalse(h_bad._check_same_origin(), msg=bad_orig)
            self.assertEqual(h_bad._status, 403, msg=bad_orig)

        # ThreadedTLSServer uses an independent semaphore (6) and drops on exhaustion without plaintext 503 / unwrap
        self.assertIsNot(pi_dash.ThreadedTLSServer._req_sem, pi_dash.ThreadedDashServer._req_sem)
        self.assertEqual(pi_dash.ThreadedTLSServer._req_sem._value, 6)
        srv_busy = pi_dash.ThreadedTLSServer.__new__(pi_dash.ThreadedTLSServer)
        srv_busy._req_sem = mock.MagicMock()
        srv_busy._req_sem.acquire.return_value = False
        busy_sock = mock.MagicMock(spec=ssl.SSLSocket)
        srv_busy.shutdown_request = mock.MagicMock()
        srv_busy.process_request(busy_sock, ("192.168.0.50", 4444))
        busy_sock.sendall.assert_not_called()
        busy_sock.unwrap.assert_not_called()
        srv_busy.shutdown_request.assert_called_once_with(busy_sock)

        # shutdown_request unwraps SSLSocket ONLY when handshake succeeded (_vpnpi_tls_ok=True)
        ssl_req = mock.MagicMock(spec=ssl.SSLSocket)
        ssl_req._vpnpi_tls_ok = True
        raw_detached = mock.MagicMock()
        ssl_req.unwrap.return_value = raw_detached
        srv_sd = pi_dash.ThreadedTLSServer.__new__(pi_dash.ThreadedTLSServer)
        with mock.patch.object(pi_dash.ThreadedDashServer, "shutdown_request") as m_sd:
            srv_sd.shutdown_request(ssl_req)
        ssl_req.settimeout.assert_called_once_with(0.5)
        ssl_req.unwrap.assert_called_once_with()
        m_sd.assert_called_once_with(raw_detached)

        ssl_req_no_hs = mock.MagicMock(spec=ssl.SSLSocket)
        ssl_req_no_hs._vpnpi_tls_ok = False
        with mock.patch.object(pi_dash.ThreadedDashServer, "shutdown_request") as m_sd_no:
            srv_sd.shutdown_request(ssl_req_no_hs)
        ssl_req_no_hs.unwrap.assert_not_called()
        m_sd_no.assert_called_once_with(ssl_req_no_hs)

        # shutdown_request tolerates unwrap errors and still closes the original socket
        ssl_req_err = mock.MagicMock(spec=ssl.SSLSocket)
        ssl_req_err._vpnpi_tls_ok = True
        ssl_req_err.unwrap.side_effect = ssl.SSLError("not connected")
        with mock.patch.object(pi_dash.ThreadedDashServer, "shutdown_request") as m_sd2:
            srv_sd.shutdown_request(ssl_req_err)
        m_sd2.assert_called_once_with(ssl_req_err)

    def test_http_431_oversized_headers_and_ag_pause_ipc_timeout(self):
        h = pi_dash.H.__new__(pi_dash.H)
        h.client_address = ("192.168.0.105", 50129)
        h.request = None
        h.connection = None
        h.rfile = io.BytesIO(b"GET / HTTP/1.1\r\nHost: 192.168.0.2:8888\r\nX-Pad: " + b"a" * 9000 + b"\r\n\r\n")
        h.wfile = io.BytesIO()
        h.handle_one_request()
        raw_resp = h.wfile.getvalue().decode("utf-8", "replace")
        self.assertTrue(raw_resp.startswith("HTTP/1.0 431 "), msg=raw_resp[:120])
        self.assertIn("Request Header Fields Too Large", raw_resp)

        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()
        hdr = {"Host": "192.168.0.2:8888", "X-Auth-Token": pi_dash._get_dash_pin()}
        hp = self._mk_handler("POST", "/ag_pause", headers=hdr, body=b'{"minutes":15}')
        hp.request = mock.MagicMock()
        with mock.patch.object(bot_ext, "ctl_request", return_value=(200, {"ok": True, "ag_pause_until": 1})) as m_ctl:
            hp.do_POST()
        self.assertEqual(hp._status, 200)
        hp.request.settimeout.assert_any_call(40.0)
        m_ctl.assert_called_once_with({"action": "ag_pause", "minutes": 15}, timeout=35.0)

    def test_http_readonly_when_tls_active(self):
        orig_active = pi_dash._tls_active
        try:
            # 1) _start_tls_server_if_configured sets _tls_active=True only on success
            pi_dash._tls_active = False
            with tempfile.TemporaryDirectory() as tmp:
                cert_p = os.path.join(tmp, "cert.pem")
                key_p = os.path.join(tmp, "key.pem")
                self.assertIsNone(pi_dash._start_tls_server_if_configured(cert_p, key_p))
                self.assertFalse(pi_dash._tls_active)
                with open(cert_p, "w", encoding="utf-8") as f:
                    f.write("c")
                with open(key_p, "w", encoding="utf-8") as f:
                    f.write("k")
                with mock.patch.object(pi_dash, "ThreadedTLSServer", side_effect=OSError("bind failed")):
                    self.assertIsNone(pi_dash._start_tls_server_if_configured(cert_p, key_p, port=443))
                self.assertFalse(pi_dash._tls_active)
                fake_srv = mock.MagicMock()
                with mock.patch.object(pi_dash, "ThreadedTLSServer", return_value=fake_srv), \
                     mock.patch.object(pi_dash.threading, "Thread") as m_thr:
                    got = pi_dash._start_tls_server_if_configured(cert_p, key_p, port=443)
                self.assertIs(got, fake_srv)
                self.assertTrue(pi_dash._tls_active)
                m_thr.return_value.start.assert_called_once()

            # 2) _tls_active=True + plain HTTP POST -> 403 HTTPS Required BEFORE PIN/rate-limit
            pi_dash._tls_active = True
            with mock.patch.object(pi_dash, "_pin_retry_after") as m_rl, \
                 mock.patch.object(pi_dash, "_record_pin_failure") as m_rf:
                h_http = self._mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:8888"})
                h_http.client_address = ("192.168.0.199", 50123)
                h_http.server = mock.Mock(spec=pi_dash.ThreadedDashServer)
                h_http.connection = mock.Mock(spec=socket.socket)
                h_http.do_POST()
            self.assertEqual(h_http._status, 403)
            resp = json.loads(h_http.wfile.getvalue().decode("utf-8"))
            self.assertEqual(resp["error"], "HTTPS Required")
            m_rl.assert_not_called()
            m_rf.assert_not_called()

            # 3) _tls_active=True + TLS POST (via ThreadedTLSServer or SSLSocket) -> reaches PIN check (401)
            h_tls_srv = self._mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:443"})
            h_tls_srv.client_address = ("192.168.0.199", 50124)
            h_tls_srv.server = mock.Mock(spec=pi_dash.ThreadedTLSServer)
            h_tls_srv.do_POST()
            self.assertEqual(h_tls_srv._status, 401)

            h_tls_sock = self._mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:443"})
            h_tls_sock.client_address = ("192.168.0.199", 50125)
            h_tls_sock.server = mock.Mock(spec=pi_dash.ThreadedDashServer)
            h_tls_sock.connection = mock.Mock(spec=ssl.SSLSocket)
            h_tls_sock.do_POST()
            self.assertEqual(h_tls_sock._status, 401)

            # 4) _tls_active=False + plain HTTP POST -> reaches PIN check (401)
            pi_dash._tls_active = False
            h_plain_ok = self._mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:8888"})
            h_plain_ok.client_address = ("192.168.0.199", 50126)
            h_plain_ok.server = mock.Mock(spec=pi_dash.ThreadedDashServer)
            h_plain_ok.connection = mock.Mock(spec=socket.socket)
            h_plain_ok.do_POST()
            self.assertEqual(h_plain_ok._status, 401)

            pi_dash._clear_pin_failures("192.168.0.199")
        finally:
            pi_dash._tls_active = orig_active

    def test_post_endpoints_reject_chunked_and_duplicate_content_length(self):
        from email.message import Message
        pin = pi_dash._get_dash_pin()
        orig_active = pi_dash._tls_active
        pi_dash._tls_active = False
        try:
            for endpoint in ("/probe", "/restart", "/routes", "/dns"):
                # Transfer-Encoding: chunked -> 400
                msg_te = Message()
                msg_te.add_header("Host", "192.168.0.2:8888")
                msg_te.add_header("X-Auth-Token", pin)
                msg_te.add_header("Transfer-Encoding", "chunked")
                h_te = self._mk_handler("POST", endpoint, headers={})
                h_te.headers = msg_te
                h_te.client_address = ("192.168.0.200", 51000)
                with mock.patch.object(pi_dash, "run_smoke_probe") as m_probe, \
                     mock.patch.object(bot_ext, "ctl_request") as m_ctl:
                    h_te.do_POST()
                    self.assertEqual(h_te._status, 400, msg=f"{endpoint} chunked")
                    m_probe.assert_not_called()
                    m_ctl.assert_not_called()

                # Duplicate Content-Length -> 400
                msg_cl = Message()
                msg_cl.add_header("Host", "192.168.0.2:8888")
                msg_cl.add_header("X-Auth-Token", pin)
                msg_cl.add_header("Content-Length", "2")
                msg_cl.add_header("Content-Length", "2")
                h_cl = self._mk_handler("POST", endpoint, headers={})
                h_cl.headers = msg_cl
                h_cl.client_address = ("192.168.0.200", 51001)
                with mock.patch.object(pi_dash, "run_smoke_probe") as m_probe, \
                     mock.patch.object(bot_ext, "ctl_request") as m_ctl:
                    h_cl.do_POST()
                    self.assertEqual(h_cl._status, 400, msg=f"{endpoint} dup CL")
                    m_probe.assert_not_called()
                    m_ctl.assert_not_called()
        finally:
            pi_dash._tls_active = orig_active

    def test_bot_links_have_no_http_8888(self):
        checked = 0
        for rel in ("bot-links.txt", "bot-links.example.txt"):
            p = os.path.join(REPO_ROOT, "etc", rel)
            if os.path.exists(p):
                checked += 1
                with open(p, encoding="utf-8") as f:
                    txt = f.read()
                self.assertNotIn(":8888", txt, msg=rel)
                self.assertNotIn("\r\n", txt, msg=rel)
        self.assertGreaterEqual(checked, 1)


if __name__ == "__main__":
    unittest.main()
