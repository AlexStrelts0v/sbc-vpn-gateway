import base64
import hashlib
import importlib.util
import io
import json
import os
import re
import signal
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

os.environ.setdefault("DASH_PIN", "1234")
import bot_ext  # noqa: E402


def _load_pi_dash(name="pi_dash_batch3_test"):
    os.environ["DASH_PIN"] = "1234"
    spec = importlib.util.spec_from_file_location(name, os.path.join(OPT_DIR, "pi-dash.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pi_dash = _load_pi_dash()


class _FakeHeaders(dict):
    def __init__(self, mapping=None):
        super().__init__()
        self._all = {}
        for k, v in (mapping or {}).items():
            kl = k.lower()
            self[k] = v
            self._all.setdefault(kl, []).append(v)

    def get(self, key, default=None):
        kl = key.lower()
        vals = self._all.get(kl)
        if vals:
            return vals[0]
        return default

    def get_all(self, key, failobj=None):
        vals = self._all.get(key.lower())
        return list(vals) if vals is not None else failobj


def _mk_handler(method, path, headers=None, body=b"", is_tls=False, client_ip="192.168.0.150"):
    h = pi_dash.H.__new__(pi_dash.H)
    h.command = method
    h.path = path
    h.client_address = (client_ip, 51234)
    h.request_version = "HTTP/1.1"
    h.close_connection = False
    hdrs = dict(headers or {})
    if body and not any(k.lower() == "content-length" for k in hdrs):
        hdrs["Content-Length"] = str(len(body))
    h.headers = _FakeHeaders(hdrs)
    h.rfile = io.BytesIO(body)
    h.wfile = io.BytesIO()
    h.server = mock.Mock(spec=pi_dash.ThreadedTLSServer if is_tls else pi_dash.ThreadedDashServer)
    h.connection = mock.Mock(spec=socket.socket)
    h.request = h.connection
    h._status = None
    h._resp_headers = {}
    h.send_response = lambda code, message=None: setattr(h, "_status", code)
    h.send_header = lambda k, v: h._resp_headers.__setitem__(k.lower(), v)
    h.end_headers = lambda: None
    return h


def _resp_json(h):
    return json.loads(h.wfile.getvalue().decode("utf-8"))


class TestBatch3DashSecurity(unittest.TestCase):
    def setUp(self):
        self._orig_tls = pi_dash._tls_active
        self._orig_demo = pi_dash.DASH_HTTP_DEMO
        self._orig_req_auth = pi_dash.DASH_REQUIRE_AUTH_GET
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()
        with pi_dash._logs_cache_lock:
            pi_dash._logs_cache.clear()
        with pi_dash._net_top_cache_lock:
            pi_dash._net_top_cache["ts"] = -999.0
            pi_dash._net_top_cache["items"] = []

    def tearDown(self):
        pi_dash._tls_active = self._orig_tls
        pi_dash.DASH_HTTP_DEMO = self._orig_demo
        pi_dash.DASH_REQUIRE_AUTH_GET = self._orig_req_auth
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()

    def test_http_demo_startup_and_example_env(self):
        self.assertFalse(pi_dash._should_start_http_server(tls_active=True, http_demo=False))
        self.assertTrue(pi_dash._should_start_http_server(tls_active=True, http_demo=True))
        self.assertTrue(pi_dash._should_start_http_server(tls_active=False, http_demo=False))
        self.assertTrue(pi_dash._should_start_http_server(tls_active=False, http_demo=True))

        env_ex_path = os.path.join(REPO_ROOT, "etc", "default", "pi-dash.example")
        with open(env_ex_path, encoding="utf-8") as f:
            env_txt = f.read()
        self.assertIn("DASH_REQUIRE_AUTH_GET=1", env_txt)
        self.assertIn("DASH_HTTP_DEMO=0", env_txt)
        self.assertNotIn("\r", env_txt)

    def test_http_demo_readonly_sanitization_and_js_guard(self):
        pi_dash._tls_active = True
        pi_dash.DASH_HTTP_DEMO = True
        pi_dash.DASH_REQUIRE_AUTH_GET = False

        sample_dat = {
            "t": 45.0,
            "up": "1d",
            "devices": [{"name": "Phone", "ip": "192.168.0.10", "mac": "aa:bb:cc:dd:ee:01", "online": True, "bypass": False, "is_gw": False}],
            "wg_profile": "main-prof",
            "wg_profiles": ["main-prof", "backup-prof"],
            "ai": {"mode": "best", "node": "SecretNode1", "limited": False},
            "tg": {"mode": "xray", "nodes": ["TgNode1", "TgNode2"], "limited": False},
            "fast": {"exists": True, "remark": "FastSecret", "country": "NL", "limited": False, "no_yt_ads": False, "ms": 50, "mbps": 40.0},
        }
        with mock.patch.object(pi_dash, "dat", return_value=sample_dat) as m_dat:
            hg = _mk_handler("GET", "/api", headers={"Host": "192.168.0.2:8888"}, is_tls=False)
            hg.do_GET()
        self.assertEqual(hg._status, 200)
        m_dat.assert_not_called()
        d = _resp_json(hg)
        self.assertTrue(d.get("http_demo"))
        self.assertEqual(d["devices"], [])
        self.assertEqual(d["dl"], [])
        self.assertEqual(d["devices_summary"], {"online": 0, "total": 0, "bypass": 0})
        self.assertEqual(d["wg_profile"], "")
        self.assertEqual(d["wg_profiles"], [])
        self.assertEqual(d["ai"]["node"], "")
        self.assertEqual(d["tg"]["nodes"], [])
        self.assertEqual(d["fast"], None)

        hp = _mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:8888"}, is_tls=False)
        hp.do_POST()
        self.assertEqual(hp._status, 403)
        self.assertEqual(_resp_json(hp)["error"], "Demo Mode")

        # JS blocks PIN/mutations and checks location.protocol === "http:"
        self.assertIn('location.protocol==="http:"', pi_dash.P)
        self.assertIn("applyHttpDemoUi", pi_dash.P)
        self.assertIn("shouldSendPinHeader", pi_dash.P)
        self.assertIn("if(isHttpDemo())return Promise.resolve(null);", pi_dash.P)

    def test_fresh_install_http_without_tls_auth_get_flow(self):
        # End-to-end backend: _tls_active=False + DASH_REQUIRE_AUTH_GET=1
        pi_dash._tls_active = False
        pi_dash.DASH_HTTP_DEMO = False
        pi_dash.DASH_REQUIRE_AUTH_GET = True
        pin = pi_dash._get_dash_pin()

        # 1) First GET /api without token -> 401 auth_required: true, no http_demo
        h1 = _mk_handler("GET", "/api", headers={"Host": "192.168.0.2:8888"}, is_tls=False)
        h1.do_GET()
        self.assertEqual(h1._status, 401)
        b1 = _resp_json(h1)
        self.assertTrue(b1["auth_required"])
        self.assertNotIn("http_demo", b1)

        # 2) After user enters PIN, GET /api with X-Auth-Token -> 200, no http_demo
        with mock.patch.object(pi_dash, "dat", return_value={"t": 41.0, "up": "5m"}):
            h2 = _mk_handler("GET", "/api", headers={"Host": "192.168.0.2:8888", "X-Auth-Token": pin}, is_tls=False)
            h2.do_GET()
        self.assertEqual(h2._status, 200)
        b2 = _resp_json(h2)
        self.assertNotIn("http_demo", b2)
        self.assertEqual(b2["t"], 41.0)

        # 3) JS flow checks: 401 auth_required flips serverDemoChecked=true so X-Auth-Token is sent on http:
        html = pi_dash.P
        m_should = re.search(r"function shouldSendPinHeader\(\)\{(.*?)\n\}", html, re.S)
        self.assertIsNotNone(m_should)
        self.assertIn("if(isHttpDemo())return false;", m_should.group(1))
        self.assertIn('if(location.protocol==="http:"&&!serverDemoChecked)return false;', m_should.group(1))
        self.assertIn("return true;", m_should.group(1))

        # Both u() and uh() guard 401 with isHttpDemo() first, then clear httpDemoMode and set serverDemoChecked=true
        self.assertEqual(
            html.count("if(resp.status===401){\n      if(isHttpDemo())return;"),
            2,
        )
        self.assertEqual(html.count("httpDemoMode=false;\n        serverDemoChecked=true;"), 2)
        self.assertIn("applyHttpDemoUi(d.http_demo===true);", html)

    def test_http_demo_ui_polish(self):
        html = pi_dash.P
        # 1) History charts stay enabled in HTTP demo mode (no HIST_DEMO_MSG/histBlocked lock)
        self.assertNotIn("HIST_DEMO_MSG", html)
        self.assertNotIn("histBlocked", html)
        self.assertIn('"Собираем историю..."', html)
        self.assertIn('"Собираем скорость..."', html)
        self.assertIn('"Собираем пинг..."', html)
        self.assertEqual(html.count('if(!pts.length){tip.textContent="Нет данных";return}'), 3)
        m_uh = re.search(r"async function uh\(force\)\{(.*?)\n\}", html, re.S)
        self.assertIsNotNone(m_uh)
        uh_body = m_uh.group(1)
        self.assertNotIn("histBlocked", uh_body)
        self.assertNotIn("HTTPS Required", uh_body)
        self.assertIn("renderAllCharts();", uh_body)

        # 2) Access card badge shows Демо (read-only) without clearing localStorage
        m_auth = re.search(r"function updateAuthUi\(\)\{(.*?)\n\}", html, re.S)
        self.assertIsNotNone(m_auth)
        auth_body = m_auth.group(1)
        self.assertIn("const demo=isHttpDemo();", auth_body)
        self.assertIn('ps.textContent="Демо (read-only)";', auth_body)
        self.assertNotIn("clearStoredPin", auth_body)
        self.assertNotIn("removeItem", auth_body)

        # 3) Control card hidden on overview and grid collapses cleanly to 1 column
        self.assertIn(".ov-bottom.single{grid-template-columns:1fr}", html)
        self.assertIn("<div id=ovbottom class=ov-bottom>", html)
        self.assertIn("<div id=ctrlcard class=card>", html)
        m_demo = re.search(r"function applyHttpDemoUi\(on\)\{(.*?)\n\}", html, re.S)
        self.assertIsNotNone(m_demo)
        demo_body = m_demo.group(1)
        self.assertIn('"ctrlcard"', demo_body)
        self.assertIn('ovb.classList.toggle("single",next);', demo_body)
        self.assertIn("updateAuthUi();", demo_body)

        # Security invariants: strict CSP SHA-256 and zero innerHTML
        self.assertNotIn("innerHTML", html)
        self.assertIn("sha256-", pi_dash._CSP_HEADER)

    def test_wait_for_shutdown_sigterm_stops_tls_server(self):
        fake_tls = mock.MagicMock()
        fake_http = mock.MagicMock()
        ev = pi_dash.threading.Event()
        registered = {}

        def _fake_signal(sig, handler):
            registered[sig] = handler
            return signal.SIG_DFL

        def _fake_getsignal(sig):
            return signal.SIG_DFL

        def _trigger_sigterm():
            for _ in range(50):
                if signal.SIGTERM in registered:
                    registered[signal.SIGTERM](signal.SIGTERM, None)
                    return
                time.sleep(0.01)

        t = threading.Thread(target=_trigger_sigterm, daemon=True)
        t.start()
        with mock.patch.object(pi_dash.signal, "signal", side_effect=_fake_signal), \
             mock.patch.object(pi_dash.signal, "getsignal", side_effect=_fake_getsignal):
            got_ev = pi_dash._wait_for_shutdown(tls_srv=fake_tls, http_srv=fake_http, stop_event=ev)
        t.join(timeout=1.0)
        self.assertIs(got_ev, ev)
        self.assertTrue(ev.is_set())
        self.assertIn(signal.SIGTERM, registered)
        fake_tls.shutdown.assert_called_once_with()
        fake_tls.server_close.assert_called_once_with()
        fake_http.shutdown.assert_called_once_with()
        fake_http.server_close.assert_called_once_with()

        with open(os.path.join(OPT_DIR, "pi-dash.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn("_wait_for_shutdown(_tls_srv, _http_srv)", src)

    def test_require_auth_get_on_api_and_history_and_demo_combo(self):
        pi_dash._tls_active = True
        pi_dash.DASH_HTTP_DEMO = False
        pi_dash.DASH_REQUIRE_AUTH_GET = True
        pin = pi_dash._get_dash_pin()

        # 1) GET / stays accessible so UI shell loads
        h_root = _mk_handler("GET", "/", headers={"Host": "192.168.0.2:443"}, is_tls=True)
        h_root.do_GET()
        self.assertEqual(h_root._status, 200)

        # 2) Without PIN -> 401 auth_required: true (no rate-limit penalty on empty token)
        for p in ("/api", "/api/history"):
            for _ in range(3):
                h_no = _mk_handler("GET", p, headers={"Host": "192.168.0.2:443"}, is_tls=True, client_ip="192.168.0.77")
                h_no.do_GET()
                self.assertEqual(h_no._status, 401, msg=p)
                body = _resp_json(h_no)
                self.assertFalse(body["ok"])
                self.assertTrue(body["auth_required"])
                self.assertEqual(body["error"], "PIN required")
        self.assertEqual(pi_dash._pin_retry_after("192.168.0.77"), 0)

        # 3) Wrong PIN triggers rate-limit (429 after max fails)
        for i in range(pi_dash._PIN_MAX_FAILS):
            h_bad = _mk_handler("GET", "/api", headers={"Host": "192.168.0.2:443", "X-Auth-Token": "wrong"}, is_tls=True, client_ip="192.168.0.78")
            h_bad.do_GET()
            self.assertEqual(h_bad._status, 401, msg=i)
        h_429 = _mk_handler("GET", "/api", headers={"Host": "192.168.0.2:443", "X-Auth-Token": pin}, is_tls=True, client_ip="192.168.0.78")
        h_429.do_GET()
        self.assertEqual(h_429._status, 429)

        # 4) Valid PIN over HTTPS -> 200 on /api and /api/history
        with mock.patch.object(pi_dash, "dat", return_value={"ok": True, "t": 40.0}):
            h_ok = _mk_handler("GET", "/api", headers={"Host": "192.168.0.2:443", "X-Auth-Token": pin}, is_tls=True, client_ip="192.168.0.79")
            h_ok.do_GET()
            self.assertEqual(h_ok._status, 200)
            self.assertNotIn("http_demo", _resp_json(h_ok))
        h_h_ok = _mk_handler("GET", "/api/history", headers={"Host": "192.168.0.2:443", "X-Auth-Token": pin}, is_tls=True, client_ip="192.168.0.79")
        h_h_ok.do_GET()
        self.assertEqual(h_h_ok._status, 200)

        # 5) Simultaneously DASH_REQUIRE_AUTH_GET=1 + DASH_HTTP_DEMO=1 over HTTP with TLS active
        pi_dash.DASH_HTTP_DEMO = True
        with mock.patch.object(pi_dash, "dat") as m_dat:
            h_demo = _mk_handler("GET", "/api", headers={"Host": "192.168.0.2:8888"}, is_tls=False)
            h_demo.do_GET()
        self.assertEqual(h_demo._status, 200)
        m_dat.assert_not_called()
        dd = _resp_json(h_demo)
        self.assertTrue(dd["http_demo"])
        self.assertEqual(dd["devices"], [])
        self.assertEqual(dd["dl"], [])
        self.assertEqual(dd["devices_summary"], {"online": 0, "total": 0, "bypass": 0})
        self.assertEqual(dd["wg_profiles"], [])
        self.assertEqual(dd["ai"]["node"], "")
        self.assertEqual(dd["tg"]["nodes"], [])

        with mock.patch.object(pi_dash._history, "snapshot") as m_snap:
            h_demo_h = _mk_handler("GET", "/api/history", headers={"Host": "192.168.0.2:8888"}, is_tls=False)
            h_demo_h.do_GET()
        self.assertEqual(h_demo_h._status, 200)
        m_snap.assert_not_called()
        hd = _resp_json(h_demo_h)
        self.assertTrue(hd["http_demo"])
        self.assertEqual(hd["points"], [])

        with mock.patch.object(pi_dash._history, "query") as m_qry:
            h_demo_hr = _mk_handler("GET", "/api/history?range=1h", headers={"Host": "192.168.0.2:8888"}, is_tls=False)
            h_demo_hr.do_GET()
        self.assertEqual(h_demo_hr._status, 200)
        m_qry.assert_not_called()
        hdr = _resp_json(h_demo_hr)
        self.assertTrue(hdr["http_demo"])
        self.assertEqual(hdr["range"], "1h")
        self.assertEqual(hdr["step_sec"], 30)
        self.assertEqual(hdr["points"], [])

        # 5b) Demo mode isolates regardless of _tls_active=False and returns 403 Demo Mode for ALL POST routes
        pi_dash._tls_active = False
        for post_p in ("/xray_all", "/restart", "/dns", "/routes", "/bypass", "/probe", "/api/logs", "/api/net_top"):
            h_dp = _mk_handler("POST", post_p, headers={"Host": "192.168.0.2:8888", "X-Auth-Token": pin}, is_tls=False)
            h_dp.do_POST()
            self.assertEqual(h_dp._status, 403, msg=post_p)
            self.assertEqual(_resp_json(h_dp)["error"], "Demo Mode", msg=post_p)

        # 5c) _check_get_auth() fails closed (503) if dash_pin is empty
        pi_dash.DASH_HTTP_DEMO = False
        with mock.patch.object(pi_dash, "_get_dash_pin", return_value=""):
            h_fc = _mk_handler("GET", "/api", headers={"Host": "192.168.0.2:443"}, is_tls=True)
            h_fc.do_GET()
        self.assertEqual(h_fc._status, 503)

        # 6) HTTP fallback (TLS inactive) still enforces DASH_REQUIRE_AUTH_GET=1
        pi_dash._tls_active = False
        h_fb = _mk_handler("GET", "/api", headers={"Host": "192.168.0.2:8888"}, is_tls=False)
        h_fb.do_GET()
        self.assertEqual(h_fb._status, 401)
        self.assertTrue(_resp_json(h_fb)["auth_required"])
        h_fb_h = _mk_handler("GET", "/api/history", headers={"Host": "192.168.0.2:8888"}, is_tls=False)
        h_fb_h.do_GET()
        self.assertEqual(h_fb_h._status, 401)
        self.assertTrue(_resp_json(h_fb_h)["auth_required"])

    def test_host_and_same_origin_scheme_port_alignment(self):
        # TLS accepts :443 (including IP:443) and rejects :8888
        for good in ("192.168.0.2:443", "192.168.0.2", "localhost:443", "[::1]:443", "node.tail1234.ts.net:443", "node.tail1234.ts.net"):
            self.assertTrue(pi_dash._is_allowed_host(good, is_tls=True), msg=good)
        for bad in ("192.168.0.2:8888", "localhost:8888", "node.tail1234.ts.net:8888", "evil.example:443"):
            self.assertFalse(pi_dash._is_allowed_host(bad, is_tls=True), msg=bad)

        # HTTP accepts :8888 and default port, rejects :443
        for good in ("192.168.0.2:8888", "192.168.0.2", "localhost:8888", "[::1]:8888", "node.tail1234.ts.net:8888"):
            self.assertTrue(pi_dash._is_allowed_host(good, is_tls=False), msg=good)
        for bad in ("192.168.0.2:443", "localhost:443", "node.tail1234.ts.net:443", "evil.example:8888"):
            self.assertFalse(pi_dash._is_allowed_host(bad, is_tls=False), msg=bad)

        # _check_same_origin checks scheme against transport
        h_tls_ok = _mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:443", "Origin": "https://192.168.0.2:443"}, is_tls=True)
        self.assertTrue(h_tls_ok._check_same_origin())
        h_tls_http = _mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:443", "Origin": "http://192.168.0.2:443"}, is_tls=True)
        self.assertFalse(h_tls_http._check_same_origin())
        self.assertEqual(h_tls_http._status, 403)
        h_http_ok = _mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:8888", "Origin": "http://192.168.0.2:8888"}, is_tls=False)
        self.assertTrue(h_http_ok._check_same_origin())
        h_http_https = _mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:8888", "Origin": "https://192.168.0.2:8888"}, is_tls=False)
        self.assertFalse(h_http_https._check_same_origin())
        self.assertEqual(h_http_https._status, 403)


class TestBatch3DashConcurrencyAndBugs(unittest.TestCase):
    def setUp(self):
        self._orig_tls = pi_dash._tls_active
        self._orig_demo = pi_dash.DASH_HTTP_DEMO
        self._orig_req_auth = pi_dash.DASH_REQUIRE_AUTH_GET
        pi_dash._tls_active = False
        pi_dash.DASH_HTTP_DEMO = False
        pi_dash.DASH_REQUIRE_AUTH_GET = False
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()
        with pi_dash._logs_cache_lock:
            pi_dash._logs_cache.clear()
        with pi_dash._net_top_cache_lock:
            pi_dash._net_top_cache["ts"] = -999.0
            pi_dash._net_top_cache["items"] = []

    def tearDown(self):
        pi_dash._tls_active = self._orig_tls
        pi_dash.DASH_HTTP_DEMO = self._orig_demo
        pi_dash.DASH_REQUIRE_AUTH_GET = self._orig_req_auth
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()

    def test_mut_sem_isolation_from_get_api(self):
        self.assertLess(pi_dash._mut_sem._value, pi_dash.ThreadedTLSServer._req_sem._value)
        held = [pi_dash._mut_sem.acquire(blocking=False) for _ in range(3)]
        try:
            self.assertTrue(all(held))
            # GET /api is NOT blocked by exhausted _mut_sem
            with mock.patch.object(pi_dash, "dat", return_value={"t": 42.0}):
                hg = _mk_handler("GET", "/api", headers={"Host": "192.168.0.2:8888"})
                hg.do_GET()
            self.assertEqual(hg._status, 200)

            # Heavy POST immediately gets 503
            pin = pi_dash._get_dash_pin()
            hp = _mk_handler("POST", "/routes", headers={"Host": "192.168.0.2:8888", "X-Auth-Token": pin})
            with mock.patch.object(bot_ext, "ctl_request") as m_ctl:
                hp.do_POST()
            self.assertEqual(hp._status, 503)
            m_ctl.assert_not_called()
        finally:
            for ok in held:
                if ok:
                    pi_dash._mut_sem.release()

        # Exhausted _read_sem must NOT block emergency /xray_all
        r_held = [pi_dash._read_sem.acquire(blocking=False) for _ in range(2)]
        try:
            self.assertTrue(all(r_held))
            pin = pi_dash._get_dash_pin()
            h_prb = _mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:8888", "X-Auth-Token": pin})
            h_prb.do_POST()
            self.assertEqual(h_prb._status, 503)
            h_xall = _mk_handler("POST", "/xray_all", headers={"Host": "192.168.0.2:8888", "X-Auth-Token": pin}, body=b'{"enable":true}')
            with mock.patch.object(bot_ext, "ctl_request", return_value=(200, {"ok": True, "xray_all": True})) as m_ctl2:
                h_xall.do_POST()
            self.assertEqual(h_xall._status, 200)
            m_ctl2.assert_called_once()
        finally:
            for ok in r_held:
                if ok:
                    pi_dash._read_sem.release()

    def test_smoke_probe_adds_route_timeout_when_empty_or_slow(self):
        with mock.patch.object(pi_dash, "_probe_dns_udp", return_value=(True, 1.0, "OK")), \
             mock.patch.object(pi_dash, "_probe_wg0_circuit", return_value=(True, 10.0, "OK")), \
             mock.patch.object(pi_dash, "_probe_socks_slot", return_value=(True, 20.0, "OK")), \
             mock.patch.object(pi_dash, "_probe_http_connect_rtt_ms", return_value=(True, 30.0, "OK")), \
             mock.patch.object(bot_ext, "probe_routes", return_value=[]):
            res = pi_dash.run_smoke_probe()
        self.assertFalse(res["all_ok"])
        rt_rows = [r for r in res["results"] if r["id"] == "route_timeout"]
        self.assertEqual(len(rt_rows), 1)
        self.assertFalse(rt_rows[0]["ok"])
        self.assertEqual(rt_rows[0]["detail"], "таймаут")

    def test_logs_and_net_top_locks_and_ttl_cache(self):
        pin = pi_dash._get_dash_pin()
        hdr = {"Host": "192.168.0.2:8888", "X-Auth-Token": pin}

        # /api/logs 409 when lock held
        self.assertTrue(pi_dash._logs_lock.acquire(blocking=False))
        try:
            h_busy = _mk_handler("POST", "/api/logs", headers=hdr, body=b'{"unit":"all","level":"warn","limit":20}')
            h_busy.do_POST()
            self.assertEqual(h_busy._status, 409)
        finally:
            pi_dash._logs_lock.release()

        # /api/logs TTL cache avoids repeated journalctl calls
        sample_logs = [{"ts": 1700000000, "unit": "pi-dash", "level": "warn", "msg": "cached"}]
        with mock.patch.object(bot_ext, "get_journal_entries", return_value=(True, sample_logs, "")) as m_j:
            h1 = _mk_handler("POST", "/api/logs", headers=hdr, body=b'{"unit":"pi-dash","level":"warn","limit":20}')
            h1.do_POST()
            h2 = _mk_handler("POST", "/api/logs", headers=hdr, body=b'{"unit":"pi-dash","level":"warn","limit":20}')
            h2.do_POST()
        self.assertEqual((h1._status, h2._status), (200, 200))
        self.assertEqual(m_j.call_count, 1)
        self.assertEqual(_resp_json(h2)["entries"], sample_logs)

        # /api/net_top 409 when lock held
        self.assertTrue(pi_dash._net_top_lock.acquire(blocking=False))
        try:
            hn_busy = _mk_handler("POST", "/api/net_top", headers=hdr, body=b"{}")
            hn_busy.do_POST()
            self.assertEqual(hn_busy._status, 409)
        finally:
            pi_dash._net_top_lock.release()

        # /api/net_top TTL cache avoids repeated netlink dumps
        sample_top = [{"ip": "192.168.0.10", "total": 5, "tcp": 4, "udp": 1, "nonstd": 0, "p2p": 0}]
        with mock.patch.object(bot_ext, "get_net_top", return_value=sample_top) as m_nt:
            hn1 = _mk_handler("POST", "/api/net_top", headers=hdr, body=b"{}")
            hn1.do_POST()
            hn2 = _mk_handler("POST", "/api/net_top", headers=hdr, body=b"{}")
            hn2.do_POST()
        self.assertEqual((hn1._status, hn2._status), (200, 200))
        self.assertEqual(m_nt.call_count, 1)
        self.assertEqual(_resp_json(hn2)["items"], sample_top)

    def test_run_smoke_probe_holds_lock_until_hung_thread_exits(self):
        gate = threading.Event()

        def _hung_dns(*_a, **_kw):
            gate.wait(timeout=2.0)
            return True, 1.0, "OK"

        # Patch monotonic inside deadline check? Easier: fake deadline by letting thread stay alive 0.35s
        # and verifying lock is held when join times out via patching Thread.join timeout cap?
        # Even cleaner: run a probe with a real join timeout override on time.monotonic.
        orig_mono = time.monotonic
        base = orig_mono()
        calls = {"n": 0}

        def _fast_deadline_mono():
            calls["n"] += 1
            # First call computes deadline = base + 3.0; subsequent calls report past deadline
            if calls["n"] == 1:
                return base
            return base + 10.0

        self.assertTrue(pi_dash._probe_lock.acquire(blocking=False))
        with mock.patch.object(pi_dash, "_probe_dns_udp", side_effect=_hung_dns), \
             mock.patch.object(pi_dash, "_probe_wg0_circuit", return_value=(True, 1.0, "ok")), \
             mock.patch.object(pi_dash, "_probe_socks_slot", return_value=(True, 1.0, "ok")), \
             mock.patch.object(pi_dash, "_probe_http_connect_rtt_ms", return_value=(True, 1.0, "ok")), \
             mock.patch.object(bot_ext, "probe_routes", return_value=[]), \
             mock.patch.object(pi_dash.time, "monotonic", side_effect=_fast_deadline_mono):
            res = pi_dash.run_smoke_probe(release_lock=pi_dash._probe_lock)

        self.assertTrue(res["ok"])
        # Lock MUST still be held because _hung_dns thread is still alive
        self.assertTrue(pi_dash._probe_lock.locked())
        # Second POST /probe MUST get 409
        hp2 = _mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:8888", "X-Auth-Token": pi_dash._get_dash_pin()})
        hp2.do_POST()
        self.assertEqual(hp2._status, 409)

        # Unblock hung thread -> reaper releases lock promptly
        gate.set()
        for _ in range(50):
            if not pi_dash._probe_lock.locked():
                break
            time.sleep(0.02)
        self.assertFalse(pi_dash._probe_lock.locked())

    def test_bypass_calls_get_gateway_mac_under_lock(self):
        seen_locked = []

        def _fake_gw(refresh=False):
            seen_locked.append((refresh, pi_dash._bypass_lock.locked()))
            return "00:11:22:33:44:55"

        hp = _mk_handler(
            "POST",
            "/bypass",
            headers={"Host": "192.168.0.2:8888", "X-Auth-Token": pi_dash._get_dash_pin()},
            body=b'{"mac":"aa:bb:cc:dd:ee:01","enable":true}',
        )
        with mock.patch.object(pi_dash, "_get_gateway_mac", side_effect=_fake_gw), \
             mock.patch.object(bot_ext, "set_bypass_mac", return_value=(True, True, "OK")):
            hp.do_POST()
        self.assertEqual(hp._status, 200)
        self.assertEqual(seen_locked, [(True, True)])

    def test_fast_meta_mbps_isfinite_check(self):
        for bad in (float("nan"), float("inf"), float("-inf")):
            with mock.patch.object(bot_ext, "ai_fast_exists", return_value=True), \
                 mock.patch.object(bot_ext, "ai_fast_meta", return_value={"remark": "f1", "mbps": bad, "ms": 100}):
                meta = pi_dash._collect_fast_meta()
            self.assertIsNone(meta["mbps"], msg=bad)
            json.dumps(meta, allow_nan=False)
        with mock.patch.object(bot_ext, "ai_fast_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_fast_meta", return_value={"remark": "f1", "mbps": 42.346, "ms": 100}):
            self.assertEqual(pi_dash._collect_fast_meta()["mbps"], 42.35)

    def test_refresh_cache_keeps_last_valid_on_error_and_throttles_logs(self):
        with pi_dash._cache_lock:
            saved = pi_dash._clone_cache_snap(pi_dash._cache)
            pi_dash._cache["wg_profile"] = "good-prof"
            pi_dash._cache["wg_profiles"] = ["good-prof", "alt-prof"]
            pi_dash._cache["p2p_block"] = True
        with pi_dash._err_log_lock:
            pi_dash._err_log_last.clear()
        err_buf = io.StringIO()
        try:
            with mock.patch.object(bot_ext, "wg_list_profiles", side_effect=RuntimeError("boom-wg")), \
                 mock.patch.object(bot_ext, "p2p_block_enabled", side_effect=RuntimeError("boom-p2p")), \
                 mock.patch.object(bot_ext, "_run_out", return_value=""), \
                 mock.patch.object(pi_dash, "_collect_ai_tg_status", return_value={"ai": {"mode": "best", "node": "", "limited": False}, "tg": {"mode": "xray", "nodes": [], "limited": False}, "fast": None, "xray_all": False, "xray_all_auto": False}), \
                 mock.patch.object(pi_dash, "_collect_devices", return_value=([], [])), \
                 mock.patch.object(pi_dash.sp, "run", return_value=mock.Mock(stdout="throttled=0x0\n")), \
                 mock.patch.object(pi_dash.sys, "stderr", err_buf):
                pi_dash._invalidate_cache()
                pi_dash.refresh_cache()
                pi_dash._invalidate_cache()
                pi_dash.refresh_cache()
            with pi_dash._cache_lock:
                self.assertEqual(pi_dash._cache["wg_profile"], "good-prof")
                self.assertEqual(pi_dash._cache["wg_profiles"], ["good-prof", "alt-prof"])
                self.assertTrue(pi_dash._cache["p2p_block"])
            # Throttled: each key logged once despite two refreshes
            logs = err_buf.getvalue()
            self.assertEqual(logs.count("refresh_cache.wg_profiles"), 1)
            self.assertEqual(logs.count("refresh_cache.p2p_block"), 1)
        finally:
            with pi_dash._cache_lock:
                pi_dash._cache.update(saved)

    def test_update_dash_env_pin_handles_export_prefix(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_p = os.path.join(tmp, "pi-dash")
            with open(env_p, "w", encoding="utf-8", newline="\n") as f:
                f.write("# comment\nexport DASH_PIN=\"old1\"\nDASH_HTTP_DEMO=0\n")
            with mock.patch.object(bot_ext, "_atomic_write") as m_aw:
                pi_dash._update_dash_env_pin(env_p, "NewPin42!")
            written = m_aw.call_args[0][1]
            self.assertEqual(written.count("DASH_PIN="), 1)
            self.assertIn("DASH_PIN=NewPin42!\n", written)
            self.assertNotIn("old1", written)
            self.assertIn("DASH_HTTP_DEMO=0\n", written)

    def test_ag_pause_iptables_timeout_and_exact_dnat_match(self):
        self.assertTrue(pi_dash._nat_has_ag_pause_rule("-A PREROUTING -i eth0 -p udp --dport 53 -j DNAT --to-destination 8.8.8.8:53"))
        self.assertTrue(pi_dash._nat_has_ag_pause_rule("DNAT tcp -- 0.0.0.0/0 0.0.0.0/0 tcp dpt:53 to:8.8.8.8:53"))
        self.assertFalse(pi_dash._nat_has_ag_pause_rule("# comment 8.8.8.8:53"))
        self.assertFalse(pi_dash._nat_has_ag_pause_rule("-A PREROUTING -d 8.8.8.8:53 -j ACCEPT"))
        self.assertFalse(pi_dash._nat_has_ag_pause_rule("-A PREROUTING -j DNAT --to-destination 18.8.8.8:53"))
        self.assertFalse(pi_dash._nat_has_ag_pause_rule("-A PREROUTING -j DNAT --to-destination 8.8.8.8:530"))

        seen_timeouts = []
        with pi_dash._cache_lock:
            saved = pi_dash._clone_cache_snap(pi_dash._cache)
        try:
            def _fake_run_out(cmd, timeout=5):
                if cmd[0] == "iptables":
                    seen_timeouts.append(timeout)
                    return "-A PREROUTING -j DNAT --to-destination 18.8.8.8:53\n"
                if cmd[:2] == ["systemctl", "is-active"]:
                    return "active\n" * 6
                return ""

            with mock.patch.object(bot_ext, "_run_out", side_effect=_fake_run_out), \
                 mock.patch.object(pi_dash.sp, "run", return_value=mock.Mock(stdout="throttled=0x0\n")), \
                 mock.patch.object(pi_dash, "_collect_ai_tg_status", return_value={"ai": {"mode": "best", "node": "", "limited": False}, "tg": {"mode": "xray", "nodes": [], "limited": False}, "fast": None, "xray_all": False, "xray_all_auto": False}), \
                 mock.patch.object(pi_dash, "_collect_devices", return_value=([], [])):
                pi_dash._invalidate_cache()
                pi_dash.refresh_cache()
            self.assertEqual(seen_timeouts, [7])
            with pi_dash._cache_lock:
                self.assertEqual(pi_dash._cache["ag"], "Активен")
        finally:
            with pi_dash._cache_lock:
                pi_dash._cache.update(saved)

    def test_icmp_skip_until_uses_post_ping_monotonic(self):
        orig_streak = pi_dash._icmp_fail_streak
        orig_until = pi_dash._icmp_skip_until
        pi_dash._icmp_fail_streak = pi_dash._ICMP_FAIL_THRESHOLD - 1
        pi_dash._icmp_skip_until = 0.0
        mono_vals = iter([100.0, 106.5])
        try:
            with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value=""), \
                 mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
                 mock.patch.object(pi_dash, "_wg_iface_present", return_value=True), \
                 mock.patch.object(pi_dash, "_ping_once", return_value=None), \
                 mock.patch.object(pi_dash, "_tcp_rtt_ms", return_value=None), \
                 mock.patch.object(pi_dash.time, "monotonic", side_effect=lambda: next(mono_vals)):
                pi_dash.probe_pings()
            self.assertAlmostEqual(pi_dash._icmp_skip_until, 106.5 + pi_dash._ICMP_SKIP_SEC)
        finally:
            pi_dash._icmp_fail_streak = orig_streak
            pi_dash._icmp_skip_until = orig_until

    def test_js_ag_timer_cleanup_and_strict_csp(self):
        m = re.search(r"function updateAgTimerUi\(\)\{(.*?)\n\}\nfunction ensureAgTimerLoop", pi_dash.P, re.S)
        self.assertIsNotNone(m)
        self.assertIn("if(agTimerIv){clearInterval(agTimerIv);agTimerIv=null;}", m.group(1))
        self.assertEqual(pi_dash.P_BYTES, pi_dash.P.encode("utf-8"))
        self.assertNotIn("innerHTML", pi_dash.P)
        self.assertNotIn("Strict-Transport-Security", pi_dash.P)
        scripts = re.findall(r"<script>(.*?)</script>", pi_dash.P, re.S)
        script_src = re.search(r"script-src ([^;]+)", pi_dash._CSP_HEADER).group(1)
        self.assertNotIn("'unsafe-inline'", script_src)
        for body in scripts:
            d = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii")
            self.assertIn(f"'sha256-{d}'", script_src)


if __name__ == "__main__":
    unittest.main()
