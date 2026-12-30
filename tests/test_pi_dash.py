import base64
import contextlib
import hashlib
import http.client
import importlib.util
import io
import json
import os
import re
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from _helpers import OPT_DIR, REPO_ROOT, load_pi_dash

os.environ.setdefault("TG_BOT_TOKEN", "123456:TEST_TOKEN")
os.environ.setdefault("TG_ADMIN_ID", "99999999")
os.environ.setdefault("DASH_PIN", "1234")

import bot_ext  # noqa: E402

pi_dash = load_pi_dash("pi_dash_test_mod")

_DASH_STATIC_DIR = os.path.join(OPT_DIR, "pi_dash_static")
_DASH_STATIC_TEXT_FILES = (
    "index.html",
    "style.css",
    "theme.js",
    "app.js",
    "sw.js",
    "manifest.webmanifest",
)


def _dash_static_text(name):
    with open(os.path.join(_DASH_STATIC_DIR, name), encoding="utf-8", newline="") as f:
        return f.read()


def _dash_bundle():
    return "\n".join((
        pi_dash.P,
        _dash_static_text("style.css"),
        _dash_static_text("theme.js"),
        _dash_static_text("app.js"),
    ))


class TestPiDashWgParser(unittest.TestCase):
    def test_parse_wg_summary_strips_keys_and_endpoint(self):
        secret_priv = "PRIVKEY_SECRET_ABCDEF123456="
        secret_pub = "PUBKEY_SECRET_XYZ987654="
        secret_psk = "PSK_SECRET_000111222="
        secret_ep = "198.51.100.42:51820"
        sample = (
            "interface: wg0\n"
            f"  public key: {secret_pub}\n"
            f"  private key: {secret_priv}\n"
            "  listening port: 41234\n\n"
            f"peer: {secret_pub}\n"
            f"  preshared key: {secret_psk}\n"
            f"  endpoint: {secret_ep}\n"
            "  allowed ips: 0.0.0.0/0\n"
            "  latest handshake: 1 minute, 23 seconds ago\n"
            "  transfer: 20.53 GiB received, 1.97 GiB sent\n"
            "  persistent keepalive: every 25 seconds\n"
        )
        res = pi_dash.parse_wg_summary(sample)
        self.assertEqual(
            res,
            {
                "active": True,
                "handshake": "1 minute, 23 seconds ago",
                "rx_total": "20.53 GiB",
                "tx_total": "1.97 GiB",
            },
        )
        serialized = json.dumps(res)
        for leak in (secret_priv, secret_pub, secret_psk, secret_ep, "198.51.100.42", "51820", "41234"):
            self.assertNotIn(leak, serialized)

    def test_parse_wg_summary_inactive_and_no_handshake(self):
        self.assertEqual(
            pi_dash.parse_wg_summary(""),
            {"active": False, "handshake": "нет", "rx_total": "0 B", "tx_total": "0 B"},
        )
        no_hs = "interface: wg0\n  listening port: 51820\npeer: AAA\n  latest handshake: (none)\n"
        res = pi_dash.parse_wg_summary(no_hs)
        self.assertTrue(res["active"])
        self.assertEqual(res["handshake"], "нет")
        self.assertEqual(res["rx_total"], "0 B")
        self.assertEqual(res["tx_total"], "0 B")


class TestPiDashPingAndNetRates(unittest.TestCase):
    def test_parse_ping_ms_and_compute_net_rates_guards(self):
        self.assertEqual(pi_dash.parse_ping_ms("64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=14.37 ms"), 14.4)
        self.assertEqual(pi_dash.parse_ping_ms("64 bytes from 192.168.0.1: icmp_seq=1 ttl=64 time<1 ms"), 1.0)
        self.assertIsNone(pi_dash.parse_ping_ms("100% packet loss"))
        self.assertIsNone(pi_dash.parse_ping_ms(""))

        # Normal rates on custom LAN interface (not hardcoded eth0)
        n1 = {"enx001122": (1000000, 500000), "wg0": (2000000, 1000000)}
        n2 = {"enx001122": (3500000, 1000000), "wg0": (1500000, 999999999999)}
        rates = pi_dash.compute_net_rates(n1, n2, dt_sec=2.0, lan_if="enx001122")
        self.assertEqual(rates["rx"], 10.0)
        self.assertEqual(rates["tx"], 2.0)
        # wg0 rx decreased (reset) -> 0.0, wg0 tx absurd spike -> 0.0
        self.assertEqual(rates["vrx"], 0.0)
        self.assertEqual(rates["vtx"], 0.0)

        # Missing wg0 -> 0.0
        r_miss = pi_dash.compute_net_rates({"eth0": (0, 0)}, {"eth0": (250000, 0)}, dt_sec=2.0, lan_if="eth0")
        self.assertEqual(r_miss, {"rx": 1.0, "tx": 0.0, "vrx": 0.0, "vtx": 0.0})

    def test_probe_pings_normal_fallback_xray_all_and_inactive_wg(self):
        # Normal mode: 1.1.1.1 fails on wg0 -> fallback to 8.8.8.8
        with pi_dash._icmp_state_lock:
            pi_dash._icmp_fail_streak = 0
            pi_dash._icmp_skip_until = 0.0

        def fake_ping(target, timeout_w=1, iface=None, proc_timeout=2):
            if target == "192.168.0.1":
                return 0.8
            if target == "1.1.1.1" and iface == "wg0":
                return None
            if target == "8.8.8.8" and iface == "wg0":
                return 32.5
            return None

        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(pi_dash, "_wg_iface_present", return_value=True), \
             mock.patch.object(pi_dash, "_ping_once", side_effect=fake_ping):
            self.assertEqual(pi_dash.probe_pings(), (0.8, 32.5))

        # Normal mode when wg0 ICMP blocked -> HTTP HEAD RTT via wg0 fallback
        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(pi_dash, "_wg_iface_present", return_value=True), \
             mock.patch.object(pi_dash, "_ping_once", side_effect=lambda t, **_kw: 0.7 if t == "192.168.0.1" else None), \
             mock.patch.object(pi_dash, "_http_head_rtt_ms", return_value=44.8) as m_http:
            self.assertEqual(pi_dash.probe_pings(), (0.7, 44.8))
            m_http.assert_called_once_with("1.1.1.1", 80, timeout=2.0, iface="wg0")

        # Normal mode with wg0 absent -> direct HTTP HEAD probes without SO_BINDTODEVICE (1.1.1.1:80, fallback 8.8.8.8:443 TLS)
        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(pi_dash, "_wg_iface_present", return_value=False), \
             mock.patch.object(pi_dash, "_ping_once", return_value=1.2), \
             mock.patch.object(pi_dash, "_http_head_rtt_ms", return_value=23.4) as m_dir:
            self.assertEqual(pi_dash.probe_pings(), (1.2, 23.4))
            m_dir.assert_called_once_with("1.1.1.1", 80, timeout=2.0)

        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(pi_dash, "_wg_iface_present", return_value=False), \
             mock.patch.object(pi_dash, "_ping_once", return_value=1.2), \
             mock.patch.object(pi_dash, "_http_head_rtt_ms", side_effect=[None, 31.8]) as m_dir_fb:
            self.assertEqual(pi_dash.probe_pings(), (1.2, 31.8))
            self.assertEqual(m_dir_fb.call_args_list[0].args, ("1.1.1.1", 80))
            self.assertEqual(m_dir_fb.call_args_list[0].kwargs, {"timeout": 2.0})
            self.assertEqual(m_dir_fb.call_args_list[1].args, ("8.8.8.8", 443))
            self.assertEqual(m_dir_fb.call_args_list[1].kwargs, {"timeout": 2.0, "use_tls": True})

        # xray-all mode: prefers SOCKS5 RTT through 127.0.0.1:10810 (fast), NEVER pings eth0 directly
        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(pi_dash, "_ping_once", side_effect=lambda t, **_kw: 0.9 if t == "192.168.0.1" else (_ for _ in ()).throw(AssertionError("Must not ping ISP directly"))) as m_ping, \
             mock.patch.object(pi_dash, "_socks5_tcp_rtt_ms", side_effect=[None, 41.2]) as m_s5:
            self.assertEqual(pi_dash.probe_pings(), (0.9, 41.2))
            self.assertEqual(m_ping.call_count, 1)
            self.assertEqual(m_s5.call_count, 2)
            self.assertEqual(m_s5.call_args_list[0].kwargs.get("proxy_port"), 10810)
            self.assertEqual(m_s5.call_args_list[1].kwargs.get("proxy_port"), 10810)

        # xray-all mode when :10810 refuses connection -> falls back to :10808
        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(pi_dash, "_ping_once", return_value=0.9), \
             mock.patch.object(pi_dash, "_socks5_tcp_rtt_ms", side_effect=[ConnectionRefusedError(), 52.4]) as m_fb:
            self.assertEqual(pi_dash.probe_pings(), (0.9, 52.4))
            self.assertEqual(m_fb.call_args_list[0].kwargs.get("proxy_port"), 10810)
            self.assertEqual(m_fb.call_args_list[1].kwargs.get("proxy_port"), 10808)

        # xray-all mode when Xray SOCKS5 is dead -> pext is honestly None
        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(pi_dash, "_ping_once", return_value=0.9), \
             mock.patch.object(pi_dash, "_socks5_tcp_rtt_ms", return_value=None):
            self.assertEqual(pi_dash.probe_pings(), (0.9, None))

    def test_probe_pings_skips_icmp_for_600s_after_two_failures(self):
        with pi_dash._icmp_state_lock:
            pi_dash._icmp_fail_streak = 0
            pi_dash._icmp_skip_until = 0.0

        def fake_ping_fail(target, timeout_w=1, iface=None, proc_timeout=2):
            return 0.8 if target == "192.168.0.1" else None

        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(pi_dash, "_wg_iface_present", return_value=True), \
             mock.patch.object(pi_dash, "_http_head_rtt_ms", return_value=45.0):
            # 2 consecutive ICMP failures arm skip window until t=730
            with mock.patch.object(pi_dash, "_ping_once", side_effect=fake_ping_fail) as m_p, \
                 mock.patch.object(pi_dash.time, "monotonic", return_value=100.0):
                self.assertEqual(pi_dash.probe_pings(), (0.8, 45.0))
                self.assertEqual(m_p.call_count, 3)  # gw + 1.1.1.1 + 8.8.8.8
            with mock.patch.object(pi_dash, "_ping_once", side_effect=fake_ping_fail) as m_p, \
                 mock.patch.object(pi_dash.time, "monotonic", return_value=130.0):
                self.assertEqual(pi_dash.probe_pings(), (0.8, 45.0))
                self.assertEqual(m_p.call_count, 3)
            # Inside skip window: ONLY gateway is pinged, wg0 ICMP skipped
            with mock.patch.object(pi_dash, "_ping_once", side_effect=fake_ping_fail) as m_p, \
                 mock.patch.object(pi_dash.time, "monotonic", return_value=400.0):
                self.assertEqual(pi_dash.probe_pings(), (0.8, 45.0))
                self.assertEqual(m_p.call_count, 1)
            # After 600s: ICMP tried again and recovery resets skip state
            with mock.patch.object(pi_dash, "_ping_once", side_effect=lambda t, **_k: 0.8 if t == "192.168.0.1" else 22.2) as m_p, \
                 mock.patch.object(pi_dash.time, "monotonic", return_value=730.0):
                self.assertEqual(pi_dash.probe_pings(), (0.8, 22.2))
                self.assertEqual(m_p.call_count, 2)  # gw + 1.1.1.1
        with pi_dash._icmp_state_lock:
            self.assertEqual(pi_dash._icmp_fail_streak, 0)
            self.assertEqual(pi_dash._icmp_skip_until, 0.0)

    def test_socks5_tcp_rtt_ms_real_loopback_handshake(self):
        import socket
        import threading

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def _serve():
            conn, _ = srv.accept()
            with conn:
                conn.recv(3)  # greeting
                conn.sendall(b"\x05\x00")
                conn.recv(10)  # CONNECT IPv4
                conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
                req = conn.recv(128)
                if req.startswith(b"HEAD /"):
                    conn.sendall(b"HTTP/1.1 301 Moved\r\n\r\n")

        t = threading.Thread(target=_serve, daemon=True)
        t.start()
        try:
            rtt = pi_dash._socks5_tcp_rtt_ms("1.1.1.1", 80, proxy_port=port, timeout=2.0)
        finally:
            srv.close()
            t.join(timeout=2)
        self.assertIsNotNone(rtt)
        self.assertGreaterEqual(rtt, 0.0)


class TestPiDashHistory(unittest.TestCase):
    def test_history_first_point_immediate_and_30s_aggregation(self):
        hc = pi_dash.HistoryCollector(window_ticks=15, maxlen=120)
        p0 = hc.push(12.34, 48.24, 47.86, ts=1000, rx=1.234, tx=0.5, vrx=0.8, vtx=0.2, pgw=0.9, pext=35.44)
        self.assertEqual(
            p0,
            {
                "ts": 1000, "cpu": 12.3, "temp": 48.2, "ram": 47.9,
                "rx": 1.23, "tx": 0.5, "vrx": 0.8, "vtx": 0.2, "pgw": 0.9, "pext": 35.4,
            },
        )
        self.assertEqual(len(hc.snapshot()), 1)

        for i in range(14):
            ram_tick = 74.66 if i == 5 else 48.0 + (i * 0.3)
            res = hc.push(
                10.0 + i, 50.0 + (i * 0.5), ram_tick, ts=1002 + i * 2,
                rx=2.0, tx=1.0, vrx=-5.0 if i == 0 else 1.5, vtx=0.5, pgw=1.1, pext=None,
            )
            self.assertIsNone(res)
        self.assertEqual(len(hc.snapshot()), 1)

        p1 = hc.push(30.0, 59.6, 50.1, ts=1030, rx=2.0, tx=1.0, vrx=1.5, vtx=0.5, pgw=1.3, pext=None)
        self.assertIsNotNone(p1)
        expected_avg_cpu = round((sum(10.0 + i for i in range(14)) + 30.0) / 15.0, 1)
        expected_vrx = round((0.0 + 1.5 * 14) / 15.0, 2)
        self.assertEqual(
            p1,
            {
                "ts": 1030, "cpu": expected_avg_cpu, "temp": 59.6, "ram": 74.7,
                "rx": 2.0, "tx": 1.0, "vrx": expected_vrx, "vtx": 0.5, "pgw": 1.3, "pext": None,
            },
        )
        self.assertEqual(len(hc.snapshot()), 2)

    def test_history_maxlen_120_and_none_temps_and_ram(self):
        hc = pi_dash.HistoryCollector(window_ticks=2, maxlen=120)
        p0 = hc.push(5.0, None, None, ts=100)
        self.assertEqual(
            p0,
            {"ts": 100, "cpu": 5.0, "temp": None, "ram": None, "rx": None, "tx": None, "vrx": None, "vtx": None, "pgw": None, "pext": None},
        )
        for k in range(130):
            ram_val = None if k % 2 == 0 else 61.24
            hc.push(10.0, None if k % 2 == 0 else 45.0, ram_val, ts=200 + k * 2)
            hc.push(20.0, None, 105.0 if k == 129 else None, ts=201 + k * 2)
        pts = hc.snapshot()
        self.assertEqual(len(pts), 120)
        self.assertGreater(pts[0]["ts"], 200)
        self.assertEqual(pts[-1]["cpu"], 15.0)
        self.assertIsNone(pts[-2]["temp"])
        self.assertEqual(pts[-1]["temp"], 45.0)
        self.assertIsNone(pts[-2]["ram"])
        self.assertEqual(pts[-1]["ram"], 100.0)

    def test_get_ram_pct_matches_get_mem_formula(self):
        meminfo_sample = (
            "MemTotal:         424960 kB\n"
            "MemFree:           51200 kB\n"
            "MemAvailable:     215040 kB\n"
            "Buffers:           10240 kB\n"
            "Cached:           122880 kB\n"
            "SReclaimable:      20480 kB\n"
            "SwapTotal:        423936 kB\n"
            "SwapFree:         400000 kB\n"
        )
        with mock.patch("builtins.open", mock.mock_open(read_data=meminfo_sample)):
            _, mu, mt, mp = pi_dash.get_mem()
            ram_pct = pi_dash.get_ram_pct(default=None)
        self.assertEqual(mt, "415")
        self.assertEqual(mu, "205")
        self.assertEqual(mp, 49.4)
        self.assertEqual(ram_pct, mp)

        with mock.patch("builtins.open", side_effect=OSError("no meminfo")):
            self.assertIsNone(pi_dash.get_ram_pct(default=None))


class TestPiDashEndpoints(unittest.TestCase):
    def _make_get_handler(self, path):
        h = pi_dash.H.__new__(pi_dash.H)
        h.path = path
        h.client_address = ("192.168.0.100", 55555)
        h.headers = {"Host": "192.168.0.2:8888"}
        h.wfile = io.BytesIO()
        h._status = None
        h._resp_headers = {}
        h.send_response = lambda code: setattr(h, "_status", code)
        h.send_header = lambda k, v: h._resp_headers.__setitem__(k.lower(), v)
        h.end_headers = lambda: None
        return h

    def _make_post_handler(self, path, pin=None, body=b"", ip="192.168.0.100"):
        h = pi_dash.H.__new__(pi_dash.H)
        h.path = path
        h.client_address = (ip, 55556)
        h.headers = {"Host": "192.168.0.2:8888"}
        if pin is not None:
            h.headers["X-Auth-Token"] = pin
        if body:
            h.headers["Content-Length"] = str(len(body))
        h.rfile = io.BytesIO(body)
        h.wfile = io.BytesIO()
        h._status = None
        h._resp_headers = {}
        h.send_response = lambda code: setattr(h, "_status", code)
        h.send_header = lambda k, v: h._resp_headers.__setitem__(k.lower(), v)
        h.end_headers = lambda: None
        return h

    def test_api_serialization_and_history_endpoint(self):
        wg_raw = (
            "interface: wg0\n"
            "  public key: WG_PUB_SECRET\n"
            "  private key: WG_PRIV_SECRET\n"
            "peer: PEER_PUB_SECRET\n"
            "  endpoint: 203.0.113.10:51820\n"
            "  latest handshake: 42 seconds ago\n"
            "  transfer: 1.50 GiB received, 250.00 MiB sent\n"
        )
        svc_raw = "active\nactive\nactive\nactive\nactive\ninactive\n"

        def fake_run_out(cmd, timeout=8):
            if cmd[:2] == ["wg", "show"]:
                return wg_raw
            if cmd[:2] == ["ipset", "-t"]:
                return "Name: ru_ips\nNumber of entries: 12345\n"
            if cmd[:2] == ["systemctl", "is-active"]:
                return svc_raw
            if cmd[0] == "iptables" and "nat" in cmd:
                return "-P PREROUTING ACCEPT\n"
            return ""

        neigh_rows = [
            {"ip": "192.168.0.1", "mac": "04:ba:d6:00:00:01", "state": "REACHABLE"},
            {"ip": "192.168.0.100", "mac": "aa:bb:cc:dd:ee:01", "state": "REACHABLE"},
            {"ip": "192.168.0.101", "mac": "aa:bb:cc:dd:ee:02", "state": "STALE"},
        ]
        vc_mock = mock.Mock(stdout="throttled=0x0\n")
        with pi_dash._cache_lock:
            pi_dash._cache["ts"] = -999.0
        with pi_dash._st_lock:
            pi_dash._st_orig = dict(pi_dash.st)
            pi_dash.st.update({"pgw": 1.1, "pext": 44.5})

        try:
            with contextlib.ExitStack() as stack:
                for p in (
                    mock.patch.object(bot_ext, "_run_out", side_effect=fake_run_out),
                    mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"),
                    mock.patch.object(bot_ext, "ai_get_mode", return_value="best"),
                    mock.patch.object(bot_ext, "ai_best_meta", return_value={"remark": "DE-1", "limited": False}),
                    mock.patch.object(bot_ext, "ai_fast_exists", return_value=True),
                    mock.patch.object(bot_ext, "ai_fast_meta", return_value={"remark": "PL-Fast", "country": "PL", "limited": False, "no_yt_ads": False, "ms": 205, "mbps": 42.5}),
                    mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True),
                    mock.patch.object(bot_ext, "xray_all_is_auto", return_value=True),
                    mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"),
                    mock.patch.object(bot_ext, "ai_tg_meta", return_value={"tg1": {"remark": "NL-1", "limited": False}, "tg2": {"remark": "FI-WL", "limited": True}}),
                    mock.patch.object(bot_ext, "load_devices", return_value={"aa:bb:cc:dd:ee:01": {"name": "PC"}, "04:ba:d6:00:00:01": {"name": "Роутер"}}),
                    mock.patch.object(bot_ext, "get_bypass_macs", return_value={"aa:bb:cc:dd:ee:02"}),
                    mock.patch.object(bot_ext, "read_ip_neigh", return_value=neigh_rows),
                    mock.patch.object(pi_dash.sp, "run", return_value=vc_mock),
                    mock.patch.object(pi_dash, "get_temp", return_value=51.4),
                    mock.patch.object(pi_dash, "get_uptime", return_value="5 д 1 ч"),
                    mock.patch.object(pi_dash, "get_mem", return_value=("MEM", "200", "415", 48.2)),
                    mock.patch.object(pi_dash, "_read_mem_metrics", return_value=(415, 50, 215, 130, 200, 414, 102, 312, 48.2)),
                    mock.patch.object(pi_dash, "get_conntrack", return_value="77"),
                ):
                    stack.enter_context(p)
                pi_dash._invalidate_cache()
                pi_dash.refresh_cache()
                with mock.patch.object(pi_dash, "DASH_REQUIRE_AUTH_GET", False):
                    h = self._make_get_handler("/api")
                    h.do_GET()
        finally:
            with pi_dash._st_lock:
                pi_dash.st.update(pi_dash._st_orig)

        self.assertEqual(h._status, 200)
        self.assertEqual(h._resp_headers.get("x-frame-options"), "DENY")
        self.assertIn("no-store", h._resp_headers.get("cache-control", ""))
        raw_json = h.wfile.getvalue().decode("utf-8")
        data = json.loads(raw_json)

        self.assertNotIn("wg", data)
        for secret in ("WG_PUB_SECRET", "WG_PRIV_SECRET", "PEER_PUB_SECRET", "203.0.113.10", "51820"):
            self.assertNotIn(secret, raw_json)

        for key in (
            "t", "up", "mem", "mu", "mt", "mp", "ma", "su", "st", "sp", "ru", "cn", "pw", "ag", "dl", "devices",
            "cpu", "rx", "tx", "vrx", "vtx", "pgw", "pext",
            "wg_info", "ai", "tg", "fast", "xray_all", "xray_all_auto", "net_mode", "services",
        ):
            self.assertIn(key, data)
        self.assertNotIn("wb", data)

        self.assertEqual((data["ma"], data["su"], data["st"], data["sp"]), (215, 102, 414, 24.6))
        self.assertEqual(data["fast"], {
            "exists": True, "remark": "PL-Fast", "country": "PL",
            "limited": False, "no_yt_ads": False, "ms": 205, "mbps": 42.5,
        })
        self.assertTrue(data["xray_all"])
        self.assertTrue(data["xray_all_auto"])
        self.assertEqual(data["pgw"], 1.1)
        self.assertEqual(data["pext"], 44.5)
        self.assertEqual(len(data["devices"]), 3)
        self.assertEqual(data["devices"][0], {"name": "PC", "ip": "192.168.0.100", "mac": "aa:bb:cc:dd:ee:01", "online": True, "bypass": False, "is_gw": False})
        self.assertEqual(data["devices"][1], {"name": "Роутер", "ip": "192.168.0.1", "mac": "04:ba:d6:00:00:01", "online": True, "bypass": False, "is_gw": True})
        self.assertEqual(data["devices"][2]["mac"], "aa:bb:cc:dd:ee:02")
        self.assertTrue(data["devices"][2]["bypass"])
        self.assertFalse(data["devices"][2]["online"])
        self.assertFalse(data["devices"][2]["is_gw"])

        hc_api = pi_dash.HistoryCollector(window_ticks=15, maxlen=120)
        hc_api.push(11.2, 49.8, 54.6, ts=1700000000, rx=3.14, tx=0.72, vrx=1.5, vtx=0.3, pgw=0.9, pext=38.2)
        with mock.patch.object(pi_dash, "_history", hc_api), \
             mock.patch.object(pi_dash, "DASH_REQUIRE_AUTH_GET", False):
            hh = self._make_get_handler("/api/history")
            hh.do_GET()
        self.assertEqual(hh._status, 200)
        self.assertEqual(hh._resp_headers.get("x-frame-options"), "DENY")
        self.assertIn("no-store", hh._resp_headers.get("cache-control", ""))
        hdata = json.loads(hh.wfile.getvalue().decode("utf-8"))
        self.assertEqual(
            hdata,
            {
                "step": 30,
                "points": [{
                    "ts": 1700000000, "cpu": 11.2, "temp": 49.8, "ram": 54.6,
                    "rx": 3.14, "tx": 0.72, "vrx": 1.5, "vtx": 0.3, "pgw": 0.9, "pext": 38.2,
                }],
            },
        )

    def test_post_bypass_auth_validation_lock_and_success(self):
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()

        # 401 without PIN
        h401 = self._make_post_handler("/bypass", pin=None, body=b'{"mac":"aa:bb:cc:dd:ee:ff","enable":true}')
        h401.do_POST()
        self.assertEqual(h401._status, 401)
        self.assertEqual(h401._resp_headers.get("x-frame-options"), "DENY")

        pin = pi_dash._get_dash_pin()
        # 400 on bad MAC or non-bool enable or bad JSON
        for bad_body in (
            b"not-json",
            b'{"mac":"invalid","enable":true}',
            b'{"mac":"aa:bb:cc:dd:ee:ff","enable":"yes"}',
            b'{"mac":"aa-bb-cc-dd-ee-ff","enable":true}',
        ):
            h400 = self._make_post_handler("/bypass", pin=pin, body=bad_body)
            h400.do_POST()
            self.assertEqual(h400._status, 400, msg=bad_body)
            self.assertEqual(h400._resp_headers.get("x-frame-options"), "DENY")

        # 409 when _bypass_lock is held
        pi_dash._bypass_lock.acquire()
        try:
            with mock.patch.object(pi_dash, "_get_gateway_mac", return_value="04:ba:d6:00:00:01"):
                h409 = self._make_post_handler("/bypass", pin=pin, body=b'{"mac":"aa:bb:cc:dd:ee:ff","enable":true}')
                h409.do_POST()
            self.assertEqual(h409._status, 409)
        finally:
            pi_dash._bypass_lock.release()

        # 200 on valid request -> calls bot_ext.set_bypass_mac and invalidates cache
        with pi_dash._cache_lock:
            pi_dash._cache["ts"] = 999999.0
        with mock.patch.object(pi_dash, "_get_gateway_mac", return_value="04:ba:d6:00:00:01"), \
             mock.patch.object(bot_ext, "set_bypass_mac", return_value=(True, True, "Напрямую (мимо VPN)")) as m_set:
            h200 = self._make_post_handler("/bypass", pin=pin, body=b'{"mac":"AA:BB:CC:DD:EE:FF","enable":true}')
            h200.do_POST()
        self.assertEqual(h200._status, 200)
        self.assertEqual(h200._resp_headers.get("x-frame-options"), "DENY")
        m_set.assert_called_once_with("aa:bb:cc:dd:ee:ff", True)
        body = json.loads(h200.wfile.getvalue().decode("utf-8"))
        self.assertEqual(body, {"ok": True, "mac": "aa:bb:cc:dd:ee:ff", "bypass": True, "info": "Напрямую (мимо VPN)"})
        with pi_dash._cache_lock:
            self.assertLess(pi_dash._cache["ts"], 0)

    def test_set_bypass_mac_explicit_and_rollback(self):
        mac = "aa:bb:cc:dd:ee:11"
        stored = set()
        with mock.patch.object(bot_ext, "_bypass_file_lock", mock.MagicMock()), \
             mock.patch.object(bot_ext, "_read_bypass_macs_unlocked", side_effect=lambda: set(stored)), \
             mock.patch.object(bot_ext, "_write_bypass_macs_unlocked", side_effect=lambda s: (stored.clear(), stored.update(s))) as m_wr, \
             mock.patch.object(bot_ext, "_sync_bypass_mac_iptables", return_value=(True, "")):
            ok1, cur1, _ = bot_ext.set_bypass_mac(mac, True)
            self.assertEqual((ok1, cur1), (True, True))
            self.assertIn(mac, stored)
            # Re-enabling same MAC is idempotent (no rewrite)
            m_wr.reset_mock()
            ok2, cur2, _ = bot_ext.set_bypass_mac(mac, True)
            self.assertEqual((ok2, cur2), (True, True))
            m_wr.assert_not_called()

        # Failure in iptables rolls back bypass set
        with mock.patch.object(bot_ext, "_bypass_file_lock", mock.MagicMock()), \
             mock.patch.object(bot_ext, "_read_bypass_macs_unlocked", side_effect=lambda: set(stored)), \
             mock.patch.object(bot_ext, "_write_bypass_macs_unlocked", side_effect=lambda s: (stored.clear(), stored.update(s))), \
             mock.patch.object(bot_ext, "_sync_bypass_mac_iptables", return_value=(False, "xtables fail")):
            ok3, cur3, err3 = bot_ext.set_bypass_mac(mac, False)
        self.assertFalse(ok3)
        self.assertTrue(cur3)
        self.assertIn(mac, stored)
        self.assertIn("xtables fail", err3)

    def test_offline_bypass_device_reads_ip_key_and_xray_all_strict_bool_and_404(self):
        with mock.patch.object(bot_ext, "load_devices", return_value={"aa:bb:cc:dd:ee:99": {"name": "TV", "ip": "192.168.0.75"}}), \
             mock.patch.object(bot_ext, "get_bypass_macs", return_value={"aa:bb:cc:dd:ee:99"}), \
             mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext, "read_ip_neigh", return_value=[]):
            devices, _ = pi_dash._collect_devices()
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["ip"], "192.168.0.75")
        self.assertTrue(devices[0]["bypass"])
        self.assertFalse(devices[0]["online"])

        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()
        pin = pi_dash._get_dash_pin()

        # Non-bool enable or bad JSON in POST /xray_all -> 400
        for bad_body in (b'{"enable":"false"}', b'{"enable":1}', b"not-json"):
            h400 = self._make_post_handler("/xray_all", pin=pin, body=bad_body)
            h400.do_POST()
            self.assertEqual(h400._status, 400, msg=bad_body)
            self.assertEqual(h400._resp_headers.get("x-frame-options"), "DENY")

        # Unknown POST path -> 404 instead of 204
        h404 = self._make_post_handler("/unknown_endpoint", pin=pin)
        h404.do_POST()
        self.assertEqual(h404._status, 404)
        self.assertEqual(h404._resp_headers.get("x-frame-options"), "DENY")

    def test_post_routes_table_complete_and_404(self):
        expected_paths = {
            "/api/service/restart",
            "/api/system/reboot",
            "/api/updates/check",
            "/api/net_top",
            "/wg_profile",
            "/p2p_block",
            "/api/logs",
            "/change_pin",
            "/bypass",
            "/ag_pause",
            "/probe",
            "/restart",
            "/routes",
            "/xray_all",
            "/dns",
        }
        self.assertEqual(set(pi_dash.H._POST_ROUTES.keys()), expected_paths)
        self.assertEqual(len(pi_dash.H._POST_ROUTES), 15)
        for path, handler_name in pi_dash.H._POST_ROUTES.items():
            self.assertIsInstance(handler_name, str, msg=path)
            handler = getattr(pi_dash.H, handler_name, None)
            self.assertTrue(callable(handler), msg=f"{path} -> {handler_name}")

        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()
        pin = pi_dash._get_dash_pin()
        h404 = self._make_post_handler("/api/nonexistent", pin=pin)
        h404.do_POST()
        self.assertEqual(h404._status, 404)
        self.assertEqual(json.loads(h404.wfile.getvalue().decode("utf-8")), {"error": "Not Found"})

    def test_pi_dash_service_limits(self):
        svc_path = os.path.join(REPO_ROOT, "etc", "systemd", "system", "pi-dash.service")
        with open(svc_path, encoding="utf-8") as f:
            txt = f.read()
        self.assertIn("Environment=MALLOC_ARENA_MAX=2", txt)
        self.assertIn("MemoryHigh=72M", txt)
        self.assertIn("MemoryMax=96M", txt)

    def test_post_change_pin_auth_validation_lock_atomic_write_and_memory_update(self):
        orig_pin = pi_dash._get_dash_pin()
        try:
            with pi_dash._pin_fail_lock:
                pi_dash._pin_fails.clear()
            pi_dash._set_dash_pin("OldP!n1")

            with tempfile.TemporaryDirectory() as tmpdir:
                env_path = os.path.join(tmpdir, "pi-dash")
                with open(env_path, "w", encoding="utf-8") as f:
                    f.write("# comment line\nOTHER_VAR=keep_me\nDASH_PIN=OldP!n1\nSECOND=42\n")

                stderr_buf = io.StringIO()
                with mock.patch.object(pi_dash, "DASH_ENV_FILE", env_path), \
                     mock.patch.object(pi_dash.sys, "stderr", stderr_buf):
                    # 401 when X-Auth-Token is wrong
                    h_tok = self._make_post_handler(
                        "/change_pin",
                        pin="WrongTok",
                        body=json.dumps({"current_pin": "OldP!n1", "new_pin": "NewP!n2"}).encode("utf-8"),
                        ip="192.168.0.210",
                    )
                    h_tok.do_POST()
                    self.assertEqual(h_tok._status, 401)
                    self.assertEqual(h_tok._resp_headers.get("x-frame-options"), "DENY")

                    # 401 when current_pin is wrong (even with valid X-Auth-Token)
                    h_cur = self._make_post_handler(
                        "/change_pin",
                        pin="OldP!n1",
                        body=json.dumps({"current_pin": "WrongCur", "new_pin": "NewP!n2"}).encode("utf-8"),
                        ip="192.168.0.211",
                    )
                    h_cur.do_POST()
                    self.assertEqual(h_cur._status, 401)
                    self.assertEqual(h_cur._resp_headers.get("x-frame-options"), "DENY")

                    # Rate-limit counts wrong current_pin attempts
                    for _ in range(4):
                        hr = self._make_post_handler(
                            "/change_pin",
                            pin="OldP!n1",
                            body=json.dumps({"current_pin": "BadTry", "new_pin": "NewP!n2"}).encode("utf-8"),
                            ip="192.168.0.211",
                        )
                        hr.do_POST()
                        self.assertEqual(hr._status, 401)
                    h429 = self._make_post_handler(
                        "/change_pin",
                        pin="OldP!n1",
                        body=json.dumps({"current_pin": "OldP!n1", "new_pin": "NewP!n2"}).encode("utf-8"),
                        ip="192.168.0.211",
                    )
                    h429.do_POST()
                    self.assertEqual(h429._status, 429)

                    # 400 on invalid JSON / non-string / short / too long / unsafe chars
                    bad_pins = [
                        "ab",
                        "a" * 33,
                        "ab cd",
                        "ab\ncd",
                        "ab'cd",
                        'ab"cd',
                        "ab$cd",
                        "ab`cd",
                        "ab\\cd",
                        "пароль1",
                    ]
                    for bad_body in (
                        b"not-json",
                        b'{"current_pin":123,"new_pin":"NewP!n2"}',
                        b'{"current_pin":"OldP!n1","new_pin":1234}',
                        *[json.dumps({"current_pin": "OldP!n1", "new_pin": bp}).encode("utf-8") for bp in bad_pins],
                    ):
                        h400 = self._make_post_handler("/change_pin", pin="OldP!n1", body=bad_body, ip="192.168.0.212")
                        h400.do_POST()
                        self.assertEqual(h400._status, 400, msg=bad_body)
                        self.assertEqual(h400._resp_headers.get("x-frame-options"), "DENY")

                    # 409 when _pin_lock is busy
                    pi_dash._pin_lock.acquire()
                    try:
                        h409 = self._make_post_handler(
                            "/change_pin",
                            pin="OldP!n1",
                            body=json.dumps({"current_pin": "OldP!n1", "new_pin": "NewP!n2"}).encode("utf-8"),
                            ip="192.168.0.212",
                        )
                        h409.do_POST()
                        self.assertEqual(h409._status, 409)
                    finally:
                        pi_dash._pin_lock.release()

                    # 200 on valid change: atomic write with mode=0o600, root_own=True, preserves neighbors
                    with mock.patch.object(bot_ext, "_atomic_write", wraps=bot_ext._atomic_write) as m_aw:
                        h200 = self._make_post_handler(
                            "/change_pin",
                            pin="OldP!n1",
                            body=json.dumps({"current_pin": "OldP!n1", "new_pin": "NewP!n2_ok"}).encode("utf-8"),
                            ip="192.168.0.212",
                        )
                        h200.do_POST()
                    self.assertEqual(h200._status, 200)
                    self.assertEqual(json.loads(h200.wfile.getvalue().decode("utf-8")), {"ok": True})
                    m_aw.assert_called_once()
                    _, aw_kwargs = m_aw.call_args
                    self.assertEqual(aw_kwargs.get("mode"), 0o600)
                    self.assertTrue(aw_kwargs.get("root_own"))

                    with open(env_path, encoding="utf-8") as f:
                        updated = f.read()
                    self.assertEqual(updated, "# comment line\nOTHER_VAR=keep_me\nDASH_PIN=NewP!n2_ok\nSECOND=42\n")
                    if os.name == "posix":
                        self.assertEqual(stat.S_IMODE(os.stat(env_path).st_mode), 0o600)

                    # Memory updated immediately: old PIN -> 401, new PIN -> passes auth (404 on unknown route)
                    h_old = self._make_post_handler("/unknown_after_change", pin="OldP!n1", ip="192.168.0.213")
                    h_old.do_POST()
                    self.assertEqual(h_old._status, 401)
                    h_new = self._make_post_handler("/unknown_after_change", pin="NewP!n2_ok", ip="192.168.0.214")
                    h_new.do_POST()
                    self.assertEqual(h_new._status, 404)

                # Never log any PIN value to stderr
                err_txt = stderr_buf.getvalue()
                for secret in ("OldP!n1", "NewP!n2_ok", "WrongTok", "WrongCur", "BadTry", "NewP!n2"):
                    self.assertNotIn(secret, err_txt)

                # Append DASH_PIN when missing in env file
                env_missing = os.path.join(tmpdir, "pi-dash-no-key")
                with open(env_missing, "w", encoding="utf-8") as f:
                    f.write("FOO=bar\n")
                pi_dash._update_dash_env_pin(env_missing, "Added99!")
                with open(env_missing, encoding="utf-8") as f:
                    self.assertEqual(f.read(), "FOO=bar\nDASH_PIN=Added99!\n")
        finally:
            pi_dash._set_dash_pin(orig_pin)
            with pi_dash._pin_fail_lock:
                pi_dash._pin_fails.clear()

    def test_html_has_no_external_cdn_and_pin_still_required(self):
        h = self._make_get_handler("/")
        h.do_GET()
        html = h.wfile.getvalue().decode("utf-8")
        style_css = _dash_static_text("style.css")
        theme_js = _dash_static_text("theme.js")
        app_js = _dash_static_text("app.js")
        bundle = "\n".join((html, style_css, theme_js, app_js))
        self.assertEqual(h._status, 200)
        self.assertEqual(h._resp_headers.get("x-frame-options"), "DENY")
        self.assertIsNone(re.search(r"<script>(.*?)</script>", html, re.S))
        self.assertIsNone(re.search(r"<style\b[^>]*>.*?</style>", html, re.S | re.I))
        for ver_link in (
            r'<script src="/theme\.js\?v=[0-9a-f]{8}"></script>',
            r'<link rel="stylesheet" href="/style\.css\?v=[0-9a-f]{8}">',
            r'<script src="/app\.js\?v=[0-9a-f]{8}"></script>',
        ):
            self.assertRegex(html, ver_link)
        for token in (
            "/api/history", "/bypass", "/xray_all", "/change_pin", "/ag_pause", "/probe",
            "pinmodal", "submitPin", "Сменить PIN", "Выйти", "xallbtn", "xall-off", "xall-on",
            "Состояние шлюза", "Нагрузка, RAM и температура", "RAM (%)", "RAM пик:",
            "hrdot", "schart", "pchart", "hchart", "devlist", "modepill",
            "ZRAM / Swap", "memrb", "memsb", "Шлюз", "Всё через Xray · АВТО", "Штатный (WG)", "Проверка связи",
            "pane-overview", "pane-telemetry", "pane-devices", "pane-system",
            "Ctrl+K", "Shift+T", "data-theme", "tabular-nums", "15м", "1ч", "6ч", "24ч",
            "ov-bottom", "ctl-grid", "sys-bottom", "probemin", "Управление",
            "100% потерь", "execCommand", "AbortController", "isAsciiPin",
            "#confirm-modal{z-index:75}", "overflow-wrap:anywhere", "reauthbtn",
        ):
            self.assertIn(token, bundle)
        for forbidden in ("<pre id=mem>", "/switch_wg", "swbtn", "https://", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "innerText", "id=rstbtn", ".mono{", ".ico-lg{", "--accent-btn:", "--border:", "--border-strong:", "--card:", "--shadow:"):
            self.assertNotIn(forbidden, bundle)
        for fn in _DASH_STATIC_TEXT_FILES:
            txt = _dash_static_text(fn)
            self.assertNotIn("https://", txt, msg=fn)
            self.assertNotIn("http://", txt.replace("http://www.w3.org/2000/svg", ""), msg=fn)
            emojis = [ch for ch in txt if ord(ch) > 0x2600 or (0x1F000 <= ord(ch) <= 0x1FAFF)]
            self.assertEqual(emojis, [], msg=fn)

        hp = self._make_post_handler("/restart", pin="wrong", ip="192.168.0.101")
        hp.do_POST()
        self.assertEqual(hp._status, 401)
        self.assertEqual(hp._resp_headers.get("x-frame-options"), "DENY")

        h_sw = self._make_post_handler("/switch_wg", pin="test-pin-1234", ip="192.168.0.101")
        with mock.patch.object(pi_dash, "_get_dash_pin", return_value="test-pin-1234"):
            h_sw.do_POST()
        self.assertEqual(h_sw._status, 404)
        self.assertEqual(h_sw._resp_headers.get("x-frame-options"), "DENY")

    def test_csp_dup_host_broken_pipe_queue_503_slowloris_and_pin_eviction(self):
        import http.client
        import socket
        import threading
        import time as _time
        import re as _re

        scripts = _re.findall(r"<script>(.*?)</script>", pi_dash.P, _re.S)
        self.assertEqual(len(scripts), 0)
        expected_csp = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        # 1) CSP header present on /, /api, 404, 403
        for p in ("/", "/nope"):
            hg = self._make_get_handler(p)
            hg.do_GET()
            self.assertEqual(hg._resp_headers.get("content-security-policy"), expected_csp)

        # 2) Duplicate Host and missing Host -> 403 via HTTPMessage.get_all
        dup_hdrs = http.client.HTTPMessage()
        dup_hdrs.add_header("Host", "192.168.0.2:8888")
        dup_hdrs.add_header("Host", "evil.com")
        h_dup = self._make_get_handler("/api")
        h_dup.headers = dup_hdrs
        h_dup.do_GET()
        self.assertEqual(h_dup._status, 403)
        self.assertEqual(h_dup._resp_headers.get("content-security-policy"), expected_csp)

        empty_hdrs = http.client.HTTPMessage()
        h_nohost = self._make_get_handler("/api")
        h_nohost.headers = empty_hdrs
        h_nohost.do_GET()
        self.assertEqual(h_nohost._status, 403)

        # 3) BrokenPipeError / ConnectionResetError suppressed cleanly
        class _BoomWriter:
            def __init__(self, exc):
                self._exc = exc
            def write(self, _data):
                raise self._exc
            def flush(self):
                pass

        for exc in (BrokenPipeError("gone"), ConnectionResetError("reset")):
            hb = self._make_get_handler("/")
            hb.wfile = _BoomWriter(exc)
            hb.do_GET()
            self.assertTrue(hb.close_connection)
            hj = self._make_get_handler("/api")
            hj.wfile = _BoomWriter(exc)
            hj._send_json({"ok": True})
            self.assertTrue(hj.close_connection)

        # 4) request_queue_size == 16 and busy 503 uses timeout <= 0.1s and swallows TimeoutError
        self.assertEqual(pi_dash.ThreadedDashServer.request_queue_size, 16)
        srv_mock = pi_dash.ThreadedDashServer.__new__(pi_dash.ThreadedDashServer)
        req_mock = mock.Mock()
        req_mock.sendall.side_effect = TimeoutError("slow client")
        srv_mock.shutdown_request = mock.Mock()
        held = [pi_dash.ThreadedDashServer._req_sem.acquire(blocking=False) for _ in range(8)]
        try:
            self.assertTrue(all(held))
            srv_mock.process_request(req_mock, ("192.168.0.10", 50000))
            self.assertLessEqual(req_mock.settimeout.call_args[0][0], 0.1)
            srv_mock.shutdown_request.assert_called_once_with(req_mock)
        finally:
            for ok in held:
                if ok:
                    pi_dash.ThreadedDashServer._req_sem.release()

        # 5) Slowloris total deadline, >64 header lines (431), >8KB headers (431), and leftover POST body
        # 5a) Header count and byte limits via _read_request_head
        many_hdrs = b"GET / HTTP/1.1\r\n" + b"".join(f"X-H{i}: 1\r\n".encode() for i in range(65)) + b"\r\n"
        self.assertEqual(pi_dash._read_request_head(None, io.BytesIO(many_hdrs), _time.monotonic() + 2.0)[2], "too_many_headers")
        big_hdr = b"GET / HTTP/1.1\r\nX-Big: " + (b"a" * 8200) + b"\r\n\r\n"
        self.assertEqual(pi_dash._read_request_head(None, io.BytesIO(big_hdr), _time.monotonic() + 2.0)[2], "too_large")
        # 5b) Body arriving in same packet as headers is preserved in leftover
        combo = b"POST /x HTTP/1.1\r\nHost: 127.0.0.1:8888\r\nContent-Length: 7\r\n\r\n{\"a\":1}"
        head, leftover, err = pi_dash._read_request_head(None, io.BytesIO(combo), _time.monotonic() + 2.0)
        self.assertEqual(err, "")
        self.assertEqual(head[0], b"POST /x HTTP/1.1\r\n")
        self.assertEqual(leftover, b"{\"a\":1}")
        pr = pi_dash._PrefixReader(leftover, io.BytesIO(b""))
        self.assertEqual(pr.read(7), b"{\"a\":1}")
        # 5c) Real socket trickle stops at total deadline even though bytes keep arriving
        if hasattr(socket, "socketpair"):
            s_srv, s_cli = socket.socketpair()
            stop_ev = threading.Event()

            def _trickle():
                try:
                    s_cli.sendall(b"GET / HTTP/1.1\r\n")
                    for _ in range(20):
                        if stop_ev.is_set():
                            break
                        s_cli.sendall(b"X")
                        _time.sleep(0.05)
                except OSError:
                    pass

            tr = threading.Thread(target=_trickle, daemon=True)
            tr.start()
            t0 = _time.monotonic()
            try:
                _, _, t_err = pi_dash._read_request_head(s_srv, s_srv.makefile("rb"), t0 + 0.25)
                elapsed = _time.monotonic() - t0
            finally:
                stop_ev.set()
                s_srv.close()
                s_cli.close()
                tr.join(timeout=1.0)
            self.assertEqual(t_err, "timeout")
            self.assertLess(elapsed, 0.8)

        # 6) _pin_fails eviction: pops expired first, then unblocked, keeps active 429 blocked IPs
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()
            now_m = 1000.0
            for i in range(254):
                pi_dash._pin_fails[f"10.0.0.{i}"] = {"count": 0, "blocked_until": now_m + 300.0, "last_ts": now_m}
            pi_dash._pin_fails["10.0.1.1"] = {"count": 1, "blocked_until": 0.0, "last_ts": now_m - 10.0}
            pi_dash._pin_fails["10.0.1.2"] = {"count": 0, "blocked_until": now_m - 1.0, "last_ts": now_m - 50.0}
        with mock.patch.object(pi_dash.time, "monotonic", return_value=now_m):
            pi_dash._record_pin_failure("10.0.2.1")
        with pi_dash._pin_fail_lock:
            self.assertNotIn("10.0.1.2", pi_dash._pin_fails)  # expired removed first
            self.assertIn("10.0.1.1", pi_dash._pin_fails)
            self.assertIn("10.0.0.0", pi_dash._pin_fails)
            self.assertEqual(len(pi_dash._pin_fails), 256)
        with mock.patch.object(pi_dash.time, "monotonic", return_value=now_m + 1.0):
            pi_dash._record_pin_failure("10.0.2.2")
        with pi_dash._pin_fail_lock:
            self.assertNotIn("10.0.1.1", pi_dash._pin_fails)  # unblocked removed next, NOT active 429s
            self.assertIn("10.0.0.0", pi_dash._pin_fails)
            self.assertEqual(len(pi_dash._pin_fails), 256)
            pi_dash._pin_fails.clear()

    def test_bypass_rejects_zero_broadcast_and_multicast_macs(self):
        bad_macs = (
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "FF:FF:FF:FF:FF:FF",
            "01:00:5e:00:00:01",
            "33:33:00:00:00:01",
            "11:22:33:44:55:66",
        )
        for bad in bad_macs:
            self.assertFalse(bot_ext.is_valid_unicast_mac(bad), msg=bad)
            self.assertEqual(bot_ext.norm_mac(bad), "", msg=bad)
            self.assertFalse(bot_ext.set_bypass_mac(bad, True)[0], msg=bad)
            self.assertFalse(bot_ext.toggle_bypass_mac(bad)[0], msg=bad)

        for good in ("02:11:22:33:44:55", "aa:bb:cc:dd:ee:ff", "04:ba:d6:00:00:01"):
            self.assertTrue(bot_ext.is_valid_unicast_mac(good), msg=good)
            self.assertEqual(bot_ext.norm_mac(good), good, msg=good)

        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()
        pin = pi_dash._get_dash_pin()
        for bad in bad_macs:
            h400 = self._make_post_handler("/bypass", pin=pin, body=json.dumps({"mac": bad, "enable": True}).encode("utf-8"))
            h400.do_POST()
            self.assertEqual(h400._status, 400, msg=bad)

    def test_bypass_gateway_mac_blocks_enable_allows_disable(self):
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()
        pin = pi_dash._get_dash_pin()
        gw_mac = "04:ba:d6:00:00:01"
        with mock.patch.object(pi_dash, "_get_gateway_mac", return_value=gw_mac), \
             mock.patch.object(bot_ext, "set_bypass_mac", return_value=(True, False, "Через VPN")) as m_set:
            h_on = self._make_post_handler("/bypass", pin=pin, body=json.dumps({"mac": gw_mac, "enable": True}).encode("utf-8"))
            h_on.do_POST()
            self.assertEqual(h_on._status, 400)
            m_set.assert_not_called()

            h_off = self._make_post_handler("/bypass", pin=pin, body=json.dumps({"mac": gw_mac, "enable": False}).encode("utf-8"))
            h_off.do_POST()
            self.assertEqual(h_off._status, 200)
            m_set.assert_called_once_with(gw_mac, False)
            body = json.loads(h_off.wfile.getvalue().decode("utf-8"))
            self.assertEqual(body, {"ok": True, "mac": gw_mac, "bypass": False, "info": "Через VPN"})

    def test_ping_loop_fixed_interval_schedule(self):
        mono_vals = iter([100.0, 104.0, 130.0, 165.0])
        sleeps = []

        def fake_mono():
            return next(mono_vals)

        def fake_sleep(sec):
            sleeps.append(sec)
            if len(sleeps) >= 1:
                raise StopIteration()

        with mock.patch.object(pi_dash.time, "monotonic", side_effect=fake_mono), \
             mock.patch.object(pi_dash, "probe_pings", return_value=(1.0, 20.0)), \
             mock.patch.object(pi_dash.time, "sleep", side_effect=fake_sleep):
            with self.assertRaises(StopIteration):
                pi_dash.ping_loop()
        self.assertEqual(sleeps, [26.0])

        # Slow probe (> 30 s) must NOT sleep negatively or burst
        mono_slow = iter([200.0, 235.0, 235.0])
        sleeps_slow = []

        def fake_probe_slow():
            if len(sleeps_slow) == 0 and fake_probe_slow.calls >= 1:
                raise StopIteration()
            fake_probe_slow.calls += 1
            return (1.0, 20.0)

        fake_probe_slow.calls = 0
        with mock.patch.object(pi_dash.time, "monotonic", side_effect=lambda: next(mono_slow)), \
             mock.patch.object(pi_dash, "probe_pings", side_effect=fake_probe_slow), \
             mock.patch.object(pi_dash.time, "sleep", side_effect=lambda s: sleeps_slow.append(s)):
            with self.assertRaises(StopIteration):
                pi_dash.ping_loop()
        self.assertEqual(sleeps_slow, [])

    def test_parse_wg_summary_multi_peer_aggregates_and_picks_freshest_hs(self):
        sample = (
            "interface: wg0\n"
            "  public key: PUB_IF\n"
            "  private key: PRIV_IF\n\n"
            "peer: PEER_1\n"
            "  endpoint: 198.51.100.1:51820\n"
            "  latest handshake: 5 minutes, 10 seconds ago\n"
            "  transfer: 1.50 GiB received, 100.00 MiB sent\n\n"
            "peer: PEER_2\n"
            "  endpoint: 198.51.100.2:51820\n"
            "  latest handshake: 25 seconds ago\n"
            "  transfer: 512.00 MiB received, 25.00 MiB sent\n\n"
            "peer: PEER_3\n"
            "  latest handshake: (none)\n"
        )
        res = pi_dash.parse_wg_summary(sample)
        self.assertEqual(
            res,
            {
                "active": True,
                "handshake": "25 seconds ago",
                "rx_total": "2.00 GiB",
                "tx_total": "125.00 MiB",
            },
        )
        s = json.dumps(res)
        for leak in ("PUB_IF", "PRIV_IF", "PEER_1", "PEER_2", "PEER_3", "198.51.100.1", "198.51.100.2"):
            self.assertNotIn(leak, s)

    def test_adguard_status_on_iptables_timeout_and_pause_file(self):
        with pi_dash._cache_lock:
            saved = pi_dash._clone_cache_snap(pi_dash._cache)
        try:
            def _run_refresh(nat_out, svc_out):
                with mock.patch.object(bot_ext, "_run_out", side_effect=lambda cmd, timeout=5: (
                    nat_out if (cmd[0] == "iptables") else (svc_out if cmd[:2] == ["systemctl", "is-active"] else "")
                )), \
                     mock.patch.object(pi_dash.sp, "run", return_value=mock.Mock(stdout="throttled=0x0\n")), \
                     mock.patch.object(pi_dash, "_collect_ai_tg_status", return_value={"ai": {"mode": "best", "node": "", "limited": False}, "tg": {"mode": "xray", "nodes": [], "limited": False}, "fast": None, "xray_all": False, "xray_all_auto": False}), \
                     mock.patch.object(pi_dash, "_collect_devices", return_value=([], [])):
                    pi_dash._invalidate_cache()
                    pi_dash.refresh_cache()
                    with pi_dash._cache_lock:
                        return pi_dash._cache["ag"]

            # Active AdGuard + empty iptables (timeout) -> must NOT claim "Активен"
            self.assertEqual(_run_refresh("", "active\nactive\nactive\nactive\nactive\nactive\n"), "Неизвестно")
            # Stopped AdGuard -> "Остановлен"
            self.assertEqual(_run_refresh("-P PREROUTING ACCEPT\n", "active\ninactive\nactive\nactive\nactive\nactive\n"), "Остановлен")
            # Paused DNAT rule -> "Пауза"
            self.assertEqual(_run_refresh("-A PREROUTING -i eth0 -p udp --dport 53 -j DNAT --to-destination 8.8.8.8:53\n", "active\nactive\nactive\nactive\nactive\nactive\n"), "Пауза")
            # Healthy active -> "Активен"
            self.assertEqual(_run_refresh("-P PREROUTING ACCEPT\n", "active\nactive\nactive\nactive\nactive\nactive\n"), "Активен")

            # _read_ag_pause_until
            with tempfile.TemporaryDirectory() as tmpdir:
                pfile = os.path.join(tmpdir, "ag-pause.ts")
                self.assertEqual(pi_dash._read_ag_pause_until(pfile), 0)
                with open(pfile, "w", encoding="utf-8") as f:
                    f.write("100\n")
                self.assertEqual(pi_dash._read_ag_pause_until(pfile), 0)
                future_ts = int(pi_dash.time.time()) + 600
                with open(pfile, "w", encoding="utf-8") as f:
                    f.write(f"{future_ts}\n")
                self.assertEqual(pi_dash._read_ag_pause_until(pfile), future_ts)
        finally:
            with pi_dash._cache_lock:
                pi_dash._cache.update(saved)

    def test_server_header_hides_python_version(self):
        h = pi_dash.H.__new__(pi_dash.H)
        self.assertEqual(h.version_string(), "pi-dash")
        self.assertNotIn("Python", h.version_string())
        self.assertNotIn("BaseHTTP", h.version_string())

    def test_placeholder_pin_rejected_at_startup_and_validation(self):
        import subprocess
        env = dict(os.environ)
        env["DASH_PIN"] = "your_pin_here"
        proc = subprocess.run(
            [sys.executable, "-c", f"import sys; sys.path.insert(0, {OPT_DIR!r}); import importlib.util; s=importlib.util.spec_from_file_location('pd_bad', {os.path.join(OPT_DIR, 'pi-dash.py')!r}); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)"],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("DASH_PIN", proc.stderr)
        ok, _ = pi_dash._validate_new_pin("your_pin_here")
        self.assertFalse(ok)
        ok2, _ = pi_dash._validate_new_pin("YOUR_PIN_HERE")
        self.assertFalse(ok2)

    def test_pin_fails_ttl_decay_for_unblocked_attempts(self):
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()
        ip = "192.168.0.222"
        with mock.patch.object(pi_dash.time, "monotonic", return_value=100.0):
            for _ in range(4):
                pi_dash._record_pin_failure(ip)
        with pi_dash._pin_fail_lock:
            self.assertEqual(pi_dash._pin_fails[ip]["count"], 4)
        # After > 300 s without new errors, _record_pin_failure resets count to 0 before incrementing -> 1 (not 429!)
        with mock.patch.object(pi_dash.time, "monotonic", return_value=450.0):
            pi_dash._record_pin_failure(ip)
            self.assertEqual(pi_dash._pin_retry_after(ip), 0)
        with pi_dash._pin_fail_lock:
            self.assertEqual(pi_dash._pin_fails[ip]["count"], 1)
        # _pin_retry_after cleans up stale unblocked entry after > 300 s
        with mock.patch.object(pi_dash.time, "monotonic", return_value=800.0):
            self.assertEqual(pi_dash._pin_retry_after(ip), 0)
        with pi_dash._pin_fail_lock:
            self.assertNotIn(ip, pi_dash._pin_fails)

    def test_post_ag_pause_auth_validation_lock_ipc_and_errors(self):
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()
        pin = pi_dash._get_dash_pin()

        # 401 without PIN
        h401 = self._make_post_handler("/ag_pause", pin=None, body=b'{"minutes":15}')
        h401.do_POST()
        self.assertEqual(h401._status, 401)

        # 400 on bad payloads
        for bad in (b"not-json", b"{}", b'{"minutes":10}', b'{"minutes":true}', b'{"minutes":"15"}', b'{"minutes":-1}'):
            h400 = self._make_post_handler("/ag_pause", pin=pin, body=bad)
            h400.do_POST()
            self.assertEqual(h400._status, 400, msg=bad)

        # 409 when busy
        pi_dash._ag_pause_lock.acquire()
        try:
            h409 = self._make_post_handler("/ag_pause", pin=pin, body=b'{"minutes":15}')
            h409.do_POST()
            self.assertEqual(h409._status, 409)
        finally:
            pi_dash._ag_pause_lock.release()

        # 200 forwarding to ctl_request
        with mock.patch.object(bot_ext, "ctl_request", return_value=(200, {"ok": True, "ag_pause_until": 1800000900, "info": "AdGuard на паузе (15 мин)."})) as m_ctl:
            h200 = self._make_post_handler("/ag_pause", pin=pin, body=b'{"minutes":15}')
            h200.do_POST()
        self.assertEqual(h200._status, 200)
        m_ctl.assert_called_once_with({"action": "ag_pause", "minutes": 15}, timeout=35.0)
        self.assertEqual(json.loads(h200.wfile.getvalue().decode("utf-8"))["ag_pause_until"], 1800000900)

        # 503 when tg-bot socket missing, 504 on timeout, 502 on unexpected error
        with mock.patch.object(bot_ext, "ctl_request", side_effect=FileNotFoundError):
            h503 = self._make_post_handler("/ag_pause", pin=pin, body=b'{"minutes":0}')
            h503.do_POST()
        self.assertEqual(h503._status, 503)

        with mock.patch.object(bot_ext, "ctl_request", side_effect=TimeoutError):
            h504 = self._make_post_handler("/ag_pause", pin=pin, body=b'{"minutes":30}')
            h504.do_POST()
        self.assertEqual(h504._status, 504)

        with mock.patch.object(bot_ext, "ctl_request", side_effect=OSError("boom")):
            h502 = self._make_post_handler("/ag_pause", pin=pin, body=b'{"minutes":60}')
            h502.do_POST()
        self.assertEqual(h502._status, 502)

    def test_post_probe_auth_lock_and_five_circuits(self):
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()
        pin = pi_dash._get_dash_pin()

        h401 = self._make_post_handler("/probe", pin=None)
        h401.do_POST()
        self.assertEqual(h401._status, 401)

        pi_dash._probe_lock.acquire()
        try:
            h409 = self._make_post_handler("/probe", pin=pin)
            h409.do_POST()
            self.assertEqual(h409._status, 409)
        finally:
            pi_dash._probe_lock.release()

        def _fake_socks(port, timeout=2.5):
            if port == 10808:
                return (True, 145.0, "HTTP OK")
            return (False, None, "порт закрыт")

        fake_routes = [
            {"id": "route_ru", "name": "Маршрут РФ", "label": "Маршрут РФ", "ok": True, "ms": 5, "code": "OK", "detail": "via eth0"},
            {"id": "route_world", "name": "Маршрут мир", "label": "Маршрут мир", "ok": True, "ms": 6, "code": "OK", "detail": "wg0 + blackhole"},
            {"id": "route_ai", "name": "Маршрут ИИ", "label": "Маршрут ИИ", "ok": True, "ms": 7, "code": "OK", "detail": "ai_ips=25 -> :12345"},
            {"id": "route_ipv6", "name": "Защита IPv6", "label": "Защита IPv6", "ok": True, "ms": 4, "code": "OK", "detail": "fwd=0 + REJECT eth0"},
        ]
        with mock.patch.object(pi_dash, "_probe_dns_udp", return_value=(True, 1.2, "OK")), \
             mock.patch.object(pi_dash, "_probe_wg0_circuit", return_value=(True, 22.5, "handshake 10 seconds ago")), \
             mock.patch.object(pi_dash, "_probe_socks_slot", side_effect=_fake_socks), \
             mock.patch.object(pi_dash, "_probe_http_connect_rtt_ms", return_value=(True, 98.4, "HTTP 200")), \
             mock.patch.object(bot_ext, "probe_routes", return_value=fake_routes):
            h200 = self._make_post_handler("/probe", pin=pin)
            h200.do_POST()
        self.assertEqual(h200._status, 200)
        body = json.loads(h200.wfile.getvalue().decode("utf-8"))
        self.assertTrue(body["ok"])
        self.assertFalse(body["all_ok"])
        self.assertEqual(
            [r["id"] for r in body["results"]],
            ["dns", "wg0", "best", "fast", "tg", "route_ru", "route_world", "route_ai", "route_ipv6"],
        )
        by_id = {r["id"]: r for r in body["results"]}
        self.assertTrue(by_id["best"]["ok"])
        self.assertFalse(by_id["fast"]["ok"])
        for row in body["results"]:
            for key in ("id", "label", "ok", "ms", "detail"):
                self.assertIn(key, row)

    def test_probe_dns_udp_and_http_connect_loopback(self):
        import socket
        import threading

        # UDP DNS fake server
        us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        us.bind(("127.0.0.1", 0))
        uport = us.getsockname()[1]

        def _serve_dns():
            data, addr = us.recvfrom(512)
            # Reply with same txid, QR=1, RCODE=0
            resp = data[:2] + b"\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00" + data[12:]
            us.sendto(resp, addr)

        td = threading.Thread(target=_serve_dns, daemon=True)
        td.start()
        try:
            ok_d, ms_d, det_d = pi_dash._probe_dns_udp("127.0.0.1", uport, timeout=2.0)
        finally:
            us.close()
            td.join(timeout=2)
        self.assertTrue(ok_d)
        self.assertIsNotNone(ms_d)
        self.assertEqual(det_d, "OK")

        # HTTP CONNECT fake server: bare 200 Connection established without TLS handshake must FAIL
        ts = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ts.bind(("127.0.0.1", 0))
        tport = ts.getsockname()[1]
        ts.listen(3)

        def _serve_conn_bare():
            conn, _ = ts.accept()
            with conn:
                conn.recv(256)
                conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")

        tc = threading.Thread(target=_serve_conn_bare, daemon=True)
        tc.start()
        try:
            ok_bare, ms_bare, det_bare = pi_dash._probe_http_connect_rtt_ms(
                "api.telegram.org", 443, proxy_port=tport, timeout=1.0
            )
        finally:
            tc.join(timeout=2)
        self.assertFalse(ok_bare)
        self.assertIsNone(ms_bare)
        self.assertIn(det_bare, ("ошибка TLS", "таймаут", "ошибка соединения"))

        # Completed CONNECT + TLS handshake succeeds and reports post-200 TLS RTT
        def _serve_conn_ok():
            conn, _ = ts.accept()
            with conn:
                conn.recv(256)
                conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                time.sleep(0.06)

        class _FakeTlsCtx:
            def __init__(self, exc=None):
                self.exc = exc
                self.server_hostname = None

            def wrap_socket(self, sock, server_hostname=None):
                self.server_hostname = server_hostname
                if self.exc is not None:
                    raise self.exc
                time.sleep(0.06)
                return sock

        tc_ok = threading.Thread(target=_serve_conn_ok, daemon=True)
        tc_ok.start()
        fake_ctx = _FakeTlsCtx()
        try:
            ok_c, ms_c, det_c = pi_dash._probe_http_connect_rtt_ms(
                "api.telegram.org", 443, proxy_port=tport, timeout=2.0, ssl_context=fake_ctx
            )
        finally:
            tc_ok.join(timeout=2)
        self.assertTrue(ok_c)
        self.assertIsNotNone(ms_c)
        self.assertGreaterEqual(ms_c, 45.0)
        self.assertEqual(det_c, "TLS OK")
        self.assertEqual(fake_ctx.server_hostname, "api.telegram.org")

        # SSLError returns honest failure without RTT
        tc_err = threading.Thread(target=_serve_conn_ok, daemon=True)
        tc_err.start()
        try:
            ok_e, ms_e, det_e = pi_dash._probe_http_connect_rtt_ms(
                "api.telegram.org",
                443,
                proxy_port=tport,
                timeout=2.0,
                ssl_context=_FakeTlsCtx(exc=pi_dash.ssl.SSLError("bad cert")),
            )
        finally:
            ts.close()
            tc_err.join(timeout=2)
        self.assertFalse(ok_e)
        self.assertIsNone(ms_e)
        self.assertEqual(det_e, "ошибка TLS")

    def test_history_collector_two_tier_aggregation_nan_guard_and_288_cap(self):
        hc = pi_dash.HistoryCollector(window_ticks=1, maxlen=120, long_bucket_size=10, long_maxlen=288)
        # First 10 raw points aggregate into 1 long bucket (temp=max, pext=max, others=avg)
        for i in range(10):
            hc.push(
                cpu=10.0 + i,
                temp=45.0 + (20.0 if i == 4 else float(i)),
                ram=float("nan") if i == 2 else 50.0 + i,
                ts=1000 + i * 30,
                rx=float("inf") if i == 1 else 2.0,
                tx=1.0,
                vrx=0.5,
                vtx=0.2,
                pgw=1.0,
                pext=88.5 if i == 7 else 20.0,
            )
        rng_15m, step_15m, pts_15m = hc.query("15m")
        self.assertEqual((rng_15m, step_15m, len(pts_15m)), ("15m", 30, 10))
        # With only 1 long bucket (< 2), 6h/24h keep raw points (no cliff at minute 5)
        self.assertEqual(hc.query("24h")[:2], ("24h", 30))
        self.assertEqual(len(hc.query("24h")[2]), 10)
        # Push second bucket so len(_long_points) == 2
        for i in range(10):
            hc.push(cpu=20.0, temp=46.0, ram=55.0 + i, ts=1300 + i * 30, rx=1.0, tx=1.0, vrx=0.1, vtx=0.1, pgw=1.0, pext=15.0)
        rng_24h, step_24h, pts_24h = hc.query("24h")
        self.assertEqual((rng_24h, step_24h, len(pts_24h)), ("24h", 300, 2))
        b = pts_24h[0]
        self.assertEqual(b["ts"], 1270)
        self.assertEqual(b["temp"], 65.0)   # peak preserved
        self.assertEqual(b["ram"], 59.0)    # peak preserved (max matches raw tier)
        self.assertEqual(b["pext"], 88.5)   # peak preserved
        self.assertEqual(b["cpu"], 14.5)    # average 10..19
        self.assertEqual(b["rx"], 2.0)      # inf ignored
        self.assertIsNotNone(json.dumps(b, allow_nan=False))

        # Before long bucket completes, 6h/24h falls back to raw points (never empty screen)
        hc_fresh = pi_dash.HistoryCollector(window_ticks=1, maxlen=120, long_bucket_size=10, long_maxlen=288)
        hc_fresh.push(cpu=12.0, temp=48.0, ram=51.0, ts=5000)
        self.assertEqual(hc_fresh.query("6h"), ("6h", 30, [{"ts": 5000, "cpu": 12.0, "temp": 48.0, "ram": 51.0, "rx": None, "tx": None, "vrx": None, "vtx": None, "pgw": None, "pext": None}]))

        # Cap at 288 long points and 120 raw points
        hc_cap = pi_dash.HistoryCollector(window_ticks=1, maxlen=120, long_bucket_size=2, long_maxlen=288)
        for i in range(600):
            hc_cap.push(cpu=10.0, temp=40.0, ram=50.0, ts=10000 + i * 30)
        self.assertEqual(len(hc_cap.query("1h")[2]), 120)
        self.assertEqual(len(hc_cap.query("15m")[2]), 30)
        self.assertEqual(len(hc_cap.query("6h")[2]), 72)
        self.assertEqual(len(hc_cap.query("24h")[2]), 288)
        # Unknown range normalizes to 1h
        self.assertEqual(hc_cap.query("99y")[0], "1h")
        self.assertEqual(hc_cap.query("99y")[1], 30)

    def test_api_history_range_param_and_backward_compat(self):
        hc = pi_dash.HistoryCollector(window_ticks=1, maxlen=120, long_bucket_size=2, long_maxlen=288)
        for i in range(160):
            hc.push(cpu=15.0, temp=50.0, ram=52.0, ts=1700000000 + i * 30)
        with mock.patch.object(pi_dash, "_history", hc), \
             mock.patch.object(pi_dash, "DASH_REQUIRE_AUTH_GET", False):
            # Without ?range -> exact legacy keys {"step", "points"}
            h_leg = self._make_get_handler("/api/history")
            h_leg.do_GET()
            d_leg = json.loads(h_leg.wfile.getvalue().decode("utf-8"))
            self.assertEqual(set(d_leg.keys()), {"step", "points"})
            self.assertEqual(d_leg["step"], 30)
            self.assertEqual(len(d_leg["points"]), 120)

            for req_r, exp_r, exp_step, exp_len in (
                ("15m", "15m", 30, 30),
                ("1h", "1h", 30, 120),
                ("6h", "6h", 300, 72),
                ("24h", "24h", 300, 80),
                ("bogus", "1h", 30, 120),
            ):
                hr = self._make_get_handler(f"/api/history?range={req_r}")
                hr.do_GET()
                dr = json.loads(hr.wfile.getvalue().decode("utf-8"))
                self.assertEqual(dr["range"], exp_r, msg=req_r)
                self.assertEqual(dr["step_sec"], exp_step, msg=req_r)
                self.assertEqual(dr["step"], exp_step, msg=req_r)
                self.assertEqual(len(dr["points"]), exp_len, msg=req_r)

    def test_collect_devices_includes_active_dhcp_lease_without_arp(self):
        leases = {
            "aa:bb:cc:dd:ee:11": {
                "mac": "aa:bb:cc:dd:ee:11",
                "ip": "192.168.0.55",
                "hostname": "bedroom-tv",
                "static": False,
            },
            "aa:bb:cc:dd:ee:22": {
                "mac": "aa:bb:cc:dd:ee:22",
                "ip": "192.168.0.60",
                "hostname": "phone-lease",
                "static": False,
            },
        }
        neigh = [
            {"ip": "192.168.0.60", "mac": "aa:bb:cc:dd:ee:22", "state": "REACHABLE", "online": True},
        ]
        with mock.patch.object(bot_ext, "load_devices", return_value={"aa:bb:cc:dd:ee:11": {"name": "Спальня ТВ"}}), \
             mock.patch.object(bot_ext, "get_bypass_macs", return_value={"aa:bb:cc:dd:ee:11"}), \
             mock.patch.object(bot_ext, "_lan_default_route", return_value=("eth0", "192.168.0.1")), \
             mock.patch.object(bot_ext, "_read_agh_leases", return_value=leases), \
             mock.patch.object(bot_ext, "read_ip_neigh", return_value=neigh):
            devices, dl = pi_dash._collect_devices()

        by_mac = {d["mac"]: d for d in devices}
        self.assertIn("aa:bb:cc:dd:ee:11", by_mac)
        self.assertIn("aa:bb:cc:dd:ee:22", by_mac)
        tv = by_mac["aa:bb:cc:dd:ee:11"]
        self.assertEqual(tv["ip"], "192.168.0.55")
        self.assertEqual(tv["name"], "Спальня ТВ")
        self.assertFalse(tv["online"])
        self.assertTrue(tv["bypass"])
        self.assertFalse(tv["is_gw"])
        phone = by_mac["aa:bb:cc:dd:ee:22"]
        self.assertTrue(phone["online"])
        self.assertEqual(phone["name"], "phone-lease")
        self.assertTrue(any("192.168.0.55" in line for line in dl))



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
        # DASH_PIN must not leak to os.environ after module import (order-independent reload check)
        with mock.patch.dict(os.environ, {"DASH_PIN": "9876"}):
            spec = importlib.util.spec_from_file_location("pi_dash_pin_pop_chk", os.path.join(OPT_DIR, "pi-dash.py"))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            self.assertNotIn("DASH_PIN", os.environ)
            self.assertEqual(mod._get_dash_pin(), "9876")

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
        self.assertEqual(csp, pi_dash._build_csp_header(pi_dash.P))
        self.assertEqual(csp, pi_dash._build_csp_header(pi_dash.P_DEMO))
        self.assertEqual(pi_dash.P_BYTES, pi_dash.P.encode("utf-8"))
        self.assertEqual(pi_dash.P_DEMO_BYTES, pi_dash.P_DEMO.encode("utf-8"))
        script_src = re.search(r"script-src ([^;]+)", csp).group(1)
        self.assertEqual(script_src, "'self'")
        self.assertNotIn("'unsafe-inline'", script_src)
        self.assertIn("style-src 'self' 'unsafe-inline'", csp)

        self.assertEqual(re.findall(r"<script>(.*?)</script>", pi_dash.P, re.S), [])
        self.assertEqual(re.findall(r"<script>(.*?)</script>", pi_dash.P_DEMO, re.S), [])
        self.assertEqual(re.findall(r"<style\b[^>]*>.*?</style>", pi_dash.P, re.S | re.I), [])

        # _build_csp_header still hashes inline <script> if passed directly
        sample_inline = "<script>window.__t=1;</script>"
        sample_digest = base64.b64encode(hashlib.sha256(b"window.__t=1;").digest()).decode("ascii")
        inline_csp = pi_dash._build_csp_header(sample_inline)
        self.assertIn(f"script-src 'self' 'sha256-{sample_digest}'", inline_csp)

        # Ensure no inline event handlers, native confirm/alert, or dangerous DOM sinks exist
        html_no_scripts = re.sub(r"<script\b[^>]*>.*?</script>", "", pi_dash.P, flags=re.S | re.I)
        self.assertIsNone(re.search(r"\son[a-z]+\s*=", html_no_scripts, re.I))
        bundle = _dash_bundle()
        for fn in _DASH_STATIC_TEXT_FILES:
            txt = _dash_static_text(fn)
            for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
                self.assertNotIn(sink, txt, msg=f"{sink} in {fn}")
            self.assertIsNone(re.search(r"window\.confirm\b", txt), msg=fn)
            self.assertIsNone(re.search(r"window\.alert\b", txt), msg=fn)
            self.assertIsNone(re.search(r"\bconfirm\s*\(", txt), msg=fn)
            self.assertIsNone(re.search(r"\balert\s*\(", txt), msg=fn)
        self.assertNotIn('getElementById("devmsg")', bundle)
        self.assertIn("«Проверить»", bundle)
        self.assertIn("else if(savedNodes)restoreChildren(btn,savedNodes);", bundle)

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
            h = self._mk_handler("POST", "/bypass", headers=hdr, body=b'{"mac":"02:11:22:00:00:11","enable":true}')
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
             mock.patch.object(pi_dash, "_http_head_rtt_ms", return_value=42.0) as m_http:
            ok_w, ms_w, _ = pi_dash._probe_wg0_circuit()
        self.assertTrue(ok_w)
        self.assertEqual(ms_w, 42.0)
        self.assertEqual(wg_calls, [1])
        self.assertLessEqual(m_http.call_args.kwargs.get("timeout", 99), 2.5)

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
        bundle = _dash_bundle()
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
            self.assertIn(needle, bundle, msg=needle)

    def test_static_assets_headers_versioning_no_auth_and_traversal(self):
        orig_auth_get = pi_dash.DASH_REQUIRE_AUTH_GET
        orig_tls = pi_dash._tls_active
        orig_demo = pi_dash.DASH_HTTP_DEMO
        try:
            pi_dash.DASH_REQUIRE_AUTH_GET = True
            pi_dash._tls_active = True
            pi_dash.DASH_HTTP_DEMO = False
            expected_csp = (
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
            )
            for route, fn, ctype, cc in (
                ("/style.css", "style.css", "text/css; charset=utf-8", "public, max-age=31536000, immutable"),
                ("/theme.js", "theme.js", "application/javascript; charset=utf-8", "public, max-age=31536000, immutable"),
                ("/app.js", "app.js", "application/javascript; charset=utf-8", "public, max-age=31536000, immutable"),
            ):
                hs = _b3_mk_handler("GET", route, headers={"Host": "192.168.0.2:443"}, is_tls=True)
                hs.do_GET()
                self.assertEqual(hs._status, 200, msg=route)
                self.assertEqual(hs._resp_headers.get("content-type"), ctype, msg=route)
                self.assertEqual(hs._resp_headers.get("cache-control"), cc, msg=route)
                self.assertEqual(hs._resp_headers.get("x-frame-options"), "DENY", msg=route)
                self.assertEqual(hs._resp_headers.get("x-content-type-options"), "nosniff", msg=route)
                self.assertEqual(hs._resp_headers.get("referrer-policy"), "no-referrer", msg=route)
                self.assertEqual(hs._resp_headers.get("content-security-policy"), expected_csp, msg=route)
                self.assertNotIn("strict-transport-security", hs._resp_headers, msg=route)
                with open(os.path.join(_DASH_STATIC_DIR, fn), "rb") as f:
                    raw = f.read()
                self.assertEqual(hs._resp_headers.get("content-length"), str(len(raw)), msg=route)
                self.assertEqual(hs.wfile.getvalue(), raw, msg=route)
                ver = hashlib.sha256(raw).hexdigest()[:8]
                self.assertIn(f"{route}?v={ver}", pi_dash.P, msg=route)
                self.assertIn(f"{route}?v={ver}", pi_dash.P_DEMO, msg=route)

            for bad_path in ("/../bot_ext.py", "/pi_dash_static/index.html", "/%2e%2e/bot_ext.py"):
                hb = _b3_mk_handler("GET", bad_path, headers={"Host": "192.168.0.2:443"}, is_tls=True)
                hb.do_GET()
                self.assertEqual(hb._status, 404, msg=bad_path)
            for bad_name in ("../bot_ext.py", "index.html\x00", "unknown.js"):
                with self.assertRaises(ValueError):
                    pi_dash._load_static_bytes(bad_name)
        finally:
            pi_dash.DASH_REQUIRE_AUTH_GET = orig_auth_get
            pi_dash._tls_active = orig_tls
            pi_dash.DASH_HTTP_DEMO = orig_demo

    def test_tls_server_missing_cert_handshake_and_ts_net_origin(self):
        self.assertEqual(pi_dash.DASH_TLS_PORT, 443)
        self.assertNotIn("Strict-Transport-Security", _dash_bundle())
        with open(os.path.join(OPT_DIR, "pi-dash.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertNotIn("Strict-Transport-Security", src)
        for fn in _DASH_STATIC_TEXT_FILES:
            self.assertNotIn("Strict-Transport-Security", _dash_static_text(fn), msg=fn)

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


class _B3FakeHeaders(dict):
    def __init__(self, mapping=None):
        super().__init__()
        self._all = {}
        for k, v in (mapping or {}).items():
            kl = k.lower()
            self[k] = v
            self._all.setdefault(kl, []).append(v)

    def get(self, key, default=None):
        vals = self._all.get(key.lower())
        return vals[0] if vals else default

    def get_all(self, key, failobj=None):
        vals = self._all.get(key.lower())
        return list(vals) if vals is not None else failobj


def _b3_mk_handler(method, path, headers=None, body=b"", is_tls=False, client_ip="192.168.0.150"):
    h = pi_dash.H.__new__(pi_dash.H)
    h.command = method
    h.path = path
    h.client_address = (client_ip, 51234)
    h.request_version = "HTTP/1.1"
    h.close_connection = False
    hdrs = dict(headers or {})
    if body and not any(k.lower() == "content-length" for k in hdrs):
        hdrs["Content-Length"] = str(len(body))
    h.headers = _B3FakeHeaders(hdrs)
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


def _b3_resp_json(h):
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
        with pi_dash._demo_probe_lock:
            pi_dash._demo_probe_last_ts = -999.0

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
            "cpu": 12.5,
            "services": {"wg-quick@wg0": True, "AdGuardHome": True, "xray-ai": True},
            "xray_all": False,
            "xray_all_auto": False,
            "p2p_block": True,
            "wg_info": {"active": True, "handshake": "10 seconds ago", "rx_total": "1 MiB", "tx_total": "2 MiB"},
            "dl": ["Phone (192.168.0.10)"],
            "devices": [{"name": "Phone", "ip": "192.168.0.10", "mac": "aa:bb:cc:dd:ee:01", "online": True, "bypass": True, "is_gw": False}],
            "wg_profile": "main-prof",
            "wg_profiles": ["main-prof", "backup-prof"],
            "ai": {"mode": "best", "node": "DE Frankfurt", "limited": False},
            "tg": {"mode": "xray", "nodes": ["NL-1", "FI-2"], "limited": False},
            "fast": {"exists": True, "remark": "FI Fast", "country": "FI", "limited": False, "no_yt_ads": True, "ms": 50, "mbps": 40.0},
        }
        with mock.patch.object(pi_dash, "dat", return_value=sample_dat) as m_dat:
            hg = _b3_mk_handler("GET", "/api", headers={"Host": "192.168.0.2:8888"}, is_tls=False)
            hg.do_GET()
        self.assertEqual(hg._status, 200)
        m_dat.assert_called_once()
        d = _b3_resp_json(hg)
        self.assertTrue(d.get("http_demo"))
        self.assertEqual(d["t"], 45.0)
        self.assertEqual(d["cpu"], 12.5)
        self.assertEqual(d["services"]["wg-quick@wg0"], True)
        self.assertEqual(d["wg_info"]["active"], True)
        self.assertEqual(d["p2p_block"], True)
        self.assertEqual(d["devices"], [{"name": "Phone", "ip": "192.168.0.10", "mac": "", "online": True, "bypass": True, "is_gw": False}])
        self.assertEqual(d["dl"], ["Phone (192.168.0.10)"])
        self.assertEqual(d["devices_summary"], {"online": 1, "total": 1, "bypass": 1})
        self.assertNotIn("aa:bb:cc:dd:ee:01", json.dumps(d, ensure_ascii=False))
        self.assertEqual(d["wg_profile"], "")
        self.assertEqual(d["wg_profiles"], [])
        self.assertEqual(d["ai"]["node"], "DE Frankfurt")
        self.assertEqual(d["tg"]["nodes"], ["NL-1", "FI-2"])
        self.assertEqual(d["fast"]["remark"], "FI Fast")

        # POST /probe allowed without PIN in demo mode, with 10s cooldown -> 429
        fake_probe = {"ok": True, "all_ok": True, "ts": 123, "results": [{"id": "dns", "label": "DNS", "ok": True, "ms": 2.0, "detail": "OK"}]}
        with pi_dash._demo_probe_lock:
            pi_dash._demo_probe_last_ts = -999.0
        def _fake_probe(release_lock=None, lock_state=None):
            if isinstance(lock_state, dict):
                lock_state["handed_off"] = True
            if release_lock is not None:
                release_lock.release()
            return fake_probe

        with mock.patch.object(pi_dash, "run_smoke_probe", side_effect=_fake_probe) as m_probe:
            hp1 = _b3_mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:8888"}, is_tls=False)
            hp1.do_POST()
            hp2 = _b3_mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:8888"}, is_tls=False)
            hp2.do_POST()
        self.assertEqual(hp1._status, 200)
        self.assertTrue(_b3_resp_json(hp1)["ok"])
        self.assertEqual(m_probe.call_count, 1)
        self.assertEqual(hp2._status, 429)
        self.assertIn("retry-after", hp2._resp_headers)
        self.assertEqual(_b3_resp_json(hp2)["error"], "Too Many Requests")

        # JS blocks PIN/mutations and checks location.protocol === "http:"
        app_js = _dash_static_text("app.js")
        self.assertIn('location.protocol==="http:"', app_js)
        self.assertIn("applyHttpDemoUi", app_js)
        self.assertIn("shouldSendPinHeader", app_js)
        self.assertIn("if(isHttpDemo())return Promise.resolve(null);", app_js)

    def test_fresh_install_http_without_tls_auth_get_flow(self):
        # End-to-end backend: _tls_active=False + DASH_REQUIRE_AUTH_GET=1
        pi_dash._tls_active = False
        pi_dash.DASH_HTTP_DEMO = False
        pi_dash.DASH_REQUIRE_AUTH_GET = True
        pin = pi_dash._get_dash_pin()

        # 1) First GET /api without token -> 401 auth_required: true, no http_demo
        h1 = _b3_mk_handler("GET", "/api", headers={"Host": "192.168.0.2:8888"}, is_tls=False)
        h1.do_GET()
        self.assertEqual(h1._status, 401)
        b1 = _b3_resp_json(h1)
        self.assertTrue(b1["auth_required"])
        self.assertNotIn("http_demo", b1)

        # 2) After user enters PIN, GET /api with X-Auth-Token -> 200, no http_demo
        with mock.patch.object(pi_dash, "dat", return_value={"t": 41.0, "up": "5m"}):
            h2 = _b3_mk_handler("GET", "/api", headers={"Host": "192.168.0.2:8888", "X-Auth-Token": pin}, is_tls=False)
            h2.do_GET()
        self.assertEqual(h2._status, 200)
        b2 = _b3_resp_json(h2)
        self.assertNotIn("http_demo", b2)
        self.assertEqual(b2["t"], 41.0)

        # 3) JS flow checks: 401 auth_required flips serverDemoChecked=true so X-Auth-Token is sent on http:
        app_js = _dash_static_text("app.js")
        m_should = re.search(r"function shouldSendPinHeader\(\)\{(.*?)\n\}", app_js, re.S)
        self.assertIsNotNone(m_should)
        self.assertIn("if(isHttpDemo())return false;", m_should.group(1))
        self.assertIn('if(location.protocol==="http:"&&!serverDemoChecked)return false;', m_should.group(1))
        self.assertIn("return true;", m_should.group(1))

        # Both u() and uh() guard 401 with isHttpDemo() first, then clear httpDemoMode and set serverDemoChecked=true
        self.assertEqual(
            app_js.count("if(resp.status===401){\n      if(isHttpDemo())return;"),
            2,
        )
        self.assertEqual(app_js.count("httpDemoMode=false;\n        serverDemoChecked=true;"), 2)
        self.assertIn("applyHttpDemoUi(d.http_demo===true);", app_js)

    def test_http_demo_ui_polish(self):
        html = pi_dash.P
        app_js = _dash_static_text("app.js")
        bundle = html + "\n" + app_js
        # 1) History charts stay enabled in HTTP demo mode (no HIST_DEMO_MSG/histBlocked lock)
        self.assertNotIn("HIST_DEMO_MSG", bundle)
        self.assertNotIn("histBlocked", bundle)
        self.assertIn('"Собираем историю..."', app_js)
        self.assertIn('"Собираем скорость..."', app_js)
        self.assertIn('"Собираем пинг..."', app_js)
        self.assertEqual(app_js.count('if(!pts.length){tip.textContent="Нет данных";return}'), 3)
        m_uh = re.search(r"async function uh\(force\)\{(.*?)\n\}", app_js, re.S)
        self.assertIsNotNone(m_uh)
        uh_body = m_uh.group(1)
        self.assertNotIn("histBlocked", uh_body)
        self.assertNotIn("HTTPS Required", uh_body)
        self.assertIn("renderAllCharts();", uh_body)

        # 2) Header badge & access card badge show Витрина without clearing localStorage or mentioning PIN
        self.assertIn('<span id=demobadge class="badge gw" style="display:none">Витрина</span>', html)
        m_auth = re.search(r"function updateAuthUi\(\)\{(.*?)\n\}", app_js, re.S)
        self.assertIsNotNone(m_auth)
        auth_body = m_auth.group(1)
        self.assertIn("const demo=isHttpDemo();", auth_body)
        self.assertIn('ps.textContent="Витрина";', auth_body)
        self.assertNotIn("Демо (read-only)", bundle)
        self.assertNotIn("clearStoredPin", auth_body)
        self.assertNotIn("removeItem", auth_body)

        # 3) Control card stays visible with #prbbtn/#probemin; mutating controls hidden; search/filter/disabled switches stay active
        self.assertIn("<div id=ctrlcard class=card>", html)
        m_demo = re.search(r"function applyHttpDemoUi\(on\)\{(.*?)\n\}", app_js, re.S)
        self.assertIsNotNone(m_demo)
        demo_body = m_demo.group(1)
        m_hide = re.search(r"const hideIds=\[(.*?)\];", demo_body)
        self.assertIsNotNone(m_hide)
        hide_ids_str = m_hide.group(1)
        for hidden_id in ('"xallbtn"', '"p2pbtn"', '"dnsbtn"', '"rtbtn"', '"nettopcard"', '"updcard"', '"svcmgrcard"', '"expbtn"'):
            self.assertIn(hidden_id, hide_ids_str)
        for kept_id in ('"ctrlcard"', '"prbbtn"', '"prbbtn2"', '"devsearch"', '"devflt"'):
            self.assertNotIn(kept_id, hide_ids_str)
        self.assertNotIn(".sw-wrap", demo_body)
        self.assertIn('db.style.display=next?"inline-flex":"none";', demo_body)
        self.assertIn("Гостевая витрина:", demo_body)
        self.assertNotIn("PIN.", demo_body.split("Гостевая витрина:", 1)[1].split(":", 1)[0])
        self.assertIn("updateAuthUi();", demo_body)
        self.assertIn("renderDevices();", demo_body)

        # 4) runProbe works in demo mode without PIN
        m_probe = re.search(r"async function runProbe\(triggerBtn\)\{(.*?)\n\}", app_js, re.S)
        self.assertIsNotNone(m_probe)
        self.assertIn("if(isHttpDemo()){", m_probe.group(1))
        self.assertIn('fetchWithTimeout("/probe",{method:"POST"},15000)', m_probe.group(1))

        # 5) Command palette allows Диагностика (probe) and excludes Система (export) in demo mode
        self.assertIn('const allowedGrps=new Set(["Раздел","Вид","Графики","Диагностика"]);', app_js)

        # 6) Minor polish: Russian legend Temp label and handshake detail in run_smoke_probe
        self.assertIn("></span>Темп. (°C)</button>", html)
        self.assertNotIn("Temp (°C)", html)
        self.assertEqual(pi_dash._fmt_wg_handshake_ru("1 minute, 23 seconds ago"), "1м 23с назад")
        self.assertEqual(pi_dash._fmt_wg_handshake_ru("now"), "только что")
        self.assertEqual(pi_dash._fmt_wg_handshake_ru("(none)"), "нет данных")
        with mock.patch.object(pi_dash.bot_ext, "_run_out", return_value="interface: wg0\n  latest handshake: 42 seconds ago\n"), \
             mock.patch.object(pi_dash, "_http_head_rtt_ms", return_value=48.5):
            ok_w, rtt_w, det_w = pi_dash._probe_wg0_circuit()
        self.assertTrue(ok_w)
        self.assertEqual(rtt_w, 48.5)
        self.assertEqual(det_w, "обновление ключа 42с назад")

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

    def test_require_auth_get_on_api_and_history_and_demo_combo(self):
        pi_dash._tls_active = True
        pi_dash.DASH_HTTP_DEMO = False
        pi_dash.DASH_REQUIRE_AUTH_GET = True
        pin = pi_dash._get_dash_pin()

        # 1) GET / stays accessible so UI shell loads
        h_root = _b3_mk_handler("GET", "/", headers={"Host": "192.168.0.2:443"}, is_tls=True)
        h_root.do_GET()
        self.assertEqual(h_root._status, 200)

        # 2) Without PIN -> 401 auth_required: true (no rate-limit penalty on empty token)
        for p in ("/api", "/api/history"):
            for _ in range(3):
                h_no = _b3_mk_handler("GET", p, headers={"Host": "192.168.0.2:443"}, is_tls=True, client_ip="192.168.0.77")
                h_no.do_GET()
                self.assertEqual(h_no._status, 401, msg=p)
                body = _b3_resp_json(h_no)
                self.assertFalse(body["ok"])
                self.assertTrue(body["auth_required"])
                self.assertEqual(body["error"], "PIN required")
        self.assertEqual(pi_dash._pin_retry_after("192.168.0.77"), 0)

        # 3) Wrong PIN triggers rate-limit (429 after max fails)
        for i in range(pi_dash._PIN_MAX_FAILS):
            h_bad = _b3_mk_handler("GET", "/api", headers={"Host": "192.168.0.2:443", "X-Auth-Token": "wrong"}, is_tls=True, client_ip="192.168.0.78")
            h_bad.do_GET()
            self.assertEqual(h_bad._status, 401, msg=i)
        h_429 = _b3_mk_handler("GET", "/api", headers={"Host": "192.168.0.2:443", "X-Auth-Token": pin}, is_tls=True, client_ip="192.168.0.78")
        h_429.do_GET()
        self.assertEqual(h_429._status, 429)

        # 4) Valid PIN over HTTPS -> 200 on /api and /api/history
        with mock.patch.object(pi_dash, "dat", return_value={"ok": True, "t": 40.0}):
            h_ok = _b3_mk_handler("GET", "/api", headers={"Host": "192.168.0.2:443", "X-Auth-Token": pin}, is_tls=True, client_ip="192.168.0.79")
            h_ok.do_GET()
            self.assertEqual(h_ok._status, 200)
            self.assertNotIn("http_demo", _b3_resp_json(h_ok))
        h_h_ok = _b3_mk_handler("GET", "/api/history", headers={"Host": "192.168.0.2:443", "X-Auth-Token": pin}, is_tls=True, client_ip="192.168.0.79")
        h_h_ok.do_GET()
        self.assertEqual(h_h_ok._status, 200)

        # 5) Simultaneously DASH_REQUIRE_AUTH_GET=1 + DASH_HTTP_DEMO=1 over HTTP with TLS active
        pi_dash.DASH_HTTP_DEMO = True
        live_demo_dat = {
            "t": 42.0,
            "cpu": 10.0,
            "services": {"wg-quick@wg0": True},
            "dl": ["Phone (192.168.0.10)"],
            "devices": [{"name": "Phone", "ip": "192.168.0.10", "mac": "aa:bb:cc:dd:ee:01", "online": True, "bypass": False, "is_gw": False}],
            "wg_profile": "main",
            "wg_profiles": ["main", "alt"],
            "ai": {"mode": "best", "node": "DE-1", "limited": False},
            "tg": {"mode": "xray", "nodes": ["NL-1"], "limited": False},
        }
        with mock.patch.object(pi_dash, "dat", return_value=live_demo_dat) as m_dat:
            h_demo = _b3_mk_handler("GET", "/api", headers={"Host": "192.168.0.2:8888"}, is_tls=False)
            h_demo.do_GET()
        self.assertEqual(h_demo._status, 200)
        m_dat.assert_called_once()
        dd = _b3_resp_json(h_demo)
        self.assertTrue(dd["http_demo"])
        self.assertEqual(dd["t"], 42.0)
        self.assertEqual(dd["devices"], [{"name": "Phone", "ip": "192.168.0.10", "mac": "", "online": True, "bypass": False, "is_gw": False}])
        self.assertEqual(dd["dl"], ["Phone (192.168.0.10)"])
        self.assertEqual(dd["devices_summary"], {"online": 1, "total": 1, "bypass": 0})
        self.assertEqual(dd["wg_profile"], "")
        self.assertEqual(dd["wg_profiles"], [])
        self.assertEqual(dd["ai"]["node"], "DE-1")
        self.assertEqual(dd["tg"]["nodes"], ["NL-1"])

        fake_pts = [{"ts": 100, "cpu": 10.0, "temp": 41.0, "ram": 30.0}]
        with mock.patch.object(pi_dash._history, "snapshot", return_value=fake_pts) as m_snap:
            h_demo_h = _b3_mk_handler("GET", "/api/history", headers={"Host": "192.168.0.2:8888"}, is_tls=False)
            h_demo_h.do_GET()
        self.assertEqual(h_demo_h._status, 200)
        m_snap.assert_called_once()
        hd = _b3_resp_json(h_demo_h)
        self.assertTrue(hd["http_demo"])
        self.assertEqual(hd["points"], fake_pts)

        with mock.patch.object(pi_dash._history, "query", return_value=("1h", 30, fake_pts)) as m_qry:
            h_demo_hr = _b3_mk_handler("GET", "/api/history?range=1h", headers={"Host": "192.168.0.2:8888"}, is_tls=False)
            h_demo_hr.do_GET()
        self.assertEqual(h_demo_hr._status, 200)
        m_qry.assert_called_once_with("1h")
        hdr = _b3_resp_json(h_demo_hr)
        self.assertTrue(hdr["http_demo"])
        self.assertEqual(hdr["range"], "1h")
        self.assertEqual(hdr["step_sec"], 30)
        self.assertEqual(hdr["points"], fake_pts)

        # 5b) Demo mode isolates regardless of _tls_active=False and returns 403 Demo Mode for ALL mutating POST routes
        pi_dash._tls_active = False
        for post_p in (
            "/xray_all", "/wg_profile", "/p2p_block", "/bypass", "/ag_pause",
            "/restart", "/dns", "/routes", "/change_pin", "/api/service/restart",
            "/api/system/reboot", "/api/updates/check", "/api/logs", "/api/net_top",
        ):
            h_dp = _b3_mk_handler("POST", post_p, headers={"Host": "192.168.0.2:8888", "X-Auth-Token": pin}, is_tls=False)
            h_dp.do_POST()
            self.assertEqual(h_dp._status, 403, msg=post_p)
            self.assertEqual(_b3_resp_json(h_dp)["error"], "Demo Mode", msg=post_p)

        # 5c) _check_get_auth() fails closed (503) if dash_pin is empty
        pi_dash.DASH_HTTP_DEMO = False
        with mock.patch.object(pi_dash, "_get_dash_pin", return_value=""):
            h_fc = _b3_mk_handler("GET", "/api", headers={"Host": "192.168.0.2:443"}, is_tls=True)
            h_fc.do_GET()
        self.assertEqual(h_fc._status, 503)

        # 6) HTTP fallback (TLS inactive) still enforces DASH_REQUIRE_AUTH_GET=1
        pi_dash._tls_active = False
        h_fb = _b3_mk_handler("GET", "/api", headers={"Host": "192.168.0.2:8888"}, is_tls=False)
        h_fb.do_GET()
        self.assertEqual(h_fb._status, 401)
        self.assertTrue(_b3_resp_json(h_fb)["auth_required"])
        h_fb_h = _b3_mk_handler("GET", "/api/history", headers={"Host": "192.168.0.2:8888"}, is_tls=False)
        h_fb_h.do_GET()
        self.assertEqual(h_fb_h._status, 401)
        self.assertTrue(_b3_resp_json(h_fb_h)["auth_required"])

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
        h_tls_ok = _b3_mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:443", "Origin": "https://192.168.0.2:443"}, is_tls=True)
        self.assertTrue(h_tls_ok._check_same_origin())
        h_tls_http = _b3_mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:443", "Origin": "http://192.168.0.2:443"}, is_tls=True)
        self.assertFalse(h_tls_http._check_same_origin())
        self.assertEqual(h_tls_http._status, 403)
        h_http_ok = _b3_mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:8888", "Origin": "http://192.168.0.2:8888"}, is_tls=False)
        self.assertTrue(h_http_ok._check_same_origin())
        h_http_https = _b3_mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:8888", "Origin": "https://192.168.0.2:8888"}, is_tls=False)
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
        with pi_dash._demo_probe_lock:
            pi_dash._demo_probe_last_ts = -999.0

    def test_mut_sem_isolation_from_get_api(self):
        self.assertLess(pi_dash._mut_sem._value, pi_dash.ThreadedTLSServer._req_sem._value)
        held = [pi_dash._mut_sem.acquire(blocking=False) for _ in range(3)]
        try:
            self.assertTrue(all(held))
            # GET /api is NOT blocked by exhausted _mut_sem
            with mock.patch.object(pi_dash, "dat", return_value={"t": 42.0}):
                hg = _b3_mk_handler("GET", "/api", headers={"Host": "192.168.0.2:8888"})
                hg.do_GET()
            self.assertEqual(hg._status, 200)

            # Heavy POST immediately gets 503
            pin = pi_dash._get_dash_pin()
            hp = _b3_mk_handler("POST", "/routes", headers={"Host": "192.168.0.2:8888", "X-Auth-Token": pin})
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
            h_prb = _b3_mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:8888", "X-Auth-Token": pin})
            h_prb.do_POST()
            self.assertEqual(h_prb._status, 503)
            h_xall = _b3_mk_handler("POST", "/xray_all", headers={"Host": "192.168.0.2:8888", "X-Auth-Token": pin}, body=b'{"enable":true}')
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
            h_busy = _b3_mk_handler("POST", "/api/logs", headers=hdr, body=b'{"unit":"all","level":"warn","limit":20}')
            h_busy.do_POST()
            self.assertEqual(h_busy._status, 409)
        finally:
            pi_dash._logs_lock.release()

        # /api/logs TTL cache avoids repeated journalctl calls
        sample_logs = [{"ts": 1700000000, "unit": "pi-dash", "level": "warn", "msg": "cached"}]
        with mock.patch.object(bot_ext, "get_journal_entries", return_value=(True, sample_logs, "")) as m_j:
            h1 = _b3_mk_handler("POST", "/api/logs", headers=hdr, body=b'{"unit":"pi-dash","level":"warn","limit":20}')
            h1.do_POST()
            h2 = _b3_mk_handler("POST", "/api/logs", headers=hdr, body=b'{"unit":"pi-dash","level":"warn","limit":20}')
            h2.do_POST()
        self.assertEqual((h1._status, h2._status), (200, 200))
        self.assertEqual(m_j.call_count, 1)
        self.assertEqual(_b3_resp_json(h2)["entries"], sample_logs)

        # /api/net_top 409 when lock held
        self.assertTrue(pi_dash._net_top_lock.acquire(blocking=False))
        try:
            hn_busy = _b3_mk_handler("POST", "/api/net_top", headers=hdr, body=b"{}")
            hn_busy.do_POST()
            self.assertEqual(hn_busy._status, 409)
        finally:
            pi_dash._net_top_lock.release()

        # /api/net_top TTL cache avoids repeated netlink dumps
        sample_top = [{"ip": "192.168.0.10", "total": 5, "tcp": 4, "udp": 1, "nonstd": 0, "p2p": 0}]
        with mock.patch.object(bot_ext, "get_net_top", return_value=sample_top) as m_nt:
            hn1 = _b3_mk_handler("POST", "/api/net_top", headers=hdr, body=b"{}")
            hn1.do_POST()
            hn2 = _b3_mk_handler("POST", "/api/net_top", headers=hdr, body=b"{}")
            hn2.do_POST()
        self.assertEqual((hn1._status, hn2._status), (200, 200))
        self.assertEqual(m_nt.call_count, 1)
        self.assertEqual(_b3_resp_json(hn2)["items"], sample_top)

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
        hp2 = _b3_mk_handler("POST", "/probe", headers={"Host": "192.168.0.2:8888", "X-Auth-Token": pi_dash._get_dash_pin()})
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

        hp = _b3_mk_handler(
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
                 mock.patch.object(pi_dash, "_http_head_rtt_ms", return_value=None), \
                 mock.patch.object(pi_dash.time, "monotonic", side_effect=lambda: next(mono_vals)):
                pi_dash.probe_pings()
            self.assertAlmostEqual(pi_dash._icmp_skip_until, 106.5 + pi_dash._ICMP_SKIP_SEC)
        finally:
            pi_dash._icmp_fail_streak = orig_streak
            pi_dash._icmp_skip_until = orig_until

    def test_js_ag_timer_cleanup_and_no_hsts(self):
        app_js = _dash_static_text("app.js")
        m = re.search(r"function updateAgTimerUi\(\)\{(.*?)\n\}\nfunction ensureAgTimerLoop", app_js, re.S)
        self.assertIsNotNone(m)
        self.assertIn("if(agTimerIv){clearInterval(agTimerIv);agTimerIv=null;}", m.group(1))
        self.assertNotIn("Strict-Transport-Security", _dash_bundle())


def _b1_mk_handler(method, path, headers=None, body=None, is_tls=True, client_ip="192.168.0.50"):
    h = pi_dash.H.__new__(pi_dash.H)
    h.command = method
    h.path = path
    h.client_address = (client_ip, 54321)
    hdrs = dict(headers or {})
    hdrs.setdefault("Host", "192.168.0.2:443" if is_tls else "192.168.0.2:8888")
    raw_body = b""
    if body is not None:
        raw_body = body if isinstance(body, (bytes, bytearray)) else json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
        hdrs.setdefault("Content-Length", str(len(raw_body)))
    h.headers = hdrs
    h.rfile = io.BytesIO(raw_body)
    h.wfile = io.BytesIO()
    h.close_connection = False
    h._status = None
    h._resp_headers = {}
    h._is_tls_request = lambda: is_tls
    h.send_response = lambda code, message=None: setattr(h, "_status", code)
    h.send_header = lambda k, v: h._resp_headers.__setitem__(k.lower(), v)
    h.end_headers = lambda: None
    return h


class TestPiDashConfirmModalAndColdAi(unittest.TestCase):
    def test_confirm_modal_wired_to_both_xray_all_toggles_services_and_reboot(self):
        bundle = _dash_bundle()
        self.assertIn("id=confirm-modal", bundle)
        self.assertIn("function openConfirmModal(opts)", bundle)
        self.assertIn("function closeConfirmModal(result)", bundle)
        self.assertIn("closeConfirmModal(false);", bundle)
        self.assertIn('document.getElementById("modepill").addEventListener("click",()=>{\n  confirmToggleXrayAll(', bundle)
        self.assertIn('document.getElementById("xallbtn").addEventListener("click",function(){confirmToggleXrayAll(this)});', bundle)
        self.assertIn('run:()=>confirmToggleXrayAll(document.getElementById("xallbtn"))', bundle)
        self.assertIn("const okConf=await openConfirmModal(", bundle)
        self.assertIn("const ok=await openConfirmModal(meta);", bundle)
        self.assertIn("rebootSystemConfirm(this)", bundle)
        for svc in ("AdGuardHome", "xray-ai", "wg-quick@wg0", "tg-bot", "pi-dash"):
            self.assertIn(f"data-svc={svc}", bundle)
        self.assertIn("id=rebootbtn", bundle)
        self.assertIn("id=updcard", bundle)
        self.assertIn("id=updcheckbtn", bundle)
        self.assertIn('target="_blank"', bundle)
        self.assertIn('rel="noopener noreferrer"', bundle)
        self.assertIn('a.target="_blank";', bundle)
        self.assertIn('a.rel="noopener noreferrer";', bundle)
        self.assertIn("isSafeGithubReleaseUrl(it.url)", bundle)
        self.assertIn("status===\"warn\"||x.code===\"WARN\"", bundle)
        self.assertIn("status===\"warn\"||r.code===\"WARN\"", bundle)
        for demo_hidden in ('"svcmgrcard"', '"updcheckbtn"', '"rebootbtn"'):
            self.assertIn(demo_hidden, bundle)

    def test_check_route_ai_distinguishes_empty_set_from_missing_set_and_rule(self):
        nat_ok = "-A PREROUTING -i eth0 -p tcp -m set --match-set ai_ips dst -j REDIRECT --to-ports 12345\n"
        ipset_empty = "Name: ai_ips\nType: hash:net\nNumber of entries: 0\n"
        ipset_nonempty = "Name: ai_ips\nType: hash:net\nNumber of entries: 17\n"

        # Empty existing set + rule present -> warn (not red fail)
        with mock.patch.object(bot_ext, "_run_out", return_value=ipset_empty):
            res_empty = bot_ext._check_route_ai(nat_out=nat_ok)
        self.assertTrue(res_empty["ok"])
        self.assertEqual(res_empty["status"], "warn")
        self.assertEqual(res_empty["code"], "WARN")
        self.assertIn("ждёт DNS-запрос", res_empty["detail"])

        # Missing set -> fail
        with mock.patch.object(bot_ext, "_run_out", return_value=""):
            res_missing = bot_ext._check_route_ai(nat_out=nat_ok)
        self.assertFalse(res_missing["ok"])
        self.assertEqual(res_missing["status"], "fail")
        self.assertEqual(res_missing["code"], "FAIL")

        # Existing set without REDIRECT rule -> fail
        with mock.patch.object(bot_ext, "_run_out", return_value=ipset_empty):
            res_norule = bot_ext._check_route_ai(nat_out="-A PREROUTING -i eth0 -j ACCEPT\n")
        self.assertFalse(res_norule["ok"])
        self.assertEqual(res_norule["status"], "fail")
        self.assertEqual(res_norule["code"], "FAIL")

        # Populated set + rule -> ok
        with mock.patch.object(bot_ext, "_run_out", return_value=ipset_nonempty):
            res_ok = bot_ext._check_route_ai(nat_out=nat_ok)
        self.assertTrue(res_ok["ok"])
        self.assertEqual(res_ok["status"], "ok")
        self.assertEqual(res_ok["code"], "OK")
        self.assertEqual(res_ok["detail"], "ИИ-доменов: 17")

    def test_dash_run_smoke_probe_keeps_warn_route_ai(self):
        warn_item = {
            "id": "route_ai", "name": "Маршрут ИИ", "label": "Маршрут ИИ",
            "ok": True, "status": "warn", "ms": 5, "code": "WARN",
            "detail": "ai_ips пуст (ждёт DNS-запрос)",
        }
        with mock.patch.object(pi_dash, "_probe_dns_udp", return_value=(True, 1.0, "OK")), \
             mock.patch.object(pi_dash, "_probe_wg0_circuit", return_value=(True, 20.0, "OK")), \
             mock.patch.object(pi_dash, "_probe_socks_slot", return_value=(True, 50.0, "OK")), \
             mock.patch.object(pi_dash, "_probe_http_connect_rtt_ms", return_value=(True, 80.0, "OK")), \
             mock.patch.object(bot_ext, "probe_routes", return_value=[warn_item]):
            res = pi_dash.run_smoke_probe()
        self.assertTrue(res["all_ok"])
        ai_row = [r for r in res["results"] if r["id"] == "route_ai"][0]
        self.assertEqual(ai_row["status"], "warn")
        self.assertEqual(ai_row["code"], "WARN")


class TestPiDashServiceRebootAndUpdatesAPI(unittest.TestCase):
    def setUp(self):
        self._orig_tls = pi_dash._tls_active
        self._orig_demo = pi_dash.DASH_HTTP_DEMO
        self._orig_auth_get = pi_dash.DASH_REQUIRE_AUTH_GET
        self._orig_pin = pi_dash._get_dash_pin()
        self._orig_reboot_ts = pi_dash._sys_reboot_last_ts
        self._orig_self_rst_ts = pi_dash._self_restart_last_ts
        self._orig_upd_cache = pi_dash._updates_cache
        self._orig_upd_cache_ts = pi_dash._updates_cache_ts
        self._orig_upd_last_attempt = pi_dash._updates_last_attempt_ts
        self._orig_shutdown_sched = pi_dash._shutdown_scheduled
        pi_dash._tls_active = True
        pi_dash.DASH_HTTP_DEMO = False
        pi_dash.DASH_REQUIRE_AUTH_GET = False
        pi_dash._set_dash_pin("654321")
        pi_dash._sys_reboot_last_ts = 0.0
        pi_dash._self_restart_last_ts = 0.0
        pi_dash._updates_cache = None
        pi_dash._updates_cache_ts = 0.0
        pi_dash._updates_last_attempt_ts = 0.0
        pi_dash._shutdown_scheduled = False
        pi_dash._pin_fails.clear()

    def tearDown(self):
        pi_dash._tls_active = self._orig_tls
        pi_dash.DASH_HTTP_DEMO = self._orig_demo
        pi_dash.DASH_REQUIRE_AUTH_GET = self._orig_auth_get
        pi_dash._set_dash_pin(self._orig_pin)
        pi_dash._sys_reboot_last_ts = self._orig_reboot_ts
        pi_dash._self_restart_last_ts = self._orig_self_rst_ts
        pi_dash._updates_cache = self._orig_upd_cache
        pi_dash._updates_cache_ts = self._orig_upd_cache_ts
        pi_dash._updates_last_attempt_ts = self._orig_upd_last_attempt
        pi_dash._shutdown_scheduled = self._orig_shutdown_sched
        pi_dash._pin_fails.clear()

    def test_service_restart_whitelist_auth_csrf_and_demo_block(self):
        # Missing PIN -> 401
        h401 = _b1_mk_handler("POST", "/api/service/restart", body={"service": "xray-ai"})
        h401.do_POST()
        self.assertEqual(h401._status, 401)

        # Cross-origin CSRF -> 403
        h_csrf = _b1_mk_handler(
            "POST", "/api/service/restart",
            headers={"X-Auth-Token": "654321", "Origin": "https://evil.example"},
            body={"service": "xray-ai"},
        )
        h_csrf.do_POST()
        self.assertEqual(h_csrf._status, 403)

        # Demo mode (even with _tls_active=False and valid PIN) -> 403 Demo Mode, no IPC/systemctl
        pi_dash._tls_active = False
        pi_dash.DASH_HTTP_DEMO = True
        with mock.patch.object(bot_ext, "ctl_request") as m_ctl, \
             mock.patch.object(pi_dash, "_schedule_delayed_systemctl") as m_del:
            h_demo = _b1_mk_handler("POST", "/api/service/restart", headers={"X-Auth-Token": "654321"}, body={"service": "xray-ai"}, is_tls=False)
            h_demo.do_POST()
        self.assertEqual(h_demo._status, 403)
        self.assertEqual(_b3_resp_json(h_demo)["error"], "Demo Mode")
        m_ctl.assert_not_called()
        m_del.assert_not_called()

        # Restore TLS normal mode
        pi_dash._tls_active = True
        pi_dash.DASH_HTTP_DEMO = False

        # Non-whitelisted units -> 400
        for bad_svc in ("sshd", "tailscaled", "cron", "", "../xray-ai", 123, None):
            with mock.patch.object(bot_ext, "ctl_request") as m_ctl:
                h_bad = _b1_mk_handler("POST", "/api/service/restart", headers={"X-Auth-Token": "654321"}, body={"service": bad_svc})
                h_bad.do_POST()
            self.assertEqual(h_bad._status, 400, f"Expected 400 for service={bad_svc!r}")
            m_ctl.assert_not_called()

        # Allowed non-self units route through IPC service_restart
        for good_svc in ("AdGuardHome", "xray-ai", "wg-quick@wg0", "tg-bot"):
            with mock.patch.object(bot_ext, "ctl_request", return_value=(200, {"ok": True, "service": good_svc, "info": f"OK {good_svc}"})) as m_ctl:
                h_ok = _b1_mk_handler("POST", "/api/service/restart", headers={"X-Auth-Token": "654321"}, body={"service": good_svc})
                h_ok.do_POST()
            self.assertEqual(h_ok._status, 200)
            self.assertTrue(_b3_resp_json(h_ok)["ok"])
            m_ctl.assert_called_once_with({"action": "service_restart", "service": good_svc}, timeout=45.0)

        # IPC unavailable -> 503; timeout -> 504
        with mock.patch.object(bot_ext, "ctl_request", side_effect=FileNotFoundError("no sock")):
            h_503 = _b1_mk_handler("POST", "/api/service/restart", headers={"X-Auth-Token": "654321"}, body={"service": "xray-ai"})
            h_503.do_POST()
        self.assertEqual(h_503._status, 503)
        with mock.patch.object(bot_ext, "ctl_request", side_effect=TimeoutError("timeout")):
            h_504 = _b1_mk_handler("POST", "/api/service/restart", headers={"X-Auth-Token": "654321"}, body={"service": "xray-ai"})
            h_504.do_POST()
        self.assertEqual(h_504._status, 504)

    def test_pi_dash_self_restart_and_reboot_respond_before_delayed_systemctl(self):
        self.assertEqual(pi_dash._SELF_RESTART_COOLDOWN_SEC, 15.0)
        self.assertEqual(pi_dash._REBOOT_COOLDOWN_SEC, 30.0)
        events = []

        def _fake_schedule(action, target=None, delay=1.5):
            events.append(("schedule", action, target, delay, len(cur_h.wfile.getvalue())))

        # 1) pi-dash self-restart: timer starts BEFORE 200 OK
        cur_h = _b1_mk_handler("POST", "/api/service/restart", headers={"X-Auth-Token": "654321"}, body={"service": "pi-dash"})
        with mock.patch.object(pi_dash, "_schedule_delayed_systemctl", side_effect=_fake_schedule):
            cur_h.do_POST()
        self.assertEqual(cur_h._status, 200)
        body = _b3_resp_json(cur_h)
        self.assertTrue(body["ok"])
        self.assertTrue(body["delayed"])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][1:4], ("restart", "pi-dash", 1.5))
        self.assertEqual(events[0][4], 0, "Timer must start before sending HTTP 200")
        self.assertTrue(pi_dash._shutdown_scheduled)

        # 1a) Mutations during the 1.5s shutdown window return 503
        h_mut_503 = _b1_mk_handler("POST", "/dns", headers={"X-Auth-Token": "654321"}, body={})
        with mock.patch.object(bot_ext, "ctl_request") as m_ctl_blocked:
            h_mut_503.do_POST()
        self.assertEqual(h_mut_503._status, 503)
        self.assertEqual(_b3_resp_json(h_mut_503)["error"], "Shutting Down")
        m_ctl_blocked.assert_not_called()

        # 1b) Immediate second pi-dash self-restart hits 15s cooldown -> 409
        pi_dash._shutdown_scheduled = False
        h_sr_409 = _b1_mk_handler("POST", "/api/service/restart", headers={"X-Auth-Token": "654321"}, body={"service": "pi-dash"})
        with mock.patch.object(pi_dash, "_schedule_delayed_systemctl") as m_sr2:
            h_sr_409.do_POST()
        self.assertEqual(h_sr_409._status, 409)
        m_sr2.assert_not_called()

        # 1c) RuntimeError from Timer.start resets self-restart cooldown and returns 500
        pi_dash._self_restart_last_ts = 0.0
        pi_dash._shutdown_scheduled = False
        h_sr_500 = _b1_mk_handler("POST", "/api/service/restart", headers={"X-Auth-Token": "654321"}, body={"service": "pi-dash"})
        with mock.patch.object(pi_dash, "_schedule_delayed_systemctl", side_effect=RuntimeError("no threads")):
            h_sr_500.do_POST()
        self.assertEqual(h_sr_500._status, 500)
        self.assertEqual(pi_dash._self_restart_last_ts, 0.0)
        self.assertFalse(pi_dash._shutdown_scheduled)

        # 1d) Active mutation blocks pi-dash self-restart -> 409
        self.assertTrue(pi_dash._mut_sem.acquire(blocking=False))
        try:
            h_sr_busy = _b1_mk_handler("POST", "/api/service/restart", headers={"X-Auth-Token": "654321"}, body={"service": "pi-dash"})
            with mock.patch.object(pi_dash, "_schedule_delayed_systemctl") as m_srb:
                h_sr_busy.do_POST()
            self.assertEqual(h_sr_busy._status, 409)
            m_srb.assert_not_called()
        finally:
            pi_dash._mut_sem.release()

        # 2) System reboot demo block (even without TLS flag)
        pi_dash._tls_active = False
        pi_dash.DASH_HTTP_DEMO = True
        with mock.patch.object(pi_dash, "_schedule_delayed_systemctl") as m_del:
            h_demo = _b1_mk_handler("POST", "/api/system/reboot", headers={"X-Auth-Token": "654321"}, body={}, is_tls=False)
            h_demo.do_POST()
        self.assertEqual(h_demo._status, 403)
        self.assertEqual(_b3_resp_json(h_demo)["error"], "Demo Mode")
        m_del.assert_not_called()

        # 3) System reboot auth & CSRF
        pi_dash._tls_active = True
        pi_dash.DASH_HTTP_DEMO = False
        h_401 = _b1_mk_handler("POST", "/api/system/reboot", body={})
        h_401.do_POST()
        self.assertEqual(h_401._status, 401)
        h_csrf = _b1_mk_handler("POST", "/api/system/reboot", headers={"X-Auth-Token": "654321", "Origin": "https://evil.example"}, body={})
        h_csrf.do_POST()
        self.assertEqual(h_csrf._status, 403)

        # 3b) Active mutation or service restart blocks reboot -> 409
        self.assertTrue(pi_dash._mut_sem.acquire(blocking=False))
        try:
            h_rb_busy = _b1_mk_handler("POST", "/api/system/reboot", headers={"X-Auth-Token": "654321"}, body={})
            with mock.patch.object(pi_dash, "_schedule_delayed_systemctl") as m_rbb:
                h_rb_busy.do_POST()
            self.assertEqual(h_rb_busy._status, 409)
            m_rbb.assert_not_called()
        finally:
            pi_dash._mut_sem.release()

        self.assertTrue(pi_dash._svc_restart_lock.acquire(blocking=False))
        try:
            h_rb_svc = _b1_mk_handler("POST", "/api/system/reboot", headers={"X-Auth-Token": "654321"}, body={})
            with mock.patch.object(pi_dash, "_schedule_delayed_systemctl") as m_rbs:
                h_rb_svc.do_POST()
            self.assertEqual(h_rb_svc._status, 409)
            m_rbs.assert_not_called()
        finally:
            pi_dash._svc_restart_lock.release()

        # 3c) RuntimeError from Timer.start resets reboot cooldown and returns 500
        h_rb_500 = _b1_mk_handler("POST", "/api/system/reboot", headers={"X-Auth-Token": "654321"}, body={})
        with mock.patch.object(pi_dash, "_schedule_delayed_systemctl", side_effect=RuntimeError("can't start")):
            h_rb_500.do_POST()
        self.assertEqual(h_rb_500._status, 500)
        self.assertEqual(pi_dash._sys_reboot_last_ts, 0.0)

        # 4) System reboot starts timer BEFORE sending HTTP 200
        events.clear()
        cur_h = _b1_mk_handler("POST", "/api/system/reboot", headers={"X-Auth-Token": "654321"}, body={})
        with mock.patch.object(pi_dash, "_schedule_delayed_systemctl", side_effect=_fake_schedule):
            cur_h.do_POST()
        self.assertEqual(cur_h._status, 200)
        self.assertTrue(_b3_resp_json(cur_h)["delayed"])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][1:4], ("reboot", None, 1.5))
        self.assertEqual(events[0][4], 0, "Timer must start before sending HTTP 200")

        # 5) Immediate second reboot hits 30s cooldown -> 409
        self.assertTrue(pi_dash._shutdown_scheduled)
        h_409 = _b1_mk_handler("POST", "/api/system/reboot", headers={"X-Auth-Token": "654321"}, body={})
        with mock.patch.object(pi_dash, "_schedule_delayed_systemctl") as m_del2:
            h_409.do_POST()
        self.assertEqual(h_409._status, 409)
        m_del2.assert_not_called()

    def test_updates_get_and_post_demo_sanitization_and_force_cooldown(self):
        fake_res = {
            "checked_at": 1700000000,
            "cached": False,
            "cooldown": False,
            "adguard": {
                "name": "AdGuard Home",
                "installed": "v1.0.3",
                "latest": "v1.0.4",
                "status": "update_available",
                "url": "https://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.4",
                "published_at": "2026-12-25T10:00:00Z",
                "error": "",
            },
            "xray": {
                "name": "Xray-core",
                "installed": "v26.12.22",
                "latest": "v26.12.22",
                "status": "up_to_date",
                "url": "https://evil.example/phish",
                "published_at": "2026-12-22T00:00:00Z",
                "error": "",
            },
        }
        fake_proj_sha = {
            "configured": True,
            "mode": "branch",
            "repo": "acme/gw",
            "ref": "main",
            "installed_version": None,
            "installed_sha": "a" * 40,
            "latest_version": None,
            "latest_sha": "b" * 40,
            "status": "update_available",
            "url": "https://github.com/acme/gw/commit/" + "b" * 40,
            "published_at": "2026-12-25T10:00:00Z",
            "error": "",
            "cooldown": True,
        }

        # GET /api/updates in demo mode -> safe stub, zero network call
        pi_dash.DASH_HTTP_DEMO = True
        with mock.patch.object(bot_ext, "check_bin_updates") as m_chk, \
             mock.patch.object(bot_ext, "check_project_update") as m_pchk:
            h_gd = _b1_mk_handler("GET", "/api/updates", is_tls=False)
            h_gd.do_GET()
        self.assertEqual(h_gd._status, 200)
        gd_body = _b3_resp_json(h_gd)
        self.assertTrue(gd_body["demo"])
        m_chk.assert_not_called()
        m_pchk.assert_not_called()

        # POST /api/updates/check in demo mode -> 403, zero network call
        pi_dash._tls_active = False
        with mock.patch.object(bot_ext, "check_bin_updates") as m_chk2:
            h_pd = _b1_mk_handler("POST", "/api/updates/check", headers={"X-Auth-Token": "654321"}, body={}, is_tls=False)
            h_pd.do_POST()
        self.assertEqual(h_pd._status, 403)
        self.assertEqual(_b3_resp_json(h_pd)["error"], "Demo Mode")
        m_chk2.assert_not_called()

        # GET /api/updates with DASH_REQUIRE_AUTH_GET=1 enforces auth
        pi_dash._tls_active = True
        pi_dash.DASH_HTTP_DEMO = False
        pi_dash.DASH_REQUIRE_AUTH_GET = True
        h_g401 = _b1_mk_handler("GET", "/api/updates", is_tls=True)
        h_g401.do_GET()
        self.assertEqual(h_g401._status, 401)
        pi_dash.DASH_REQUIRE_AUTH_GET = False

        # Empty GET /api/updates -> strictly memory-only (never_checked=True, zero calls)
        with mock.patch.object(bot_ext, "check_bin_updates") as m_get, \
             mock.patch.object(bot_ext, "check_project_update") as m_pget:
            h_g0 = _b1_mk_handler("GET", "/api/updates", is_tls=True)
            h_g0.do_GET()
        self.assertEqual(h_g0._status, 200)
        g0_body = _b3_resp_json(h_g0)
        self.assertTrue(g0_body["never_checked"])
        self.assertFalse(g0_body["cached"])
        m_get.assert_not_called()
        m_pget.assert_not_called()

        # Normal POST /api/updates/check requires PIN + CSRF
        h_401 = _b1_mk_handler("POST", "/api/updates/check", body={})
        h_401.do_POST()
        self.assertEqual(h_401._status, 401)
        h_csrf = _b1_mk_handler("POST", "/api/updates/check", headers={"X-Auth-Token": "654321", "Origin": "https://evil.example"}, body={})
        h_csrf.do_POST()
        self.assertEqual(h_csrf._status, 403)

        # POST /api/updates/check runs force=True, merges proj cooldown, truncates SHAs to 12, caches for GET
        with mock.patch.object(bot_ext, "check_bin_updates", return_value=fake_res) as m_post, \
             mock.patch.object(bot_ext, "check_project_update", return_value=fake_proj_sha) as m_ppost:
            h_p = _b1_mk_handler("POST", "/api/updates/check", headers={"X-Auth-Token": "654321"}, body={})
            h_p.do_POST()
        self.assertEqual(h_p._status, 200)
        m_post.assert_called_once_with(force=True)
        m_ppost.assert_called_once_with(force=True)
        p_body = _b3_resp_json(h_p)
        self.assertTrue(p_body["cooldown"])
        self.assertEqual(p_body["adguard"]["url"], fake_res["adguard"]["url"])
        self.assertEqual(p_body["xray"]["url"], "")
        self.assertEqual(p_body["project"]["installed_sha"], "a" * 12)
        self.assertEqual(p_body["project"]["latest_sha"], "b" * 12)

        # Subsequent GET /api/updates reads from memory cache without calling bot_ext
        with mock.patch.object(bot_ext, "check_bin_updates") as m_get2, \
             mock.patch.object(bot_ext, "check_project_update") as m_pget2:
            h_g = _b1_mk_handler("GET", "/api/updates", is_tls=True)
            h_g.do_GET()
        self.assertEqual(h_g._status, 200)
        g_body = _b3_resp_json(h_g)
        self.assertTrue(g_body["cached"])
        self.assertFalse(g_body["never_checked"])
        self.assertEqual(g_body["adguard"]["latest"], "v1.0.4")
        m_get2.assert_not_called()
        m_pget2.assert_not_called()

        # Cooldown within 60s returns cached payload without hitting bot_ext
        with mock.patch.object(bot_ext, "check_bin_updates") as m_cd_bin, \
             mock.patch.object(bot_ext, "check_project_update") as m_cd_proj:
            h_cd = _b1_mk_handler("POST", "/api/updates/check", headers={"X-Auth-Token": "654321"}, body={})
            h_cd.do_POST()
        self.assertEqual(h_cd._status, 200)
        self.assertTrue(_b3_resp_json(h_cd)["cooldown"])
        m_cd_bin.assert_not_called()
        m_cd_proj.assert_not_called()

        # Exception in check_project_update() is isolated -> 200 with bin results intact
        pi_dash._updates_last_attempt_ts = 0.0
        with mock.patch.object(bot_ext, "check_bin_updates", return_value=dict(fake_res, cooldown=False)), \
             mock.patch.object(bot_ext, "check_project_update", side_effect=RuntimeError("git boom")):
            h_iso = _b1_mk_handler("POST", "/api/updates/check", headers={"X-Auth-Token": "654321"}, body={})
            h_iso.do_POST()
        self.assertEqual(h_iso._status, 200)
        iso_body = _b3_resp_json(h_iso)
        self.assertEqual(iso_body["adguard"]["latest"], "v1.0.4")
        self.assertEqual(iso_body["project"]["status"], "unknown")
        self.assertEqual(iso_body["project"]["error"], "Не удалось проверить обновление проекта.")
        self.assertNotIn("RuntimeError", iso_body["project"]["error"])

        # _updates_lock held -> 409
        self.assertTrue(pi_dash._updates_lock.acquire(blocking=False))
        try:
            h_u409 = _b1_mk_handler("POST", "/api/updates/check", headers={"X-Auth-Token": "654321"}, body={})
            h_u409.do_POST()
            self.assertEqual(h_u409._status, 409)
        finally:
            pi_dash._updates_lock.release()


class TestDashboardPolish(unittest.TestCase):

    def test_dat_includes_ru_health_and_disk(self):
        fake_ru = {"ok": True, "status": "updated", "age_days": 1, "age_txt": "1 дн.", "count": 12000}
        fake_disk = {"total_gb": 29.0, "used_gb": 4.2, "free_gb": 24.8, "free_pct": 85.5, "used_pct": 14.5}
        with mock.patch.object(pi_dash, "_cache", {**pi_dash._cache, "ts": 9e18, "ru_health": fake_ru, "disk": fake_disk}):
            d = pi_dash.dat()
        self.assertEqual(d["ru_health"], fake_ru)
        self.assertEqual(d["disk"], fake_disk)

    def test_collect_disk_info_and_ru_health(self):
        fake_du = mock.Mock(total=10 * 1024 ** 3, used=9 * 1024 ** 3, free=1 * 1024 ** 3)
        with mock.patch.object(pi_dash.shutil, "disk_usage", return_value=fake_du):
            dk = pi_dash._collect_disk_info("/")
        self.assertEqual(dk["total_gb"], 10.0)
        self.assertEqual(dk["free_gb"], 1.0)
        self.assertEqual(dk["free_pct"], 10.0)
        with mock.patch.object(bot_ext, "ru_zone_health", return_value={"ok": False, "status": "error", "age_days": 16, "count": 0}), \
             mock.patch.object(bot_ext, "format_ru_zone_age", return_value="16 дн. (ошибка)"):
            rh = pi_dash._collect_ru_health()
        self.assertFalse(rh["ok"])
        self.assertEqual(rh["status"], "error")
        self.assertEqual(rh["age_txt"], "16 дн. (ошибка)")


class TestPiDashAuditRound1(unittest.TestCase):

    def _mk_handler(self, method, path, headers=None, body=b"", ip="192.168.0.100"):
        h = pi_dash.H.__new__(pi_dash.H)
        h.path = path
        h.client_address = (ip, 55555)
        h.headers = dict(headers or {})
        if body and "Content-Length" not in h.headers:
            h.headers["Content-Length"] = str(len(body))
        h.rfile = io.BytesIO(body)
        h.wfile = io.BytesIO()
        h._status = None
        h._resp_headers = {}
        h.send_response = lambda code: setattr(h, "_status", code)
        h.send_header = lambda k, v: h._resp_headers.__setitem__(k.lower(), v)
        h.end_headers = lambda: None
        return h

    def test_host_check_dns_rebinding_and_sec_headers(self):
        for good in ("localhost", "localhost:8888", "127.0.0.1:8888", "[::1]", "[::1]:8888", "192.168.0.2:8888", "10.0.0.5", "100.64.0.10:8888"):
            self.assertTrue(pi_dash._is_allowed_host(good), f"should allow {good}")
        for bad in ("", "evil.com", "evil.com:8888", "192.168.0.2:9999", "198.51.100.1:8888", "192.168.0.2@evil.com", "localhost/foo"):
            self.assertFalse(pi_dash._is_allowed_host(bad), f"should reject {bad}")

        h_bad = self._mk_handler("GET", "/api", headers={"Host": "evil.com"})
        h_bad.do_GET()
        self.assertEqual(h_bad._status, 403)
        self.assertEqual(h_bad._resp_headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(h_bad._resp_headers.get("referrer-policy"), "no-referrer")
        self.assertIn("no-store", h_bad._resp_headers.get("cache-control", ""))

        h_ok = self._mk_handler("GET", "/", headers={"Host": "192.168.0.2:8888"})
        h_ok.do_GET()
        self.assertEqual(h_ok._status, 200)
        self.assertEqual(h_ok._resp_headers.get("x-content-type-options"), "nosniff")
        self.assertIn("no-store", h_ok._resp_headers.get("cache-control", ""))

    def test_bypass_rejects_non_string_and_gateway_mac_and_xray_all_bad_body(self):
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()
        hdr = {"Host": "192.168.0.2:8888", "X-Auth-Token": pi_dash._get_dash_pin()}

        h_non_str = self._mk_handler("POST", "/bypass", headers=hdr, body=b'{"mac":123,"enable":true}')
        h_non_str.do_POST()
        self.assertEqual(h_non_str._status, 400)

        with mock.patch.object(pi_dash, "_get_gateway_mac", return_value="00:11:22:33:44:01"):
            h_gw = self._mk_handler("POST", "/bypass", headers=hdr, body=b'{"mac":"00:11:22:33:44:01","enable":true}')
            h_gw.do_POST()
        self.assertEqual(h_gw._status, 400)

        h_neg = self._mk_handler("POST", "/xray_all", headers={**hdr, "Content-Length": "-1"})
        h_neg.do_POST()
        self.assertEqual(h_neg._status, 400)

        h_chunk = self._mk_handler("POST", "/xray_all", headers={**hdr, "Transfer-Encoding": "chunked"})
        h_chunk.do_POST()
        self.assertEqual(h_chunk._status, 400)

    def test_dat_non_blocking_triggers_bg_refresh(self):
        with pi_dash._cache_lock:
            pi_dash._cache["ts"] = -999.0
        with mock.patch.object(pi_dash, "_trigger_cache_refresh_bg", return_value=True) as m_bg, \
             mock.patch.object(pi_dash, "refresh_cache", side_effect=AssertionError("must not block")), \
             mock.patch.object(pi_dash, "get_temp", return_value=45.0), \
             mock.patch.object(pi_dash, "get_uptime", return_value="1 ч"), \
             mock.patch.object(pi_dash, "get_mem", return_value=("M", "1", "2", 50.0)), \
             mock.patch.object(pi_dash, "_read_mem_metrics", return_value=(415, 50, 200, 100, 200, 414, 10, 404, 50.0)), \
             mock.patch.object(pi_dash, "get_conntrack", return_value="10"):
            snap = pi_dash.dat()
        self.assertIn("net_mode", snap)
        m_bg.assert_called_once()

    def test_dat_single_meminfo_and_routes_dns_ipc_delegation(self):
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()
        with pi_dash._cache_lock:
            pi_dash._cache["ts"] = time.monotonic()
        with mock.patch.object(pi_dash, "get_temp", return_value=45.0), \
             mock.patch.object(pi_dash, "get_uptime", return_value="1 ч"), \
             mock.patch.object(pi_dash, "get_mem", side_effect=AssertionError("double meminfo read")), \
             mock.patch.object(pi_dash, "_read_mem_metrics", return_value=(415, 50, 200, 100, 215, 414, 10, 404, 51.8)) as m_mm, \
             mock.patch.object(pi_dash, "get_conntrack", return_value="10"):
            snap = pi_dash.dat()
        self.assertEqual(snap["mu"], "215")
        m_mm.assert_called_once()

        hdr = {"Host": "192.168.0.2:8888", "X-Auth-Token": pi_dash._get_dash_pin()}
        with mock.patch.object(pi_dash.bot_ext, "ctl_request", return_value=(200, {"ok": True})) as m_ctl:
            hr = self._mk_handler("POST", "/routes", headers=hdr)
            hr.do_POST()
            hd = self._mk_handler("POST", "/dns", headers=hdr)
            hd.do_POST()
        self.assertEqual(hr._status, 200)
        self.assertEqual(hd._status, 200)
        self.assertEqual(m_ctl.call_args_list[0].args[0], {"action": "routes"})
        self.assertEqual(m_ctl.call_args_list[1].args[0], {"action": "dns"})
        self.assertGreaterEqual(m_ctl.call_args_list[1].kwargs.get("timeout", 0), 55.0)
        with mock.patch.object(pi_dash.bot_ext, "ctl_request", side_effect=FileNotFoundError):
            hr503 = self._mk_handler("POST", "/routes", headers=hdr)
            hr503.do_POST()
        self.assertEqual(hr503._status, 503)


class TestPiDashAuditReportFixes(unittest.TestCase):
    def test_h7_socks5_reraises_connection_refused_when_requested(self):
        with mock.patch.object(pi_dash.socket, "create_connection", side_effect=ConnectionRefusedError), \
             mock.patch.object(pi_dash.socket, "socket") as m_sock_cls:
            m_sock = mock.Mock()
            m_sock.connect.side_effect = ConnectionRefusedError("refused")
            m_sock_cls.return_value = m_sock
            with self.assertRaises(ConnectionRefusedError):
                pi_dash._socks5_tcp_rtt_ms("1.1.1.1", 80, proxy_port=10810, raise_on_refused=True)
            self.assertIsNone(pi_dash._socks5_tcp_rtt_ms("1.1.1.1", 80, proxy_port=10810, raise_on_refused=False))

    def test_h8_h9_m14_m15_http_hardening(self):
        # H8: socket timeout restored to 5.0 after _read_request_head
        h = pi_dash.H.__new__(pi_dash.H)
        sock = mock.Mock()
        h.connection = sock
        h.request = sock
        h.rfile = io.BytesIO(b"")
        h.wfile = io.BytesIO()
        h.close_connection = False
        h.request_version = "HTTP/1.0"
        with mock.patch.object(pi_dash, "_read_request_head", return_value=((b"GET /nope HTTP/1.0\r\n", b"Host: 127.0.0.1:8888\r\n\r\n"), b"", "")):
            h.handle_one_request()
        sock.settimeout.assert_called_with(5.0)

        # H9: cross-origin POST returns 403 BEFORE _record_pin_failure
        h2 = pi_dash.H.__new__(pi_dash.H)
        h2.path = "/restart"
        h2.request_version = "HTTP/1.0"
        h2._headers_buffer = []
        h2.client_address = ("192.168.0.50", 12345)
        h2.headers = {"Host": "192.168.0.2:8888", "Origin": "https://evil.example"}
        h2.wfile = io.BytesIO()
        statuses = []
        h2.send_response = lambda code, msg=None: (setattr(h2, "_sec_headers_added", False), statuses.append(code))
        h2.send_header = lambda k, v: None
        with mock.patch.object(pi_dash, "_record_pin_failure") as m_fail:
            h2.do_POST()
        self.assertEqual(statuses, [403])
        m_fail.assert_not_called()

        # M14: duplicate Content-Length and Transfer-Encoding rejected; >4096 -> 413
        class _FakeHdrs:
            def __init__(self, d):
                self._d = d
            def get_all(self, k):
                return self._d.get(k, [])
            def get(self, k, default=None):
                vals = self._d.get(k, [])
                return vals[0] if vals else default

        h3 = pi_dash.H.__new__(pi_dash.H)
        h3.headers = _FakeHdrs({"Transfer-Encoding": ["chunked"]})
        self.assertEqual(h3._parse_content_length()[:2], (None, 400))
        h3.headers = _FakeHdrs({"Content-Length": ["10", "20"]})
        self.assertEqual(h3._parse_content_length()[:2], (None, 400))
        h3.headers = _FakeHdrs({"Content-Length": ["5000"]})
        self.assertEqual(h3._parse_content_length()[:2], (None, 413))

        # M15: end_headers() adds security headers even on send_error path
        h4 = pi_dash.H.__new__(pi_dash.H)
        h4.request_version = "HTTP/1.0"
        hdrs_sent = []
        h4._sec_headers_added = False
        h4.send_header = lambda k, v: hdrs_sent.append(k)
        with mock.patch.object(pi_dash.http.server.BaseHTTPRequestHandler, "end_headers"):
            h4.end_headers()
        self.assertIn("X-Frame-Options", hdrs_sent)
        self.assertIn("Content-Security-Policy", hdrs_sent)

    def test_m10_refresh_cache_respects_cache_gen(self):
        saved = pi_dash._clone_cache_snap(pi_dash._cache)
        pi_dash._cache["ts"] = -999.0
        try:
            with mock.patch.object(pi_dash, "parse_wg_summary", return_value={}), \
                 mock.patch.object(pi_dash, "_collect_ai_tg_status", side_effect=lambda: (pi_dash._invalidate_cache(), {"ai": {"mode": "best"}, "tg": {"mode": "xray", "nodes": []}, "fast": {}})[1]), \
                 mock.patch.object(pi_dash, "_collect_services_status", return_value=({}, True)), \
                 mock.patch.object(pi_dash, "_collect_devices", return_value=([], [])), \
                 mock.patch.object(pi_dash.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
                pi_dash.refresh_cache()
            self.assertEqual(pi_dash._cache["ts"], -999.0)
        finally:
            pi_dash._cache.update(saved)

    def test_m11_locks_released_on_exception_before_bg_action(self):
        h = pi_dash.H.__new__(pi_dash.H)
        h.path = "/routes"
        h.client_address = ("192.168.0.10", 12345)
        h.headers = {"Host": "192.168.0.2:8888", "X-Auth-Token": pi_dash._get_dash_pin()}
        h.wfile = io.BytesIO()
        h.send_response = lambda code, msg=None: None
        h.send_header = lambda k, v: None
        h.end_headers = lambda: None
        with mock.patch.object(pi_dash.bot_ext, "ctl_request", side_effect=OSError("boom")), \
             mock.patch.object(pi_dash.sys.stderr, "write", side_effect=BrokenPipeError):
            with self.assertRaises(BrokenPipeError):
                h.do_POST()
        self.assertTrue(pi_dash._routes_lock.acquire(blocking=False))
        pi_dash._routes_lock.release()

    def test_m12_history_filters_non_finite_floats(self):
        hc = pi_dash.HistoryCollector()
        hc.push(cpu=float("nan"), ram=float("inf"), temp=float("inf"), rx=float("nan"), tx=10.0, vrx=0.0, vtx=0.0, pgw=1.5, pext=float("inf"))
        snap = hc.snapshot()
        encoded = json.dumps(snap, allow_nan=False)
        self.assertIn("10.0", encoded)

    def test_prefix_reader_supports_close(self):
        base = io.BytesIO(b"body")
        pr = pi_dash._PrefixReader(b"pre-", base)
        self.assertEqual(pr.read(), b"pre-body")
        pr.close()
        self.assertTrue(base.closed)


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


class TestPiDashMiscRegressions(unittest.TestCase):
    def test_pi_dash_logging_headers_dns_lock_and_vcgencmd_reset(self):
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()

        def _mk_post(path, pin, ip="192.168.0.100"):
            h = pi_dash.H.__new__(pi_dash.H)
            h.path = path
            h.client_address = (ip, 55570)
            h.headers = {"Host": "192.168.0.2:8888", "X-Auth-Token": pin}
            h.wfile = io.BytesIO()
            h._status = None
            h._hdrs = {}
            h.send_response = lambda code: setattr(h, "_status", code)
            h.send_header = lambda k, v: h._hdrs.__setitem__(k.lower(), v)
            h.end_headers = lambda: None
            return h

        err_buf = io.StringIO()
        with mock.patch("sys.stderr", err_buf):
            for _ in range(5):
                h401 = _mk_post("/restart", "BADPIN_999", ip="192.168.0.100")
                h401.do_POST()
                self.assertEqual(h401._status, 401)
                self.assertEqual(h401._hdrs.get("x-frame-options"), "DENY")
            h429 = _mk_post("/restart", "BADPIN_999", ip="192.168.0.100")
            h429.do_POST()
            self.assertEqual(h429._status, 429)
            self.assertEqual(h429._hdrs.get("x-frame-options"), "DENY")

        logs = err_buf.getvalue()
        self.assertIn("401 unauthorized PIN", logs)
        self.assertIn("429 rate-limit PIN", logs)
        self.assertNotIn("BADPIN_999", logs)

        # /dns lock -> 409; unlocked -> 200 + X-Frame-Options: DENY (use unblocked client IP)
        pi_dash._dns_lock.acquire()
        try:
            h_busy = _mk_post("/dns", pi_dash._get_dash_pin(), ip="192.168.0.101")
            h_busy.do_POST()
            self.assertEqual(h_busy._status, 409)
            self.assertEqual(h_busy._hdrs.get("x-frame-options"), "DENY")
        finally:
            pi_dash._dns_lock.release()

        with mock.patch.object(pi_dash.bot_ext, "ctl_request", return_value=(200, {"ok": True})) as m_ctl:
            h_ok = _mk_post("/dns", pi_dash._get_dash_pin(), ip="192.168.0.101")
            h_ok.do_POST()
        self.assertEqual(h_ok._status, 200)
        self.assertEqual(h_ok._hdrs.get("x-frame-options"), "DENY")
        self.assertEqual(m_ctl.call_args.args[0], {"action": "dns"})

        # GET / and 404 carry X-Frame-Options: DENY
        for p in ("/", "/nope"):
            hg = _mk_post(p, pi_dash._get_dash_pin())
            hg.do_GET()
            self.assertEqual(hg._hdrs.get("x-frame-options"), "DENY")

        # mon(): failing vcgencmd resets cached pw="ОК" -> "Н/Д"
        with pi_dash._cache_lock:
            pi_dash._cache["ts"] = -999.0
            pi_dash._cache["pw"] = "ОК"
        with mock.patch.object(pi_dash, "get_temp", return_value=45.0), \
             mock.patch.object(pi_dash, "get_uptime", return_value="1 д"), \
             mock.patch.object(pi_dash, "get_mem", return_value=("MEM", "100", "415", 24.0)), \
             mock.patch.object(pi_dash, "get_conntrack", return_value="10"), \
             mock.patch.object(bot_ext, "_run_out", return_value=""), \
             mock.patch.object(bot_ext, "load_devices", return_value={}), \
             mock.patch.object(bot_ext, "read_ip_neigh", return_value=[]), \
             mock.patch.object(pi_dash.sp, "run", side_effect=OSError("vcgencmd missing")):
            pi_dash.refresh_cache()
            snap = pi_dash.dat()
        self.assertEqual(snap["pw"], "Н/Д")

    def test_m1_sanitize_api_for_demo_hides_mac_and_wg_profiles(self):
        payload = {
            "dl": ["🟢 SecretLaptop (192.168.0.55)"],
            "devices": [
                {"name": "SecretLaptop", "ip": "192.168.0.55", "mac": "aa:bb:cc:dd:ee:01", "online": True, "bypass": True, "is_gw": False},
                {"name": "Router", "ip": "192.168.0.1", "mac": "aa:bb:cc:dd:ee:02", "online": True, "bypass": False, "is_gw": True},
                {"name": "OldPhone", "ip": "192.168.0.77", "mac": "aa:bb:cc:dd:ee:03", "online": False, "bypass": False, "is_gw": False},
            ],
            "wg_profile": "main",
            "wg_profiles": ["main", "alt"],
            "ai": {"mode": "best", "node": "DE Node", "limited": True},
            "tg": {"mode": "xray", "nodes": ["TG1"], "limited": False},
            "fast": {"exists": True, "remark": "FastNode", "country": "NL", "limited": False, "no_yt_ads": False, "ms": 40, "mbps": 50.0},
        }
        out = pi_dash._sanitize_api_for_demo(payload)
        self.assertTrue(out["http_demo"])
        self.assertEqual(out["dl"], payload["dl"])
        self.assertEqual(len(out["devices"]), 3)
        self.assertEqual(out["devices"][0], {"name": "SecretLaptop", "ip": "192.168.0.55", "mac": "", "online": True, "bypass": True, "is_gw": False})
        self.assertEqual(out["devices"][1]["is_gw"], True)
        self.assertEqual(out["devices_summary"], {"online": 2, "total": 3, "bypass": 1})
        self.assertEqual(out["wg_profile"], "")
        self.assertEqual(out["wg_profiles"], [])
        self.assertEqual(out["ai"]["node"], "DE Node")
        self.assertEqual(out["tg"]["nodes"], ["TG1"])
        self.assertEqual(out["fast"]["remark"], "FastNode")
        dumped = json.dumps(out, ensure_ascii=False)
        for leak in ("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:03"):
            self.assertNotIn(leak, dumped, leak)
        # Frontend renders live devices with empty MAC hidden and badge instead of disabled switch in demo
        app_js = _dash_static_text("app.js")
        self.assertIn("renderDevices(d.devices||[],d.devices_summary)", app_js)
        self.assertIn('swWrap.appendChild(mkEl("span",d.bypass?"badge":"badge ok",d.bypass?"Мимо":"VPN"));', app_js)
        self.assertIn("}else if(d.mac){", app_js)
        self.assertEqual(pi_dash._CSP_HEADER, pi_dash._build_csp_header(pi_dash.P))

    def test_ui_polish_contrast_mobile_demo_copy_and_safety(self):
        # Strict security invariants on opt/pi-dash.py and all text files in opt/pi_dash_static/
        targets = [("opt/pi-dash.py", os.path.join(REPO_ROOT, "opt", "pi-dash.py"))]
        targets.extend(
            (f"opt/pi_dash_static/{fn}", os.path.join(_DASH_STATIC_DIR, fn))
            for fn in _DASH_STATIC_TEXT_FILES
        )
        for label, path in targets:
            with open(path, encoding="utf-8", newline="") as f:
                src = f.read()
            for pat in (r"innerHTML", r"outerHTML", r"insertAdjacentHTML", r"\beval\(", r"\bconfirm\(", r"\balert\(", r'"https://', r"'https://"):
                self.assertIsNone(re.search(pat, src), f"Forbidden pattern {pat} in {label}")
            self.assertIsNone(re.search(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]", src), f"Emoji found in {label}")
        self.assertEqual(pi_dash._CSP_HEADER, pi_dash._build_csp_header(pi_dash.P))

        # /bypass invalid MAC typo fixed
        ok_p, msg_p = pi_dash._validate_new_pin("your_pin_here")
        self.assertFalse(ok_p)
        self.assertNotIn("плейсхолдер", msg_p)
        h = object.__new__(pi_dash.H)
        h._send_json = mock.MagicMock()
        h._check_host = lambda: True
        h._check_same_origin = lambda: True
        h._is_demo_request = lambda: False
        h._is_tls_request = lambda: True
        h._extract_auth_token = lambda: (pi_dash._get_dash_pin(), 0, "")
        h._parse_content_length = lambda max_bytes=4096: (20, 200, "")
        h._read_json_body_or_reply = lambda _msg, max_bytes=4096: ({"mac": "bad", "enable": True}, True)
        h.client_address = ("127.0.0.1", 12345)
        h.path = "/bypass"
        h.do_POST()
        self.assertEqual(h._send_json.call_args[0][0]["info"], "Некорректный MAC-адрес.")

    def test_dash_demo_attr_updates_read_sem_ctl_timeout_and_ux_contracts(self):
        # 1) P_DEMO sets data-http-demo="1" on <body>, P does not, CSP identical
        self.assertIn('<body data-http-demo="1">', pi_dash.P_DEMO)
        self.assertNotIn('data-http-demo="1">', pi_dash.P)
        self.assertEqual(pi_dash._build_csp_header(pi_dash.P), pi_dash._build_csp_header(pi_dash.P_DEMO))
        style_css = _dash_static_text("style.css")
        self.assertIn('body[data-http-demo="1"] #demobanner{display:flex}', style_css)
        self.assertIn('body[data-http-demo="1"] #sysbottom,', style_css)
        self.assertIn('body[data-http-demo="1"] #demoinfocard{display:block}', style_css)

        # 2) POST /api/updates/check does NOT acquire _read_sem (even when _read_sem is fully exhausted)
        orig_upd_ts = pi_dash._updates_last_attempt_ts
        orig_upd_cache = pi_dash._updates_cache
        orig_tls = pi_dash._tls_active
        orig_demo = pi_dash.DASH_HTTP_DEMO
        pi_dash._updates_last_attempt_ts = 0.0
        pi_dash._updates_cache = None
        pi_dash._tls_active = True
        pi_dash.DASH_HTTP_DEMO = False
        read_tokens = [pi_dash._read_sem.acquire(blocking=False) for _ in range(2)]
        try:
            self.assertTrue(all(read_tokens))
            fake_bin = {
                "checked_at": 1700000010,
                "cached": False,
                "cooldown": False,
                "adguard": {"name": "AdGuard Home", "installed": "v1", "latest": "v1", "status": "up_to_date", "url": "", "published_at": "", "error": ""},
                "xray": {"name": "Xray-core", "installed": "v1", "latest": "v1", "status": "up_to_date", "url": "", "published_at": "", "error": ""},
            }
            fake_proj = {"configured": False, "mode": "releases", "repo": "", "ref": "", "installed_version": None, "installed_sha": None, "latest_version": None, "latest_sha": None, "status": "unconfigured", "url": "", "published_at": "", "error": "", "cooldown": False}
            with mock.patch.object(bot_ext, "check_bin_updates", return_value=fake_bin), \
                 mock.patch.object(bot_ext, "check_project_update", return_value=fake_proj):
                h_u = _b1_mk_handler("POST", "/api/updates/check", headers={"X-Auth-Token": pi_dash._get_dash_pin()}, body={})
                h_u.do_POST()
            self.assertEqual(h_u._status, 200)
        finally:
            for tok in read_tokens:
                if tok:
                    pi_dash._read_sem.release()
            pi_dash._updates_last_attempt_ts = orig_upd_ts
            pi_dash._updates_cache = orig_upd_cache
            pi_dash._tls_active = orig_tls
            pi_dash.DASH_HTTP_DEMO = orig_demo

        # 3) _call_ctl restores socket timeout 5.0 BEFORE _send_json and invalidates cache on TimeoutError
        events = []
        h_c = pi_dash.H.__new__(pi_dash.H)
        h_c.request = mock.Mock()
        h_c.request.settimeout.side_effect = lambda v: events.append(("timeout", v))
        h_c._send_json = lambda body, status=200: events.append(("send", status))
        with mock.patch.object(bot_ext, "ctl_request", return_value=(200, {"ok": True})), \
             mock.patch.object(pi_dash, "_invalidate_cache", side_effect=lambda: events.append(("inv", None))):
            h_c._call_ctl({"action": "dns"}, ctl_timeout=55.0, sock_timeout=60.0, label="dns")
        self.assertEqual(events, [("timeout", 60.0), ("timeout", 5.0), ("inv", None), ("send", 200)])

        events.clear()
        with mock.patch.object(bot_ext, "ctl_request", side_effect=TimeoutError("late")), \
             mock.patch.object(pi_dash, "_invalidate_cache", side_effect=lambda: events.append(("inv", None))):
            h_c._call_ctl({"action": "dns"}, ctl_timeout=55.0, sock_timeout=60.0, label="dns")
        self.assertEqual(events, [("timeout", 60.0), ("timeout", 5.0), ("inv", None), ("send", 504)])

        # 4) run_smoke_probe marks wg0 as warn in xray-all mode and humanizes route details
        raw_routes = [
            {"id": "route_ru", "label": "Маршрут РФ", "ok": True, "ms": 2, "detail": "via eth0"},
            {"id": "route_world", "label": "Маршрут мир", "ok": True, "ms": 3, "detail": "wg0 + blackhole"},
            {"id": "route_ai", "label": "Маршрут ИИ", "ok": True, "ms": 4, "detail": "ai_ips=25 -> :12345"},
            {"id": "route_ipv6", "label": "Защита IPv6", "ok": True, "ms": 1, "detail": "fwd=0 + REJECT eth0 + tailscale+"},
        ]
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(pi_dash, "_probe_dns_udp", return_value=(True, 1.0, "OK")), \
             mock.patch.object(pi_dash, "_probe_wg0_circuit", return_value=(False, None, "интерфейс не активен")), \
             mock.patch.object(pi_dash, "_probe_socks_slot", return_value=(True, 40.0, "HTTP OK")), \
             mock.patch.object(pi_dash, "_probe_http_connect_rtt_ms", return_value=(True, 60.0, "HTTP 200")), \
             mock.patch.object(bot_ext, "probe_routes", return_value=raw_routes):
            res_p = pi_dash.run_smoke_probe()
        self.assertTrue(res_p["all_ok"])
        by_id = {r["id"]: r for r in res_p["results"]}
        self.assertEqual(by_id["wg0"]["status"], "warn")
        self.assertEqual(by_id["wg0"]["code"], "WARN")
        self.assertEqual(by_id["wg0"]["detail"], "выключен (идёт Xray)")
        self.assertEqual(by_id["route_world"]["detail"], "VPN + защита от утечек")
        self.assertEqual(by_id["route_ai"]["detail"], "ИИ-доменов: 25")
        self.assertEqual(by_id["route_ipv6"]["detail"], "IPv6 закрыт")
        for lbl in (by_id["dns"]["label"], by_id["best"]["label"], by_id["fast"]["label"], by_id["tg"]["label"]):
            self.assertNotIn(":", lbl)

        # 5) probe_pings tracks _last_pext_src accurately (wg0 / xray / direct)
        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(pi_dash, "_wg_iface_present", return_value=True), \
             mock.patch.object(pi_dash, "_ping_once", return_value=12.0):
            pi_dash.probe_pings()
            self.assertEqual(pi_dash._last_pext_src, "wg0")
        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(pi_dash, "_ping_once", return_value=1.0), \
             mock.patch.object(pi_dash, "_socks5_tcp_rtt_ms", return_value=30.0):
            pi_dash.probe_pings()
            self.assertEqual(pi_dash._last_pext_src, "xray")
        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(pi_dash, "_wg_iface_present", return_value=False), \
             mock.patch.object(pi_dash, "_ping_once", return_value=1.0), \
             mock.patch.object(pi_dash, "_http_head_rtt_ms", return_value=18.5):
            pi_dash.probe_pings()
            self.assertEqual(pi_dash._last_pext_src, "direct")

        # 6) Mobile CSS, System card order, expbtn location, and frontend reliability guards
        html = pi_dash.P
        style_css = _dash_static_text("style.css")
        app_js = _dash_static_text("app.js")
        self.assertIn(".live-strip .live-box.live-ping{grid-column:1 / -1}", style_css)
        self.assertIn(".svcs{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px}", style_css)
        self.assertLess(html.index("id=svcmgrcard"), html.index("id=sysbottom"))
        self.assertLess(html.index("id=sysbottom"), html.index("id=updcard"))
        log_ctrls = re.search(r"<div class=log-ctrls>(.*?)</div>", html, re.S).group(1)
        self.assertNotIn("id=expbtn", log_ctrls)
        self.assertIn("id=expbtn", html.split("id=pinstate", 1)[1].split("</div>", 3)[2])
        for needle in (
            'scrollIntoView({behavior:"smooth",block:"start"})',
            "if(authResolver){const prev=authResolver;authResolver=null;prev(null);}",
            'if(btn.id==="agresbtn")updateAgTimerUi();',
            "let lastApiData=null,offlineStreak=0,tm=null,htm=null,pollCtrl=null,pollGen=0;",
            "let updatesLoadedAt=0,lastUpdatesData=null,updatesCtrl=null,updatesGen=0;",
            "parseRetryAfterSec(resp,15)",
            'fetchWithTimeout("/api",{headers:{"X-Auth-Token":val}},8000)',
            "closeCmd();",
            'document.getElementById("authmodal").classList.contains("open")',
            'document.getElementById("pinmodal").classList.contains("open")',
            "Интернет (прямой)",
            "Внешний (wg0)",
        ):
            self.assertIn(needle, app_js, needle)

    def test_wg0_http_head_rtt_fallback_binding_and_cold_boot_delay(self):
        # 1) ICMP blocked + 1.1.1.1:80 fails -> falls back to 1.0.0.1:80 via wg0 with src='wg0'
        with pi_dash._icmp_state_lock:
            pi_dash._icmp_fail_streak = 0
            pi_dash._icmp_skip_until = 0.0
        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(pi_dash, "_wg_iface_present", return_value=True), \
             mock.patch.object(pi_dash, "_ping_once", side_effect=lambda t, **_kw: 0.7 if t == "192.168.0.1" else None), \
             mock.patch.object(pi_dash, "_http_head_rtt_ms", side_effect=[None, 49.3]) as m_http:
            self.assertEqual(pi_dash.probe_pings(), (0.7, 49.3))
            self.assertEqual(pi_dash._last_pext_src, "wg0")
            self.assertEqual(m_http.call_args_list[0].args, ("1.1.1.1", 80))
            self.assertEqual(m_http.call_args_list[0].kwargs.get("iface"), "wg0")
            self.assertEqual(m_http.call_args_list[1].args, ("1.0.0.1", 80))
            self.assertEqual(m_http.call_args_list[1].kwargs.get("iface"), "wg0")

        # 2) Both HTTP HEAD probes fail while wg0 is active -> returns None and keeps src='wg0' (never 'direct')
        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(pi_dash, "_wg_iface_present", return_value=True), \
             mock.patch.object(pi_dash, "_ping_once", side_effect=lambda t, **_kw: 0.7 if t == "192.168.0.1" else None), \
             mock.patch.object(pi_dash, "_http_head_rtt_ms", return_value=None):
            self.assertEqual(pi_dash.probe_pings(), (0.7, None))
            self.assertEqual(pi_dash._last_pext_src, "wg0")

        # 3) _http_head_rtt_ms binds SO_BINDTODEVICE, checks HTTP reply, and fails closed if binding fails
        fake_sock = mock.MagicMock()
        fake_sock.recv.return_value = b"HTTP/1.1 301 Moved\r\n\r\n"
        with mock.patch.object(pi_dash.socket, "socket", return_value=fake_sock), \
             mock.patch.object(pi_dash.socket, "SO_BINDTODEVICE", 25, create=True):
            rtt = pi_dash._http_head_rtt_ms("1.1.1.1", 80, timeout=1.5, iface="wg0")
            self.assertIsNotNone(rtt)
            fake_sock.setsockopt.assert_called_once_with(pi_dash.socket.SOL_SOCKET, 25, b"wg0")
            fake_sock.connect.assert_called_once_with(("1.1.1.1", 80))
            fake_sock.sendall.assert_called_once()
            self.assertTrue(fake_sock.sendall.call_args.args[0].startswith(b"HEAD / HTTP/1.1\r\n"))

        bad_sock = mock.MagicMock()
        bad_sock.setsockopt.side_effect = OSError("EPERM")
        with mock.patch.object(pi_dash.socket, "socket", return_value=bad_sock), \
             mock.patch.object(pi_dash.socket, "SO_BINDTODEVICE", 25, create=True):
            self.assertIsNone(pi_dash._http_head_rtt_ms("1.1.1.1", 80, timeout=1.5, iface="wg0"))
            bad_sock.connect.assert_not_called()

        # Real loopback: peer accepting TCP immediately but stalling/closing before HTTP/ must return None
        import socket
        import threading
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        sport = srv.getsockname()[1]

        def _serve_drop():
            c, _ = srv.accept()
            with c:
                c.recv(128)

        def _serve_http():
            c, _ = srv.accept()
            with c:
                c.recv(128)
                time.sleep(0.06)
                c.sendall(b"HTTP/1.1 301 Moved Permanently\r\n\r\n")

        td = threading.Thread(target=_serve_drop, daemon=True)
        td.start()
        try:
            self.assertIsNone(pi_dash._http_head_rtt_ms("127.0.0.1", sport, timeout=1.0))
        finally:
            td.join(timeout=2)

        th = threading.Thread(target=_serve_http, daemon=True)
        th.start()
        try:
            real_rtt = pi_dash._http_head_rtt_ms("127.0.0.1", sport, timeout=1.5)
        finally:
            srv.close()
            th.join(timeout=2)
        self.assertIsNotNone(real_rtt)
        self.assertGreaterEqual(real_rtt, 45.0)

        # 4) Cold-boot delay helper and ping_loop initial_delay
        with mock.patch.object(pi_dash, "_read_uptime_sec", return_value=22.5):
            self.assertEqual(pi_dash._cold_boot_delay(0.0, 15.0), 15.0)
        with mock.patch.object(pi_dash, "_read_uptime_sec", return_value=600.0):
            self.assertEqual(pi_dash._cold_boot_delay(0.0, 15.0), 0.0)
        with mock.patch.object(pi_dash, "_read_uptime_sec", return_value=None):
            self.assertEqual(pi_dash._cold_boot_delay(0.0, 15.0), 0.0)

        calls = []
        class _StopPing(BaseException):
            pass
        with mock.patch.object(pi_dash.time, "sleep", side_effect=lambda s: calls.append(("sleep", s))), \
             mock.patch.object(pi_dash, "probe_pings", side_effect=_StopPing):
            with self.assertRaises(_StopPing):
                pi_dash.ping_loop(initial_delay=15.0)
        self.assertEqual(calls, [("sleep", 15.0)])

    def test_journal_custom_dropdown_labels_aria_and_no_native_select(self):
        html = pi_dash.P
        app_js = _dash_static_text("app.js")
        bundle = _dash_bundle()
        self.assertNotIn("<select", html.lower())
        self.assertIn('id=logunitbtn class=log-dd-btn aria-haspopup=listbox aria-expanded=false', html)
        self.assertIn('id=logunitmenu class=log-dd-menu role=listbox aria-label="Служба" hidden', html)
        for val, lbl in (
            ("all", "Все службы"),
            ("wg-quick@wg0", "WireGuard (wg0)"),
            ("AdGuardHome", "AdGuard"),
            ("xray-ai", "Xray"),
            ("tg-bot", "Telegram-бот"),
            ("pi-dash", "Веб-панель"),
            ("tailscaled", "Tailscale"),
        ):
            self.assertIn(f'data-val={val} ', html)
            self.assertIn(f">{lbl}</button>", html)
        self.assertIn("closeLogUnitMenu(true)", app_js)
        self.assertIn("setLogUnit(unit,true)", app_js)
        self.assertIn("ArrowDown", app_js)
        self.assertIn("ArrowUp", app_js)
        for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "confirm(", "alert("):
            self.assertNotIn(bad, bundle)

    def test_logunitmenu_opaque_stacking_probe_dot_and_unified_svc_labels(self):
        style_css = _dash_static_text("style.css")
        app_js = _dash_static_text("app.js")
        # 1) Opaque #logunitmenu without nested backdrop-filter + elevated stacking context on open
        self.assertIn("--dd-bg:#11192b;", style_css)
        self.assertIn("--dd-bg:#ffffff;", style_css)
        self.assertIn(".card.dd-open,#sysbottom.dd-open{position:relative;z-index:35}", style_css)
        self.assertIn(".log-dd.open{z-index:46}", style_css)
        self.assertIn(".log-dd-menu.align-right{left:auto;right:0}", style_css)
        m_menu_css = re.search(r"\.log-dd-menu\{([^}]*)\}", style_css)
        self.assertIsNotNone(m_menu_css)
        menu_css = m_menu_css.group(1)
        self.assertIn("background:var(--dd-bg)", menu_css)
        self.assertIn("max-height:min(340px,65vh)", menu_css)
        self.assertIn("overflow-y:auto", menu_css)
        self.assertNotIn("backdrop-filter", menu_css)
        self.assertIn('[data-theme="light"] .log-dd-opt:hover', style_css)
        self.assertIn('lc.classList.add("dd-open")', app_js)
        self.assertIn('sb.classList.add("dd-open")', app_js)
        self.assertIn('lc.classList.remove("dd-open")', app_js)
        self.assertIn('sb.classList.remove("dd-open")', app_js)
        self.assertIn('closeLogUnitMenu(false)', app_js)

        # 2) Detailed probe dot color synced with latency threshold (>= 120 ms local, >= 350 ms remote)
        self.assertIn('const PROBE_REMOTE_IDS=new Set(["wg0","best","fast","tg"]);', app_js)
        self.assertIn("const thr=PROBE_REMOTE_IDS.has(String(id||\"\"))?350:120;", app_js)
        m_pmap = re.search(r"function renderProbeMap\(\)\{(.*?)\n\}", app_js, re.S)
        self.assertIsNotNone(m_pmap)
        pmap_js = m_pmap.group(1)
        self.assertIn(
            'const isWarn=!!(r.ok&&(r.status==="warn"||r.code==="WARN"||isProbeSlowMs(r.id,r.ms)));',
            pmap_js,
        )
        self.assertIn('lbl.appendChild(mkEl("span","dot "+(!r.ok?"off":(isWarn?"warn":"on"))));', pmap_js)
        self.assertIn('ms.style.color=!r.ok?"var(--err)":(isWarn?"var(--warn)":"var(--ok)");', pmap_js)
        self.assertIn('bf.style.background=!r.ok?"var(--grad-err)":(isWarn?"var(--grad-warn)":"var(--grad-ok)");', pmap_js)

        # Mini chips share slowOrWarn check
        m_pmini = re.search(r"function renderProbeMini\(\)\{(.*?)\n\}", app_js, re.S)
        self.assertIsNotNone(m_pmini)
        self.assertIn('const slowOrWarn=!!(r.status==="warn"||r.code==="WARN"||isProbeSlowMs(cid,r.ms));', m_pmini.group(1))

        # 3) Unified 6 service pill labels in Python & JS + 2-column mobile grid
        expected_svcs = (
            ("wg-quick@wg0", "WireGuard (wg0)"),
            ("AdGuardHome", "AdGuard"),
            ("xray-ai", "Xray"),
            ("tg-bot", "Telegram-бот"),
            ("pi-dash", "Веб-панель"),
            ("tailscaled", "Tailscale"),
        )
        self.assertEqual(pi_dash._SERVICES, expected_svcs)
        for unit, lbl in expected_svcs:
            self.assertIn(f'["{unit}","{lbl}"]', app_js)
        self.assertIn(".svcs{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px}", style_css)

    def test_pass2_delayed_systemctl_resets_shutdown_on_failure(self):
        orig = pi_dash._shutdown_scheduled
        try:
            # 1) Popen raises -> resets _shutdown_scheduled to False
            pi_dash.H._set_shutdown_scheduled(True)
            with mock.patch.object(pi_dash.sp, "Popen", side_effect=OSError("no systemctl")), \
                 mock.patch.object(pi_dash, "_log_err_throttled"):
                t = pi_dash._schedule_delayed_systemctl("reboot", delay=0.01)
                t.join(timeout=2.0)
            self.assertFalse(pi_dash._shutdown_scheduled)

            # 2) Non-zero returncode -> resets _shutdown_scheduled to False
            pi_dash.H._set_shutdown_scheduled(True)
            fake_proc = mock.Mock(returncode=1)
            fake_proc.wait.return_value = 1
            with mock.patch.object(pi_dash.sp, "Popen", return_value=fake_proc), \
                 mock.patch.object(pi_dash, "_log_err_throttled"):
                t2 = pi_dash._schedule_delayed_systemctl("restart", target="pi-dash", delay=0.01)
                t2.join(timeout=2.0)
            self.assertFalse(pi_dash._shutdown_scheduled)

            # 3) TimeoutExpired -> stays True (systemctl may still be shutting down)
            pi_dash.H._set_shutdown_scheduled(True)
            fake_proc_to = mock.Mock(returncode=None)
            fake_proc_to.wait.side_effect = pi_dash.sp.TimeoutExpired("systemctl", 10)
            with mock.patch.object(pi_dash.sp, "Popen", return_value=fake_proc_to):
                t3 = pi_dash._schedule_delayed_systemctl("reboot", delay=0.01)
                t3.join(timeout=2.0)
            self.assertTrue(pi_dash._shutdown_scheduled)
        finally:
            pi_dash.H._set_shutdown_scheduled(orig)

    def test_pass2_rtt_probes_reject_http_5xx_and_403(self):
        import socket
        import threading

        def _run_http_once(reply_bytes):
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]

            def _srv():
                conn, _ = srv.accept()
                with conn:
                    conn.recv(256)
                    conn.sendall(reply_bytes)

            t = threading.Thread(target=_srv, daemon=True)
            t.start()
            try:
                return pi_dash._http_head_rtt_ms("127.0.0.1", port, timeout=1.5)
            finally:
                srv.close()
                t.join(timeout=2.0)

        def _run_socks_once(reply_bytes):
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]

            def _srv():
                conn, _ = srv.accept()
                with conn:
                    conn.recv(3)
                    conn.sendall(b"\x05\x00")
                    conn.recv(10)
                    conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
                    conn.recv(256)
                    conn.sendall(reply_bytes)

            t = threading.Thread(target=_srv, daemon=True)
            t.start()
            try:
                return pi_dash._socks5_tcp_rtt_ms("1.1.1.1", 80, proxy_port=port, timeout=1.5)
            finally:
                srv.close()
                t.join(timeout=2.0)

        for bad in (b"HTTP/1.1 502 Bad Gateway\r\n\r\n", b"HTTP/1.1 503 Unavailable\r\n\r\n", b"HTTP/1.1 504 Timeout\r\n\r\n", b"HTTP/1.1 403 Forbidden\r\n\r\n"):
            self.assertIsNone(_run_http_once(bad), msg=f"http accepted {bad!r}")
            self.assertIsNone(_run_socks_once(bad), msg=f"socks5 accepted {bad!r}")
        for good in (b"HTTP/1.1 200 OK\r\n\r\n", b"HTTP/1.1 301 Moved\r\n\r\n", b"HTTP/1.0 302 Found\r\n\r\n"):
            self.assertIsNotNone(_run_http_once(good), msg=f"http rejected {good!r}")
            self.assertIsNotNone(_run_socks_once(good), msg=f"socks5 rejected {good!r}")

    def test_pass2_refresh_cache_keeps_services_on_empty_systemctl(self):
        saved = pi_dash._clone_cache_snap(pi_dash._cache)
        try:
            prev_svcs = {u: True for u, _ in pi_dash._SERVICES}
            pi_dash._cache["services"] = dict(prev_svcs)
            pi_dash._cache["ts"] = -999.0
            with mock.patch.object(pi_dash, "parse_wg_summary", return_value={}), \
                 mock.patch.object(pi_dash, "_collect_ai_tg_status", return_value={"ai": {"mode": "best"}, "tg": {"mode": "xray", "nodes": []}, "fast": {}}), \
                 mock.patch.object(pi_dash, "_collect_services_status", return_value=({u: False for u, _ in pi_dash._SERVICES}, False)), \
                 mock.patch.object(pi_dash, "_collect_devices", return_value=([], [])), \
                 mock.patch.object(pi_dash.bot_ext, "_run_out", return_value=""), \
                 mock.patch.object(pi_dash.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
                snap = pi_dash.refresh_cache()
            self.assertEqual(snap["services"], prev_svcs)
            self.assertEqual(snap["ag"], "Неизвестно")
        finally:
            pi_dash._cache.update(saved)

    def test_pass2_handle_probe_no_double_release_when_result_build_raises(self):
        hdr = {"Host": "192.168.0.2:443", "X-Auth-Token": "654321"}
        h = _b1_mk_handler("POST", "/probe", headers=hdr, is_tls=True)
        orig_pin = pi_dash.DASH_PIN
        pi_dash.DASH_PIN = "654321"
        try:
            # Make run_smoke_probe finish & release lock, then raise during result assembly
            with mock.patch.object(pi_dash, "_probe_dns_udp", return_value=(True, 1.0, "OK")), \
                 mock.patch.object(pi_dash, "_probe_wg0_circuit", return_value=(True, 10.0, "OK")), \
                 mock.patch.object(pi_dash, "_probe_socks_slot", return_value=(True, 20.0, "OK")), \
                 mock.patch.object(pi_dash, "_probe_http_connect_rtt_ms", return_value=(True, 30.0, "OK")), \
                 mock.patch.object(bot_ext, "probe_routes", return_value=[{"id": "route_ru", "label": "RF", "ok": True, "ms": 1.0, "detail": "eth0"}]), \
                 mock.patch.object(pi_dash, "_humanize_probe_detail", side_effect=RuntimeError("boom after release")):
                with self.assertRaises(RuntimeError):
                    h._handle_probe()
            # Lock must be unlocked (not double-released, not leaked)
            self.assertTrue(pi_dash._probe_lock.acquire(blocking=False))
            pi_dash._probe_lock.release()
        finally:
            pi_dash.DASH_PIN = orig_pin

    def test_pass3_ux_ui_invariants(self):
        html = pi_dash.P
        style_css = _dash_static_text("style.css")
        app_js = _dash_static_text("app.js")
        # 1) #logunitmenu above .topbar (40) and below .modal-bg (60) + align-right clamp on narrow screens
        self.assertIn(".card.dd-open,#sysbottom.dd-open{position:relative;z-index:35}", style_css)
        self.assertIn(".log-dd-menu.align-right{left:auto;right:0}", style_css)
        self.assertIn('menu.classList.add("align-right")', app_js)

        # 2) Smart RAM/Swap for swapless hosts (st === 0) + #memrb synced with #mb
        self.assertIn('ramlbl.textContent=(hasSwapNum&&!hasSwap)?"RAM":"RAM / ZRAM"', app_js)
        self.assertIn('if(ms)ms.textContent="отключён";', app_js)
        self.assertIn('if(swapbar)swapbar.style.display="none";', app_js)
        self.assertIn('if(mrb){mrb.style.width=mv+"%";mrb.className=memCls;}', app_js)
        self.assertIn('mb.className=memCls;', app_js)

        # 3) #agresbtn stays enabled when d.ag === "Пауза" even if agPauseUntil expired
        m_ag = re.search(r"function updateAgTimerUi\(\)\{(.*?)\n\}\nfunction ensureAgTimerLoop", app_js, re.S)
        self.assertIsNotNone(m_ag)
        self.assertIn('const agPaused=!!(lastApiData&&lastApiData.ag==="Пауза");', m_ag.group(1))
        self.assertIn("resBtn.disabled=isHttpDemo()||!agPaused;", m_ag.group(1))

        # 4) Temperature err threshold aligned with bot overheat alert (> 70°C)
        self.assertIn('tv<60?"var(--ok)":(tv<=70?"var(--warn)":"var(--err)")', app_js)
        self.assertNotIn('tv<72?"var(--warn)"', app_js)

        # 5) overflow-wrap, submitPin 429, renderCmd scrollIntoView, focus trap & return focus
        m_dev = re.search(r"\.dev-name\{([^}]*)\}", style_css)
        m_upd = re.search(r"\.upd-name\{([^}]*)\}", style_css)
        self.assertIsNotNone(m_dev)
        self.assertIsNotNone(m_upd)
        self.assertIn("overflow-wrap:anywhere", m_dev.group(1))
        self.assertIn("overflow-wrap:anywhere", m_upd.group(1))
        m_pin = re.search(r"function submitPin\(ev\)\{(.*?)\n\}", app_js, re.S)
        self.assertIsNotNone(m_pin)
        self.assertIn("r.status===429", m_pin.group(1))
        self.assertIn("parseRetryAfterSec(r,60)", m_pin.group(1))
        self.assertIn("Повторите через ", m_pin.group(1))
        m_cmd = re.search(r"function renderCmd\(q\)\{(.*?)\n\}", app_js, re.S)
        self.assertIsNotNone(m_cmd)
        self.assertIn('scrollIntoView({block:"nearest"})', m_cmd.group(1))
        for modal_id in ("confirm-modal", "pinmodal", "authmodal", "cmdmodal"):
            self.assertIn(f'saveModalTrigger("{modal_id}")', app_js)
            self.assertIn(f'restoreModalTrigger("{modal_id}")', app_js)
        self.assertIn("function trapModalFocus(e)", app_js)
        self.assertIn('if(e.key==="Tab"){\n    trapModalFocus(e);', app_js)

        # 6) ru-zone and vpnpi-cert in #logunitmenu and _ALLOWED_LOG_UNITS
        self.assertIn("ru-zone", pi_dash._ALLOWED_LOG_UNITS)
        self.assertIn("vpnpi-cert", pi_dash._ALLOWED_LOG_UNITS)
        self.assertIn("data-val=ru-zone", html)
        self.assertIn("data-val=vpnpi-cert", html)

    def test_prefinal_ui_ux_and_backend_fixes(self):
        style_css = _dash_static_text("style.css")
        app_js = _dash_static_text("app.js")
        # 1) z-index 35 (< topbar 40), max-width on menu, closeLogUnitMenu on openCmd, desktop 3x2 .svcs grid
        self.assertIn(".card.dd-open,#sysbottom.dd-open{position:relative;z-index:35}", style_css)
        self.assertIn("max-width:calc(100vw - 36px)", style_css)
        self.assertIn("function openCmd(){\n  closeLogUnitMenu(false);", app_js)
        self.assertIn(".svcs{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:7px;margin-top:auto;padding-top:13px}", style_css)
        self.assertIn("justify-content:center;gap:6px;color:var(--text-muted)", style_css)

        # 2) runFromCmd restores original trigger before launching next modal; hidden trigger ignored
        self.assertIn("function runFromCmd(fn){", app_js)
        self.assertIn('b.onclick=()=>{runFromCmd(it.run)};', app_js)
        self.assertIn('runFromCmd(fn)', app_js)
        self.assertIn('active.closest(".modal-bg:not(.open)")', app_js)

        # 3) "unknown" AI mode -> "не настроен", HTTP 429 in act() -> "warn"
        self.assertIn('const aiModeTxt=ai.mode==="best"?"Найденный":((!ai.mode||ai.mode==="unknown")?"не настроен":ai.mode);', app_js)
        m_act = re.search(r"async function act\(url,btn,opts\)\{(.*?)\n\}\n\nconst PROBE_STORAGE_KEY", app_js, re.S)
        self.assertIsNotNone(m_act)
        self.assertIn('toast(errTxt,(r.status===409||r.status===429)?"warn":"err");', m_act.group(1))

        # 4) Emoji stripping on pi-dash side only (ru_health.age_txt and /xray_all toast)
        with mock.patch.object(bot_ext, "ru_zone_health", return_value={"ok": False, "status": "error", "age_days": 20, "count": 0}), \
             mock.patch.object(bot_ext, "format_ru_zone_age", return_value="\u26a0\ufe0f 20 дн. (ошибка обновления)"):
            rh = pi_dash._collect_ru_health()
        self.assertEqual(rh["age_txt"], "20 дн. (ошибка обновления)")

        h = _b1_mk_handler("POST", "/xray_all", headers={"X-Auth-Token": "654321"}, body={"enable": True})
        with mock.patch.object(bot_ext, "ctl_request", return_value=(200, {"ok": True, "info": "\U0001f6a8 Режим ВКЛ"})):
            h._call_ctl({"action": "xray_all", "enable": True}, ctl_timeout=5.0, sock_timeout=5.0, label="xray_all")
        self.assertEqual(_b3_resp_json(h)["info"], "Режим ВКЛ")
        h2 = _b1_mk_handler("POST", "/xray_all", headers={"X-Auth-Token": "654321"}, body={"enable": False})
        with mock.patch.object(bot_ext, "ctl_request", return_value=(200, {"ok": True, "info": "\U0001f6e1\ufe0f Штатный восстановлен"})):
            h2._call_ctl({"action": "xray_all", "enable": False}, ctl_timeout=5.0, sock_timeout=5.0, label="xray_all")
        self.assertEqual(_b3_resp_json(h2)["info"], "Штатный восстановлен")

        # 5) _schedule_delayed_systemctl resets cooldown on failure and sets _shutdown_scheduled before timer starts
        orig_sh = pi_dash._shutdown_scheduled
        orig_sr = pi_dash._self_restart_last_ts
        orig_rb = pi_dash._sys_reboot_last_ts
        orig_pin = pi_dash.DASH_PIN
        try:
            pi_dash.DASH_PIN = "654321"
            pi_dash._shutdown_scheduled = False
            pi_dash._self_restart_last_ts = 12345.0
            with mock.patch.object(pi_dash.sp, "Popen", side_effect=OSError("boom")), \
                 mock.patch.object(pi_dash, "_log_err_throttled"):
                t = pi_dash._schedule_delayed_systemctl("restart", target="pi-dash", delay=0.01)
                t.join(timeout=2.0)
            self.assertFalse(pi_dash._shutdown_scheduled)
            self.assertEqual(pi_dash._self_restart_last_ts, 0.0)

            pi_dash._shutdown_scheduled = True
            pi_dash._sys_reboot_last_ts = 54321.0
            fp = mock.Mock(returncode=2)
            fp.wait.return_value = 2
            with mock.patch.object(pi_dash.sp, "Popen", return_value=fp), \
                 mock.patch.object(pi_dash, "_log_err_throttled"):
                t2 = pi_dash._schedule_delayed_systemctl("reboot", delay=0.01)
                t2.join(timeout=2.0)
            self.assertFalse(pi_dash._shutdown_scheduled)
            self.assertEqual(pi_dash._sys_reboot_last_ts, 0.0)

            seen_flag = []
            h_rb = _b1_mk_handler("POST", "/api/system/reboot", headers={"X-Auth-Token": "654321"}, body={})
            with mock.patch.object(pi_dash, "_schedule_delayed_systemctl", side_effect=lambda *a, **k: seen_flag.append(pi_dash._shutdown_scheduled)):
                h_rb.do_POST()
            self.assertEqual(seen_flag, [True])
            self.assertEqual(h_rb._status, 200)
        finally:
            pi_dash._shutdown_scheduled = orig_sh
            pi_dash._self_restart_last_ts = orig_sr
            pi_dash._sys_reboot_last_ts = orig_rb
            pi_dash.DASH_PIN = orig_pin


if __name__ == "__main__":
    unittest.main()
