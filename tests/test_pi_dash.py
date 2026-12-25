import importlib.util
import io
import json
import os
import stat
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


def _load_pi_dash():
    path = os.path.join(OPT_DIR, "pi-dash.py")
    spec = importlib.util.spec_from_file_location("pi_dash_test_mod", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pi_dash = _load_pi_dash()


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

        # Normal mode when wg0 ICMP blocked -> TCP RTT via wg0 fallback
        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(pi_dash, "_wg_iface_present", return_value=True), \
             mock.patch.object(pi_dash, "_ping_once", side_effect=lambda t, **_kw: 0.7 if t == "192.168.0.1" else None), \
             mock.patch.object(pi_dash, "_tcp_rtt_ms", return_value=14.8) as m_tcp:
            self.assertEqual(pi_dash.probe_pings(), (0.7, 14.8))
            m_tcp.assert_called_once_with("1.1.1.1", 443, timeout=2.0, iface="wg0")

        # Normal mode with wg0 absent -> pext is None
        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(pi_dash, "_wg_iface_present", return_value=False), \
             mock.patch.object(pi_dash, "_ping_once", return_value=1.2):
            self.assertEqual(pi_dash.probe_pings(), (1.2, None))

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
             mock.patch.object(pi_dash, "_tcp_rtt_ms", return_value=15.0):
            # 2 consecutive ICMP failures arm skip window until t=730
            with mock.patch.object(pi_dash, "_ping_once", side_effect=fake_ping_fail) as m_p, \
                 mock.patch.object(pi_dash.time, "monotonic", return_value=100.0):
                self.assertEqual(pi_dash.probe_pings(), (0.8, 15.0))
                self.assertEqual(m_p.call_count, 3)  # gw + 1.1.1.1 + 8.8.8.8
            with mock.patch.object(pi_dash, "_ping_once", side_effect=fake_ping_fail) as m_p, \
                 mock.patch.object(pi_dash.time, "monotonic", return_value=130.0):
                self.assertEqual(pi_dash.probe_pings(), (0.8, 15.0))
                self.assertEqual(m_p.call_count, 3)
            # Inside skip window: ONLY gateway is pinged, wg0 ICMP skipped
            with mock.patch.object(pi_dash, "_ping_once", side_effect=fake_ping_fail) as m_p, \
                 mock.patch.object(pi_dash.time, "monotonic", return_value=400.0):
                self.assertEqual(pi_dash.probe_pings(), (0.8, 15.0))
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
            with mock.patch.object(bot_ext, "_run_out", side_effect=fake_run_out), \
                 mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
                 mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
                 mock.patch.object(bot_ext, "ai_best_meta", return_value={"remark": "DE-1", "limited": False}), \
                 mock.patch.object(bot_ext, "ai_fast_exists", return_value=True), \
                 mock.patch.object(bot_ext, "ai_fast_meta", return_value={"remark": "PL-Fast", "country": "PL", "limited": False, "no_yt_ads": False, "ms": 205, "mbps": 42.5}), \
                 mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
                 mock.patch.object(bot_ext, "xray_all_is_auto", return_value=True), \
                 mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
                 mock.patch.object(bot_ext, "ai_tg_meta", return_value={"tg1": {"remark": "NL-1", "limited": False}, "tg2": {"remark": "FI-WL", "limited": True}}), \
                 mock.patch.object(bot_ext, "load_devices", return_value={"aa:bb:cc:dd:ee:01": {"name": "PC"}, "04:ba:d6:00:00:01": {"name": "Роутер"}}), \
                 mock.patch.object(bot_ext, "get_bypass_macs", return_value={"aa:bb:cc:dd:ee:02"}), \
                 mock.patch.object(bot_ext, "read_ip_neigh", return_value=neigh_rows), \
                 mock.patch.object(pi_dash.sp, "run", return_value=vc_mock), \
                 mock.patch.object(pi_dash, "get_temp", return_value=51.4), \
                 mock.patch.object(pi_dash, "get_uptime", return_value="5 д 1 ч"), \
                 mock.patch.object(pi_dash, "get_mem", return_value=("MEM", "200", "415", 48.2)), \
                 mock.patch.object(pi_dash, "_read_mem_metrics", return_value=(415, 50, 215, 130, 200, 414, 102, 312, 48.2)), \
                 mock.patch.object(pi_dash, "get_conntrack", return_value="77"):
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

    def test_pi_dash_service_limits(self):
        svc_path = os.path.join(REPO_ROOT, "etc", "systemd", "system", "pi-dash.service")
        with open(svc_path, encoding="utf-8") as f:
            txt = f.read()
        self.assertIn("Environment=MALLOC_ARENA_MAX=2", txt)
        self.assertIn("MemoryHigh=56M", txt)
        self.assertIn("MemoryMax=72M", txt)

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
        self.assertEqual(h._status, 200)
        self.assertEqual(h._resp_headers.get("x-frame-options"), "DENY")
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
            self.assertIn(token, html)
        for forbidden in ("<pre id=mem>", "/switch_wg", "swbtn", "https://", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "innerText", "id=rstbtn", ".mono{", ".ico-lg{", "--accent-btn:", "--border:", "--border-strong:", "--card:", "--shadow:"):
            self.assertNotIn(forbidden, html)
        self.assertNotIn("http://", html.replace("http://www.w3.org/2000/svg", ""))
        emojis = [ch for ch in html if ord(ch) > 0x2600 or (0x1F000 <= ord(ch) <= 0x1FAFF)]
        self.assertEqual(emojis, [])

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

        import base64
        import hashlib
        import re as _re
        scripts = _re.findall(r"<script>(.*?)</script>", pi_dash.P, _re.S)
        self.assertEqual(len(scripts), 2)
        hashes = " ".join(f"'sha256-{base64.b64encode(hashlib.sha256(s.encode('utf-8')).digest()).decode('ascii')}'" for s in scripts)
        expected_csp = (
            f"default-src 'self'; script-src {hashes}; style-src 'unsafe-inline'; "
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

        # HTTP CONNECT fake server
        ts = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ts.bind(("127.0.0.1", 0))
        tport = ts.getsockname()[1]
        ts.listen(1)

        def _serve_conn():
            conn, _ = ts.accept()
            with conn:
                conn.recv(256)
                conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")

        tc = threading.Thread(target=_serve_conn, daemon=True)
        tc.start()
        try:
            ok_c, ms_c, det_c = pi_dash._probe_http_connect_rtt_ms("api.telegram.org", 443, proxy_port=tport, timeout=2.0)
        finally:
            ts.close()
            tc.join(timeout=2)
        self.assertTrue(ok_c)
        self.assertIsNotNone(ms_c)
        self.assertEqual(det_c, "HTTP 200")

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


if __name__ == "__main__":
    unittest.main()
