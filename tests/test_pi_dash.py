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


class TestPiDashHistory(unittest.TestCase):
    def test_history_first_point_immediate_and_30s_aggregation(self):
        hc = pi_dash.HistoryCollector(window_ticks=15, maxlen=120)
        p0 = hc.push(12.34, 48.24, 47.86, ts=1000)
        self.assertEqual(p0, {"ts": 1000, "cpu": 12.3, "temp": 48.2, "ram": 47.9})
        self.assertEqual(len(hc.snapshot()), 1)

        for i in range(14):
            # Короткий пик RAM в середине окна (например, при скане xray) должен сохраниться как максимум
            ram_tick = 74.66 if i == 5 else 48.0 + (i * 0.3)
            res = hc.push(10.0 + i, 50.0 + (i * 0.5), ram_tick, ts=1002 + i * 2)
            self.assertIsNone(res)
        self.assertEqual(len(hc.snapshot()), 1)

        p1 = hc.push(30.0, 59.6, 50.1, ts=1030)
        self.assertIsNotNone(p1)
        expected_avg_cpu = round((sum(10.0 + i for i in range(14)) + 30.0) / 15.0, 1)
        self.assertEqual(p1, {"ts": 1030, "cpu": expected_avg_cpu, "temp": 59.6, "ram": 74.7})
        self.assertEqual(len(hc.snapshot()), 2)

    def test_history_maxlen_120_and_none_temps_and_ram(self):
        hc = pi_dash.HistoryCollector(window_ticks=2, maxlen=120)
        p0 = hc.push(5.0, None, None, ts=100)
        self.assertEqual(p0, {"ts": 100, "cpu": 5.0, "temp": None, "ram": None})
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
        h.headers = {}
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

        vc_mock = mock.Mock(stdout="throttled=0x0\n")
        with pi_dash._cache_lock:
            pi_dash._cache["ts"] = -999.0

        with mock.patch.object(bot_ext, "_run_out", side_effect=fake_run_out), \
             mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_best_meta", return_value={"remark": "DE-1", "limited": False}), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(bot_ext, "ai_tg_meta", return_value={"tg1": {"remark": "NL-1", "limited": False}, "tg2": {"remark": "FI-WL", "limited": True}}), \
             mock.patch.object(bot_ext, "load_devices", return_value={}), \
             mock.patch.object(bot_ext, "read_ip_neigh", return_value=[]), \
             mock.patch.object(pi_dash.sp, "run", return_value=vc_mock), \
             mock.patch.object(pi_dash, "get_temp", return_value=51.4), \
             mock.patch.object(pi_dash, "get_uptime", return_value="5 д 1 ч"), \
             mock.patch.object(pi_dash, "get_mem", return_value=("MEM", "200", "415", 48.2)), \
             mock.patch.object(pi_dash, "get_conntrack", return_value="77"):
            h = self._make_get_handler("/api")
            h.do_GET()

        self.assertEqual(h._status, 200)
        self.assertIn("no-store", h._resp_headers.get("cache-control", ""))
        raw_json = h.wfile.getvalue().decode("utf-8")
        data = json.loads(raw_json)

        self.assertNotIn("wg", data)
        for secret in ("WG_PUB_SECRET", "WG_PRIV_SECRET", "PEER_PUB_SECRET", "203.0.113.10", "51820"):
            self.assertNotIn(secret, raw_json)

        for key in ("t", "up", "mem", "mu", "mt", "mp", "ru", "cn", "pw", "ag", "dl", "wb", "cpu", "rx", "tx", "vrx", "vtx", "wg_info", "ai", "tg", "services"):
            self.assertIn(key, data)

        self.assertEqual(data["wg_info"], {"active": True, "handshake": "42 seconds ago", "rx_total": "1.50 GiB", "tx_total": "250.00 MiB"})
        self.assertEqual(data["ai"], {"mode": "best", "node": "DE-1", "limited": False})
        self.assertEqual(data["tg"], {"mode": "xray", "nodes": ["NL-1", "FI-WL"], "limited": True})
        self.assertEqual(
            data["services"],
            {
                "wg-quick@wg0": True,
                "AdGuardHome": True,
                "xray-ai": True,
                "tg-bot": True,
                "pi-dash": True,
                "tailscaled": False,
            },
        )
        self.assertEqual(data["ag"], "Активен")

        hc_api = pi_dash.HistoryCollector(window_ticks=15, maxlen=120)
        hc_api.push(11.2, 49.8, 54.6, ts=1700000000)
        with mock.patch.object(pi_dash, "_history", hc_api):
            hh = self._make_get_handler("/api/history")
            hh.do_GET()
        self.assertEqual(hh._status, 200)
        self.assertIn("no-store", hh._resp_headers.get("cache-control", ""))
        hdata = json.loads(hh.wfile.getvalue().decode("utf-8"))
        self.assertEqual(hdata, {"step": 30, "points": [{"ts": 1700000000, "cpu": 11.2, "temp": 49.8, "ram": 54.6}]})
        self.assertEqual(set(hdata["points"][0].keys()), {"ts", "cpu", "temp", "ram"})

    def test_html_has_no_external_cdn_and_pin_still_required(self):
        h = self._make_get_handler("/")
        h.do_GET()
        html = h.wfile.getvalue().decode("utf-8")
        self.assertEqual(h._status, 200)
        self.assertIn("/api/history", html)
        self.assertIn("Состояние шлюза", html)
        self.assertIn("Нагрузка, RAM и температура (1 ч)", html)
        self.assertIn("RAM (%, 0–100)", html)
        self.assertIn("RAM пик:", html)
        self.assertIn("hrdot", html)
        self.assertNotIn("https://", html)
        self.assertNotIn("http://", html.replace("http://www.w3.org/2000/svg", ""))

        hp = pi_dash.H.__new__(pi_dash.H)
        hp.path = "/restart"
        hp.client_address = ("192.168.0.101", 55556)
        hp.headers = {"X-Auth-Token": "wrong"}
        hp.wfile = io.BytesIO()
        hp._status = None
        hp.send_response = lambda code: setattr(hp, "_status", code)
        hp.send_header = lambda k, v: None
        hp.end_headers = lambda: None
        hp.do_POST()
        self.assertEqual(hp._status, 401)


if __name__ == "__main__":
    unittest.main()
