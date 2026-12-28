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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OPT_DIR = os.path.join(ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

import bot_ext


def _load_module(name, filename):
    path = os.path.join(OPT_DIR, filename)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    with mock.patch.dict(os.environ, {"TG_BOT_TOKEN": "12345:TESTTOKEN", "TG_ADMIN_ID": "123", "DASH_PIN": "9876"}):
        spec.loader.exec_module(mod)
    return mod


tg_bot = _load_module("tg_bot_four_features", "tg-bot.py")
pi_dash = _load_module("pi_dash_four_features", "pi-dash.py")


def _nla(nla_type, payload):
    nla_len = 4 + len(payload)
    pad = (4 - (nla_len % 4)) % 4
    return struct.pack("=HH", nla_len, nla_type) + payload + (b"\x00" * pad)


def _build_ct_msg(src_ip, dst_ip, proto, sport, dport):
    ip_nested = _nla(1, socket.inet_aton(src_ip)) + _nla(2, socket.inet_aton(dst_ip))
    pr_nested = (
        _nla(1, bytes([proto]))
        + _nla(2, struct.pack("!H", sport))
        + _nla(3, struct.pack("!H", dport))
    )
    tuple_orig = _nla(0x8000 | 1, _nla(0x8000 | 1, ip_nested) + _nla(0x8000 | 2, pr_nested))
    nfgen = struct.pack("=BBH", socket.AF_INET, 0, 0)
    body = nfgen + tuple_orig
    hdr = struct.pack("=IHHII", 16 + len(body), (1 << 8) | 0, 0, 1, 0)
    return hdr + body


def _make_post_handler(path, body=None, pin="9876", is_tls=True):
    raw = b"" if body is None else json.dumps(body).encode("utf-8")
    h = object.__new__(pi_dash.H)
    h.path = path
    h.command = "POST"
    h.client_address = ("192.168.0.50", 54321)
    h.headers = {
        "Host": "192.168.0.2",
        "Content-Length": str(len(raw)),
        "Content-Type": "application/json",
    }
    if pin is not None:
        h.headers["X-Auth-Token"] = pin
    h.rfile = io.BytesIO(raw)
    h.wfile = io.BytesIO()
    h._status = None
    h._headers = {}
    h.request = mock.MagicMock()
    h._is_tls_request = lambda: is_tls
    h._check_host = lambda: True
    h._check_same_origin = lambda: True

    def _send_json(obj, status=200, extra_headers=None):
        h._status = status
        h._headers = dict(extra_headers or {})
        h.wfile.write(json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    h._send_json = _send_json
    return h


class TestIspDirectAndGuard(unittest.TestCase):
    def test_isp_direct_ok_succeeds_on_first_reachable_target(self):
        calls = []

        class _FakeSock:
            def __init__(self, *a, **kw):
                self.closed = False

            def settimeout(self, t):
                pass

            def setsockopt(self, *a, **kw):
                pass

            def connect(self, addr):
                calls.append(addr)
                if addr[0] == "77.88.55.242":
                    raise OSError("down")
                return None

            def close(self):
                self.closed = True

        with mock.patch.object(bot_ext.socket, "socket", _FakeSock):
            self.assertTrue(bot_ext.isp_direct_ok(timeout=3.0))
        self.assertEqual([c[0] for c in calls], ["77.88.55.242", "77.88.8.8"])

    def test_isp_direct_ok_returns_false_when_all_fail(self):
        class _FailSock:
            def __init__(self, *a, **kw):
                pass

            def settimeout(self, t):
                pass

            def setsockopt(self, *a, **kw):
                pass

            def connect(self, addr):
                raise OSError("unreachable")

            def close(self):
                pass

        with mock.patch.object(bot_ext.socket, "socket", _FailSock):
            self.assertFalse(bot_ext.isp_direct_ok(timeout=2.0))

    def test_wg_guard_pauses_during_isp_outage_and_sends_single_recovery_alert(self):
        state = tg_bot._new_wg_guard_state()
        alerts = []
        env = {"wg": False, "isp": False}

        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "wg_ok", side_effect=lambda: env["wg"]), \
             mock.patch.object(bot_ext, "gateway_ok", return_value=True), \
             mock.patch.object(bot_ext, "isp_direct_ok", side_effect=lambda: env["isp"]), \
             mock.patch.object(bot_ext, "wg_handshake_age_sec", return_value=None), \
             mock.patch.object(bot_ext, "xray_all_set_mode") as m_xall, \
             mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")) as m_run:
            for i in range(15):
                res = tg_bot._guard_wg_step(state, 1000.0 + i * 20, notify_fn=alerts.append)
                self.assertEqual(res, "isp_down")
            self.assertEqual(state["fail"], 0)
            self.assertEqual(state["isp_down_since"], 1000.0)
            m_run.assert_not_called()
            m_xall.assert_not_called()
            self.assertEqual(alerts, [])

            # ISP recovers at t=1252 (252s = 4 мин 12 сек), wg still down
            env["isp"] = True
            res_rec = tg_bot._guard_wg_step(state, 1252.0, notify_fn=alerts.append)
            self.assertEqual(res_rec, "wg_degraded")
            self.assertEqual(state["isp_down_since"], 0.0)
            self.assertEqual(state["fail"], 1)
            self.assertEqual(len(alerts), 1)
            self.assertIn("4 мин 12 сек", alerts[0])
            self.assertIn("Провайдер ожил", alerts[0])

            # Next tick does not duplicate recovery alert
            tg_bot._guard_wg_step(state, 1272.0, notify_fn=alerts.append)
            self.assertEqual(len(alerts), 2)  # fail==2 WG restart alert only, no second ISP alert
            self.assertIn("VPN перезапущен", alerts[1])


class TestWgProfiles(unittest.TestCase):
    _GOOD_PROF = (
        "[Interface]\n"
        "PrivateKey = PRIVKEYTEST=\n"
        "Address = 10.10.0.2/32\n"
        "DNS = 1.1.1.1\n\n"
        "[Peer]\n"
        "PublicKey = PUBKEYTEST=\n"
        "AllowedIPs = 0.0.0.0/0\n"
        "Endpoint = 203.0.113.10:51820\n"
    )

    def test_profile_name_validation_and_listing(self):
        self.assertTrue(bot_ext._is_valid_wg_profile_name("default"))
        self.assertTrue(bot_ext._is_valid_wg_profile_name("eu-nl_01.main"))
        for bad in ("", "../wg0", "a/b", "a\\b", ".hidden", "with space", "a" * 41, "a..b"):
            self.assertFalse(bot_ext._is_valid_wg_profile_name(bad), bad)

        with tempfile.TemporaryDirectory() as tmp:
            pdir = os.path.join(tmp, "profiles")
            os.makedirs(pdir)
            with open(os.path.join(pdir, "alpha.conf"), "w", encoding="utf-8") as f:
                f.write(self._GOOD_PROF)
            with open(os.path.join(pdir, "beta.conf"), "w", encoding="utf-8") as f:
                f.write(self._GOOD_PROF)
            with open(os.path.join(pdir, "ignore.txt"), "w", encoding="utf-8") as f:
                f.write("x")
            name_file = os.path.join(tmp, "wg-profile.name")
            with open(name_file, "w", encoding="utf-8") as f:
                f.write("alpha\n")

            with mock.patch.object(bot_ext, "WG_PROFILES_DIR", pdir), \
                 mock.patch.object(bot_ext, "WG_PROFILE_NAME_FILE", name_file):
                res = bot_ext.wg_list_profiles()
            self.assertEqual(res, {"active": "alpha", "profiles": ["alpha", "beta"]})

    def test_switch_profile_normalizes_copy_and_rejects_ipv6(self):
        with tempfile.TemporaryDirectory() as tmp:
            pdir = os.path.join(tmp, "profiles")
            os.makedirs(pdir)
            wg_conf = os.path.join(tmp, "wg0.conf")
            name_file = os.path.join(tmp, "wg-profile.name")
            with open(wg_conf, "w", encoding="utf-8") as f:
                f.write("OLD_WG_CONF\n")
            good_path = os.path.join(pdir, "nl.conf")
            with open(good_path, "w", encoding="utf-8") as f:
                f.write(self._GOOD_PROF)
            bad_v6 = os.path.join(pdir, "badv6.conf")
            with open(bad_v6, "w", encoding="utf-8") as f:
                f.write(self._GOOD_PROF.replace("0.0.0.0/0", "0.0.0.0/0, ::/0"))

            with mock.patch.object(bot_ext, "WG_PROFILES_DIR", pdir), \
                 mock.patch.object(bot_ext, "WG_CONF", wg_conf), \
                 mock.patch.object(bot_ext, "WG_PROFILE_NAME_FILE", name_file), \
                 mock.patch.object(bot_ext, "_wg_probe", return_value=True), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
                ok_bad, err_bad = bot_ext.wg_switch_profile("../wg0")
                self.assertFalse(ok_bad)

                ok_v6, err_v6 = bot_ext.wg_switch_profile("badv6")
                self.assertFalse(ok_v6)
                self.assertIn("IPv6", err_v6)

                ok_good, _ = bot_ext.wg_switch_profile("nl")
                self.assertTrue(ok_good)

            with open(wg_conf, encoding="utf-8") as f:
                written = f.read()
            self.assertIn("Table = off", written)
            self.assertIn("PostUp = SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh", written)
            self.assertNotIn("DNS =", written)
            # Original profile file remains untouched
            with open(good_path, encoding="utf-8") as f:
                self.assertIn("DNS = 1.1.1.1", f.read())
            with open(name_file, encoding="utf-8") as f:
                self.assertEqual(f.read().strip(), "nl")

    def test_switch_profile_rolls_back_on_wg_quick_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            pdir = os.path.join(tmp, "profiles")
            os.makedirs(pdir)
            wg_conf = os.path.join(tmp, "wg0.conf")
            name_file = os.path.join(tmp, "wg-profile.name")
            with open(wg_conf, "w", encoding="utf-8") as f:
                f.write("ORIGINAL_CONF\n")
            with open(name_file, "w", encoding="utf-8") as f:
                f.write("default\n")
            with open(os.path.join(pdir, "broken.conf"), "w", encoding="utf-8") as f:
                f.write(self._GOOD_PROF)

            calls = []

            def fake_run(cmd, **kw):
                calls.append(cmd)
                if len(calls) == 1:
                    return mock.Mock(returncode=1, stdout="", stderr="wg failed")
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(bot_ext, "WG_PROFILES_DIR", pdir), \
                 mock.patch.object(bot_ext, "WG_CONF", wg_conf), \
                 mock.patch.object(bot_ext, "WG_PROFILE_NAME_FILE", name_file), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
                ok, err = bot_ext.wg_switch_profile("broken")
            self.assertFalse(ok)
            self.assertIn("откат", err)
            with open(wg_conf, encoding="utf-8") as f:
                self.assertEqual(f.read(), "ORIGINAL_CONF\n")
            with open(name_file, encoding="utf-8") as f:
                self.assertEqual(f.read().strip(), "default")

    def test_post_wg_profile_https_pin_and_ipc_503(self):
        with mock.patch.object(pi_dash, "_tls_active", True), \
             mock.patch.object(pi_dash, "_get_dash_pin", return_value="9876"):
            h_http = _make_post_handler("/wg_profile", {"name": "nl"}, pin="9876", is_tls=False)
            h_http.do_POST()
            self.assertEqual(h_http._status, 403)

            h_nopin = _make_post_handler("/wg_profile", {"name": "nl"}, pin="0000", is_tls=True)
            h_nopin.do_POST()
            self.assertEqual(h_nopin._status, 401)

            h_bad = _make_post_handler("/wg_profile", {"name": "../evil"}, pin="9876", is_tls=True)
            h_bad.do_POST()
            self.assertEqual(h_bad._status, 400)

            with mock.patch.object(bot_ext, "ctl_request", side_effect=FileNotFoundError("no sock")):
                h_503 = _make_post_handler("/wg_profile", {"name": "nl"}, pin="9876", is_tls=True)
                h_503.do_POST()
            self.assertEqual(h_503._status, 503)


class TestNetTopAndP2pBlock(unittest.TestCase):
    def test_parse_conntrack_netlink_and_group_net_top(self):
        buf = b"".join([
            _build_ct_msg("192.168.0.10", "1.1.1.1", 6, 50001, 443),
            _build_ct_msg("192.168.0.10", "8.8.8.8", 17, 50002, 53),
            _build_ct_msg("192.168.0.10", "2.2.2.2", 17, 50003, 51413),
            _build_ct_msg("192.168.0.10", "3.3.3.3", 6, 50004, 6881),
            _build_ct_msg("192.168.0.20", "4.4.4.4", 6, 50005, 8443),
            _build_ct_msg("192.168.0.1", "5.5.5.5", 6, 50006, 443),  # gateway excluded
            struct.pack("=IHHII", 16, 3, 0, 1, 0),  # NLMSG_DONE
        ])
        flows, done = bot_ext._parse_conntrack_netlink_msgs(buf)
        self.assertTrue(done)
        self.assertEqual(len(flows), 6)

        import ipaddress
        with mock.patch.object(bot_ext, "_dump_conntrack_flows", return_value=flows), \
             mock.patch.object(bot_ext, "_lan_subnet_and_self_ips", return_value=(ipaddress.ip_network("192.168.0.0/24"), {"192.168.0.1", "192.168.0.2"})), \
             mock.patch.object(bot_ext, "load_devices", return_value={"aa:bb:cc:dd:ee:10": {"name": "PC", "ip": "192.168.0.10"}}), \
             mock.patch.object(bot_ext, "_read_agh_leases", return_value={}), \
             mock.patch.object(bot_ext, "read_ip_neigh", return_value=[{"mac": "aa:bb:cc:dd:ee:10", "ip": "192.168.0.10", "online": True}]), \
             mock.patch.object(bot_ext, "get_bypass_macs", return_value={"aa:bb:cc:dd:ee:10"}):
            top = bot_ext.get_net_top(limit=10)
        self.assertEqual(len(top), 2)
        self.assertEqual(top[0]["ip"], "192.168.0.10")
        self.assertEqual(top[0]["name"], "PC")
        self.assertTrue(top[0]["bypass"])
        self.assertEqual(top[0]["total"], 4)
        self.assertEqual(top[0]["tcp"], 2)
        self.assertEqual(top[0]["udp"], 2)
        self.assertEqual(top[0]["nonstd"], 2)
        self.assertEqual(top[0]["p2p"], 2)
        self.assertEqual(top[1]["ip"], "192.168.0.20")
        self.assertEqual(top[1]["total"], 1)
        self.assertEqual(top[1]["nonstd"], 1)

    def test_post_net_top_https_and_pin_guards(self):
        with mock.patch.object(pi_dash, "_tls_active", True), \
             mock.patch.object(pi_dash, "_get_dash_pin", return_value="9876"):
            h_http = _make_post_handler("/api/net_top", {}, pin="9876", is_tls=False)
            h_http.do_POST()
            self.assertEqual(h_http._status, 403)

            h_nopin = _make_post_handler("/api/net_top", {}, pin=None, is_tls=True)
            h_nopin.do_POST()
            self.assertEqual(h_nopin._status, 401)

            with mock.patch.object(bot_ext, "get_net_top", return_value=[{"ip": "192.168.0.10", "total": 5}]):
                h_ok = _make_post_handler("/api/net_top", {}, pin="9876", is_tls=True)
                h_ok.do_POST()
            self.assertEqual(h_ok._status, 200)
            body = json.loads(h_ok.wfile.getvalue().decode("utf-8"))
            self.assertTrue(body["ok"])
            self.assertEqual(len(body["items"]), 1)

    def test_p2p_block_set_and_vpn_route_sh_rule(self):
        with open(os.path.join(ROOT, "etc", "wireguard", "vpn-route.sh"), encoding="utf-8") as f:
            sh = f.read()
        self.assertIn("/etc/wireguard/p2p-block.flag", sh)
        self.assertIn("-A VPN_FORWARD -o wg0 -p tcp -m multiport --dports 6881:6889,6969,51413,1337 -j REJECT", sh)
        self.assertIn("-A VPN_FORWARD -o wg0 -p udp -m multiport --dports 6881:6889,6969,51413,1337 -j REJECT", sh)

        with tempfile.TemporaryDirectory() as tmp:
            flag = os.path.join(tmp, "p2p-block.flag")
            with mock.patch.object(bot_ext, "P2P_BLOCK_FLAG", flag), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
                ok_on, _ = bot_ext.p2p_block_set(True)
                self.assertTrue(ok_on)
                self.assertTrue(os.path.exists(flag))
                ok_off, _ = bot_ext.p2p_block_set(False)
                self.assertTrue(ok_off)
                self.assertFalse(os.path.exists(flag))

            # Rollback on script failure
            with mock.patch.object(bot_ext, "P2P_BLOCK_FLAG", flag), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=1, stdout="", stderr="err")):
                ok_fail, _ = bot_ext.p2p_block_set(True)
                self.assertFalse(ok_fail)
                self.assertFalse(os.path.exists(flag))


class TestSmokeProbeRoutes(unittest.TestCase):
    def test_probe_routes_checks_all_four_invariants(self):
        def fake_run_out(cmd, timeout=0.2):
            if cmd[:4] == ["ip", "-4", "route", "get"] and "77.88.8.8" in cmd:
                return "77.88.8.8 via 192.168.0.1 dev eth0 src 192.168.0.2"
            if cmd[:4] == ["ip", "-4", "route", "get"] and "1.1.1.1" in cmd:
                return "1.1.1.1 dev wg0 table 100 src 10.64.64.2 mark 0x64"
            if cmd == ["ip", "-4", "route", "show", "table", "100"]:
                return "default dev wg0 scope link metric 100\nblackhole default metric 1000"
            if cmd == ["ipset", "-t", "list", "ai_ips"]:
                return "Name: ai_ips\nNumber of entries: 25"
            if cmd == ["iptables", "-w", "2", "-t", "nat", "-S", "PREROUTING"]:
                return "-A PREROUTING -i eth0 -p tcp -m mark ! --mark 0xff/0xff -m set --match-set ai_ips dst -j REDIRECT --to-ports 12345"
            if cmd == ["ip6tables", "-w", "2", "-S", "VPN_FORWARD6"]:
                return "-A VPN_FORWARD6 -i eth0 -j REJECT --reject-with icmp6-adm-prohibited"
            return ""

        with mock.patch.object(bot_ext, "_lan_if_name", return_value="eth0"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "_run_out", side_effect=fake_run_out), \
             mock.patch("builtins.open", mock.mock_open(read_data="0\n")):
            items = bot_ext.probe_routes(timeout=0.5)
        self.assertEqual([x["id"] for x in items], ["route_ru", "route_world", "route_ai", "route_ipv6"])
        for x in items:
            self.assertTrue(x["ok"], x)

    def test_probe_routes_respects_short_timeout_budget(self):
        seen_timeouts = []

        def fake_run_out(cmd, timeout=0.2):
            seen_timeouts.append((cmd[0], timeout))
            return ""

        with mock.patch.object(bot_ext, "_lan_if_name", return_value="eth0"), \
             mock.patch.object(bot_ext, "_run_out", side_effect=fake_run_out), \
             mock.patch("builtins.open", mock.mock_open(read_data="0\n")):
            items = bot_ext.probe_routes(timeout=0.2)
        self.assertEqual(len(items), 4)
        self.assertTrue(any(c == "iptables" for c, _ in seen_timeouts))
        for cmd0, tval in seen_timeouts:
            self.assertLessEqual(tval, 0.2, msg=f"{cmd0} inflated timeout to {tval}")

        # Direct helper calls also honor caller timeout (never forced to >= 2.5)
        direct_t = []
        with mock.patch.object(bot_ext, "_run_out", side_effect=lambda c, timeout=0.2: (direct_t.append((c[0], timeout)), "")[1]), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext.os.path, "exists", return_value=True), \
             mock.patch("builtins.open", mock.mock_open(read_data="0\n")):
            bot_ext._check_route_world(timeout=0.2, nat_out=None)
            bot_ext._check_route_ai(timeout=0.2, nat_out=None)
            bot_ext._check_route_ipv6("eth0", timeout=0.2)
        self.assertTrue(any(c == "iptables" for c, _ in direct_t))
        self.assertTrue(any(c == "ip6tables" for c, _ in direct_t))
        for cmd0, tval in direct_t:
            self.assertLessEqual(tval, 0.2, msg=f"{cmd0} direct call inflated timeout to {tval}")


if __name__ == "__main__":
    unittest.main()
