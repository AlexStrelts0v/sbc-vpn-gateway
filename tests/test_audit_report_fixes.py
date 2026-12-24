import importlib.util
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

os.environ.setdefault("TG_BOT_TOKEN", "123456:AUDITTESTTOKEN")
os.environ.setdefault("TG_ADMIN_ID", "42")
os.environ.setdefault("DASH_PIN", "1234")

import bot_ext  # noqa: E402


def _load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tg_bot = _load_mod("tg_bot_audit_reg", os.path.join(OPT_DIR, "tg-bot.py"))
pi_dash = _load_mod("pi_dash_audit_reg", os.path.join(OPT_DIR, "pi-dash.py"))


class TestVpnRouteAndXrayTemplateFixes(unittest.TestCase):
    def test_vpn_route_vpn_input6_bypass_order_custom_mark_tg_swap_lock_perms(self):
        with open(os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh"), encoding="utf-8") as f:
            vr = f.read()
        # H1: VPN_INPUT6 at pos 1 in ip6tables INPUT
        self.assertIn(":VPN_INPUT6 - [0:0]", vr)
        self.assertIn("-A VPN_INPUT6 -p tcp --dport 12345 -m conntrack ! --ctstate DNAT -j REJECT --reject-with tcp-reset", vr)
        self.assertIn("ip6tables -w 5 -I INPUT 1 -j VPN_INPUT6", vr)
        # M3: BYPASS_MAC placed before udp/443 & 853 rejects in VPN_FORWARD
        idx_bypass = vr.index('-A VPN_FORWARD -i ${LAN_IF} -j BYPASS_MAC')
        idx_quic = vr.index('-A VPN_FORWARD -p udp --dport 443 -j REJECT')
        self.assertLess(idx_bypass, idx_quic)
        # M2: mark 0x66/0xff allowed in XRAY_ALL=1 before non-RU UDP reject in VPN_FORWARD
        idx_mark = vr.index('-A VPN_FORWARD -i ${LAN_IF} -m mark --mark 0x66/0xff -j ACCEPT')
        idx_nonru = vr.index('-m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst', idx_mark)
        self.assertLess(idx_mark, idx_nonru)
        # Low: lock perms 0600, atomic tg_ips swap, bounded ag-pause.ts regex
        self.assertIn("umask 077", vr)
        self.assertIn("chmod 600 /run/vpn-route.lock", vr)
        self.assertIn("ipset swap tg_ips_new tg_ips", vr)
        self.assertNotIn("ipset flush tg_ips", vr)
        self.assertIn("^[0-9]{1,12}$", vr)

    def test_xray_example_ssrf_cidrs_complete(self):
        import ipaddress
        with open(os.path.join(REPO_ROOT, "etc", "xray", "config.example.json"), encoding="utf-8") as f:
            cfg = json.load(f)
        required = {
            "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
            "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4",
            "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
        }
        rules = cfg["routing"]["rules"]
        self.assertIn("redir-in", rules[0]["inboundTag"])
        for cidr_list in (rules[0]["ip"], bot_ext._XRAY_PROXY_SSRF_BLOCK_RULE["ip"]):
            self.assertTrue(required.issubset(set(cidr_list)))
            self.assertNotIn("::ffff:0:0/96", cidr_list)
            for c in cidr_list:
                net = ipaddress.ip_network(c, strict=True)
                if isinstance(net, ipaddress.IPv6Network):
                    self.assertIsNone(net.network_address.ipv4_mapped, f"Xray 26.11.9 rejects IPv4-mapped CIDR {c}")
        self.assertEqual(rules[1]["outboundTag"], "block")
        self.assertIn("domain:local", rules[1]["domain"])

    def test_validate_xray_cfg_text_strips_banner_and_keeps_error_tail(self):
        noisy_stdout = (
            "Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 linux/arm64)\n"
            "A unified platform for anti-censorship.\n"
            "2026/12/21 19:50:06.215385 [Info] infra/conf/serial: Reading config: &{Name:/run/xray-probe-chk-1.json Format:json}\n"
            "Failed to start: main: failed to load config files: [/run/xray-probe-chk-1.json] > "
            "infra/conf: failed to build routing configuration > common/geodata: illegal ip rule: ::ffff:0:0/96 > "
            "common/geodata: CIDR prefix length 96 exceeds max 32\n"
        )
        with mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=23, stdout=noisy_stdout, stderr="")):
            ok, err = bot_ext._validate_xray_cfg_text("{}")
        self.assertFalse(ok)
        self.assertNotIn("Xray 26.11.9", err)
        self.assertNotIn("Reading config:", err)
        self.assertIn("CIDR prefix length 96 exceeds max 32", err)
        self.assertIn("illegal ip rule", err)


class TestBotExtAuditReportFixes(unittest.TestCase):
    def test_h2_xhttp_extra_download_settings_sanitized(self):
        extra = {
            "downloadSettings": {
                "address": "127.0.0.1",
                "port": 22,
                "security": "tls",
                "tlsSettings": {"allowInsecure": True},
                "sockopt": {"mark": 0},
            },
            "nested": {"AllowInsecure": True, "sockopt": {"mark": 1}},
        }
        uri = (
            "vless://11111111-1111-1111-1111-111111111111@8.8.8.8:443"
            f"?security=tls&type=xhttp&extra={urllib.parse.quote(json.dumps(extra))}#Node"
        )
        parsed = bot_ext._parse_vless_uri(uri)
        self.assertIsNotNone(parsed)
        san = bot_ext._sanitize_outbound(parsed["outbound"])
        xs = san["streamSettings"]["xhttpSettings"]
        self.assertNotIn("downloadSettings", xs.get("extra", {}))
        self.assertNotIn("allowinsecure", json.dumps(san).lower())
        self.assertEqual(san["streamSettings"]["sockopt"], {"mark": 255})

        # Safe public downloadSettings keeps sanitized structure with mark=255
        safe_extra = {
            "downloadSettings": {
                "address": "8.8.4.4",
                "port": 443,
                "security": "tls",
                "tlsSettings": {"allowInsecure": True, "serverName": "cdn.test"},
                "sockopt": {"mark": 0},
            }
        }
        san_ok = bot_ext._sanitize_outbound({
            "protocol": "vless",
            "streamSettings": {"network": "xhttp", "security": "tls", "xhttpSettings": {"extra": safe_extra}},
        })
        ds = san_ok["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"]
        self.assertEqual(ds["sockopt"], {"mark": 255})
        self.assertNotIn("allowInsecure", ds["tlsSettings"])

    def test_h3_extract_xray_json_nodes_only_vnext0_and_malformed_safe(self):
        raw = json.dumps({
            "remarks": "\x1b[31mSafe\nNode\u202e",
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {"address": "8.8.8.8", "port": 443, "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}]},
                        {"address": "127.0.0.1", "port": 22, "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}]},
                    ]
                },
                "streamSettings": {"network": "tcp", "security": "tls"},
            }],
        })
        nodes = bot_ext._extract_xray_json_nodes(raw)
        self.assertEqual(len(nodes), 1)
        self.assertEqual(len(nodes[0]["outbound"]["settings"]["vnext"]), 1)
        self.assertEqual(nodes[0]["outbound"]["settings"]["vnext"][0]["address"], "8.8.8.8")
        self.assertNotIn("\x1b", nodes[0]["remark"])
        self.assertNotIn("\n", nodes[0]["remark"])
        self.assertNotIn("\u202e", nodes[0]["remark"])

        for bad in (
            '{"outbounds": "oops"}',
            '{"outbounds": [{"protocol": "vless", "settings": "oops"}]}',
            '{"outbounds": [{"protocol": "vless", "settings": {"vnext": "oops"}}]}',
            '{"outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": "8.8.8.8", "port": 0, "users": [{"id": "11111111-1111-1111-1111-111111111111"}]}]}, "streamSettings": {"security": "tls"}}]}',
            '{"outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": "8.8.8.8", "port": 443, "users": [{"id": "bad-uuid"}]}]}, "streamSettings": {"security": "tls"}}]}',
        ):
            self.assertEqual(bot_ext._extract_xray_json_nodes(bad), [])

    def test_h4_ssrf_variants_and_redirect_blocking(self):
        for bad_host in ("127.1", "0177.0.0.1", "0x7f000001", "2130706433", "localhost", "localhost.", "[::ffff:127.0.0.1]"):
            self.assertTrue(bot_ext._is_disallowed_local_or_private_host(bad_host), bad_host)
            self.assertIsNone(
                bot_ext._parse_vless_uri(f"vless://11111111-1111-1111-1111-111111111111@{bad_host}:443?security=tls#X"),
                bad_host,
            )
        # Port 0 rejected, huge remark truncated & sanitized
        self.assertIsNone(bot_ext._parse_vless_uri("vless://11111111-1111-1111-1111-111111111111@8.8.8.8:0?security=tls#X"))
        long_node = bot_ext._parse_vless_uri(
            "vless://11111111-1111-1111-1111-111111111111@8.8.8.8:443?security=tls#%1b%5b31m" + ("A" * 200)
        )
        self.assertIsNotNone(long_node)
        self.assertLessEqual(len(long_node["remark"]), 64)
        self.assertNotIn("\x1b", long_node["remark"])

        for bad_url in ("file:///etc/wireguard/wg0.conf", "gopher://1.2.3.4/", "http://127.0.0.1:8888/", "http://127.1/"):
            with self.assertRaises(ValueError):
                bot_ext._build_curl_stdin_config(bad_url)

        # Redirect to loopback blocked before second curl call
        import io
        calls = []

        def fake_redir(cmd, **kw):
            p = mock.Mock()
            stdin_buf = io.BytesIO()
            real_close = stdin_buf.close
            def _cap_close():
                calls.append(stdin_buf.getvalue().decode("utf-8"))
                real_close()
            stdin_buf.close = _cap_close
            p.stdin = stdin_buf
            p.stdout = io.BytesIO(b"HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:8888/api\r\n\r\n")
            p.stderr = io.BytesIO(b"")
            p.wait.return_value = 0
            return p

        with mock.patch.object(bot_ext, "_check_sub_dns_not_private", return_value=(True, "93.184.216.34", "")), \
             mock.patch.object(bot_ext.sp, "Popen", side_effect=fake_redir):
            ok, err = bot_ext._fetch_sub_text("https://sub.public.test/list")
        self.assertFalse(ok)
        self.assertIn("Запрещённый", err)
        self.assertEqual(len(calls), 1)

    def test_h5_route_cmd_keeps_shared_ai_ip_and_blocks_private_ip(self):
        with tempfile.TemporaryDirectory() as td:
            af = os.path.join(td, "ag-ipset.txt")
            with open(af, "w", encoding="utf-8") as f:
                f.write("OpenAI.com,chat.com/ai_ips # ai comment\n")
            msgs = []
            with mock.patch.object(bot_ext, "AG_IPSET_FILE", af), \
                 mock.patch.object(bot_ext, "agh_file_lock", return_value=mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: False)), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", return_value=mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: False)):
                bot_ext.route_cmd("мимо sub.openai.com", msgs.append)
            self.assertTrue(any("ai_ips" in m for m in msgs))

            # Non-AI domain sharing IP with ai_ips must pass keep_ai=True; private IP skipped
            with mock.patch.object(bot_ext, "AG_IPSET_FILE", af), \
                 mock.patch.object(bot_ext, "agh_file_lock", return_value=mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: False)), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", return_value=mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: False)), \
                 mock.patch.object(bot_ext, "_resolve_ipv4s", return_value=["192.168.0.1", "104.18.10.20"]), \
                 mock.patch.object(bot_ext, "_ipset_has", side_effect=lambda s, ip: s == "ai_ips" and ip == "104.18.10.20"), \
                 mock.patch.object(bot_ext, "_apply_ip_route") as m_apply, \
                 mock.patch.object(bot_ext, "_sync_agh_after_ag_ipset_change_unlocked", return_value=(True, "")):
                bot_ext.route_cmd("впн cdn.other.test", msgs.append)
            m_apply.assert_called_once_with("104.18.10.20", "впн", keep_ai=True)

        self.assertFalse(bot_ext._apply_ip_route("192.168.0.1", "впн"))

    def test_h6_xray_all_set_mode_reruns_vpn_route_on_failure(self):
        with tempfile.TemporaryDirectory() as td:
            flag = os.path.join(td, "xray-all.flag")
            aflag = os.path.join(td, "xray-all-auto.flag")
            xcfg = os.path.join(td, "config.json")
            with open(xcfg, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "outbounds": [
                            {
                                "tag": "best",
                                "protocol": "vless",
                                "settings": {
                                    "vnext": [
                                        {
                                            "address": "203.0.113.10",
                                            "port": 443,
                                            "users": [{"id": "11111111-2222-3333-4444-555555555555"}],
                                        }
                                    ]
                                },
                            }
                        ],
                        "routing": {"rules": []},
                    },
                    f,
                )
            calls = []

            def fake_run(cmd, **kw):
                calls.append(cmd)
                if len(calls) == 1:
                    return mock.Mock(returncode=1, stderr="ip6tables boom")
                return mock.Mock(returncode=0, stderr="")

            with mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag), \
                 mock.patch.object(bot_ext, "XRAY_ALL_AUTO_FLAG", aflag), \
                 mock.patch.object(bot_ext, "XRAY_CFG", xcfg), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", return_value=mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: False)), \
                 mock.patch.object(bot_ext, "agh_file_lock", return_value=mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: False)), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", return_value=mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: False)), \
                 mock.patch.object(bot_ext, "_sync_xray_observatory_unlocked", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext, "_fsync_dir"), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
                ok, _ = bot_ext.xray_all_set_mode(True, auto=True)
            self.assertFalse(ok)
            self.assertFalse(os.path.exists(flag))
            self.assertFalse(os.path.exists(aflag))
            # vpn-route.sh must be re-run to roll back live iptables
            self.assertEqual(len(calls), 2)

    def test_m1_describe_mac_unpacks_tuple_and_respects_ttl(self):
        with bot_ext._vendor_cache_lock:
            bot_ext._vendor_cache["04:aa:bb"] = ("Hisense", time.monotonic() + 3600)
            bot_ext._vendor_cache["08:aa:bb"] = ("OldVendor", time.monotonic() - 10)
            bot_ext._vendor_cache["0c:aa:bb"] = ("", time.monotonic() + 3600)
        try:
            self.assertEqual(bot_ext.describe_mac("04:aa:bb:11:22:33"), "Hisense")
            self.assertEqual(bot_ext.describe_mac("08:aa:bb:11:22:33"), "")
            self.assertEqual(bot_ext.describe_mac("0c:aa:bb:11:22:33"), "")
        finally:
            with bot_ext._vendor_cache_lock:
                for k in ("04:aa:bb", "08:aa:bb", "0c:aa:bb"):
                    bot_ext._vendor_cache.pop(k, None)

    def test_m6_validate_xray_uses_run_dir_and_probe_lock(self):
        seen_paths = []

        def fake_sp(cmd, **kw):
            c_path = cmd[cmd.index("-c") + 1]
            seen_paths.append(c_path)
            self.assertTrue(bot_ext._ai_probe_lock.locked())
            return mock.Mock(returncode=0, stdout="OK", stderr="")

        with mock.patch.object(bot_ext.sp, "run", side_effect=fake_sp):
            ok, err = bot_ext._validate_xray_cfg_text("{}")
        self.assertTrue(ok, err)
        self.assertEqual(len(seen_paths), 1)
        self.assertTrue(os.path.basename(seen_paths[0]).startswith("xray-probe-chk-"))

    def test_m7_send_tg_alert_uses_proxy_in_xray_all(self):
        with mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "_tg_post_api", return_value={"ok": True, "result": {"message_id": 7}}) as m_post, \
             mock.patch.object(bot_ext, "register_tg_alert"):
            bot_ext.send_tg_alert("hi", tok="t", adm="42")
        self.assertTrue(m_post.call_args.kwargs.get("use_proxy"))

    def test_m23_ru_zone_health_unchanged_and_zero_byte(self):
        with tempfile.TemporaryDirectory() as td:
            rz = os.path.join(td, "ru.zone")
            st = os.path.join(td, "ru-zone.status")
            now = 2_000_000_000.0
            with open(rz, "w", encoding="utf-8") as f:
                f.write("198.51.100.0/24\n")
            os.utime(rz, (now - 16 * 86400, now - 16 * 86400))
            with open(st, "w", encoding="utf-8") as f:
                f.write(f"ts={int(now)} status=unchanged count=11482\n")
            with mock.patch.object(bot_ext, "RU_ZONE_FILE", rz), \
                 mock.patch.object(bot_ext, "RU_ZONE_STATUS_FILE", st):
                h = bot_ext.ru_zone_health(now_ts=now)
                self.assertFalse(h["stale"])
                self.assertTrue(h["ok"])
                # Empty fresh file is invalid
                with open(rz, "w", encoding="utf-8") as f:
                    f.write("")
                os.utime(rz, (now, now))
                h0 = bot_ext.ru_zone_health(now_ts=now)
                self.assertTrue(h0["stale"])
                self.assertFalse(h0["ok"])

    def test_m24_binary_filter_batch_and_partial_watchdog(self):
        calls = [0]

        def fake_val(txt):
            calls[0] += 1
            obj = json.loads(txt)
            bad = any(o.get("settings", {}).get("bad") for o in obj.get("outbounds", []))
            return (not bad), ("bad" if bad else "")

        batch = [{"node": {"outbound": {"protocol": "vless", "settings": {"bad": i == 5}}}} for i in range(12)]
        with mock.patch.object(bot_ext, "_validate_xray_cfg_text", side_effect=fake_val):
            good = bot_ext._filter_valid_xray_batch(batch)
        self.assertEqual(len(good), 11)
        self.assertLessEqual(calls[0], 9)  # O(log N) << 13

        # Partial node (gem_ok + chatgpt_ok, not google_ok) keeps xray_ok without scan
        with mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "probe_node_quality", side_effect=[
                 {"google_ok": False, "gem_ok": True, "google_captcha": False, "chatgpt_ok": False, "claude_ok": False},
                 {"google_ok": False, "gem_ok": True, "google_captcha": False, "chatgpt_ok": True, "claude_ok": False},
             ]), \
             mock.patch.object(bot_ext, "ai_scan_nodes", side_effect=AssertionError("should not scan")):
            self.assertEqual(bot_ext.ai_watchdog_step(lambda *a, **kw: None, sleep_fn=lambda _s: None), "xray_ok")

    def test_m25_clean_wg_forces_mtu_1280_drops_dup_and_requires_address(self):
        raw = (
            "[Interface]\nPrivateKey = AAAA=\nAddress = 10.0.0.2/32\nMTU = 1420\n\x00PostUp = evil\n"
            "[Peer]\nPublicKey = BBBB=\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n"
            "[Interface]\nPostUp = evil2\n"
        )
        cleaned = bot_ext.clean_wg(raw)
        self.assertEqual(cleaned.lower().count("[interface]"), 1)
        self.assertIn("MTU = 1280", cleaned)
        self.assertNotIn("1420", cleaned)
        self.assertNotIn("\x00", cleaned)
        self.assertNotIn("evil", cleaned)
        self.assertEqual(bot_ext._validate_wg(cleaned), [])

        ipv6_only = (
            "[Interface]\nPrivateKey = AAAA=\nAddress = fd00::2/64\n"
            "[Peer]\nPublicKey = BBBB=\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n"
        )
        self.assertIn("Address", bot_ext._validate_wg(bot_ext.clean_wg(ipv6_only)))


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


class TestTgBotAuditReportFixes(unittest.TestCase):
    def test_h11_ag_resume_timer_worker_survives_exception_and_resets_flag(self):
        tg_bot._ag_pause_timer_alive = True
        tg_bot.ag_pause_until = time.time() - 1
        tg_bot.ag_pause_gen = 1
        calls = [0]

        def fake_resume(notify=True, expected_gen=None):
            calls[0] += 1
            if calls[0] == 1:
                raise RuntimeError("iptables timeout")
            tg_bot.ag_pause_until = 0

        with mock.patch.object(tg_bot, "resume_ag", side_effect=fake_resume), \
             mock.patch.object(tg_bot._ag_pause_cv, "wait"):
            tg_bot._ag_resume_timer_worker()
        self.assertEqual(calls[0], 2)
        self.assertFalse(tg_bot._ag_pause_timer_alive)

    def test_h12_sub_url_deleted_before_heavy_pool(self):
        order = []
        with mock.patch.object(tg_bot, "api", side_effect=lambda m, d=None: (order.append("del:" + m), {"ok": True})[1]), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a, **kw: order.append("heavy")):
            handled = tg_bot.handle_text("/sub\nhttps://example.test/secret", mid=77)
        self.assertTrue(handled)
        self.assertEqual(order, ["del:deleteMessage", "heavy"])

    def test_h13_guard_wg_step_uses_non_blocking_candidate_ready(self):
        st = tg_bot._new_wg_guard_state()
        st["fail"] = tg_bot._WG_FAILOVER_FAIL - 1
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "gateway_ok", return_value=True), \
             mock.patch.object(bot_ext, "wg_ok", return_value=False), \
             mock.patch.object(bot_ext, "xray_all_candidate_ready", return_value=False) as m_ready:
            tg_bot._guard_wg_step(st, 1000.0, notify_fn=lambda _m: None)
        m_ready.assert_called_once_with(non_blocking_probe=True)

    def test_m9_auto_recover_failed_alert_cooldown(self):
        st = tg_bot._new_wg_guard_state()
        st["wg_ok_streak"] = tg_bot._WG_AUTO_RECOVER_STREAK - 1
        st["auto_since"] = 1.0
        alerts = []
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "xray_all_is_auto", return_value=True), \
             mock.patch.object(bot_ext, "wg_ok", return_value=True), \
             mock.patch.object(bot_ext, "xray_all_set_mode", return_value=(False, "vpn-route err")), \
             mock.patch.object(bot_ext, "_try_wg_file_lock", return_value=mock.MagicMock(__enter__=lambda s: True, __exit__=lambda s, *a: False)):
            tg_bot._guard_wg_step(st, 1000.0, notify_fn=alerts.append)
            tg_bot._guard_wg_step(st, 1020.0, notify_fn=alerts.append)
            tg_bot._guard_wg_step(st, 1605.0, notify_fn=alerts.append)
        self.assertEqual(len(alerts), 2)

    def test_m19_dev_callback_supports_colon_mac(self):
        with mock.patch.object(tg_bot, "api") as m_api, \
             mock.patch.object(tg_bot, "edit_msg") as m_edit, \
             mock.patch.object(tg_bot, "save_device", return_value={"ip": "192.168.0.55"}) as m_save:
            tg_bot.handle_callback({
                "id": "cb",
                "from": {"id": tg_bot.ADM},
                "data": "dev:aa:bb:cc:dd:ee:ff:Phone",
                "message": {"message_id": 12},
            })
        m_save.assert_called_once_with("aa:bb:cc:dd:ee:ff", "Phone")
        self.assertTrue(m_api.called and m_edit.called)

    def test_m21_speed_ignores_failed_curl(self):
        fake_fail = mock.Mock(returncode=7, stdout="000 0.000", stderr="")
        edited = []
        with mock.patch.object(tg_bot, "msg", return_value=1), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, txt, **kw: edited.append(txt)), \
             mock.patch.object(tg_bot.subprocess, "run", return_value=fake_fail):
            tg_bot.speed()
        self.assertTrue(edited)
        self.assertIn("Отклик: <code>— мс</code>", edited[0])
        self.assertIn("<code>0.0 Мбит/с</code>", edited[0])

    def test_m8_reset_tg_conn_pool_increments_api_epoch(self):
        before = tg_bot._API_EPOCH
        tg_bot.reset_tg_conn_pool()
        self.assertEqual(tg_bot._API_EPOCH, before + 1)


if __name__ == "__main__":
    unittest.main()
