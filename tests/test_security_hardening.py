import copy
import importlib.util
import io
import json
import os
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
    path = os.path.join(OPT_DIR, filename)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pi_dash = _load_mod("pi_dash_sec_mod", "pi-dash.py")
tg_bot = _load_mod("tg_bot_sec_mod", "tg-bot.py")


def _load_example_cfg():
    path = os.path.join(REPO_ROOT, "etc", "xray", "config.example.json")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


class TestVpnRouteScriptAndAghHardening(unittest.TestCase):
    def test_vpn_route_sh_has_kill_switch_bypass_dns_and_xray_all(self):
        path = os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh")
        with open(path, encoding="utf-8", newline="") as f:
            script = f.read()
        self.assertNotIn("\r\n", script)
        self.assertIn("set -euo pipefail", script)

        # Every iptables/ip6tables/restore invocation must pass xtables wait lock (-w 5)
        import re
        for raw_line in script.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            for m in re.finditer(r"(?<!command -v )\b(ip6?tables(?:-restore)?)(?:\s+([^\n;]+))?", line):
                cmd_line = m.group(0)
                self.assertRegex(cmd_line, r"^ip6?tables(?:-restore)?\s+-w\s+5\b", msg=f"Missing -w 5 in: {cmd_line}")

        self.assertIn('export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"', script)
        # Atomic iptables-restore --test --noflush before live apply
        self.assertLess(
            script.index("iptables-restore -w 5 --test --noflush"),
            script.index("iptables-restore -w 5 --noflush"),
        )
        self.assertLess(
            script.index("ip6tables-restore -w 5 --test --noflush"),
            script.index("ip6tables-restore -w 5 --noflush"),
        )
        # No broad flush of built-in chains shared with Tailscale
        for forbidden in (
            ":INPUT ", ":FORWARD ",
            "-F INPUT", "-F FORWARD",
            "-F ts-input", "-F ts-forward", "-F ts-postrouting",
        ):
            self.assertNotIn(forbidden, script, msg=f"Unexpected flush/header in vpn-route.sh: {forbidden}")
        mangle_block = script.split('echo "*mangle"', 1)[1].split('echo "COMMIT"', 1)[0]
        self.assertIn("-F PREROUTING", mangle_block)
        self.assertIn("-F OUTPUT", mangle_block)
        self.assertIn("-F POSTROUTING", mangle_block)
        nat_block = script.split('echo "*nat"', 1)[1].split('echo "COMMIT"', 1)[0]
        self.assertIn("-F PREROUTING", nat_block)
        self.assertNotIn(":POSTROUTING ", nat_block)
        self.assertNotIn("-F POSTROUTING", nat_block)
        self.assertNotIn(":OUTPUT ", nat_block)
        self.assertNotIn("-F OUTPUT", nat_block)
        filter_block = script.split('echo "*filter"', 1)[1].split('echo "COMMIT"', 1)[0]
        self.assertNotIn(":INPUT ", filter_block)
        self.assertNotIn(":FORWARD ", filter_block)
        self.assertNotIn(":OUTPUT ", filter_block)
        # VPN_INPUT at position 1 in filter INPUT (blocks non-DNAT TCP :12345 and filters incoming wg0)
        self.assertIn(":VPN_INPUT - [0:0]", script)
        self.assertIn("-A VPN_INPUT -p tcp --dport 12345 -m conntrack ! --ctstate DNAT -j REJECT --reject-with tcp-reset", script)
        self.assertIn("-A VPN_INPUT -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", script)
        self.assertIn("-A VPN_INPUT -i wg0 -j DROP", script)
        self.assertIn("iptables -w 5 -I INPUT 1 -j VPN_INPUT", script)
        # VPN_POSTROUTING in nat table without flushing POSTROUTING
        self.assertIn(":VPN_POSTROUTING - [0:0]", script)
        self.assertIn("-A VPN_POSTROUTING -o wg0 -j MASQUERADE", script)
        self.assertIn("-A VPN_POSTROUTING -o ${LAN_IF} -j MASQUERADE", script)
        # Default offline behavior (no network fetch unless UPDATE_RU_ZONE=1 or missing/empty cache), cmp -s, atomic swap of ru_zone (not ru_ips)
        self.assertIn('UPDATE_RU_ZONE:-0', script)
        self.assertIn("cmp -s", script)
        self.assertNotIn("ipset flush ru_ips\n", script)
        self.assertNotIn("ipset swap ru_ips_new ru_ips", script)
        self.assertIn("ipset list -t ru_zone >/dev/null 2>&1 || ipset create ru_zone hash:net maxelem 100000 -exist", script)
        self.assertIn("ipset list -t ru_ips >/dev/null 2>&1 || ipset create ru_ips hash:net maxelem 100000 -exist", script)
        self.assertIn("ipset swap ru_zone_new ru_zone", script)
        self.assertIn("ipset destroy ru_zone_new", script)

        # Table 100 Kill Switch with lower-metric wg0 route and higher-metric blackhole
        self.assertIn("ip route replace blackhole default metric 1000 table 100", script)
        self.assertIn("ip route replace default dev wg0 metric 100 table 100", script)

        # Clean ISP DNS for bypass-macs BEFORE AdGuard REDIRECT 53
        dns_chain_idx = script.index("-A PREROUTING -i ${LAN_IF} -j BYPASS_MAC_DNS")
        agh_redir_idx = script.index("-A PREROUTING -i ${i} -p udp --dport 53 -j REDIRECT --to-ports 53")
        self.assertLess(dns_chain_idx, agh_redir_idx)
        self.assertIn("-A BYPASS_MAC_DNS -p udp --dport 53 -m mac --mac-source ${mac} -j DNAT --to-destination ${GW_IP}:53", script)
        self.assertIn("-A BYPASS_MAC_DNS -p tcp --dport 53 -m mac --mac-source ${mac} -j DNAT --to-destination ${GW_IP}:53", script)

        # Xray-All mode safeguards: local addrtype protection, !ru_zone/!ru_ips TCP redirect, ALL non-RU transit reject in VPN_FORWARD
        self.assertIn("/etc/wireguard/xray-all.flag", script)
        self.assertIn("-A PREROUTING -m addrtype --dst-type LOCAL -j ACCEPT", script)
        self.assertIn("-p tcp -m mark ! --mark 255/0xff -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j REDIRECT --to-ports 12345", script)
        self.assertIn("-A VPN_FORWARD -i ${i} -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst ! -d 224.0.0.0/4 -j REJECT --reject-with icmp-port-unreachable", script)

    def test_vpn_route_sh_tailscale_isolation_and_ipv6_leak_guard(self):
        path = os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh")
        with open(path, encoding="utf-8", newline="") as f:
            script = f.read()
        self.assertNotIn("\r\n", script)

        # Ensure tailscale+ traffic passes through DNS intercept, AI_DIRECT, TG_DIRECT, REDIRECT 12345, and MARK 100
        self.assertIn('for i in "$LAN_IF" tailscale+; do', script)
        self.assertIn("-A PREROUTING -i ${i} -p udp --dport 53 -j REDIRECT --to-ports 53", script)
        self.assertIn("-A PREROUTING -i ${i} -p tcp --dport 53 -j REDIRECT --to-ports 53", script)
        self.assertIn("-A PREROUTING -i tailscale+ -j TG_DIRECT", script)
        self.assertIn("-A PREROUTING -i tailscale+ -j AI_DIRECT", script)
        self.assertIn("-A PREROUTING -i tailscale+ -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j MARK --set-xmark 0x64/0xff", script)
        self.assertIn("-A PREROUTING -i tailscale+ -m set --match-set vpn_ips dst -j MARK --set-xmark 0x64/0xff", script)
        self.assertNotIn("--set-mark 100", script)
        self.assertIn("trap '_cleanup_ru_tmp' EXIT", script)
        self.assertIn("trap '_cleanup_ru_tmp; exit 130' INT", script)
        self.assertIn("trap '_cleanup_ru_tmp; exit 143' TERM", script)
        self.assertIn("-A PREROUTING -i tailscale+ -p tcp -m mark ! --mark 255/0xff -m set --match-set tg_ips dst -j REDIRECT --to-ports 12345", script)
        self.assertIn("-A PREROUTING -i tailscale+ -p tcp -m mark ! --mark 255/0xff -m set --match-set ai_ips dst -j REDIRECT --to-ports 12345", script)
        self.assertIn('echo "add ru_zone_new 169.254.0.0/16 -exist"', script)

        # TS_ISOLATE & VPN_FORWARD idempotent atomic rebuild without broad FORWARD flush or touching ts-forward chain
        self.assertIn(":TS_ISOLATE - [0:0]", script)
        self.assertIn(":VPN_FORWARD - [0:0]", script)
        self.assertIn("while iptables -w 5 -D FORWARD -j TS_ISOLATE 2>/dev/null; do :; done", script)
        self.assertIn("while iptables -w 5 -D FORWARD -j VPN_FORWARD 2>/dev/null; do :; done", script)
        ts_fwd_append = script.index("iptables -w 5 -A FORWARD -j ts-forward")
        vpn_fwd_insert = script.index("iptables -w 5 -I FORWARD 1 -j VPN_FORWARD")
        ts_iso_insert = script.index("iptables -w 5 -I FORWARD 1 -j TS_ISOLATE")
        self.assertGreater(vpn_fwd_insert, ts_fwd_append)  # inserted at pos 1 after ts-forward ensured
        self.assertGreater(ts_iso_insert, vpn_fwd_insert)  # TS_ISOLATE sits at pos 1 above VPN_FORWARD

        # Leak blockers inside TS_ISOLATE run BEFORE ESTABLISHED,RELATED RETURN; private subnets AFTER RETURN
        quic_idx = script.index("-A TS_ISOLATE -i tailscale+ -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable")
        dot_tcp_idx = script.index("-A TS_ISOLATE -i tailscale+ -p tcp --dport 853 -j REJECT --reject-with tcp-reset")
        dot_udp_idx = script.index("-A TS_ISOLATE -i tailscale+ -p udp --dport 853 -j REJECT --reject-with icmp-port-unreachable")
        xall_nonru_idx = script.index("-A TS_ISOLATE -i tailscale+ -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst ! -d 224.0.0.0/4 -j REJECT --reject-with icmp-port-unreachable")
        est_idx = script.index("-A TS_ISOLATE -i tailscale+ -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN")
        self.assertLess(quic_idx, est_idx)
        self.assertLess(dot_tcp_idx, est_idx)
        self.assertLess(dot_udp_idx, est_idx)
        self.assertLess(xall_nonru_idx, est_idx)

        for net in ("192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "169.254.0.0/16"):
            self.assertIn(net, script)
        priv_idx = script.index("-A TS_ISOLATE -i tailscale+ -d ${net} -j REJECT --reject-with icmp-admin-prohibited")
        self.assertGreater(priv_idx, est_idx)

        # VPN_FORWARD6 in ip6tables filter FORWARD, atomic restore --noflush, guarded by /proc/net/if_inet6
        self.assertIn("[ ! -e /proc/net/if_inet6 ]", script)
        self.assertIn("while ip6tables -w 5 -D FORWARD -j TS_ISOLATE6 2>/dev/null; do :; done", script)
        self.assertIn("ip6tables-restore -w 5 --test --noflush", script)
        self.assertIn("ip6tables-restore -w 5 --noflush", script)
        self.assertIn("ip6tables -w 5 -I FORWARD 1 -j VPN_FORWARD6", script)

    def test_systemd_units_dropins_and_sysctl_hardening(self):
        with open(os.path.join(REPO_ROOT, "etc", "systemd", "system", "AdGuardHome.service"), encoding="utf-8") as f:
            agh_unit = f.read()
        self.assertIn("Environment=GOMEMLIMIT=95MiB", agh_unit)
        self.assertIn("WorkingDirectory=/opt/AdGuardHome", agh_unit)
        self.assertNotIn("StartLimitInterval=", agh_unit)
        self.assertNotIn("StartLimitBurst=", agh_unit)

        for svc in ("tg-bot.service", "pi-dash.service"):
            with open(os.path.join(REPO_ROOT, "etc", "systemd", "system", svc), encoding="utf-8") as f:
                svc_unit = f.read()
            self.assertIn("Environment=MALLOC_ARENA_MAX=2", svc_unit)

        with open(os.path.join(REPO_ROOT, "etc", "systemd", "system", "tailscaled.service.d", "vpn-route.conf"), encoding="utf-8") as f:
            ts_dropin = f.read()
        self.assertIn("ExecStartPost=-+/usr/bin/timeout 60 /usr/bin/env SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh", ts_dropin)
        self.assertIn("OOMScoreAdjust=-500", ts_dropin)

        with open(os.path.join(REPO_ROOT, "etc", "systemd", "system", "wg-quick@wg0.service.d", "restart.conf"), encoding="utf-8") as f:
            wg_dropin = f.read()
        self.assertIn("StartLimitIntervalSec=0", wg_dropin)
        self.assertIn("Restart=on-failure", wg_dropin)
        self.assertIn("RestartSec=15", wg_dropin)

        with open(os.path.join(REPO_ROOT, "etc", "sysctl.d", "98-low-mem.conf"), encoding="utf-8") as f:
            low_mem_sysctl = f.read()
        self.assertIn("vm.min_free_kbytes = 16384", low_mem_sysctl)
        self.assertIn("vm.swappiness = 100", low_mem_sysctl)
        self.assertIn("vm.page-cluster = 0", low_mem_sysctl)

    def test_agh_yaml_resilient_bootstrap_and_three_doh_upstreams(self):
        agh_path = os.path.join(REPO_ROOT, "opt", "AdGuardHome", "AdGuardHome.yaml")
        if not os.path.exists(agh_path):
            agh_path = os.path.join(REPO_ROOT, "opt", "AdGuardHome", "AdGuardHome.example.yaml")
        with open(agh_path, encoding="utf-8") as f:
            agh = f.read()
        self.assertIn("- 77.88.8.8", agh)
        self.assertIn("- 192.168.0.1", agh)
        self.assertIn("- https://dns.google/dns-query", agh)
        self.assertIn("- https://cloudflare-dns.com/dns-query", agh)
        self.assertIn("- https://dns.quad9.net/dns-query", agh)
        self.assertIn("  ratelimit: 120", agh)
        self.assertNotIn("malw.link", agh)

    def test_restore_sh_handles_xray_all_flag(self):
        with open(os.path.join(REPO_ROOT, "restore.sh"), encoding="utf-8") as f:
            rsh = f.read()
        self.assertIn("/etc/wireguard/xray-all.flag", rsh)


class TestBypassMacDnsSyncAndXrayAllLogic(unittest.TestCase):
    def test_sync_bypass_mac_iptables_updates_bypass_mac_and_dns_chains(self):
        calls = []

        def fake_run(cmd, **_kw):
            calls.append(cmd)
            # Chain checks (-L) pass; rule existence checks (-C) fail when adding so -A runs
            if "-L" in cmd:
                return mock.Mock(returncode=0, stdout="", stderr="")
            if "-S" in cmd and "BYPASS_MAC_DNS" in cmd:
                out = (
                    "-N BYPASS_MAC_DNS\n"
                    "-A BYPASS_MAC_DNS -p udp -m udp --dport 53 -m mac --mac-source aa:bb:cc:dd:ee:ff -j DNAT --to-destination 192.168.1.1:53\n"
                    "-A BYPASS_MAC_DNS -p udp -m udp --dport 53 -m mac --mac-source aa:bb:cc:dd:ee:ff -j DNAT --to-destination 192.168.0.1:53\n"
                    "-A BYPASS_MAC_DNS -p tcp -m tcp --dport 53 -m mac --mac-source aa:bb:cc:dd:ee:ff -j DNAT --to-destination 192.168.0.1:53\n"
                    "-A BYPASS_MAC_DNS -p udp -m udp --dport 53 -m mac --mac-source 10:20:30:40:50:60 -j DNAT --to-destination 192.168.0.1:53\n"
                )
                return mock.Mock(returncode=0, stdout=out, stderr="")
            if "-C" in cmd:
                return mock.Mock(returncode=1, stdout="", stderr="")
            if "-D" in cmd:
                # Simulate 1 existing rule per chain/proto then stop
                key = tuple(cmd)
                cnt = sum(1 for c in calls if tuple(c) == key)
                return mock.Mock(returncode=0 if cnt == 1 else 1, stdout="", stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
            ok_add, err_add = bot_ext._sync_bypass_mac_iptables("aa:bb:cc:dd:ee:ff", True)
            self.assertTrue(ok_add, msg=err_add)
            self.assertIn(
                ["iptables", "-w", "5", "-t", "nat", "-A", "BYPASS_MAC_DNS", "-p", "udp", "--dport", "53", "-m", "mac", "--mac-source", "aa:bb:cc:dd:ee:ff", "-j", "DNAT", "--to-destination", "192.168.0.1:53"],
                calls,
            )
            self.assertIn(
                ["iptables", "-w", "5", "-t", "nat", "-A", "BYPASS_MAC_DNS", "-p", "tcp", "--dport", "53", "-m", "mac", "--mac-source", "aa:bb:cc:dd:ee:ff", "-j", "DNAT", "--to-destination", "192.168.0.1:53"],
                calls,
            )
            self.assertIn(
                ["iptables", "-w", "5", "-t", "filter", "-A", "BYPASS_MAC", "-m", "mac", "--mac-source", "aa:bb:cc:dd:ee:ff", "-j", "ACCEPT"],
                calls,
            )

            calls.clear()
            ok_del, err_del = bot_ext._sync_bypass_mac_iptables("aa:bb:cc:dd:ee:ff", False)
            self.assertTrue(ok_del, msg=err_del)
            self.assertIn(
                ["iptables", "-w", "5", "-t", "nat", "-D", "BYPASS_MAC_DNS", "-p", "udp", "-m", "udp", "--dport", "53", "-m", "mac", "--mac-source", "aa:bb:cc:dd:ee:ff", "-j", "DNAT", "--to-destination", "192.168.1.1:53"],
                calls,
            )
            self.assertIn(
                ["iptables", "-w", "5", "-t", "nat", "-D", "BYPASS_MAC_DNS", "-p", "udp", "-m", "udp", "--dport", "53", "-m", "mac", "--mac-source", "aa:bb:cc:dd:ee:ff", "-j", "DNAT", "--to-destination", "192.168.0.1:53"],
                calls,
            )
            self.assertIn(
                ["iptables", "-w", "5", "-t", "nat", "-D", "BYPASS_MAC_DNS", "-p", "tcp", "-m", "tcp", "--dport", "53", "-m", "mac", "--mac-source", "aa:bb:cc:dd:ee:ff", "-j", "DNAT", "--to-destination", "192.168.0.1:53"],
                calls,
            )
            self.assertFalse(any("10:20:30:40:50:60" in c for c in calls))

    def test_sync_bypass_mac_falls_back_to_vpn_route_when_dns_chain_missing(self):
        ran = []

        def fake_run(cmd, **kw):
            ran.append((cmd, kw.get("env")))
            if cmd[0] == "iptables" and "nat" in cmd and "BYPASS_MAC_DNS" in cmd:
                return mock.Mock(returncode=1, stdout="", stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
            ok, err = bot_ext._sync_bypass_mac_iptables("aa:bb:cc:dd:ee:ff", True)
        self.assertTrue(ok, msg=err)
        vr_calls = [c for c in ran if c[0] == ["/etc/wireguard/vpn-route.sh"]]
        self.assertEqual(len(vr_calls), 1)
        self.assertEqual(vr_calls[0][1].get("VPN_ROUTE_LOCK_HELD"), "1")
        self.assertEqual(vr_calls[0][1].get("SKIP_RU_DOWNLOAD"), "1")

    def test_xray_all_set_mode_toggles_flag_updates_youtube_rule_and_rolls_back_on_error(self):
        base_cfg = _load_example_cfg()
        for ob in base_cfg["outbounds"]:
            if ob.get("tag") in ("best", "fast"):
                ob["settings"]["address"] = "203.0.113.10"
                ob["settings"]["id"] = "11111111-2222-3333-4444-555555555555"
        with tempfile.TemporaryDirectory() as tmpdir:
            flag_path = os.path.join(tmpdir, "xray-all.flag")
            auto_flag_path = os.path.join(tmpdir, "xray-all-auto.flag")
            cfg_path = os.path.join(tmpdir, "config.json")
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(base_cfg, f)

            sp_calls = []

            def fake_sp_run(cmd, **kw):
                sp_calls.append((cmd, kw.get("env")))
                return mock.Mock(returncode=0, stdout="", stderr="")

            def fake_atomic(path, content, mode=0o600, root_own=True):
                with open(path, "w", encoding="utf-8", newline="\n") as f:
                    f.write(content)

            with mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag_path), \
                 mock.patch.object(bot_ext, "XRAY_ALL_AUTO_FLAG", auto_flag_path), \
                 mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=fake_atomic), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_validate_xray_cfg_text", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_sp_run):
                ok_on, msg_on = bot_ext.xray_all_set_mode(True)
                self.assertTrue(ok_on, msg=msg_on)
                self.assertTrue(bot_ext.xray_all_get_mode())
                with open(cfg_path, encoding="utf-8") as f:
                    cfg_on = json.load(f)
                yt_rule_on = next(r for r in cfg_on["routing"]["rules"] if "domain:youtube.com" in r.get("domain", []))
                self.assertEqual(yt_rule_on["outboundTag"], "fast")
                self.assertEqual(cfg_on["routing"]["balancers"][0]["fallbackTag"], "fast")

                # Disable returns YouTube & fallbackTag back to wg-direct and removes flag
                ok_off, msg_off = bot_ext.xray_all_set_mode(False)
                self.assertTrue(ok_off, msg=msg_off)
                self.assertFalse(bot_ext.xray_all_get_mode())
                with open(cfg_path, encoding="utf-8") as f:
                    cfg_off = json.load(f)
                yt_rule_off = next(r for r in cfg_off["routing"]["rules"] if "domain:youtube.com" in r.get("domain", []))
                self.assertEqual(yt_rule_off["outboundTag"], "wg-direct")
                self.assertEqual(cfg_off["routing"]["balancers"][0]["fallbackTag"], "wg-direct")

                # Rollback if vpn-route.sh fails
                def fail_route(cmd, **kw):
                    if cmd == ["/etc/wireguard/vpn-route.sh"]:
                        return mock.Mock(returncode=1, stdout="", stderr="iptables failed")
                    return mock.Mock(returncode=0, stdout="", stderr="")

                with mock.patch.object(bot_ext.sp, "run", side_effect=fail_route):
                    ok_fail, msg_fail = bot_ext.xray_all_set_mode(True)
                self.assertFalse(ok_fail)
                self.assertIn("iptables failed", msg_fail)
                self.assertFalse(os.path.exists(flag_path))


class TestPiDashAndBotXrayAllUI(unittest.TestCase):
    def _make_post_handler(self, path, pin=None, body=b""):
        h = pi_dash.H.__new__(pi_dash.H)
        h.path = path
        h.client_address = ("192.168.0.100", 55560)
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

    def test_pi_dash_xray_all_requires_pin_toggles_and_respects_lock(self):
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()

        # Missing/wrong PIN -> 401
        h_no_pin = self._make_post_handler("/xray_all", pin=None)
        h_no_pin.do_POST()
        self.assertEqual(h_no_pin._status, 401)

        h_bad_pin = self._make_post_handler("/xray_all", pin="9999")
        h_bad_pin.do_POST()
        self.assertEqual(h_bad_pin._status, 401)

        # Valid PIN toggles mode via IPC and returns JSON status
        state = {"xall": False}

        def fake_ctl(payload, timeout=0):
            if "enable" in payload:
                state["xall"] = bool(payload["enable"])
            else:
                state["xall"] = not state["xall"]
            return 200, {
                "ok": True,
                "xray_all": state["xall"],
                "net_mode": "Xray-All" if state["xall"] else "WG",
                "info": "ON" if state["xall"] else "OFF",
            }

        with mock.patch.object(bot_ext, "ctl_request", side_effect=fake_ctl):
            h_ok = self._make_post_handler("/xray_all", pin=pi_dash._get_dash_pin())
            h_ok.do_POST()
            self.assertEqual(h_ok._status, 200)
            body = json.loads(h_ok.wfile.getvalue().decode("utf-8"))
            self.assertEqual(body, {"ok": True, "xray_all": True, "net_mode": "Xray-All", "info": "ON"})

            # Explicit enable=False body
            h_off = self._make_post_handler("/xray_all", pin=pi_dash._get_dash_pin(), body=b'{"enable":false}')
            h_off.do_POST()
            self.assertEqual(h_off._status, 200)
            body2 = json.loads(h_off.wfile.getvalue().decode("utf-8"))
            self.assertEqual(body2, {"ok": True, "xray_all": False, "net_mode": "WG", "info": "OFF"})

        # Missing IPC socket -> fail-closed 503 without calling xray_all_set_mode
        with mock.patch.object(bot_ext, "ctl_request", side_effect=FileNotFoundError), \
             mock.patch.object(bot_ext, "xray_all_set_mode") as m_xa:
            h_503 = self._make_post_handler("/xray_all", pin=pi_dash._get_dash_pin())
            h_503.do_POST()
        self.assertEqual(h_503._status, 503)
        m_xa.assert_not_called()

        # Locked -> 409
        pi_dash._xray_all_lock.acquire()
        try:
            h_busy = self._make_post_handler("/xray_all", pin=pi_dash._get_dash_pin())
            h_busy.do_POST()
            self.assertEqual(h_busy._status, 409)
        finally:
            pi_dash._xray_all_lock.release()

    def test_pi_dash_html_and_api_expose_xray_all(self):
        with pi_dash._cache_lock:
            pi_dash._cache["ts"] = -999.0
        with mock.patch.object(bot_ext, "_run_out", return_value=""), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_best_meta", return_value={}), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(bot_ext, "ai_tg_meta", return_value={}), \
             mock.patch.object(bot_ext, "load_devices", return_value={}), \
             mock.patch.object(bot_ext, "read_ip_neigh", return_value=[]), \
             mock.patch.object(pi_dash.sp, "run", return_value=mock.Mock(stdout="throttled=0x0")):
            h_api = pi_dash.H.__new__(pi_dash.H)
            h_api.path = "/api"
            h_api.client_address = ("192.168.0.100", 55561)
            h_api.headers = {"Host": "192.168.0.2:8888", "X-Auth-Token": pi_dash._get_dash_pin()}
            h_api.wfile = io.BytesIO()
            h_api._status = None
            h_api._resp_headers = {}
            h_api.send_response = lambda code: setattr(h_api, "_status", code)
            h_api.send_header = lambda k, v: h_api._resp_headers.__setitem__(k.lower(), v)
            h_api.end_headers = lambda: None
            pi_dash._invalidate_cache()
            pi_dash.refresh_cache()
            h_api.do_GET()
        data = json.loads(h_api.wfile.getvalue().decode("utf-8"))
        self.assertTrue(data["xray_all"])
        self.assertEqual(data["net_mode"], "Xray-All")
        self.assertIn("/xray_all", pi_dash.P)
        self.assertIn("xallbtn", pi_dash.P)

    def test_tg_bot_status_manage_menu_and_callback_reflect_xray_all(self):
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "new_devices_muted", return_value=False):
            mgr_txt, mgr_kb = tg_bot.manage_menu_data()
        self.assertIn("Всё через Xray", mgr_txt)
        flat = [b for row in mgr_kb for b in row]
        self.assertTrue(any(b["callback_data"] == "vpn:xall:toggle" and "Вернуть WG" in b["text"] for b in flat))

        # First click asks for confirmation without switching immediately
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "xray_all_set_mode", return_value=(True, "ON")) as m_set, \
             mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg") as m_edit, \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"):
            tg_bot.handle_callback({
                "id": "cq1",
                "from": {"id": os.environ["TG_ADMIN_ID"]},
                "message": {"message_id": 77},
                "data": "vpn:xall:toggle",
            })
        m_set.assert_not_called()
        self.assertTrue(any("vpn:xall:confirm:off" in json.dumps(call.kwargs.get("inline_kb", [])) for call in m_edit.call_args_list))

        # Second click confirms and performs the switch
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "xray_all_set_mode", return_value=(True, "OFF")) as m_set2, \
             mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg") as m_edit2, \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a, **kw: fn(*a, **kw)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"):
            tg_bot.handle_callback({
                "id": "cq2",
                "from": {"id": os.environ["TG_ADMIN_ID"]},
                "message": {"message_id": 77, "date": int(tg_bot.time.time())},
                "data": "vpn:xall:confirm:off",
            })
        m_set2.assert_called_once_with(False)
        self.assertTrue(any("OFF" in call.args[1] for call in m_edit2.call_args_list))

    @unittest.skipIf(os.name == "nt", "vpn-route.sh PATH smoke test runs on Linux/Pi (MSYS fork/pipe overhead on Windows)")
    def test_vpn_route_sh_skip_ru_download_smoke_with_fake_path(self):
        import shutil
        import subprocess

        bash_bin = shutil.which("bash")
        if not bash_bin:
            self.skipTest("bash binary not installed")

        src_path = os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh")
        with open(src_path, encoding="utf-8") as f:
            script = f.read()

        with tempfile.TemporaryDirectory() as tmpdir:
            bin_dir = os.path.join(tmpdir, "bin")
            wg_dir = os.path.join(tmpdir, "wg")
            run_dir = os.path.join(tmpdir, "run")
            os.makedirs(bin_dir, exist_ok=True)
            os.makedirs(wg_dir, exist_ok=True)
            os.makedirs(run_dir, exist_ok=True)
            log_file = os.path.join(tmpdir, "calls.log")
            curl_flag = os.path.join(tmpdir, "curl_called")

            def _mk_stub(name, body):
                p = os.path.join(bin_dir, name)
                with open(p, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write("#!/bin/bash\n" + body + "\n")
                os.chmod(p, 0o755)

            _mk_stub("ip", (
                f'echo "ip $*" >> "{log_file}"\n'
                'for a in "$@"; do if [ "$a" = "del" ]; then exit 1; fi; done\n'
                'if [ "$1" = "-4" ] && [ "$2" = "route" ]; then echo "default via 192.168.0.1 dev eth0"; exit 0; fi\n'
                'if [ "$1" = "-4" ] && [ "$2" = "rule" ]; then exit 0; fi\n'
                'if [ "$1" = "-4" ] && [ "$2" = "addr" ]; then echo "    inet 10.8.0.2/24 scope global wg0"; exit 0; fi\n'
                'exit 0'
            ))
            _mk_stub("iptables", (
                f'echo "iptables $*" >> "{log_file}"\n'
                'for a in "$@"; do if [ "$a" = "-D" ]; then exit 1; fi; done\n'
                'exit 0'
            ))
            _mk_stub("iptables-restore", (
                f'echo "iptables-restore $*" >> "{log_file}"\n'
                f'cat >> "{log_file}"\n'
                'exit 0'
            ))
            _mk_stub("ip6tables-restore", (
                f'echo "ip6tables-restore $*" >> "{log_file}"\n'
                f'cat >> "{log_file}"\n'
                'exit 0'
            ))
            _mk_stub("ip6tables", (
                f'echo "ip6tables $*" >> "{log_file}"\n'
                'for a in "$@"; do if [ "$a" = "-D" ]; then exit 1; fi; done\n'
                'exit 0'
            ))
            _mk_stub("ipset", (
                f'echo "ipset $*" >> "{log_file}"\n'
                'if [ "$1" = "restore" ]; then cat >/dev/null 2>&1 || true; fi\n'
                'exit 0'
            ))
            _mk_stub("sysctl", "exit 0")
            _mk_stub("tc", "exit 0")
            _mk_stub("flock", "exit 0")
            _mk_stub("curl", f'touch "{curl_flag}"\nexit 1')

            fake_if_inet6 = os.path.join(run_dir, "if_inet6")
            with open(fake_if_inet6, "w", encoding="utf-8") as fh:
                fh.write("00000000000000000000000000000001 01 80 10 80 lo\n")
            patched = (
                script
                .replace("/etc/wireguard", wg_dir)
                .replace("/run/ag-pause.ts", os.path.join(run_dir, "ag-pause.ts"))
                .replace("/run/vpn-route.lock", os.path.join(run_dir, "vpn-route.lock"))
                .replace("/proc/net/if_inet6", fake_if_inet6)
                .replace('export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"', f'export PATH="{bin_dir}:$PATH"')
            )
            test_sh = os.path.join(tmpdir, "vpn-route-smoke.sh")
            with open(test_sh, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(patched)
            os.chmod(test_sh, 0o755)

            env = dict(os.environ)
            env["SKIP_RU_DOWNLOAD"] = "1"
            res = subprocess.run([bash_bin, test_sh], capture_output=True, text=True, timeout=15, env=env)
            self.assertEqual(res.returncode, 0, msg=f"stderr={res.stderr}")
            self.assertFalse(os.path.exists(curl_flag), "curl must NOT be called when SKIP_RU_DOWNLOAD=1")
            self.assertIn("SKIP_RU_DOWNLOAD=1", res.stderr)
            calls = ""
            if os.path.exists(log_file):
                with open(log_file, encoding="utf-8") as lf:
                    calls = lf.read()
            self.assertIn("ipset swap ru_zone_new ru_zone", calls)
            self.assertIn("blackhole default metric 1000 table 100", calls)
            self.assertIn("VPN_FORWARD6", calls)
            self.assertIn("iptables-restore -w 5 --test --noflush", calls)
            self.assertIn("iptables-restore -w 5 --noflush", calls)
            self.assertIn("ip6tables-restore -w 5 --test --noflush", calls)
            self.assertIn("ip6tables-restore -w 5 --noflush", calls)
            self.assertIn(":VPN_INPUT - [0:0]", calls)
            self.assertIn("-A VPN_INPUT -p tcp --dport 12345 -m conntrack ! --ctstate DNAT -j REJECT --reject-with tcp-reset", calls)
            self.assertIn(":VPN_POSTROUTING - [0:0]", calls)
            self.assertIn("-I INPUT 1 -j VPN_INPUT", calls)
            self.assertIn("-F PREROUTING", calls)
            self.assertNotIn("-F INPUT", calls)
            self.assertNotIn("-F FORWARD", calls)


if __name__ == "__main__":
    unittest.main()
