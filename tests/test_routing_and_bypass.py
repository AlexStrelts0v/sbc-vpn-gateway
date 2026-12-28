import importlib.util
import io
import json
import os
import shutil
import subprocess as sp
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


pi_dash = _load_mod("pi_dash_routing_mod", "pi-dash.py")
tg_bot = _load_mod("tg_bot_routing_mod", "tg-bot.py")


def _load_example_cfg():
    path = os.path.join(REPO_ROOT, "etc", "xray", "config.example.json")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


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

    def test_tg_bot_status_net_menu_and_callback_reflect_xray_all(self):
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "p2p_block_enabled", return_value=False):
            net_txt, net_kb = tg_bot.net_menu_data()
        self.assertIn("Всё через Xray", net_txt)
        flat = [b for row in net_kb for b in row]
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
            fake_sys_net = os.path.join(tmpdir, "sys_net")
            os.makedirs(os.path.join(fake_sys_net, "eth0"), exist_ok=True)
            patched = (
                script
                .replace("/etc/wireguard", wg_dir)
                .replace("/run/ag-pause.ts", os.path.join(run_dir, "ag-pause.ts"))
                .replace("/run/vpn-route.lock", os.path.join(run_dir, "vpn-route.lock"))
                .replace("/proc/net/if_inet6", fake_if_inet6)
                .replace("/sys/class/net/", fake_sys_net + "/")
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
            self.assertIn("ip rule add fwmark 0x64/0xff table 100 pref 5102", calls)
            self.assertIn("-m mark --mark 0/0xff0000", calls)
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
            # IPv6 rules run strictly AFTER IPv4 ip rule/table 100 setup
            self.assertLess(
                calls.index("blackhole default metric 1000 table 100"),
                calls.index("ip6tables-restore -w 5 --test --noflush"),
            )

    def test_vpn_route_sh_ag_pause_marks_dns_before_ru_zone_and_ipv6_failure_is_nonfatal(self):
        import re
        import shutil
        import subprocess
        import time

        bash_bin = shutil.which("bash")
        if not bash_bin and os.name == "nt":
            cand = r"C:\Program Files\Git\bin\bash.exe"
            if os.path.isfile(cand):
                bash_bin = cand
        if not bash_bin:
            self.skipTest("bash not available")
        script_path = os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh")
        with open(script_path, encoding="utf-8") as fh:
            script = fh.read()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmpdir = tmpdir.replace("\\", "/")
            bin_dir = os.path.join(tmpdir, "bin").replace("\\", "/")
            wg_dir = os.path.join(tmpdir, "wg").replace("\\", "/")
            run_dir = os.path.join(tmpdir, "run").replace("\\", "/")
            etc_vpnpi = os.path.join(tmpdir, "vpnpi").replace("\\", "/")
            os.makedirs(bin_dir, exist_ok=True)
            os.makedirs(wg_dir, exist_ok=True)
            os.makedirs(run_dir, exist_ok=True)
            os.makedirs(etc_vpnpi, exist_ok=True)
            log_file = os.path.join(tmpdir, "calls.log").replace("\\", "/")

            with open(os.path.join(wg_dir, "wg0.conf"), "w", encoding="utf-8") as fh:
                fh.write("[Interface]\nPrivateKey = TEST\n")
            with open(os.path.join(wg_dir, "ru.zone"), "w", encoding="utf-8") as fh:
                fh.write("1.2.3.0/24\n")
            with open(os.path.join(run_dir, "ag-pause.ts"), "w", encoding="utf-8") as fh:
                fh.write(str(int(time.time()) + 600) + "\n")
            with open(os.path.join(etc_vpnpi, "install.env"), "w", encoding="utf-8") as fh:
                fh.write("LAN_IF=eth0\nLAN_IP=192.168.0.2\nGW_IP=192.168.0.1\n")

            def _mk_stub(name, body):
                p = os.path.join(bin_dir, name)
                with open(p, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write("#!/bin/bash\n" + body + "\n")
                os.chmod(p, 0o755)

            _mk_stub("ip", (
                f'echo "ip $*" >> "{log_file}"\n'
                'if [ "${1:-}" = "-4" ] && [ "${2:-}" = "route" ]; then echo "default via 192.168.0.1 dev eth0"; exit 0; fi\n'
                'if [ "${1:-}" = "-4" ] && [ "${2:-}" = "rule" ]; then exit 0; fi\n'
                'if [ "${1:-}" = "-4" ] && [ "${2:-}" = "addr" ]; then exit 0; fi\n'
                'if [ "${1:-}" = "link" ] && [ "${2:-}" = "show" ]; then exit 0; fi\n'
                'exit 0'
            ))
            _mk_stub("ipset", 'if [ "${1:-}" = "restore" ]; then cat >/dev/null; fi\nexit 0')
            _mk_stub("iptables-restore", f'echo "iptables-restore $*" >> "{log_file}"\ncat >> "{log_file}"\nexit 0')
            _mk_stub("iptables", 'for a in "$@"; do if [ "$a" = "-D" ]; then exit 1; fi; done\nexit 0')
            _mk_stub("ip6tables-restore", f'echo "ip6tables-restore $*" >> "{log_file}"\necho "ip6t_REJECT missing" >&2\nexit 1')
            _mk_stub("ip6tables", 'for a in "$@"; do if [ "$a" = "-D" ]; then exit 1; fi; done\nexit 0')
            _mk_stub("sysctl", "exit 0")
            _mk_stub("flock", "exit 0")
            _mk_stub("logger", "exit 0")

            fake_if_inet6 = os.path.join(run_dir, "if_inet6")
            with open(fake_if_inet6, "w", encoding="utf-8") as fh:
                fh.write("00000000000000000000000000000001 01 80 10 80 lo\n")
            fake_sys_net = os.path.join(tmpdir, "sys_net")
            os.makedirs(os.path.join(fake_sys_net, "eth0"), exist_ok=True)
            bin_dir_path = re.sub(r"^([A-Za-z]):/", lambda m: "/" + m.group(1).lower() + "/", bin_dir) if os.name == "nt" else bin_dir
            patched = (
                script
                .replace("/etc/wireguard", wg_dir)
                .replace("/etc/vpnpi/install.env", os.path.join(etc_vpnpi, "install.env").replace("\\", "/"))
                .replace("/run/ag-pause.ts", os.path.join(run_dir, "ag-pause.ts").replace("\\", "/"))
                .replace("/run/vpn-route.lock", os.path.join(run_dir, "vpn-route.lock").replace("\\", "/"))
                .replace("/proc/net/if_inet6", fake_if_inet6.replace("\\", "/"))
                .replace("/sys/class/net/", fake_sys_net.replace("\\", "/") + "/")
                .replace('export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"', f'export PATH="{bin_dir_path}:$PATH"')
            )
            test_sh = os.path.join(tmpdir, "vpn-route-agpause.sh").replace("\\", "/")
            with open(test_sh, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(patched)
            os.chmod(test_sh, 0o755)

            env = dict(os.environ)
            env["SKIP_RU_DOWNLOAD"] = "1"
            res = subprocess.run([bash_bin, test_sh], capture_output=True, text=True, timeout=15, env=env)
            self.assertEqual(res.returncode, 0, msg=f"stderr={res.stderr}")
            self.assertIn("WARN: ip6tables-restore --test failed", res.stderr)
            with open(log_file, encoding="utf-8") as lf:
                calls = lf.read()
            # IPv4 table 100 still configured despite ip6tables-restore failure
            self.assertIn("blackhole default metric 1000 table 100", calls)
            # In mangle PREROUTING, UDP/TCP :53 to LAN_IP from LAN_IF and tailscale+ are marked 0x64/0xff BEFORE ru_zone
            ru_excl = "-A PREROUTING -i eth0 -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j MARK --set-xmark 0x64/0xff"
            ru_pos = calls.index(ru_excl)
            for iface in ("eth0", "tailscale+"):
                for proto in ("udp", "tcp"):
                    rule = f"-A PREROUTING -i {iface} -d 192.168.0.2 -p {proto} --dport 53 -j MARK --set-xmark 0x64/0xff"
                    self.assertIn(rule, calls)
                    self.assertLess(calls.index(rule), ru_pos, f"{rule} must appear BEFORE ru_zone exclusion")


class TestRoutingChecksAndTemplates(unittest.TestCase):
    def test_h1_xray_checks_ru_zone_without_ru_ips(self):
        msgs = []
        edits = []

        def fake_ipset_has(name, _ip):
            return name == "ru_zone"

        def fake_run_out(cmd, timeout=5):
            if cmd[:3] == ["ip", "route", "get"]:
                return "77.88.8.8 via 192.168.0.1 dev eth0 src 192.168.0.2"
            return ""

        with mock.patch.object(bot_ext, "q_dns", return_value="77.88.8.8"), \
             mock.patch.object(bot_ext, "_ipset_has", side_effect=fake_ipset_has), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "_run_out", side_effect=fake_run_out), \
             mock.patch.object(bot_ext, "_curl_head", return_value="HTTP/2 200"):
            bot_ext.xray(
                "ya.ru",
                lambda txt, inline_kb=None: msgs.append(txt) or 1,
                edit=lambda _mid, txt, inline_kb=None: edits.append(txt),
            )

        self.assertTrue(edits)
        self.assertIn("Напрямую (РФ)", edits[-1])
        self.assertNotIn("Внутри VPN", edits[-1])

    def test_m10_check_route_ipv6_missing_proc_if_inet6(self):
        with mock.patch("os.path.exists", side_effect=lambda p: False if p == "/proc/net/if_inet6" else os.path.exists(p)), \
             mock.patch.object(bot_ext, "_run_out") as m_run:
            res = bot_ext._check_route_ipv6("eth0", timeout=0.5)
        self.assertTrue(res["ok"])
        self.assertEqual(res["code"], "OK")
        self.assertEqual(res["detail"], "IPv6 отключён в ядре")
        m_run.assert_not_called()

    def test_l9_check_route_ru_rejects_vlan_prefix_collision(self):
        with mock.patch.object(bot_ext, "_run_out", return_value="77.88.8.8 via 192.168.10.1 dev eth0.10 src 192.168.10.2"):
            bad = bot_ext._check_route_ru("eth0")
        self.assertFalse(bad["ok"])
        with mock.patch.object(bot_ext, "_run_out", return_value="77.88.8.8 via 192.168.0.1 dev eth0 src 192.168.0.2"):
            good = bot_ext._check_route_ru("eth0")
        self.assertTrue(good["ok"])

    def test_vpn_route_p2p_xray_all_ipv6_wg0_and_iface_regex(self):
        with open(os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh"), encoding="utf-8") as f:
            vr = f.read()
        self.assertIn("^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$", vr)
        self.assertIn(
            "-A PREROUTING -p tcp -m multiport --dports 6881:6889,6969,51413,1337 -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j RETURN",
            vr,
        )
        self.assertIn(
            "-A VPN_FORWARD -p tcp -m multiport --dports 6881:6889,6969,51413,1337 -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j REJECT --reject-with tcp-reset",
            vr,
        )
        self.assertIn(
            "-A VPN_FORWARD -p udp -m multiport --dports 6881:6889,6969,51413,1337 -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j REJECT --reject-with icmp-port-unreachable",
            vr,
        )
        self.assertIn("-A VPN_INPUT6 -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", vr)
        self.assertIn("-A VPN_INPUT6 -i wg0 -j DROP", vr)
        self.assertIn("-A VPN_FORWARD6 -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", vr)
        self.assertIn("-A VPN_FORWARD6 -i wg0 -j DROP", vr)
        self.assertIn("iptables -w 5 -A FORWARD -j ACCEPT", vr)
        # Ensure P2P RETURN is after BYPASS_MAC and before REDIRECT :12345
        self.assertLess(vr.index('-A PREROUTING -i ${LAN_IF} -j BYPASS_MAC'), vr.index("6881:6889,6969,51413,1337 -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j RETURN"))
        self.assertLess(vr.index("6881:6889,6969,51413,1337 -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j RETURN"), vr.index("REDIRECT --to-ports 12345"))

    def test_vpn_route_sh_mac_filter_ru_preserve_and_agh_example_ratelimit(self):
        vr_path = os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh")
        with open(vr_path, encoding="utf-8") as f:
            vr = f.read()
        self.assertIn('m != "00:00:00:00:00:00"', vr)
        self.assertIn('m != "ff:ff:ff:ff:ff:ff"', vr)
        self.assertIn("substr(m, 2, 1) ~ /[02468ace]/", vr)
        self.assertIn('ru_entries=$(ipset -t list ru_zone', vr)
        self.assertIn('сохраняем текущий непустой ipset ru_zone', vr)

        bash_bin = shutil.which("bash") or r"C:\Program Files\Git\bin\bash.exe"
        if os.path.exists(bash_bin):
            awk_cmd = (
                "printf '00:00:00:00:00:00\\nff:ff:ff:ff:ff:ff\\n01:00:5e:00:00:01\\n"
                "33:33:00:00:00:01\\n02:aa:bb:cc:dd:ee\\nAA:BB:CC:11:22:33\\n' | "
                "awk '{sub(/#.*/, \"\"); gsub(/[[:space:]]/, \"\"); m=tolower($0); "
                "if (m ~ /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/ && m != \"00:00:00:00:00:00\" "
                "&& m != \"ff:ff:ff:ff:ff:ff\" && substr(m, 2, 1) ~ /[02468ace]/ && !seen[m]++) print m}'"
            )
            res = sp.run([bash_bin, "-c", awk_cmd], capture_output=True, text=True, timeout=5)
            self.assertEqual(res.returncode, 0)
            self.assertEqual(res.stdout.strip().splitlines(), ["02:aa:bb:cc:dd:ee", "aa:bb:cc:11:22:33"])

        ex_yaml = os.path.join(REPO_ROOT, "opt", "AdGuardHome", "AdGuardHome.example.yaml")
        if os.path.exists(ex_yaml):
            with open(ex_yaml, encoding="utf-8") as f:
                agh_ex = f.read()
            self.assertIn("ratelimit_subnet_len_ipv4: 32", agh_ex)
            self.assertNotIn("ratelimit_subnet_len_ipv4: 24", agh_ex)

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

    def test_vpn_route_flush_only_flag_contract(self):
        vr_path = os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh")
        with open(vr_path, encoding="utf-8", newline="") as f:
            vr = f.read()
        self.assertNotIn("\r\n", vr)
        self.assertIn("--flush-only) FLUSH_ONLY=1 ;;", vr)
        self.assertIn('if [ "$FLUSH_ONLY" -eq 0 ]; then', vr)
        flock_pos = vr.index("flock -w 30 -x 9")
        update_pos = vr.index('UPDATE_RU_ZONE:-0')
        swap_pos = vr.index("ipset swap ru_zone_new ru_zone")
        flush_only_block = 'if [ "$FLUSH_ONLY" -eq 1 ]; then\n    flush_transit_conntrack\n    exit 0\nfi'
        self.assertIn(flush_only_block, vr)
        self.assertLess(update_pos, flock_pos)
        self.assertLess(flock_pos, vr.index(flush_only_block))
        self.assertLess(vr.index(flush_only_block), swap_pos)

    def test_vpn_route_fwmark_mask_tailscale_output_killswitch_off_and_clean_wg(self):
        vr_path = os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh")
        with open(vr_path, encoding="utf-8", newline="") as f:
            vr = f.read()
        self.assertIn("ip rule add fwmark 0x64/0xff table 100 pref 5102", vr)
        self.assertNotIn("ip rule add fwmark 100 table 100 pref 5102", vr)
        self.assertIn("rules=$(ip -4 rule show 2>/dev/null || true)", vr)
        self.assertIn("grep -E 'fwmark 0x64 lookup 100([[:space:]]|$)' <<< \"$rules\" >/dev/null", vr)
        self.assertNotIn("ip -4 rule show 2>/dev/null | grep -qE", vr)
        self.assertIn("grep -cE 'fwmark 0x64/0xff lookup 100([[:space:]]|$)' <<< \"$rules\"", vr)
        self.assertIn(
            '-A OUTPUT -m mark ! --mark 255/0xff -m mark --mark 0/0xff0000 -p tcp --dport 443 -d ${ip} -j MARK --set-xmark 0x64/0xff',
            vr,
        )
        self.assertIn(
            '-A OUTPUT -m mark ! --mark 255/0xff -m mark --mark 0/0xff0000 -m set --match-set tg_ips dst -j MARK --set-xmark 0x64/0xff',
            vr,
        )
        self.assertIn('if [ ! -d "/sys/class/net/${LAN_IF}" ]; then', vr)
        self.assertIn("ERROR: ip6tables or ip6tables-restore not found; IPv6 firewall rules NOT applied!", vr)
        self.assertIn("timeout 5 conntrack", vr)
        self.assertIn("xargs -r -P 4 -n 1 timeout 5 conntrack -D -f ipv4 -d", vr)
        self.assertIn("_del_bounded iptables -w 5 -t nat -D POSTROUTING -j VPN_POSTROUTING", vr)
        # Ensure clean_wg writes SKIP_RU_DOWNLOAD=1 in PostUp
        raw_wg = "[Interface]\nPrivateKey = AAAA=\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = BBBB=\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n"
        cleaned = bot_ext.clean_wg(raw_wg)
        self.assertIn("PostUp = SKIP_RU_DOWNLOAD=1 /etc/wireguard/vpn-route.sh", cleaned)
        self.assertNotIn("PostUp = /etc/wireguard/vpn-route.sh", cleaned)
        # Ensure no VPN_OUTPUT6 was introduced
        self.assertNotIn("VPN_OUTPUT6", vr)


if __name__ == "__main__":
    unittest.main()
