import importlib.util
import ipaddress
import json
import os
import re
import struct
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

import bot_ext  # noqa: E402


def _load_pi_dash():
    spec = importlib.util.spec_from_file_location("pi_dash_portability_test", os.path.join(OPT_DIR, "pi-dash.py"))
    mod = importlib.util.module_from_spec(spec)
    with mock.patch.dict(os.environ, {"DASH_PIN": "test-pin-1234"}):
        spec.loader.exec_module(mod)
    return mod


def _build_ct_msg(src_ip, dst_ip, proto, sport, dport):
    def _nla(ntype, payload):
        pad = (4 - (len(payload) % 4)) % 4
        return struct.pack("=HH", 4 + len(payload), ntype) + payload + (b"\x00" * pad)

    ip_nested = _nla(1, bytes(int(x) for x in src_ip.split("."))) + _nla(2, bytes(int(x) for x in dst_ip.split(".")))
    proto_nested = (
        _nla(1, struct.pack("B", proto))
        + _nla(2, struct.pack("!H", sport))
        + _nla(3, struct.pack("!H", dport))
    )
    tuple_orig = _nla(0x8000 | 1, ip_nested) + _nla(0x8000 | 2, proto_nested)
    nfgen = struct.pack("=BBH", 2, 0, 0)
    body = nfgen + _nla(0x8000 | 1, tuple_orig)
    return struct.pack("=IHHII", 16 + len(body), (1 << 8) | 0, 0, 1, 0) + body


class TestBatch4InstallEnvAndNetwork(unittest.TestCase):
    def test_load_install_env_missing_and_present(self):
        with tempfile.TemporaryDirectory() as td:
            missing = os.path.join(td, "missing.env")
            with mock.patch.object(bot_ext, "INSTALL_ENV", missing):
                self.assertEqual(bot_ext.load_install_env(), {})

            present = os.path.join(td, "install.env")
            with open(present, "w", encoding="utf-8") as f:
                f.write("# comment\nLAN_IF=\"enp1s0\"\nGW_IP='10.0.5.1'\nVPNPI_PROFILE=standard\n")
            with mock.patch.object(bot_ext, "INSTALL_ENV", present):
                self.assertEqual(
                    bot_ext.load_install_env(),
                    {"LAN_IF": "enp1s0", "GW_IP": "10.0.5.1", "VPNPI_PROFILE": "standard"},
                )

    def test_lan_default_route_prefers_install_env(self):
        with mock.patch.object(bot_ext, "load_install_env", return_value={"LAN_IF": "enp2s0", "GW_IP": "10.10.0.1"}), \
             mock.patch.object(bot_ext, "_run_out") as m_run:
            self.assertEqual(bot_ext._lan_default_route(), ("enp2s0", "10.10.0.1"))
            m_run.assert_not_called()

        with mock.patch.object(bot_ext, "load_install_env", return_value={"LAN_IF": "enp2s0"}), \
             mock.patch.object(bot_ext, "_run_out", return_value="default via 10.10.0.254 dev enp2s0\n"):
            self.assertEqual(bot_ext._lan_default_route(), ("enp2s0", "10.10.0.254"))

    def test_get_lan_network_env_autodetect_and_fallback(self):
        # 1) Explicit LAN_CIDR from install.env
        with mock.patch.object(bot_ext, "load_install_env", return_value={"LAN_CIDR": "192.168.50.12/24"}):
            self.assertEqual(bot_ext.get_lan_network(), ipaddress.IPv4Network("192.168.50.0/24"))

        # 2) Autodetect from ip -4 -o addr show dev <lan_if>
        def fake_run_out(cmd, timeout=2):
            if cmd[:3] == ["ip", "-4", "route"]:
                return "default via 10.0.5.1 dev enp1s0\n"
            if cmd[:5] == ["ip", "-4", "-o", "addr", "show"]:
                return "2: enp1s0    inet 10.0.5.2/24 brd 10.0.5.255 scope global enp1s0\n"
            return ""

        with mock.patch.object(bot_ext, "load_install_env", return_value={}), \
             mock.patch.object(bot_ext, "_run_out", side_effect=fake_run_out):
            self.assertEqual(bot_ext.get_lan_network(), ipaddress.IPv4Network("10.0.5.0/24"))

        # 3) Fallback to 192.168.0.0/24 when everything is empty/invalid
        with mock.patch.object(bot_ext, "load_install_env", return_value={"LAN_CIDR": "not-a-cidr", "GW_IP": "bad"}), \
             mock.patch.object(bot_ext, "_lan_default_route", return_value=("eth0", "")), \
             mock.patch.object(bot_ext, "_run_out", return_value=""):
            self.assertEqual(bot_ext.get_lan_network(), ipaddress.IPv4Network("192.168.0.0/24"))

    def test_get_net_top_works_on_non_default_subnet(self):
        buf = b"".join([
            _build_ct_msg("10.0.5.42", "1.1.1.1", 6, 50001, 443),
            _build_ct_msg("10.0.5.42", "8.8.8.8", 17, 50002, 53),
            _build_ct_msg("10.0.5.1", "8.8.8.8", 6, 50003, 443),   # gateway excluded
            _build_ct_msg("192.168.0.10", "1.1.1.1", 6, 50004, 443),  # outside 10.0.5.0/24
            struct.pack("=IHHII", 16, 3, 0, 1, 0),  # NLMSG_DONE
        ])
        flows, done = bot_ext._parse_conntrack_netlink_msgs(buf)
        self.assertTrue(done)

        def fake_run_out(cmd, timeout=2):
            if cmd[:5] == ["ip", "-4", "-o", "addr", "show"]:
                return "2: enp1s0    inet 10.0.5.2/24 brd 10.0.5.255 scope global enp1s0\n"
            return ""

        with mock.patch.object(bot_ext, "load_install_env", return_value={"LAN_CIDR": "10.0.5.0/24"}), \
             mock.patch.object(bot_ext, "_lan_default_route", return_value=("enp1s0", "10.0.5.1")), \
             mock.patch.object(bot_ext, "_run_out", side_effect=fake_run_out), \
             mock.patch.object(bot_ext, "_dump_conntrack_flows", return_value=flows), \
             mock.patch.object(bot_ext, "load_devices", return_value={"00:11:22:33:44:55": {"name": "MiniPC", "ip": "10.0.5.42"}}), \
             mock.patch.object(bot_ext, "_read_agh_leases", return_value={}), \
             mock.patch.object(bot_ext, "read_ip_neigh", return_value=[{"mac": "00:11:22:33:44:55", "ip": "10.0.5.42", "online": True}]), \
             mock.patch.object(bot_ext, "get_bypass_macs", return_value=set()):
            top = bot_ext.get_net_top(limit=10)
        self.assertEqual(len(top), 1)
        self.assertEqual(top[0]["ip"], "10.0.5.42")
        self.assertEqual(top[0]["name"], "MiniPC")
        self.assertEqual(top[0]["total"], 2)

    def test_get_xray_temp_gomemlimit_profiles_and_validation(self):
        with mock.patch.object(bot_ext, "load_install_env", return_value={}):
            self.assertEqual(bot_ext.get_xray_temp_gomemlimit(), "24MiB")
        with mock.patch.object(bot_ext, "load_install_env", return_value={"VPNPI_PROFILE": "low-mem"}):
            self.assertEqual(bot_ext.get_xray_temp_gomemlimit(), "24MiB")
        with mock.patch.object(bot_ext, "load_install_env", return_value={"VPNPI_PROFILE": "standard"}):
            self.assertEqual(bot_ext.get_xray_temp_gomemlimit(), "64MiB")
        with mock.patch.object(bot_ext, "load_install_env", return_value={"XRAY_TEMP_GOMEMLIMIT": "128MiB"}):
            self.assertEqual(bot_ext.get_xray_temp_gomemlimit(), "128MiB")
        for bad in ("0MiB", "99999MiB", "24MB", "abc", "32MiB;rm"):
            with mock.patch.object(bot_ext, "load_install_env", return_value={"XRAY_TEMP_GOMEMLIMIT": bad, "VPNPI_PROFILE": "low-mem"}):
                self.assertEqual(bot_ext.get_xray_temp_gomemlimit(), "24MiB", bad)
            with mock.patch.object(bot_ext, "load_install_env", return_value={"XRAY_TEMP_GOMEMLIMIT": bad, "VPNPI_PROFILE": "standard"}):
                self.assertEqual(bot_ext.get_xray_temp_gomemlimit(), "64MiB", bad)


class TestBatch4HardwareDecoupling(unittest.TestCase):

    def test_read_cpu_temp_c_hwmon_priority_and_label(self):
        files = {
            "/sys/class/hwmon/hwmon0/name": "acpitz\n",
            "/sys/class/hwmon/hwmon0/temp1_input": "39000\n",
            "/sys/class/hwmon/hwmon1/name": "k10temp\n",
            "/sys/class/hwmon/hwmon1/temp1_input": "48500\n",
            "/sys/class/hwmon/hwmon1/temp1_label": "Tccd1\n",
            "/sys/class/hwmon/hwmon1/temp2_input": "54200\n",
            "/sys/class/hwmon/hwmon1/temp2_label": "Tctl\n",
        }
        orig_isdir = os.path.isdir
        orig_isfile = os.path.isfile
        orig_glob = bot_ext.glob.glob
        orig_open = open

        def _norm(p):
            return str(p).replace("\\", "/")

        def fake_isdir(p):
            np = _norm(p)
            return np == "/sys/class/hwmon" if np.startswith("/sys/") else orig_isdir(p)

        def fake_isfile(p):
            np = _norm(p)
            return np in files if np.startswith("/sys/") else orig_isfile(p)

        def fake_glob(pat):
            np = _norm(pat)
            if np == "/sys/class/hwmon/hwmon*":
                return ["/sys/class/hwmon/hwmon0", "/sys/class/hwmon/hwmon1"]
            if np == "/sys/class/hwmon/hwmon1/temp*_input":
                return ["/sys/class/hwmon/hwmon1/temp1_input", "/sys/class/hwmon/hwmon1/temp2_input"]
            if np == "/sys/class/hwmon/hwmon0/temp*_input":
                return ["/sys/class/hwmon/hwmon0/temp1_input"]
            return orig_glob(pat)

        def fake_open(p, *a, **kw):
            np = _norm(p)
            if np in files:
                import io
                return io.StringIO(files[np])
            return orig_open(p, *a, **kw)

        with mock.patch("os.path.isdir", side_effect=fake_isdir), \
             mock.patch("os.path.isfile", side_effect=fake_isfile), \
             mock.patch.object(bot_ext.glob, "glob", side_effect=fake_glob), \
             mock.patch("builtins.open", side_effect=fake_open):
            self.assertEqual(bot_ext.read_cpu_temp_c(), 54.2)

    def test_read_cpu_temp_c_coretemp_package_label(self):
        files = {
            "/sys/class/hwmon/hwmon0/name": "coretemp\n",
            "/sys/class/hwmon/hwmon0/temp1_input": "46000\n",
            "/sys/class/hwmon/hwmon0/temp1_label": "Core 1\n",
            "/sys/class/hwmon/hwmon0/temp2_input": "51000\n",
            "/sys/class/hwmon/hwmon0/temp2_label": "Package id 0\n",
        }

        def _norm(p):
            return str(p).replace("\\", "/")

        def fake_open(p, *a, **kw):
            import io
            return io.StringIO(files[_norm(p)])

        with mock.patch("os.path.isdir", side_effect=lambda p: _norm(p) == "/sys/class/hwmon"), \
             mock.patch("os.path.isfile", side_effect=lambda p: _norm(p) in files), \
             mock.patch.object(bot_ext.glob, "glob", side_effect=lambda pat: (
                 ["/sys/class/hwmon/hwmon0"] if _norm(pat) == "/sys/class/hwmon/hwmon*"
                 else ["/sys/class/hwmon/hwmon0/temp1_input", "/sys/class/hwmon/hwmon0/temp2_input"]
             )), \
             mock.patch("builtins.open", side_effect=fake_open):
            self.assertEqual(bot_ext.read_cpu_temp_c(), 51.0)

    def test_read_cpu_temp_c_thermal_fallback_and_range_filter(self):
        files = {
            "/sys/class/thermal/thermal_zone0/type": "acpitz\n",
            "/sys/class/thermal/thermal_zone0/temp": "33000\n",
            "/sys/class/thermal/thermal_zone1/type": "x86_pkg_temp\n",
            "/sys/class/thermal/thermal_zone1/temp": "49500\n",
        }

        def _norm(p):
            return str(p).replace("\\", "/")

        def fake_open(p, *a, **kw):
            import io
            return io.StringIO(files[_norm(p)])

        with mock.patch("os.path.isdir", side_effect=lambda p: _norm(p) == "/sys/class/thermal"), \
             mock.patch("os.path.isfile", side_effect=lambda p: _norm(p) in files), \
             mock.patch.object(bot_ext.glob, "glob", side_effect=lambda pat: (
                 ["/sys/class/thermal/thermal_zone0", "/sys/class/thermal/thermal_zone1"]
                 if _norm(pat) == "/sys/class/thermal/thermal_zone*" else []
             )), \
             mock.patch("builtins.open", side_effect=fake_open):
            self.assertEqual(bot_ext.read_cpu_temp_c(), 49.5)

        # Out-of-range values rejected
        bad_files = {
            "/sys/class/thermal/thermal_zone0/type": "x86_pkg_temp\n",
            "/sys/class/thermal/thermal_zone0/temp": "200000\n",
        }
        with mock.patch("os.path.isdir", side_effect=lambda p: _norm(p) == "/sys/class/thermal"), \
             mock.patch("os.path.isfile", side_effect=lambda p: _norm(p) in bad_files), \
             mock.patch.object(bot_ext.glob, "glob", side_effect=lambda pat: (
                 ["/sys/class/thermal/thermal_zone0"] if _norm(pat) == "/sys/class/thermal/thermal_zone*" else []
             )), \
             mock.patch("builtins.open", side_effect=lambda p, *a, **kw: __import__("io").StringIO(bad_files[_norm(p)])):
            self.assertIsNone(bot_ext.read_cpu_temp_c())

    def test_detect_device_model_precedence_and_dmi_filter(self):
        # 1) DEVICE_MODEL in install.env wins
        with mock.patch.object(bot_ext, "load_install_env", return_value={"DEVICE_MODEL": "Orange Pi Zero 3"}):
            self.assertEqual(bot_ext.detect_device_model(), "Orange Pi Zero 3")

        # 2) /proc/device-tree/model strips NUL bytes
        with mock.patch.object(bot_ext, "load_install_env", return_value={}), \
             mock.patch("os.path.isfile", side_effect=lambda p: p == "/proc/device-tree/model"), \
             mock.patch("builtins.open", side_effect=lambda p, *a, **kw: __import__("io").BytesIO(b"Orange Pi 5\x00")):
            self.assertEqual(bot_ext.detect_device_model(), "Orange Pi 5")

        # 3) DMI junk skipped -> falls back to hostname
        with mock.patch.object(bot_ext, "load_install_env", return_value={}), \
             mock.patch("os.path.isfile", side_effect=lambda p: p == "/sys/devices/virtual/dmi/id/product_name"), \
             mock.patch("builtins.open", side_effect=lambda p, *a, **kw: __import__("io").StringIO("To Be Filled By O.E.M.\n")), \
             mock.patch.object(bot_ext.socket, "gethostname", return_value="gw-box"):
            self.assertEqual(bot_ext.detect_device_model(), "gw-box")

        # 4) Empty hostname -> fallback "Linux Gateway"
        with mock.patch.object(bot_ext, "load_install_env", return_value={}), \
             mock.patch("os.path.isfile", return_value=False), \
             mock.patch.object(bot_ext.socket, "gethostname", return_value=""):
            self.assertEqual(bot_ext.detect_device_model(), "Linux Gateway")

    def test_pi_dash_dynamic_title_csp_and_xray_device_header(self):
        with mock.patch.object(bot_ext, "load_install_env", return_value={"DEVICE_MODEL": "AMD <MiniPC>"}):
            dash = _load_pi_dash()
        self.assertIn("<title>vpnpi · AMD &lt;MiniPC&gt;</title>", dash.P)
        self.assertIn("<title>vpnpi</title>", dash.P_DEMO)
        self.assertNotIn("AMD", dash.P_DEMO)
        self.assertNotIn("Pi Zero 2W", dash.P)
        self.assertNotIn("__VPNPI_TITLE__", dash.P)
        self.assertTrue(dash.DASH_REQUIRE_AUTH_GET)
        # Missing DEVICE_MODEL/DT/DMI must NOT leak socket.gethostname()
        with mock.patch.object(bot_ext, "load_install_env", return_value={}), \
             mock.patch("os.path.isfile", return_value=False), \
             mock.patch.object(bot_ext.socket, "gethostname", return_value="secret-host-name"):
            dash_nohost = _load_pi_dash()
        self.assertIn("<title>vpnpi</title>", dash_nohost.P)
        self.assertNotIn("secret-host-name", dash_nohost.P)
        self.assertNotIn("secret-host-name", dash_nohost.P_DEMO)

        seen_headers = []

        def fake_fetch(url, user_agent=None, extra_headers=None):
            seen_headers.append((user_agent, extra_headers))
            return False, "timeout"

        with mock.patch.object(bot_ext, "_fetch_sub_text", side_effect=fake_fetch):
            bot_ext._fetch_sub_nodes("https://sub.example/feed", {})
        happ_calls = [h for ua, h in seen_headers if ua and "Happ" in ua and h]
        self.assertTrue(happ_calls or len(seen_headers) >= 1)
        for _, hdrs in seen_headers:
            if hdrs:
                self.assertEqual(hdrs.get("x-device-model"), "Linux")
                self.assertNotIn("RaspberryPi", str(hdrs))

    def test_vcgencmd_skipped_when_missing_from_path(self):
        sent = []
        with mock.patch.object(bot_ext.shutil, "which", return_value=None), \
             mock.patch.object(bot_ext, "gateway_ok", return_value=True), \
             mock.patch.object(bot_ext, "wg_ok", return_value=True), \
             mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
             mock.patch.object(bot_ext, "_run_out", return_value="") as m_run:
            bot_ext.diag(lambda t, **_kw: sent.append(t))
        self.assertIn("Питание: Н/Д", sent[-1])
        for c in m_run.call_args_list:
            self.assertNotEqual(c.args[0][0], "vcgencmd")

        dash = _load_pi_dash()
        with dash._cache_lock:
            dash._cache["ts"] = -999.0
            dash._cache["pw"] = "ОК"
        with mock.patch.object(dash.shutil, "which", return_value=None), \
             mock.patch.object(dash.sp, "run") as m_sp, \
             mock.patch.object(dash, "get_temp", return_value=40.0), \
             mock.patch.object(dash, "get_uptime", return_value="1 д"), \
             mock.patch.object(dash, "get_mem", return_value=("MEM", "100", "1024", 10.0)), \
             mock.patch.object(dash, "get_conntrack", return_value="5"), \
             mock.patch.object(bot_ext, "_run_out", return_value=""), \
             mock.patch.object(bot_ext, "load_devices", return_value={}), \
             mock.patch.object(bot_ext, "read_ip_neigh", return_value=[]):
            dash.refresh_cache()
            snap = dash.dat()
        self.assertEqual(snap["pw"], "Н/Д")
        for c in m_sp.call_args_list:
            self.assertNotEqual(c.args[0][0], "vcgencmd")


class TestBatch4ConfigsAndScripts(unittest.TestCase):

    def test_vpn_route_sh_safe_env_parser_and_usb_autosuspend(self):
        with open(os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh"), encoding="utf-8") as f:
            sh = f.read()
        self.assertIn("_load_install_env()", sh)
        self.assertIn("/etc/vpnpi/install.env", sh)
        self.assertIn("while IFS='=' read -r k v", sh)
        self.assertIsNone(re.search(r"^\s*(source|\.)\s+.*install\.env", sh, re.M))
        self.assertIn('grep -q \'/usb\' <<< "$(readlink -f "/sys/class/net/${LAN_IF}/device" 2>/dev/null || true)"', sh)
        self.assertIn("autosuspend", sh)

    def test_watchdog_dropin_and_sysctl_split(self):
        self.assertFalse(os.path.exists(os.path.join(REPO_ROOT, "etc", "systemd", "system.conf")))

        with open(os.path.join(REPO_ROOT, "etc", "systemd", "system.conf.d", "10-watchdog.conf"), encoding="utf-8") as f:
            wd = f.read()
        self.assertIn("RuntimeWatchdogSec=15s", wd)
        self.assertNotIn("RebootWatchdogSec", wd)

        with open(os.path.join(REPO_ROOT, "etc", "sysctl.d", "98-low-mem.conf"), encoding="utf-8") as f:
            lm = f.read()
        self.assertIn("vm.min_free_kbytes = 16384", lm)
        self.assertIn("vm.swappiness = 100", lm)
        self.assertIn("vm.page-cluster = 0", lm)

        with open(os.path.join(REPO_ROOT, "etc", "sysctl.d", "99-net-tune.conf"), encoding="utf-8") as f:
            nt = f.read()
        self.assertNotIn("vm.swappiness", nt)
        self.assertNotIn("vm.page-cluster", nt)

    def test_restore_sh_allowlist_and_keep_network(self):
        with open(os.path.join(REPO_ROOT, "restore.sh"), encoding="utf-8") as f:
            rsh = f.read()
        for expected in (
            "etc/vpnpi/install.env",
            "etc/netplan/",
            "etc/systemd/network/",
            "etc/network/interfaces",
            "etc/network/interfaces.d/",
            "etc/systemd/system.conf.d/10-watchdog.conf",
            "etc/sysctl.d/98-low-mem.conf",
            "command -v nmcli",
            "command -v netplan",
            "command -v networkctl",
        ):
            self.assertIn(expected, rsh)

    def test_service_files_use_env_ipset_and_install_env_example(self):
        for svc in ("AdGuardHome.service", "xray-ai.service"):
            with open(os.path.join(REPO_ROOT, "etc", "systemd", "system", svc), encoding="utf-8") as f:
                txt = f.read()
            self.assertNotIn("/usr/sbin/ipset", txt)
            self.assertIn("/bin/sh -c 'ipset list -t ", txt)
            self.assertIn(" || ipset create ", txt)

        with open(os.path.join(REPO_ROOT, "etc", "vpnpi", "install.env.example"), encoding="utf-8") as f:
            ex = f.read()
        for key in ("LAN_IF=", "GW_IP=", "LAN_IP=", "LAN_CIDR=", "VPNPI_PROFILE=low-mem", "XRAY_TEMP_GOMEMLIMIT=24MiB", "DEVICE_MODEL="):
            self.assertIn(key, ex)

    def test_pi_dash_network_helpers_use_install_env(self):
        dash = _load_pi_dash()
        with mock.patch.object(bot_ext, "load_install_env", return_value={"LAN_IF": "enp3s0", "GW_IP": "10.20.30.1"}), \
             mock.patch.object(dash, "_ping_once", return_value=1.2) as m_ping, \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(dash, "_wg_iface_present", return_value=False):
            dash.probe_pings()
        self.assertEqual(m_ping.call_args_list[0].args[0], "10.20.30.1")

        seen_neigh = []
        with mock.patch.object(bot_ext, "load_install_env", return_value={"LAN_IF": "enp3s0", "GW_IP": "10.20.30.1"}), \
             mock.patch.object(bot_ext, "read_ip_neigh", side_effect=lambda **kw: seen_neigh.append(kw) or [{"ip": "10.20.30.1", "mac": "aa:bb:cc:dd:ee:01"}]):
            self.assertEqual(dash._get_gateway_mac(refresh=False), "aa:bb:cc:dd:ee:01")
        self.assertEqual(seen_neigh[0]["lan_if"], "enp3s0")
        self.assertEqual(seen_neigh[0]["gw_ip"], "10.20.30.1")

    def test_restore_sh_interfaces_d_pattern_and_keep_network_skips_reloads(self):
        with open(os.path.join(REPO_ROOT, "restore.sh"), encoding="utf-8") as f:
            rsh = f.read()
        self.assertIn(r're.compile(r"^etc/network/interfaces\.d/[A-Za-z0-9._-]+$")', rsh)
        self.assertIn('if np.startswith("etc/systemd/network/"):\n        return False', rsh)
        marker = 'if [ "$KEEP_NETWORK" -eq 0 ]; then\n    if [ -d /etc/NetworkManager/system-connections ]; then'
        self.assertIn(marker, rsh)
        after_marker = rsh.split(marker, 1)[1]
        keep_block, rest = after_marker.split("\nfi\n", 1)
        self.assertIn("nmcli connection reload", keep_block)
        self.assertIn("netplan apply", keep_block)
        self.assertIn("networkctl reload", keep_block)
        before_marker = rsh.split(marker, 1)[0]
        for cmd in ("nmcli connection reload", "netplan apply", "networkctl reload"):
            self.assertNotIn(cmd, before_marker)
            self.assertNotIn(cmd, rest)


class TestPiDashTempNull(unittest.TestCase):
    def test_dat_returns_none_when_temp_unavailable(self):
        dash = _load_pi_dash()
        with mock.patch.object(bot_ext, "read_cpu_temp_c", return_value=None), \
             mock.patch.object(dash, "get_uptime", return_value="1m"), \
             mock.patch.object(dash, "_read_mem_metrics", return_value=(100, 50, 50, 0, 50, 0, 0, 0, 50.0)), \
             mock.patch.object(dash, "get_conntrack", return_value="0"), \
             mock.patch.object(dash, "_trigger_cache_refresh_bg"):
            snap = dash.dat()
        self.assertIsNone(snap["t"])
        self.assertIn('"t": null', json.dumps(snap))


class TestFastOutboundPlaceholderDetection(unittest.TestCase):
    def _fast_cfg(self, address, uid, proto="vless"):
        return {
            "outbounds": [
                {
                    "tag": "fast",
                    "protocol": proto,
                    "settings": {
                        "address": address,
                        "port": 443,
                        "id": uid,
                        "encryption": "none",
                    },
                }
            ]
        }

    def test_example_config_fast_is_not_configured(self):
        ex_path = os.path.join(REPO_ROOT, "etc", "xray", "config.example.json")
        with mock.patch.object(bot_ext, "XRAY_CFG", ex_path):
            self.assertIs(bot_ext.ai_fast_exists(), False)
            self.assertEqual(bot_ext.ai_fast_summary(), "не выбран (fallback на best)")

    def test_placeholder_variants_return_false_and_real_nodes_return_true(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_p = os.path.join(td, "config.json")
            bad_cases = [
                self._fast_cfg("YOUR_FAST_SERVER_IP_OR_HOST", "11111111-2222-3333-4444-555555555555"),
                self._fast_cfg("CHANGE_ME", "11111111-2222-3333-4444-555555555555"),
                self._fast_cfg("<server-ip>", "11111111-2222-3333-4444-555555555555"),
                self._fast_cfg("example.com", "11111111-2222-3333-4444-555555555555"),
                self._fast_cfg("fast.example.com", "11111111-2222-3333-4444-555555555555"),
                self._fast_cfg("203.0.113.10", "00000000-0000-0000-0000-000000000000"),
                self._fast_cfg("203.0.113.10", "YOUR_UUID"),
                self._fast_cfg("203.0.113.10", "CHANGE_ME"),
                self._fast_cfg("203.0.113.10", "<uuid>"),
                self._fast_cfg("", "11111111-2222-3333-4444-555555555555"),
                self._fast_cfg("203.0.113.10", ""),
                {"outbounds": [{"tag": "fast", "protocol": "vless", "settings": {}}]},
                {"outbounds": [{"tag": "fast"}]},
            ]
            for cfg in bad_cases:
                with open(cfg_p, "w", encoding="utf-8") as f:
                    json.dump(cfg, f)
                with mock.patch.object(bot_ext, "XRAY_CFG", cfg_p):
                    self.assertIs(bot_ext.ai_fast_exists(), False, msg=cfg)

            good_cases = [
                self._fast_cfg("203.0.113.10", "11111111-2222-3333-4444-555555555555"),
                self._fast_cfg("node1.provider.net", "11111111-2222-3333-4444-555555555555"),
                self._fast_cfg("10.0.0.3", "u"),
            ]
            for cfg in good_cases:
                with open(cfg_p, "w", encoding="utf-8") as f:
                    json.dump(cfg, f)
                with mock.patch.object(bot_ext, "XRAY_CFG", cfg_p):
                    self.assertIs(bot_ext.ai_fast_exists(), True, msg=cfg)


if __name__ == "__main__":
    unittest.main()
