import copy
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

os.environ.setdefault("TG_BOT_TOKEN", "123456:TEST_TOKEN")
os.environ.setdefault("TG_ADMIN_ID", "99999999")

import bot_ext  # noqa: E402


def _load_tg_bot():
    path = os.path.join(OPT_DIR, "tg-bot.py")
    spec = importlib.util.spec_from_file_location("tg_bot_fast_dev_mod", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tg_bot = _load_tg_bot()


def _write_file_simple(path, content, mode=0o644, root_own=True):
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def _mk_node(rem, addr, port=443, net="tcp", sec="reality"):
    return {
        "remark": rem,
        "address": addr,
        "sni": "example.com",
        "outbound": {
            "protocol": "vless",
            "settings": {"address": addr, "port": port, "id": "u", "encryption": "none"},
            "streamSettings": {"network": net, "security": sec},
        },
    }


class TestFastTgScan(unittest.TestCase):
    def test_fast_tg_scan_checks_only_tg_skips_limited_and_exits_early(self):
        # 12 unlimited nodes across 2 batches of 6, plus 2 limited nodes.
        # Batch 1 gives 4 live nodes across 2 distinct addresses -> must exit early before batch 2!
        nodes = [
            _mk_node("🇩🇪 Белые списки #1", "9.9.9.1"),
            _mk_node("🇪🇪 Эстония 1", "1.1.1.1"),
            _mk_node("🇪🇪 Эстония 2", "1.1.1.2"),
            _mk_node("🇫🇮 Финляндия 1", "2.2.2.1"),
            _mk_node("🇫🇮 Финляндия 2", "2.2.2.2"),
            _mk_node("🇩🇪 Германия 1", "3.3.3.1"),
            _mk_node("🇩🇪 Германия 2", "3.3.3.2"),
            # Second batch (should NOT be reached because batch 1 finds >=4 live on >=2 hosts)
            _mk_node("🇳🇱 Нидерланды 1", "4.4.4.1"),
            _mk_node("🇳🇱 Нидерланды 2", "4.4.4.2"),
            _mk_node("🇫🇷 Франция 1", "5.5.5.1"),
            _mk_node("🇫🇷 Франция 2", "5.5.5.2"),
            _mk_node("🇪🇸 Испания 1", "6.6.6.1"),
            _mk_node("🇪🇸 Испания 2", "6.6.6.2"),
            _mk_node("🇩🇪 WL #2", "9.9.9.2"),
        ]
        batch_calls = []

        def fake_start(obs, gomemlimit="24MiB"):
            self.assertEqual(gomemlimit, "24MiB")
            batch_calls.append([ob["tag"] for ob in obs])
            proc = mock.Mock()
            proc.poll.return_value = None
            return proc, "/run/xray-probe-tg.json", [(ob["tag"], 22000 + i) for i, ob in enumerate(obs)]

        probed_urls = []

        def fake_curl_head(url, proxy_url=None, timeout=7, **_kw):
            probed_urls.append((url, timeout))
            port = int(proxy_url.rsplit(":", 1)[1])
            idx = port - 22000
            if idx in (0, 1, 2, 3):
                return ("200", "", 50 + idx * 10)
            return ("000", "", 4000)

        with open(os.path.join(REPO_ROOT, "etc", "xray", "config.example.json"), encoding="utf-8") as f:
            base_cfg = json.load(f)
        best_before = copy.deepcopy(next(ob for ob in base_cfg["outbounds"] if ob.get("tag") == "best"))

        installed_capture = {}

        def fake_install_tg(cands):
            installed_capture["cands"] = cands
            # Simulate ai_install_tg_candidates NOT touching best
            return True, "TG-пул обновлён"

        with mock.patch.object(bot_ext, "load_env_file", return_value={"AI_SUB_URL": "https://sub.example/1"}), \
             mock.patch.object(bot_ext, "cleanup_stale_probe_files"), \
             mock.patch.object(bot_ext, "_fetch_sub_nodes", return_value=(True, nodes, "")), \
             mock.patch.object(bot_ext, "_save_sub_fingerprint"), \
             mock.patch.object(bot_ext, "_filter_valid_xray_batch", side_effect=lambda b: b), \
             mock.patch.object(bot_ext, "_start_temp_xray", side_effect=fake_start), \
             mock.patch.object(bot_ext, "_stop_temp_xray"), \
             mock.patch.object(bot_ext, "probe_node_quality", side_effect=AssertionError("Must not call probe_node_quality")), \
             mock.patch.object(bot_ext, "_curl_head_probe", side_effect=fake_curl_head), \
             mock.patch.object(bot_ext, "ai_install_tg_candidates", side_effect=fake_install_tg) as m_inst:
            ok, summary, installed, elapsed = bot_ext.ai_scan_tg_fast()

        self.assertTrue(ok)
        self.assertGreaterEqual(elapsed, 0.0)
        # Only 1 batch of 12 unlimited nodes must have run (early exit before batch 2 and before limited nodes)
        self.assertEqual(len(batch_calls), 1)
        self.assertEqual(len(batch_calls[0]), 12)
        self.assertTrue(all(u == "https://api.telegram.org/" and t == 3 for u, t in probed_urls))
        m_inst.assert_called_once()
        self.assertEqual(len(installed), 2)
        self.assertFalse(any(c["limited"] for c in installed))
        self.assertEqual(installed[0]["tag"], "tg1")
        self.assertEqual(installed[1]["tag"], "tg2")
        self.assertIn("tg1", summary)
        # Best untouched check
        self.assertEqual(next(ob for ob in base_cfg["outbounds"] if ob.get("tag") == "best"), best_before)

    def test_fast_tg_scan_phase2_runs_only_when_phase1_finds_zero_live(self):
        # Case A: Phase 1 finds 1 live unlimited node -> Phase 2 must NOT run!
        nodes_one = [
            _mk_node("🇪🇪 Эстония", "1.1.1.1"),
            _mk_node("🇩🇪 Белые списки #1", "9.9.9.1"),
        ]
        seen_obs_a = []

        def start_a(obs, gomemlimit="24MiB"):
            seen_obs_a.append(len(obs))
            p = mock.Mock()
            p.poll.return_value = None
            return p, "/run/xray-probe-a.json", [(ob["tag"], 23000 + i) for i, ob in enumerate(obs)]

        with mock.patch.object(bot_ext, "load_env_file", return_value={"AI_SUB_URL": "https://sub.example/1"}), \
             mock.patch.object(bot_ext, "cleanup_stale_probe_files"), \
             mock.patch.object(bot_ext, "_fetch_sub_nodes", return_value=(True, nodes_one, "")), \
             mock.patch.object(bot_ext, "_save_sub_fingerprint"), \
             mock.patch.object(bot_ext, "_filter_valid_xray_batch", side_effect=lambda b: b), \
             mock.patch.object(bot_ext, "_start_temp_xray", side_effect=start_a), \
             mock.patch.object(bot_ext, "_stop_temp_xray"), \
             mock.patch.object(bot_ext, "_curl_head_probe", return_value=("200", "", 80)), \
             mock.patch.object(bot_ext, "ai_install_tg_candidates", return_value=(True, "OK")):
            ok_a, _, inst_a, _ = bot_ext.ai_scan_tg_fast()

        self.assertTrue(ok_a)
        self.assertEqual(seen_obs_a, [1])
        self.assertEqual(len(inst_a), 1)
        self.assertFalse(inst_a[0]["limited"])

        # Case B: Phase 1 finds 0 live nodes -> Phase 2 checks limited nodes as fallback!
        nodes_fallback = [
            _mk_node("🇪🇪 Эстония", "1.1.1.1"),
            _mk_node("🇩🇪 Белые списки #1", "9.9.9.1"),
            _mk_node("🇫🇮 WL #2", "9.9.9.2"),
        ]
        phase_batches = []

        def start_b(obs, gomemlimit="24MiB"):
            phase_batches.append(len(obs))
            p = mock.Mock()
            p.poll.return_value = None
            base_port = 24000 if len(phase_batches) == 1 else 25000
            return p, "/run/xray-probe-b.json", [(ob["tag"], base_port + i) for i, ob in enumerate(obs)]

        def head_b(url, proxy_url=None, **_kw):
            if proxy_url.startswith("socks5h://127.0.0.1:24"):
                return ("000", "", 4000)
            return ("302", "", 65)

        with mock.patch.object(bot_ext, "load_env_file", return_value={"AI_SUB_URL": "https://sub.example/1"}), \
             mock.patch.object(bot_ext, "cleanup_stale_probe_files"), \
             mock.patch.object(bot_ext, "_fetch_sub_nodes", return_value=(True, nodes_fallback, "")), \
             mock.patch.object(bot_ext, "_save_sub_fingerprint"), \
             mock.patch.object(bot_ext, "_filter_valid_xray_batch", side_effect=lambda b: b), \
             mock.patch.object(bot_ext, "_start_temp_xray", side_effect=start_b), \
             mock.patch.object(bot_ext, "_stop_temp_xray"), \
             mock.patch.object(bot_ext, "_curl_head_probe", side_effect=head_b), \
             mock.patch.object(bot_ext, "ai_install_tg_candidates", return_value=(True, "OK")):
            ok_b, _, inst_b, _ = bot_ext.ai_scan_tg_fast()

        self.assertTrue(ok_b)
        self.assertEqual(phase_batches, [1, 2])
        self.assertEqual(len(inst_b), 2)
        self.assertTrue(all(c["limited"] for c in inst_b))

    def test_fast_tg_scan_prioritizes_reality_and_interleaves_sources(self):
        # AI subscription has xhttp/tls and 1 deprecated grpc/reality; PL subscription has tcp/reality.
        # Priority must be: tcp/reality -> non-gRPC reality -> non-gRPC others (xhttp/tls) -> grpc (demoted).
        ai_nodes = [
            _mk_node("AI-xhttp-1", "10.0.1.1", net="xhttp", sec="tls"),
            _mk_node("AI-xhttp-2", "10.0.1.2", net="xhttp", sec="tls"),
            _mk_node("AI-grpc-real", "10.0.2.1", net="grpc", sec="reality"),
            _mk_node("AI-tcp-real", "10.0.3.1", net="tcp", sec="reality"),
        ]
        pl_nodes = [
            _mk_node("PL-tcp-real-1", "20.0.1.1", net="tcp", sec="reality"),
            _mk_node("PL-tcp-real-2", "20.0.1.2", net="tcp", sec="reality"),
            _mk_node("PL-xhttp-1", "20.0.2.1", net="xhttp", sec="tls"),
        ]
        tested_order = []

        def fake_fetch(url, _env):
            if "ai" in url:
                return True, ai_nodes, ""
            return True, pl_nodes, ""

        def fake_start(obs, gomemlimit="24MiB"):
            for ob in obs:
                tested_order.append(ob["settings"]["address"])
            p = mock.Mock()
            p.poll.return_value = None
            return p, "/run/xray-probe-prio.json", [(ob["tag"], 26000 + i) for i, ob in enumerate(obs)]

        with mock.patch.object(bot_ext, "load_env_file", return_value={"AI_SUB_URL_AI": "https://sub.example/ai", "AI_SUB_URL_PL": "https://sub.example/pl"}), \
             mock.patch.object(bot_ext, "cleanup_stale_probe_files"), \
             mock.patch.object(bot_ext, "_fetch_sub_nodes", side_effect=fake_fetch), \
             mock.patch.object(bot_ext, "_save_sub_fingerprint"), \
             mock.patch.object(bot_ext, "_filter_valid_xray_batch", side_effect=lambda b: b), \
             mock.patch.object(bot_ext, "_start_temp_xray", side_effect=fake_start), \
             mock.patch.object(bot_ext, "_stop_temp_xray"), \
             mock.patch.object(bot_ext, "_curl_head_probe", return_value=("200", "", 180)), \
             mock.patch.object(bot_ext, "ai_install_tg_candidates", return_value=(True, "OK")):
            ok, _, _, _ = bot_ext.ai_scan_tg_fast(batch_size=6)

        self.assertTrue(ok)
        # Batch 1 has 6 items:
        # Tier 0 (tcp/reality) interleaved across AI (10.0.3.1) and PL (20.0.1.1, 20.0.1.2),
        # then Tier 2 (xhttp/tls) interleaved AI (10.0.1.1), PL (20.0.2.1), AI (10.0.1.2),
        # while deprecated gRPC/reality (10.0.2.1) is demoted to Tier 3 (excluded from batch 1)!
        self.assertEqual(
            tested_order[:6],
            ["10.0.3.1", "20.0.1.1", "20.0.1.2", "10.0.1.1", "20.0.2.1", "10.0.1.2"],
        )
        self.assertNotIn("10.0.2.1", tested_order[:6])
        self.assertEqual(bot_ext._tg_transport_tier({"node": ai_nodes[2]}), 3)
        self.assertEqual(bot_ext._tg_transport_tier({"node": ai_nodes[0]}), 2)
        self.assertEqual(bot_ext._tg_transport_tier({"node": ai_nodes[3]}), 0)
        ws_real = _mk_node("WS-real", "30.0.0.1", net="ws", sec="reality")
        self.assertEqual(bot_ext._tg_transport_tier({"node": ws_real}), 1)

    def test_fast_tg_scan_slow_first_batch_does_not_early_exit_and_slow_only_picks_best_two(self):
        # Case 1: Batch 1 has 6 slow nodes (> 700 ms) -> NO early exit; Batch 2 has 3 fast nodes (<= 700 ms) on 2 hosts -> stops after Batch 2!
        nodes = [
            _mk_node(f"Slow-{i}", f"10.1.0.{i}") for i in range(1, 7)
        ] + [
            _mk_node("Fast-1", "10.2.0.1"),
            _mk_node("Fast-2", "10.2.0.2"),
            _mk_node("Fast-3", "10.2.0.1", port=8443),
            _mk_node("Slow-tail", "10.3.0.1"),
        ] + [
            _mk_node(f"Unreached-{i}", f"10.4.0.{i}") for i in range(1, 5)
        ]
        batches = []

        def fake_start_1(obs, gomemlimit="24MiB"):
            addrs = [ob["settings"]["address"] for ob in obs]
            batches.append(addrs)
            p = mock.Mock()
            p.poll.return_value = None
            base = 27000 + len(batches) * 10
            return p, "/run/xray-probe-slow.json", [(ob["tag"], base + i) for i, ob in enumerate(obs)]

        port_ms = {}

        def fake_start_1_track(obs, gomemlimit="24MiB"):
            p, cfg, nps = fake_start_1(obs, gomemlimit)
            for (tag, port), ob in zip(nps, obs):
                addr = ob["settings"]["address"]
                port_ms[port] = 220 if addr.startswith("10.2.") else 1500
            return p, cfg, nps

        with mock.patch.object(bot_ext, "load_env_file", return_value={"AI_SUB_URL": "https://sub.example/1"}), \
             mock.patch.object(bot_ext, "cleanup_stale_probe_files"), \
             mock.patch.object(bot_ext, "_fetch_sub_nodes", return_value=(True, nodes, "")), \
             mock.patch.object(bot_ext, "_save_sub_fingerprint"), \
             mock.patch.object(bot_ext, "_filter_valid_xray_batch", side_effect=lambda b: b), \
             mock.patch.object(bot_ext, "_start_temp_xray", side_effect=fake_start_1_track), \
             mock.patch.object(bot_ext, "_stop_temp_xray"), \
             mock.patch.object(bot_ext, "_curl_head_probe", side_effect=lambda u, proxy_url=None, **kw: ("200", "", port_ms[int(proxy_url.rsplit(":", 1)[1])])), \
             mock.patch.object(bot_ext, "ai_install_tg_candidates", return_value=(True, "OK")):
            ok1, _, inst1, _ = bot_ext.ai_scan_tg_fast(batch_size=6)

        self.assertTrue(ok1)
        self.assertEqual(len(batches), 2)
        self.assertEqual([c["remark"] for c in inst1], ["Fast-1", "Fast-2"])
        self.assertTrue(all(c["tg_ms"] <= bot_ext.TG_FAST_MS for c in inst1))

        # Case 2: No fast nodes (all > 700 ms) -> scans all batches and picks 2 fastest among slow nodes!
        slow_nodes = [
            _mk_node("Slow-1600", "11.0.0.1"),
            _mk_node("Slow-1400", "11.0.0.2"),
            _mk_node("Slow-1900", "11.0.0.3"),
            _mk_node("Slow-1800", "11.0.0.4"),
            _mk_node("Slow-1700", "11.0.0.5"),
            _mk_node("Slow-1500", "11.0.0.6"),
            _mk_node("Slow-900", "11.0.0.7"),
            _mk_node("Slow-850", "11.0.0.8"),
        ]
        batches2 = []
        addr_to_ms = {
            "11.0.0.1": 1600, "11.0.0.2": 1400, "11.0.0.3": 1900, "11.0.0.4": 1800,
            "11.0.0.5": 1700, "11.0.0.6": 1500, "11.0.0.7": 900, "11.0.0.8": 850,
        }
        port_ms2 = {}

        def fake_start_2(obs, gomemlimit="24MiB"):
            batches2.append(len(obs))
            p = mock.Mock()
            p.poll.return_value = None
            base = 28000 + len(batches2) * 10
            nps = [(ob["tag"], base + i) for i, ob in enumerate(obs)]
            for (_, port), ob in zip(nps, obs):
                port_ms2[port] = addr_to_ms[ob["settings"]["address"]]
            return p, "/run/xray-probe-all-slow.json", nps

        with mock.patch.object(bot_ext, "load_env_file", return_value={"AI_SUB_URL": "https://sub.example/1"}), \
             mock.patch.object(bot_ext, "cleanup_stale_probe_files"), \
             mock.patch.object(bot_ext, "_fetch_sub_nodes", return_value=(True, slow_nodes, "")), \
             mock.patch.object(bot_ext, "_save_sub_fingerprint"), \
             mock.patch.object(bot_ext, "_filter_valid_xray_batch", side_effect=lambda b: b), \
             mock.patch.object(bot_ext, "_start_temp_xray", side_effect=fake_start_2), \
             mock.patch.object(bot_ext, "_stop_temp_xray"), \
             mock.patch.object(bot_ext, "_curl_head_probe", side_effect=lambda u, proxy_url=None, **kw: ("200", "", port_ms2[int(proxy_url.rsplit(":", 1)[1])])), \
             mock.patch.object(bot_ext, "ai_install_tg_candidates", return_value=(True, "OK")):
            ok2, _, inst2, _ = bot_ext.ai_scan_tg_fast(batch_size=6)

        self.assertTrue(ok2)
        self.assertEqual(batches2, [6, 2])
        self.assertEqual([c["remark"] for c in inst2], ["Slow-850", "Slow-900"])

    def test_tg_bot_menu_has_fast_tg_button_and_handler_resets_pool(self):
        with mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="🇩🇪 DE"), \
             mock.patch.object(bot_ext, "ai_best_is_limited", return_value=False), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_sub_describe", return_value="1 источник"), \
             mock.patch.object(bot_ext, "ai_sub_status", return_value={}), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(bot_ext, "ai_tg_meta", return_value={}):
            _, kb = tg_bot.ai_menu_data()
        flat = [b for row in kb for b in row]
        self.assertTrue(any(b["text"] == "✈️ Найти TG" and b["callback_data"] == "ai:scan:tgfast" for b in flat))

        edits = []
        installed = [{"tag": "tg1", "remark": "🇩🇪 WL #1", "tg_ms": 60, "limited": True}]
        with mock.patch.object(bot_ext, "ai_scan_tg_fast", return_value=(True, "OK", installed, 11.4)), \
             mock.patch.object(tg_bot, "reset_tg_conn_pool") as m_reset, \
             mock.patch.object(tg_bot, "ai_menu_data", return_value=("MENU", [])), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, txt, inline_kb=None: edits.append(txt)):
            tg_bot._run_tg_fast_scan_and_reply(123)

        m_reset.assert_called_once()
        self.assertIn("11.4 с", edits[-1])
        self.assertIn("<code>tg1</code>: 🇩🇪 WL #1 ⚠️ лимит (<code>~60 мс</code>)", edits[-1])
        self.assertIn("выбран лимитный", edits[-1])


class TestDeviceAutoNamingAndPruning(unittest.TestCase):
    def setUp(self):
        with bot_ext._vendor_cache_lock:
            bot_ext._vendor_cache.clear()

    def test_clean_vendor_name(self):
        cases = {
            "Qingdao Intelligent&Precise Electronics Co.,Ltd.": "Hisense",
            "Apple, Inc.": "Apple",
            "Xiaomi Communications Co Ltd": "Xiaomi",
            "Samsung Electronics Co.,Ltd": "Samsung",
            "ASUSTek COMPUTER INC.": "ASUS",
            "Espressif Inc.": "ESP",
            "Espressif (IoT)": "ESP",
            "TP-LINK TECHNOLOGIES CO.,LTD.": "TP-Link",
            "Intel Corporate": "Intel",
            "Zhejiang Dahua Technology Co., Ltd.": "Zhejiang Dahua",
            "Shenzhen Intelligent Devices Co., Ltd.": "Shenzhen Intelligent",
            '{"errors":{"detail":"Not Found"}}': "",
        }
        for raw, expected in cases.items():
            self.assertEqual(bot_ext._clean_vendor_name(raw), expected, msg=f"Failed for {raw!r}")

    def test_lookup_vendor_local_oui_api_cache_and_skips_random_mac(self):
        # Local OUI hit without network
        with mock.patch.object(bot_ext, "_fetch_macvendor_api", side_effect=AssertionError("Should not call API")):
            self.assertEqual(bot_ext.lookup_vendor_name("64:6b:e7:00:00:01"), "Hisense")
            # Random MAC must skip API and return ""
            self.assertEqual(bot_ext.lookup_vendor_name("02:11:22:33:44:55"), "")

        # API hit cached in memory (only 1 call)
        with mock.patch.object(bot_ext, "_fetch_macvendor_api", return_value="Qingdao Intelligent&Precise Electronics Co.,Ltd.") as m_api:
            self.assertEqual(bot_ext.lookup_vendor_name("00:11:22:00:00:01"), "Hisense")
            self.assertEqual(bot_ext.lookup_vendor_name("00:11:22:00:00:02"), "Hisense")
        m_api.assert_called_once()

        # API empty/error also cached in memory (only 1 call)
        with mock.patch.object(bot_ext, "_fetch_macvendor_api", return_value="") as m_miss:
            self.assertEqual(bot_ext.lookup_vendor_name("00:11:33:00:00:01"), "")
            self.assertEqual(bot_ext.lookup_vendor_name("00:11:33:00:00:02"), "")
        m_miss.assert_called_once()

    def test_auto_name_device_respects_random_manual_and_dedup(self):
        devices = {
            "00:11:22:dd:ee:01": {"name": "Принтер", "ip": "192.168.0.101", "known": True, "manual": True},
            "00:11:22:dd:ee:02": {"name": "Планшет", "ip": "192.168.0.51", "known": True},  # legacy manual name without flag
            "00:11:22:dd:ee:03": {"name": "192-168-0-52", "ip": "192.168.0.52", "known": True},
            "64:6b:e7:00:00:02": {"name": "Hisense", "ip": "192.168.0.53", "known": True},
        }
        # Random MAC ignored
        self.assertEqual(bot_ext.auto_name_device("02:11:22:33:44:55", "192.168.0.100", "iPhone", devices), "")
        # Manual flag & legacy non-IP name untouched
        self.assertEqual(bot_ext.auto_name_device("00:11:22:dd:ee:01", "192.168.0.101", "HP-Jet", devices), "")
        self.assertEqual(bot_ext.auto_name_device("00:11:22:dd:ee:02", "192.168.0.51", "tablet-01", devices), "")

        # Meaningful DHCP hostname wins over vendor
        with mock.patch.object(bot_ext, "lookup_vendor_name", return_value="Apple"):
            self.assertEqual(bot_ext.auto_name_device("00:03:93:00:00:01", "192.168.0.60", "MacBook-Air", devices), "MacBook-Air")

        # IP-like / meaningless hostnames fall back to vendor lookup
        with mock.patch.object(bot_ext, "lookup_vendor_name", return_value="Xiaomi"):
            self.assertEqual(bot_ext.auto_name_device("00:11:22:dd:ee:03", "192.168.0.52", "192-168-0-52", devices), "Xiaomi")
            self.assertEqual(bot_ext.auto_name_device("5c:40:71:00:00:01", "192.168.0.61", "*", devices), "Xiaomi")
            self.assertEqual(bot_ext.auto_name_device("5c:40:71:00:00:02", "192.168.0.62", "localhost", devices), "Xiaomi")

        # Collision with another MAC appends (.octet)
        self.assertEqual(bot_ext.auto_name_device("64:6b:e7:00:00:01", "192.168.0.58", "192-168-0-58", devices), "Hisense (.58)")

    def test_prune_stale_devices_protects_router_bypass_static_and_fresh(self):
        now_ts = int(datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc).timestamp())
        old_ts = now_ts - 8 * 86400
        fresh_ts = now_ts - 3 * 86400

        router_mac = "00:11:22:dd:ee:01"
        bypass_mac = "00:11:22:dd:ee:02"
        static_mac = "00:11:22:dd:ee:03"
        active_lease_mac = "00:11:22:dd:ee:04"
        reachable_mac = "00:11:22:dd:ee:05"
        fresh_mac = "00:11:22:dd:ee:06"
        stale_mac_1 = "02:11:22:dd:ee:07"
        stale_mac_2 = "00:11:22:dd:ee:08"

        initial = {
            router_mac: {"name": "Роутер", "ip": "192.168.0.1", "known": True, "first_seen": old_ts, "last_seen": old_ts},
            bypass_mac: {"name": "SmartTV", "ip": "192.168.0.70", "known": True, "first_seen": old_ts, "last_seen": old_ts},
            static_mac: {"name": "Ноутбук", "ip": "192.168.0.100", "known": True, "first_seen": old_ts, "last_seen": old_ts},
            active_lease_mac: {"name": "Phone", "ip": "192.168.0.71", "known": True, "first_seen": old_ts, "last_seen": old_ts},
            reachable_mac: {"name": "Printer", "ip": "192.168.0.101", "known": True, "first_seen": old_ts, "last_seen": old_ts},
            fresh_mac: {"name": "Tablet", "ip": "192.168.0.51", "known": True, "first_seen": old_ts, "last_seen": fresh_ts},
            stale_mac_1: {"name": "", "ip": "192.168.0.102", "known": False, "first_seen": old_ts, "last_seen": old_ts},
            stale_mac_2: {"name": "Плеер", "ip": "192.168.0.55", "known": True, "first_seen": old_ts, "last_seen": old_ts},
        }
        leases = [
            {"mac": static_mac, "ip": "192.168.0.100", "hostname": "laptop", "static": True, "expires": ""},
            {"mac": active_lease_mac, "ip": "192.168.0.71", "hostname": "phone", "static": False,
             "expires": (datetime.fromtimestamp(now_ts, timezone.utc) + timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M:%SZ")},
            {"mac": stale_mac_1, "ip": "192.168.0.102", "hostname": "192-168-0-102", "static": False,
             "expires": (datetime.fromtimestamp(now_ts, timezone.utc) - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")},
        ]
        neighs = [
            {"mac": reachable_mac, "ip": "192.168.0.101", "state": "REACHABLE", "online": True},
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            dev_path = os.path.join(tmpdir, "devices.json")
            leases_path = os.path.join(tmpdir, "leases.json")
            byp_path = os.path.join(tmpdir, "bypass-macs.txt")
            with open(dev_path, "w", encoding="utf-8") as f:
                json.dump(initial, f)
            with open(leases_path, "w", encoding="utf-8") as f:
                json.dump(leases, f)
            with open(byp_path, "w", encoding="utf-8") as f:
                f.write(f"# header\n{bypass_mac}\n")

            with mock.patch.object(bot_ext, "DEVICES_JSON", dev_path), \
                 mock.patch.object(bot_ext, "AGH_LEASES", leases_path), \
                 mock.patch.object(bot_ext, "BYPASS_MACS_FILE", byp_path), \
                 mock.patch.object(bot_ext, "_devices_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_write_file_simple), \
                 mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
                 mock.patch.object(bot_ext, "read_ip_neigh", return_value=neighs), \
                 mock.patch("time.time", return_value=now_ts):
                removed = bot_ext.prune_stale_devices(7)

            with open(dev_path, encoding="utf-8") as f:
                after = json.load(f)

        self.assertEqual(sorted(removed), sorted([stale_mac_1, stale_mac_2]))
        self.assertNotIn(stale_mac_1, after)
        self.assertNotIn(stale_mac_2, after)
        for kept in (router_mac, bypass_mac, static_mac, active_lease_mac, reachable_mac, fresh_mac):
            self.assertIn(kept, after)

    def test_delete_device_record_removes_from_devices_and_bypass(self):
        mac = "00:11:22:dd:ee:08"
        with tempfile.TemporaryDirectory() as tmpdir:
            dev_path = os.path.join(tmpdir, "devices.json")
            byp_path = os.path.join(tmpdir, "bypass-macs.txt")
            with open(dev_path, "w", encoding="utf-8") as f:
                json.dump({mac: {"name": "Плеер", "ip": "192.168.0.55", "known": True}}, f)
            with open(byp_path, "w", encoding="utf-8") as f:
                f.write(f"# header\n{mac}\n")

            with mock.patch.object(bot_ext, "DEVICES_JSON", dev_path), \
                 mock.patch.object(bot_ext, "BYPASS_MACS_FILE", byp_path), \
                 mock.patch.object(bot_ext, "_devices_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_bypass_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_write_file_simple), \
                 mock.patch.object(bot_ext, "_sync_bypass_mac_iptables", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "read_ip_neigh", return_value=[]), \
                 mock.patch.object(bot_ext, "_read_agh_leases", return_value={}):
                ok, info, err = bot_ext.delete_device_record("192.168.0.55")

            with open(dev_path, encoding="utf-8") as f:
                after_dev = json.load(f)
            with open(byp_path, encoding="utf-8") as f:
                after_byp = f.read()

        self.assertTrue(ok)
        self.assertEqual(err, "")
        self.assertEqual(info["mac"], mac)
        self.assertTrue(info["bypass_removed"])
        self.assertEqual(after_dev, {})
        self.assertNotIn(mac, after_byp)

    def test_check_new_devices_auto_names_real_mac_and_updates_ip_named_known(self):
        real_new = "00:11:22:dd:ee:09"
        known_ip_named = "00:11:22:dd:ee:03"
        rand_mac = "02:11:22:dd:ee:07"
        existing = {
            known_ip_named: {
                "name": "192-168-0-52",
                "ip": "192.168.0.52",
                "hostname": "192-168-0-52",
                "known": True,
                "ignored": False,
                "first_seen": 100,
                "last_seen": 100,
            }
        }
        leases = {
            real_new: {"mac": real_new, "ip": "192.168.0.53", "hostname": "192-168-0-53", "static": False},
            known_ip_named: {"mac": known_ip_named, "ip": "192.168.0.52", "hostname": "192-168-0-52", "static": False},
            rand_mac: {"mac": rand_mac, "ip": "192.168.0.100", "hostname": "iPhone", "static": False},
        }
        saved_patches = {}
        sent = []

        def fake_save_updates(patches):
            saved_patches.update(patches)
            return existing

        def fake_lookup(m):
            return "Xiaomi" if m == known_ip_named else "Hisense"

        with mock.patch.object(bot_ext, "new_devices_muted", return_value=False), \
             mock.patch.object(tg_bot, "load_devices", return_value=existing), \
             mock.patch.object(bot_ext, "_read_agh_leases", return_value=leases), \
             mock.patch.object(bot_ext, "read_ip_neigh", return_value=[]), \
             mock.patch.object(bot_ext, "lookup_vendor_name", side_effect=fake_lookup), \
             mock.patch.object(bot_ext, "save_devices_updates", side_effect=fake_save_updates), \
             mock.patch.object(bot_ext, "get_bypass_macs", return_value=set()):
            alerts = tg_bot._check_new_devices(False, {}, notify_fn=lambda text, **kw: sent.append(text), now_int=2000, now_m=200.0)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0][0], real_new)
        self.assertEqual(saved_patches[real_new]["name"], "Hisense")
        self.assertFalse(saved_patches[real_new]["known"])
        self.assertEqual(saved_patches[known_ip_named]["name"], "Xiaomi")
        self.assertNotIn("name", saved_patches[rand_mac])
        self.assertIn("Имя: <b>Hisense</b>", sent[0])

    def test_save_device_sets_manual_true_and_commands_route(self):
        calls = []
        with mock.patch.object(bot_ext, "resolve_device_mac", return_value="00:11:22:dd:ee:04"), \
             mock.patch.object(bot_ext, "save_device_record", side_effect=lambda m, **kw: calls.append((m, kw)) or {"ip": "192.168.0.50"}):
            tg_bot.save_device("192.168.0.50", "Мой ТВ")
        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0][1]["manual"])
        self.assertEqual(calls[0][1]["name"], "Мой ТВ")

        submitted = []
        sent_msgs = []
        with mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: submitted.append((fn, a))), \
             mock.patch.object(tg_bot, "_ui", side_effect=lambda fn, *a: submitted.append((fn, a))), \
             mock.patch.object(tg_bot, "msg", side_effect=lambda txt, *a, **kw: sent_msgs.append(txt) or 777), \
             mock.patch.object(bot_ext, "_ai_scan_lock", mock.Mock(locked=mock.Mock(return_value=False))):
            tg_bot.handle_text("/tgscan")
            tg_bot.handle_text("найти тг")
            tg_bot.handle_text("удалить устр 192.168.0.55")
            tg_bot.handle_text("удалить устр bad")

        self.assertEqual(len(submitted), 3)
        self.assertEqual(submitted[0][0], tg_bot._run_tg_fast_scan_and_reply)
        self.assertEqual(submitted[1][0], tg_bot._run_tg_fast_scan_and_reply)
        self.assertIn("❌ Формат: <code>удалить устр IP|MAC</code>", sent_msgs[-1])


if __name__ == "__main__":
    unittest.main()
