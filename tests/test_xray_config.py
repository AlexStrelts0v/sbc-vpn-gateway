import copy
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from _helpers import OPT_DIR, REPO_ROOT, load_example_cfg as _load_example_cfg

import bot_ext  # noqa: E402


class TestXrayConfigRulesAndObservatory(unittest.TestCase):
    def test_wg_direct_sockopt_route_only_and_rule_order(self):
        cfg = _load_example_cfg()
        # Simulate legacy wg-direct with deprecated settings.domainStrategy and missing routeOnly
        for ob in cfg["outbounds"]:
            if ob.get("tag") == "wg-direct":
                ob["settings"] = {"domainStrategy": "UseIPv4"}
                ob["streamSettings"] = {"sockopt": {"mark": 100}}
        cfg["inbounds"][0]["sniffing"].pop("routeOnly", None)

        with mock.patch("os.path.exists", return_value=False):
            changed = bot_ext._ensure_xray_wg_direct_and_youtube_rule(cfg)

        self.assertTrue(changed)
        wg_direct = next(ob for ob in cfg["outbounds"] if ob.get("tag") == "wg-direct")
        self.assertNotIn("settings", wg_direct)
        self.assertEqual(
            wg_direct["streamSettings"]["sockopt"],
            {"mark": 100, "domainStrategy": "UseIPv4"},
        )

        redir_in = next(inb for inb in cfg["inbounds"] if inb.get("tag") == "redir-in")
        self.assertTrue(redir_in["sniffing"]["routeOnly"])

        rules = cfg["routing"]["rules"]
        ssrf_idx = next(
            i for i, r in enumerate(rules)
            if r.get("outboundTag") == "block" and r.get("ip") and set(r.get("inboundTag") or []) == {"redir-in", "socks-in", "tg-http-in", "socks-fast-in"}
        )
        ssrf_rule = rules[ssrf_idx]
        for cidr in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"):
            self.assertIn(cidr, ssrf_rule["ip"])
        self.assertIn("redir-in", ssrf_rule["inboundTag"])
        loc_dom_idx = next(
            i for i, r in enumerate(rules)
            if r.get("outboundTag") == "block" and r.get("domain") and set(r.get("inboundTag") or []) == {"redir-in", "socks-in", "tg-http-in", "socks-fast-in"}
        )
        self.assertIn("domain:local", rules[loc_dom_idx]["domain"])
        self.assertIn("domain:internal", rules[loc_dom_idx]["domain"])
        self.assertIn("domain:lan", rules[loc_dom_idx]["domain"])
        yt_idx = next(i for i, r in enumerate(rules) if r.get("outboundTag") == "wg-direct")
        tg_http_idx = next(i for i, r in enumerate(rules) if r.get("inboundTag") == ["tg-http-in"])
        tg_ip_idx = next(i for i, r in enumerate(rules) if r.get("balancerTag") == "bal-tg" and "redir-in" in r.get("inboundTag", []))
        fast_socks_idx = next(i for i, r in enumerate(rules) if r.get("inboundTag") == ["socks-fast-in"])
        main_idx = next(
            i for i, r in enumerate(rules)
            if r.get("outboundTag") != "block" and "redir-in" in r.get("inboundTag", []) and "socks-in" in r.get("inboundTag", [])
        )
        self.assertLess(ssrf_idx, yt_idx)
        self.assertLess(ssrf_idx, tg_http_idx)
        self.assertLess(ssrf_idx, fast_socks_idx)
        self.assertLess(yt_idx, tg_http_idx)
        self.assertLess(tg_http_idx, tg_ip_idx)
        self.assertLess(tg_ip_idx, fast_socks_idx)
        self.assertLess(fast_socks_idx, main_idx)
        self.assertEqual(rules[fast_socks_idx]["outboundTag"], "fast")

        # Example config template must already carry UseIPv4 on wg-direct, socks-fast-in and the SSRF block rule
        ex_cfg = _load_example_cfg()
        ex_wg = next(ob for ob in ex_cfg["outbounds"] if ob.get("tag") == "wg-direct")
        self.assertEqual(ex_wg["streamSettings"]["sockopt"].get("domainStrategy"), "UseIPv4")
        ex_block = next(ob for ob in ex_cfg["outbounds"] if ob.get("tag") == "block")
        self.assertEqual(ex_block["protocol"], "freedom")
        self.assertEqual(
            ex_block.get("settings", {}).get("firewall"),
            [{"action": "block", "delay": 0, "logLevel": "none"}],
        )
        ex_fast_in = next(inb for inb in ex_cfg["inbounds"] if inb.get("tag") == "socks-fast-in")
        self.assertEqual((ex_fast_in["listen"], ex_fast_in["port"], ex_fast_in["protocol"]), ("127.0.0.1", 10810, "socks"))
        self.assertFalse(ex_fast_in["settings"]["udp"])
        ex_ssrf = next(
            r for r in ex_cfg["routing"]["rules"]
            if r.get("outboundTag") == "block" and set(r.get("inboundTag") or []) == {"redir-in", "socks-in", "tg-http-in", "socks-fast-in"} and "ip" in r
        )
        for cidr in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"):
            self.assertIn(cidr, ex_ssrf["ip"])

    def test_socks_fast_in_migrates_legacy_ssrf_and_falls_back_to_best(self):
        cfg = _load_example_cfg()
        cfg["inbounds"] = [inb for inb in cfg["inbounds"] if inb.get("tag") != "socks-fast-in"]
        cfg["outbounds"] = [ob for ob in cfg["outbounds"] if ob.get("tag") != "fast"]
        cfg["routing"]["rules"] = [
            r for r in cfg["routing"]["rules"] if r.get("inboundTag") != ["socks-fast-in"]
        ]
        for r in cfg["routing"]["rules"]:
            if r.get("outboundTag") == "block" and "socks-in" in (r.get("inboundTag") or []):
                r["inboundTag"] = ["socks-in", "tg-http-in"]
        with mock.patch("os.path.exists", return_value=False):
            changed = bot_ext._ensure_xray_wg_direct_and_youtube_rule(cfg)
            changed_again = bot_ext._ensure_xray_wg_direct_and_youtube_rule(cfg)
        self.assertTrue(changed)
        self.assertFalse(changed_again)
        fast_in = next(inb for inb in cfg["inbounds"] if inb.get("tag") == "socks-fast-in")
        self.assertEqual(fast_in["port"], 10810)
        ssrf_rules = [r for r in cfg["routing"]["rules"] if r.get("outboundTag") == "block" and r.get("ip") and "socks-in" in (r.get("inboundTag") or [])]
        self.assertEqual(len(ssrf_rules), 1)
        self.assertEqual(set(ssrf_rules[0]["inboundTag"]), {"redir-in", "socks-in", "tg-http-in", "socks-fast-in"})
        dom_rules = [r for r in cfg["routing"]["rules"] if r.get("outboundTag") == "block" and r.get("domain") and "socks-in" in (r.get("inboundTag") or [])]
        self.assertEqual(len(dom_rules), 1)
        self.assertEqual(set(dom_rules[0]["inboundTag"]), {"redir-in", "socks-in", "tg-http-in", "socks-fast-in"})
        fast_rule = next(r for r in cfg["routing"]["rules"] if r.get("inboundTag") == ["socks-fast-in"])
        self.assertEqual(fast_rule["outboundTag"], "best")

    def test_observatory_selector_only_tg_and_drops_bal_ai(self):
        base = _load_example_cfg()

        # Legacy bal-ai / pl / us / ai must be cleaned from balancers and observatory
        cfg_legacy = copy.deepcopy(base)
        cfg_legacy["outbounds"].insert(0, copy.deepcopy(cfg_legacy["outbounds"][0]) | {"tag": "pl"})
        cfg_legacy["outbounds"].insert(1, copy.deepcopy(cfg_legacy["outbounds"][0]) | {"tag": "us"})
        cfg_legacy["outbounds"].insert(2, copy.deepcopy(cfg_legacy["outbounds"][0]) | {"tag": "ai"})
        cfg_legacy["routing"]["balancers"].insert(0, {"tag": "bal-ai", "selector": ["pl", "us", "ai"]})
        with mock.patch("os.path.exists", return_value=False):
            bot_ext._ensure_xray_wg_direct_and_youtube_rule(cfg_legacy)
        self.assertEqual(cfg_legacy["observatory"]["subjectSelector"], ["tg1", "tg2"])
        self.assertEqual([b["tag"] for b in cfg_legacy["routing"]["balancers"]], ["bal-tg"])
        self.assertEqual(cfg_legacy["routing"]["balancers"][0]["selector"], ["tg1", "tg2"])

        # Absent tg2 is omitted from both subjectSelector and bal-tg.selector
        cfg_no_tg2 = copy.deepcopy(base)
        cfg_no_tg2["outbounds"] = [ob for ob in cfg_no_tg2["outbounds"] if ob.get("tag") != "tg2"]
        with mock.patch("os.path.exists", return_value=False):
            bot_ext._ensure_xray_wg_direct_and_youtube_rule(cfg_no_tg2)
        self.assertEqual(cfg_no_tg2["observatory"]["subjectSelector"], ["tg1"])
        self.assertEqual(cfg_no_tg2["routing"]["balancers"][0]["selector"], ["tg1"])

        # Supported AI mode keeps observatory restricted to present tg nodes
        cfg_m = copy.deepcopy(base)
        bot_ext._ensure_xray_wg_direct_and_youtube_rule(cfg_m, ai_mode="best")
        self.assertEqual(cfg_m["observatory"]["subjectSelector"], ["tg1", "tg2"])

    def test_only_best_mode_allowed_and_missing_best_message(self):
        for bad_mode in ("auto", "dns", "pl", "us", "ai", "unknown"):
            ok, msg = bot_ext.ai_set_mode(bad_mode)
            self.assertFalse(ok)
            self.assertIn("Неизвестный режим", msg)

        cfg = _load_example_cfg()
        cfg["outbounds"] = [ob for ob in cfg["outbounds"] if ob.get("tag") != "best"]
        with mock.patch("os.path.exists", return_value=True), \
             mock.patch("builtins.open", mock.mock_open(read_data=json.dumps(cfg))):
            ok_sw, msg_sw = bot_ext._switch_xray_node_unlocked("best")
        self.assertFalse(ok_sw)
        self.assertIn("Найти ИИ", msg_sw)

    def test_is_limited_node_detection(self):
        for rem in (
            "Белые списки #12",
            "🇩🇪 Белые списки #17 ^~2~^",
            "WL",
            "🇩🇪 WL #1",
            "AUTO Белые списки",
            "Лимитный узел",
            "EU Limit",
        ):
            self.assertTrue(bot_ext.is_limited_node(rem), msg=f"Expected limited for {rem!r}")

        for rem in ("🇪🇸 Испания", "🇪🇪 Эстония", "🇩🇪 Германия", "Безлимит #1", ""):
            self.assertFalse(bot_ext.is_limited_node(rem), msg=f"Expected unlimited for {rem!r}")

    def test_select_tg_candidates_strict_unlimited_distinct_hosts_and_fallback(self):
        def _tg(rem, addr, ms):
            return {
                "remark": rem,
                "address": addr,
                "limited": bot_ext.is_limited_node(rem),
                "tg_ms": ms,
                "outbound": {"protocol": "vless", "settings": {"address": addr, "port": 443, "encryption": "none"}},
            }

        # Unlimited nodes with same host + one limited node: must pick ONLY 1 unlimited (no limited fallback)
        pool1 = [
            _tg("🇩🇪 Белые списки #1", "9.9.9.9", 50),
            _tg("🇪🇪 Эстония A", "1.1.1.1", 120),
            _tg("🇪🇪 Эстония B", "1.1.1.1", 140),
        ]
        sel1 = bot_ext._select_tg_candidates(pool1, limit=2)
        self.assertEqual([c["remark"] for c in sel1], ["🇪🇪 Эстония A"])
        self.assertFalse(sel1[0]["limited"])

        # Two distinct unlimited hosts + faster limited: picks 2 fastest unlimited distinct hosts
        pool2 = [
            _tg("🇩🇪 Белые списки #1", "9.9.9.9", 40),
            _tg("🇪🇪 Эстония", "1.1.1.1", 110),
            _tg("🇪🇸 Испания", "2.2.2.2", 180),
            _tg("🇪🇪 Эстония дубль", "1.1.1.1", 90),
        ]
        sel2 = bot_ext._select_tg_candidates(pool2, limit=2)
        self.assertEqual([c["remark"] for c in sel2], ["🇪🇪 Эстония дубль", "🇪🇸 Испания"])
        self.assertEqual([c["tag"] for c in sel2], ["tg1", "tg2"])

        # Fallback to limited ONLY when 0 unlimited TG nodes exist
        pool3 = [
            _tg("🇩🇪 Белые списки #2", "8.8.8.8", 80),
            _tg("🇩🇪 Белые списки #1", "7.7.7.7", 60),
        ]
        sel3 = bot_ext._select_tg_candidates(pool3, limit=2)
        self.assertEqual([c["remark"] for c in sel3], ["🇩🇪 Белые списки #1", "🇩🇪 Белые списки #2"])
        self.assertTrue(all(c["limited"] for c in sel3))

    def test_scan_ranks_unlimited_above_limited_and_saves_tg_candidates(self):
        def _mk_node(rem, addr):
            return {
                "remark": rem,
                "address": addr,
                "sni": "example.com",
                "outbound": {
                    "protocol": "vless",
                    "settings": {"address": addr, "port": 443, "id": "u", "encryption": "none"},
                    "streamSettings": {"network": "tcp", "security": "reality"},
                },
            }

        nodes = [
            _mk_node("🇩🇪 Белые списки #1", "10.0.0.1"),
            _mk_node("🇪🇸 Испания", "10.0.0.2"),
            _mk_node("🇪🇪 Эстония", "10.0.0.3"),
        ]
        fake_proc = mock.Mock()
        fake_proc.poll.return_value = None
        node_ports = [("s0", 21001), ("s1", 21002), ("s2", 21003)]

        def fake_probe_quality(proxy_url=None, **_kw):
            if proxy_url.endswith(":21001"):
                # Limited node is faster and supports everything
                return {"google_ok": True, "reach_count": 1, "chatgpt_ok": True, "chatgpt_status": "ok", "claude_ok": True, "claude_status": "ok", "ms": 60}
            if proxy_url.endswith(":21002"):
                # Unlimited node is slower and only Google+GPT
                return {"google_ok": True, "reach_count": 1, "chatgpt_ok": True, "chatgpt_status": "ok", "claude_ok": False, "claude_status": "block", "ms": 220}
            # Third node has Google RU block, but live tunnel for TG
            return {"google_ok": False, "reach_count": 1, "chatgpt_ok": False, "chatgpt_status": "fail", "claude_ok": False, "claude_status": "fail", "ms": 90}

        def fake_curl_head(url, proxy_url=None, **_kw):
            if proxy_url.endswith(":21001"):
                return ("302", "", 55)
            if proxy_url.endswith(":21002"):
                return ("302", "", 150)
            return ("200", "", 95)

        written = {}

        def fake_atomic(path, content, mode=0o600, root_own=True):
            written[path] = content

        with mock.patch.object(bot_ext, "load_env_file", return_value={"AI_SUB_URL": "https://sub.example/1"}), \
             mock.patch.object(bot_ext, "cleanup_stale_probe_files"), \
             mock.patch.object(bot_ext, "_fetch_sub_nodes", return_value=(True, nodes, "")), \
             mock.patch.object(bot_ext, "_save_sub_fingerprint"), \
             mock.patch.object(bot_ext, "_filter_valid_xray_batch", side_effect=lambda b: b), \
             mock.patch.object(bot_ext, "_start_temp_xray", return_value=(fake_proc, "/run/xray-probe-scan.json", node_ports)), \
             mock.patch.object(bot_ext, "_stop_temp_xray"), \
             mock.patch.object(bot_ext, "probe_node_quality", side_effect=fake_probe_quality), \
             mock.patch.object(bot_ext, "_curl_head_probe", side_effect=fake_curl_head), \
             mock.patch.object(bot_ext, "_atomic_write", side_effect=fake_atomic):
            ok, info = bot_ext.ai_scan_nodes(timeout=7, batch_size=6)

        self.assertTrue(ok)
        # Unlimited Испания must rank above faster limited Белые списки
        self.assertEqual([c["remark"] for c in info["top"]], ["🇪🇸 Испания", "🇩🇪 Белые списки #1"])
        self.assertFalse(info["top"][0]["limited"])
        self.assertTrue(info["top"][1]["limited"])
        # TG candidates must skip limited node and select unlimited Эстония + Испания sorted by tg_ms
        self.assertEqual([c["remark"] for c in info["tg_candidates"]], ["🇪🇪 Эстония", "🇪🇸 Испания"])
        self.assertFalse(any(c["limited"] for c in info["tg_candidates"]))
        saved = json.loads(written[bot_ext.AI_SCAN_CANDIDATES_FILE])
        self.assertEqual(len(saved["tg_candidates"]), 2)

    def test_ai_probe_all_nodes_checks_best_and_tg_nodes(self):
        cfg = _load_example_cfg()
        fake_proc = mock.Mock()
        fake_proc.poll.return_value = None
        node_ports = [("best", 20001), ("tg1", 20002), ("tg2", 20003)]

        with mock.patch("os.path.exists", return_value=True), \
             mock.patch("builtins.open", mock.mock_open(read_data=json.dumps(cfg))), \
             mock.patch.object(bot_ext, "cleanup_stale_probe_files"), \
             mock.patch.object(bot_ext, "_start_temp_xray", return_value=(fake_proc, "/run/xray-probe-x.json", node_ports)) as m_start, \
             mock.patch.object(bot_ext, "_stop_temp_xray") as m_stop, \
             mock.patch.object(bot_ext, "probe_node_quality", return_value={
                 "status": "clean", "ok_count": 3, "total": 3, "ms": 120,
                 "chatgpt_ok": True, "chatgpt_status": "ok", "claude_ok": True,
             }) as m_ai, \
             mock.patch.object(bot_ext, "_curl_head_probe", return_value=("200", "", 45)) as m_tg:
            ok, results, err = bot_ext.ai_probe_all_nodes(timeout=7)

        self.assertTrue(ok)
        self.assertEqual(err, "")
        self.assertEqual([ob["tag"] for ob in m_start.call_args[0][0]], ["best", "tg1", "tg2"])
        m_ai.assert_called_once()
        self.assertEqual(m_tg.call_count, 2)
        m_stop.assert_called_once()
        self.assertEqual([r["kind"] for r in results], ["ai", "tg", "tg"])
        self.assertTrue(all(r["ok"] for r in results if r["kind"] == "tg"))

    def test_us_node_partial_google_included_below_clean_and_cf_not_banned(self):
        def _mk_node(rem, addr):
            return {
                "remark": rem,
                "address": addr,
                "sni": "example.com",
                "outbound": {
                    "protocol": "vless",
                    "settings": {"address": addr, "port": 443, "id": "u", "encryption": "none"},
                    "streamSettings": {"network": "xhttp", "security": "tls"},
                },
            }

        nodes = [
            _mk_node("Torrents Free", "10.0.0.1"),
            _mk_node("США🇺🇸👍", "10.0.0.2"),
            _mk_node("EU CF", "10.0.0.3"),
            _mk_node("DeadNode", "10.0.0.4"),
        ]
        fake_proc = mock.Mock()
        fake_proc.poll.return_value = None
        node_ports = [("s0", 23001), ("s1", 23002), ("s2", 23003), ("s3", 23004)]

        def fake_pq(proxy_url=None, connect_timeout=None, fail_fast=False, **_kw):
            self.assertEqual(connect_timeout, 2)
            self.assertTrue(fail_fast)
            if proxy_url.endswith(":23001"):
                return {"google_ok": True, "google_captcha": False, "gem_ok": True, "gem_code": "200", "reach_count": 1, "chatgpt_ok": True, "chatgpt_status": "ok", "claude_ok": True, "claude_status": "ok", "ms": 380}
            if proxy_url.endswith(":23002"):
                # US node: notebooklm 302 unsupported, but Gemini 200 + ChatGPT 200 + Claude 200
                return {"google_ok": False, "google_ru": True, "google_captcha": False, "gem_ok": True, "gem_code": "200", "reach_count": 1, "chatgpt_ok": True, "chatgpt_status": "ok", "claude_ok": True, "claude_status": "ok", "ms": 480}
            if proxy_url.endswith(":23003"):
                # Cloudflare challenge on ChatGPT must rank below GPT ok, not be dropped
                return {"google_ok": False, "google_ru": True, "google_captcha": False, "gem_ok": True, "gem_code": "200", "reach_count": 1, "chatgpt_ok": False, "chatgpt_status": "cf", "claude_ok": True, "claude_status": "ok", "ms": 200}
            return {"google_ok": False, "google_ru": False, "google_captcha": False, "gem_ok": False, "gem_code": "000", "reach_count": 0, "chatgpt_ok": False, "chatgpt_status": "skip", "claude_ok": False, "claude_status": "skip", "ms": 3000}

        with mock.patch.object(bot_ext, "load_env_file", return_value={"AI_SUB_URL": "https://sub.example/1"}), \
             mock.patch.object(bot_ext, "cleanup_stale_probe_files"), \
             mock.patch.object(bot_ext, "_fetch_sub_nodes", return_value=(True, nodes, "")), \
             mock.patch.object(bot_ext, "_save_sub_fingerprint"), \
             mock.patch.object(bot_ext, "_filter_valid_xray_batch", side_effect=lambda b: b), \
             mock.patch.object(bot_ext, "_start_temp_xray", return_value=(fake_proc, "/run/xray-probe-us.json", node_ports)), \
             mock.patch.object(bot_ext, "_stop_temp_xray"), \
             mock.patch.object(bot_ext, "probe_node_quality", side_effect=fake_pq), \
             mock.patch.object(bot_ext, "_curl_head_probe", return_value=("302", "", 200)), \
             mock.patch.object(bot_ext, "_atomic_write"):
            ok, info = bot_ext.ai_scan_nodes()

        self.assertTrue(ok)
        self.assertEqual([c["remark"] for c in info["top"]], ["Torrents Free", "США🇺🇸👍", "EU CF"])
        self.assertEqual(info["clean_total"], 1)
        self.assertEqual(info["partial_total"], 2)
        self.assertEqual(info["top"][0]["ai_tier"], "clean")
        self.assertEqual(info["top"][1]["ai_tier"], "partial")
        self.assertEqual(info["top"][2]["chatgpt_status"], "cf")

    def test_probe_node_quality_fail_fast_and_gpt_cf_keeps_clean_status(self):
        # Fail-fast stops after notebooklm 000 without calling gemini/chatgpt/claude
        with mock.patch.object(bot_ext, "_curl_head_probe", return_value=("000", "", 2000)) as m_head, \
             mock.patch.object(bot_ext, "_probe_chatgpt") as m_gpt, \
             mock.patch.object(bot_ext, "_probe_claude") as m_cl:
            q_dead = bot_ext.probe_node_quality(proxy_url="socks5h://127.0.0.1:20001", timeout=4, connect_timeout=2, fail_fast=True)
        self.assertEqual(q_dead["status"], "fail")
        self.assertEqual(m_head.call_count, 1)
        m_gpt.assert_not_called()
        m_cl.assert_not_called()

        # Clean Google with ChatGPT CF challenge keeps status="clean"
        with mock.patch.object(bot_ext, "_curl_head_probe", side_effect=[("301", "https://notebook.google.com/", 120), ("200", "", 150)]), \
             mock.patch.object(bot_ext, "_probe_chatgpt", return_value={"ok": False, "status": "cf", "code": "403"}), \
             mock.patch.object(bot_ext, "_probe_claude", return_value={"ok": True, "status": "ok", "code": "200"}):
            q_cf = bot_ext.probe_node_quality(proxy_url="socks5h://127.0.0.1:20001", timeout=4, attempts=1)
        self.assertEqual(q_cf["status"], "clean")
        self.assertTrue(q_cf["google_ok"])
        self.assertTrue(q_cf["gem_ok"])
        self.assertEqual(q_cf["chatgpt_status"], "cf")

    def test_no_malw_link_leftovers_in_runtime_files(self):
        core_dir = os.path.join(REPO_ROOT, "opt", "vpnpi_core")
        core_rels = tuple(
            os.path.join("opt", "vpnpi_core", fn)
            for fn in sorted(os.listdir(core_dir))
            if fn.endswith(".py")
        )
        static_dir = os.path.join(REPO_ROOT, "opt", "pi_dash_static")
        static_rels = tuple(
            os.path.join("opt", "pi_dash_static", fn)
            for fn in sorted(os.listdir(static_dir))
            if fn.endswith((".html", ".css", ".js", ".webmanifest"))
        )
        rel_paths = (
            os.path.join("opt", "bot_ext.py"),
            *core_rels,
            os.path.join("opt", "tg-bot.py"),
            os.path.join("opt", "pi-dash.py"),
            *static_rels,
            os.path.join("etc", "wireguard", "vpn-route.sh"),
            os.path.join("usr", "local", "bin", "ai-node.sh"),
            os.path.join("etc", "systemd", "system", "AdGuardHome.service"),
            "restore.sh",
        )
        for rel in rel_paths:
            with open(os.path.join(REPO_ROOT, rel), encoding="utf-8") as f:
                txt = f.read()
            for banned in ("malw.link", "ai-dns-bypass", "vpn_out_ips"):
                self.assertNotIn(banned, txt, msg=f"{banned} found in {rel}")

    def test_ai_node_sh_get_mode_skips_block_domain_and_ip_rules(self):
        sh_path = os.path.join(REPO_ROOT, "usr", "local", "bin", "ai-node.sh")
        with open(sh_path, encoding="utf-8") as f:
            sh_txt = f.read()
        m_get = re.search(r"get_mode\(\)\s*\{\s*python3 - \"\$CFG\" <<'PY'\n(.*?)\nPY", sh_txt, re.S)
        m_redir = re.search(r"get_redir_mode\(\)\s*\{\s*python3 - \"\$CFG\" <<'PY'\n(.*?)\nPY", sh_txt, re.S)
        self.assertIsNotNone(m_get)
        self.assertIsNotNone(m_redir)

        ex_path = os.path.join(REPO_ROOT, "etc", "xray", "config.example.json")
        res = subprocess.run([sys.executable, "-c", m_get.group(1), ex_path], capture_output=True, text=True, timeout=5)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(res.stdout.strip(), "best")

        with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=False) as tf:
            cfg = _load_example_cfg()
            cfg["routing"]["rules"].insert(0, {"type": "field", "inboundTag": ["redir-in"], "ip": ["127.0.0.0/8"], "outboundTag": "block"})
            json.dump(cfg, tf)
            tmp_cfg = tf.name
        try:
            res2 = subprocess.run([sys.executable, "-c", m_redir.group(1), tmp_cfg], capture_output=True, text=True, timeout=5)
            self.assertEqual(res2.returncode, 0, msg=res2.stderr)
            self.assertEqual(res2.stdout.strip(), "")
        finally:
            os.unlink(tmp_cfg)

    def test_legacy_redir_in_ssrf_block_rule_is_cleaned(self):
        cfg = _load_example_cfg()
        legacy_rule = {"type": "field", "inboundTag": ["redir-in"], "ip": ["127.0.0.0/8", "10.0.0.0/8"], "outboundTag": "block"}
        custom_rule = {"type": "field", "inboundTag": ["redir-in"], "ip": ["203.0.113.10/32"], "outboundTag": "block"}
        cfg["routing"]["rules"].insert(0, legacy_rule)
        cfg["routing"]["rules"].insert(1, custom_rule)
        with mock.patch("os.path.exists", return_value=False):
            changed = bot_ext._ensure_xray_wg_direct_and_youtube_rule(cfg)
        self.assertTrue(changed)
        self.assertNotIn(legacy_rule, cfg["routing"]["rules"])
        self.assertIn(custom_rule, cfg["routing"]["rules"])


if __name__ == "__main__":
    unittest.main()
