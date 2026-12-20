import copy
import json
import os
import sys
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

import bot_ext  # noqa: E402


def _load_example_cfg():
    path = os.path.join(REPO_ROOT, "etc", "xray", "config.example.json")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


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
            if r.get("outboundTag") == "block" and set(r.get("inboundTag") or []) == {"socks-in", "tg-http-in"}
        )
        ssrf_rule = rules[ssrf_idx]
        for cidr in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"):
            self.assertIn(cidr, ssrf_rule["ip"])
        self.assertNotIn("redir-in", ssrf_rule["inboundTag"])
        yt_idx = next(i for i, r in enumerate(rules) if r.get("outboundTag") == "wg-direct")
        tg_http_idx = next(i for i, r in enumerate(rules) if r.get("inboundTag") == ["tg-http-in"])
        tg_ip_idx = next(i for i, r in enumerate(rules) if r.get("balancerTag") == "bal-tg" and "redir-in" in r.get("inboundTag", []))
        main_idx = next(i for i, r in enumerate(rules) if "redir-in" in r.get("inboundTag", []) and "socks-in" in r.get("inboundTag", []))
        self.assertLess(ssrf_idx, yt_idx)
        self.assertLess(ssrf_idx, tg_http_idx)
        self.assertLess(yt_idx, tg_http_idx)
        self.assertLess(tg_http_idx, tg_ip_idx)
        self.assertLess(tg_ip_idx, main_idx)

        # Example config template must already carry UseIPv4 on wg-direct and the SSRF block rule
        ex_cfg = _load_example_cfg()
        ex_wg = next(ob for ob in ex_cfg["outbounds"] if ob.get("tag") == "wg-direct")
        self.assertEqual(ex_wg["streamSettings"]["sockopt"].get("domainStrategy"), "UseIPv4")
        ex_ssrf = next(
            r for r in ex_cfg["routing"]["rules"]
            if r.get("outboundTag") == "block" and set(r.get("inboundTag") or []) == {"socks-in", "tg-http-in"}
        )
        for cidr in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"):
            self.assertIn(cidr, ex_ssrf["ip"])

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

        # Both supported AI modes keep observatory restricted to present tg nodes
        for mode in ("best", "dns"):
            cfg_m = copy.deepcopy(base)
            bot_ext._ensure_xray_wg_direct_and_youtube_rule(cfg_m, ai_mode=mode)
            self.assertEqual(cfg_m["observatory"]["subjectSelector"], ["tg1", "tg2"])

    def test_only_best_and_dns_modes_allowed_and_missing_best_message(self):
        for bad_mode in ("auto", "pl", "us", "ai", "unknown"):
            ok, msg = bot_ext.ai_set_mode(bad_mode)
            self.assertFalse(ok)
            self.assertIn("Неизвестный режим", msg)

        cfg = _load_example_cfg()
        cfg["outbounds"] = [ob for ob in cfg["outbounds"] if ob.get("tag") != "best"]
        with mock.patch("os.path.exists", return_value=True), \
             mock.patch("builtins.open", mock.mock_open(read_data=json.dumps(cfg))):
            ok_sw, msg_sw = bot_ext._switch_xray_node_unlocked("best")
        self.assertFalse(ok_sw)
        self.assertIn("Найти живой узел", msg_sw)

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
                "outbound": {"protocol": "vless", "settings": {"vnext": [{"address": addr, "port": 443, "users": []}]}},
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
                    "settings": {"vnext": [{"address": addr, "port": 443, "users": [{"id": "u", "encryption": "none"}]}]},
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


if __name__ == "__main__":
    unittest.main()
