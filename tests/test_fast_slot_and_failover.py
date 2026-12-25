import contextlib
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

import bot_ext  # noqa: E402


def _load_tg_bot():
    path = os.path.join(OPT_DIR, "tg-bot.py")
    spec = importlib.util.spec_from_file_location("tg_bot_fast_failover_mod", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tg_bot = _load_tg_bot()


def _load_example_cfg():
    with open(os.path.join(REPO_ROOT, "etc", "xray", "config.example.json"), encoding="utf-8") as f:
        return json.load(f)


class TestFastSlotRoutingAndScanner(unittest.TestCase):
    def test_xray_routing_rules_normal_vs_xray_all_with_fast_and_fallback(self):
        base = _load_example_cfg()
        ai_doms = ["gemini.google.com", "chatgpt.com", "claude.ai"]

        # Normal mode (XRAY_ALL=0): YouTube -> wg-direct, bal-tg -> wg-direct, catch-all -> best
        cfg_norm = copy.deepcopy(base)
        with mock.patch.object(bot_ext, "_get_ai_domains", return_value=ai_doms):
            bot_ext._ensure_xray_wg_direct_and_youtube_rule(cfg_norm, xray_all=False)
        rules_norm = cfg_norm["routing"]["rules"]
        yt_norm = next(r for r in rules_norm if "domain:youtube.com" in r.get("domain", []))
        self.assertEqual(yt_norm["outboundTag"], "wg-direct")
        self.assertEqual(cfg_norm["routing"]["balancers"][0]["fallbackTag"], "wg-direct")
        catch_norm = rules_norm[-1]
        self.assertEqual(catch_norm["inboundTag"], ["redir-in", "socks-in"])
        self.assertEqual(catch_norm["outboundTag"], "best")
        self.assertEqual(bot_ext._detect_xray_cfg_mode(cfg_norm), "best")

        # XRAY_ALL=1 with fast + best: YouTube/bal-tg/redir-in -> fast; AI domains & socks-in -> best
        cfg_xall = copy.deepcopy(base)
        with mock.patch.object(bot_ext, "_get_ai_domains", return_value=ai_doms):
            bot_ext._ensure_xray_wg_direct_and_youtube_rule(cfg_xall, xray_all=True)
            changed_again = bot_ext._ensure_xray_wg_direct_and_youtube_rule(cfg_xall, xray_all=True)
        self.assertFalse(changed_again, "Routing sync must be idempotent")
        rules_x = cfg_xall["routing"]["rules"]
        yt_idx = next(i for i, r in enumerate(rules_x) if "domain:youtube.com" in r.get("domain", []))
        ai_idx = next(i for i, r in enumerate(rules_x) if r.get("outboundTag") == "best" and "domain:gemini.google.com" in r.get("domain", []))
        socks_idx = next(i for i, r in enumerate(rules_x) if r.get("inboundTag") == ["socks-in"])
        redir_idx = next(i for i, r in enumerate(rules_x) if r.get("inboundTag") == ["redir-in"] and not r.get("domain") and not r.get("ip"))

        self.assertEqual(rules_x[yt_idx]["outboundTag"], "fast")
        self.assertEqual(cfg_xall["routing"]["balancers"][0]["fallbackTag"], "fast")
        self.assertEqual(rules_x[ai_idx]["domain"], [f"domain:{d}" for d in ai_doms])
        self.assertEqual(rules_x[socks_idx]["outboundTag"], "best")
        self.assertEqual(rules_x[redir_idx]["outboundTag"], "fast")
        self.assertLess(yt_idx, ai_idx)
        self.assertLess(ai_idx, socks_idx)
        self.assertLess(socks_idx, redir_idx)
        self.assertEqual(bot_ext._detect_xray_cfg_mode(cfg_xall), "best")

        # XRAY_ALL=1 without fast outbound -> clean fallback to best
        cfg_nofast = copy.deepcopy(base)
        cfg_nofast["outbounds"] = [ob for ob in cfg_nofast["outbounds"] if ob.get("tag") != "fast"]
        with mock.patch.object(bot_ext, "_get_ai_domains", return_value=ai_doms):
            bot_ext._ensure_xray_wg_direct_and_youtube_rule(cfg_nofast, xray_all=True)
        yt_fb = next(r for r in cfg_nofast["routing"]["rules"] if "domain:youtube.com" in r.get("domain", []))
        self.assertEqual(yt_fb["outboundTag"], "best")
        self.assertEqual(cfg_nofast["routing"]["balancers"][0]["fallbackTag"], "best")
        self.assertEqual(cfg_nofast["routing"]["rules"][-1]["outboundTag"], "best")

        # Switching back to XRAY_ALL=0 removes AI-split rules and restores wg-direct + combined catch-all
        with mock.patch.object(bot_ext, "_get_ai_domains", return_value=ai_doms):
            bot_ext._ensure_xray_wg_direct_and_youtube_rule(cfg_xall, xray_all=False)
        yt_back = next(r for r in cfg_xall["routing"]["rules"] if "domain:youtube.com" in r.get("domain", []))
        self.assertEqual(yt_back["outboundTag"], "wg-direct")
        self.assertEqual(cfg_xall["routing"]["balancers"][0]["fallbackTag"], "wg-direct")
        self.assertEqual(cfg_xall["routing"]["rules"][-1]["inboundTag"], ["redir-in", "socks-in"])
        self.assertEqual(cfg_xall["routing"]["rules"][-1]["outboundTag"], "best")

    def test_select_best_fast_candidate_scoring_and_country_detection(self):
        self.assertEqual(bot_ext._detect_node_country_code("🇰🇿 Казахстан #1"), "KZ")
        self.assertTrue(bot_ext._is_no_yt_ads_country("🇰🇿 Казахстан #1"))
        self.assertTrue(bot_ext._is_no_yt_ads_country("Армения fast"))
        self.assertFalse(bot_ext._is_no_yt_ads_country("🇩🇪 Германия"))

        # Unlimited always beats faster limited
        cands_lim = [
            {"remark": "🇩🇪 WL #1", "limited": True, "no_yt_ads": False, "ms": 40, "mbps": 90.0},
            {"remark": "🇳🇱 NL #1", "limited": False, "no_yt_ads": False, "ms": 120, "mbps": 25.0},
        ]
        self.assertEqual(bot_ext._select_best_fast_candidate(cands_lim)["remark"], "🇳🇱 NL #1")

        # No-YT-ads country wins when >= 15 Mbps and < 350 ms even if slower than DE
        cands_noads_ok = [
            {"remark": "🇩🇪 DE #1", "limited": False, "no_yt_ads": False, "ms": 60, "mbps": 55.0},
            {"remark": "🇰🇿 KZ #1", "limited": False, "no_yt_ads": True, "ms": 180, "mbps": 18.0},
        ]
        self.assertEqual(bot_ext._select_best_fast_candidate(cands_noads_ok)["remark"], "🇰🇿 KZ #1")

        # No-YT-ads country wins via >= 60% ratio even when < 15 Mbps
        cands_ratio = [
            {"remark": "🇩🇪 DE #1", "limited": False, "no_yt_ads": False, "ms": 80, "mbps": 18.0},
            {"remark": "🇲🇩 MD #1", "limited": False, "no_yt_ads": True, "ms": 150, "mbps": 11.5},
        ]
        self.assertEqual(bot_ext._select_best_fast_candidate(cands_ratio)["remark"], "🇲🇩 MD #1")

        # Slow no-YT-ads (<15 Mbps and <60% of leader) loses to faster node
        cands_slow_noads = [
            {"remark": "🇩🇪 DE #1", "limited": False, "no_yt_ads": False, "ms": 60, "mbps": 50.0},
            {"remark": "🇰🇿 KZ #1", "limited": False, "no_yt_ads": True, "ms": 180, "mbps": 6.0},
        ]
        self.assertEqual(bot_ext._select_best_fast_candidate(cands_slow_noads)["remark"], "🇩🇪 DE #1")

        # High-ping no-YT-ads (>= 350 ms) loses to faster node
        cands_high_ping = [
            {"remark": "🇳🇱 NL #1", "limited": False, "no_yt_ads": False, "ms": 90, "mbps": 40.0},
            {"remark": "🇰🇿 KZ #1", "limited": False, "no_yt_ads": True, "ms": 380, "mbps": 35.0},
        ]
        self.assertEqual(bot_ext._select_best_fast_candidate(cands_high_ping)["remark"], "🇳🇱 NL #1")

    def test_curl_speed_probe_accepts_max_time_partial_http_200(self):
        fake_res = mock.Mock(returncode=28, stdout="200 3145728.0 0.250", stderr="")
        with mock.patch.object(bot_ext.sp, "run", return_value=fake_res) as m_run:
            mbps, code, ttfb = bot_ext._curl_speed_probe(proxy_url="socks5h://127.0.0.1:21000", max_time=4)
        self.assertEqual(code, "200")
        self.assertAlmostEqual(mbps, 25.17, places=2)
        self.assertEqual(ttfb, 250)
        cmd = m_run.call_args[0][0]
        self.assertIn("/dev/null", cmd)
        self.assertIn("--max-time", cmd)

    def test_ai_scan_fast_node_picks_no_ads_and_writes_meta(self):
        def _mk(rem, addr):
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
            _mk("🇩🇪 Белые списки #1", "10.0.0.1"),
            _mk("🇳🇱 NL Fast", "10.0.0.2"),
            _mk("🇰🇿 Казахстан", "10.0.0.3"),
        ]
        fake_proc = mock.Mock()
        fake_proc.poll.return_value = None

        def fake_start(obs, gomemlimit="24MiB"):
            self.assertEqual(gomemlimit, "24MiB")
            return fake_proc, "/run/xray-probe-fast.json", [(ob["tag"], 22000 + i) for i, ob in enumerate(obs)]

        def fake_head(url, proxy_url=None, **_kw):
            return ("204", "", 120 if proxy_url.endswith("22000") else 190)

        def fake_speed(url=None, proxy_url=None, max_time=4):
            if proxy_url.endswith("22000"):
                return (48.0, "200", 120)
            return (22.0, "200", 190)

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = os.path.join(tmpdir, "config.json")
            meta_path = os.path.join(tmpdir, "ai-fast-meta.json")
            cfg_data = _load_example_cfg()
            for ob in cfg_data["outbounds"]:
                if ob.get("tag") in ("best", "fast"):
                    ob["settings"]["address"] = "203.0.113.10"
                    ob["settings"]["id"] = "11111111-2222-3333-4444-555555555555"
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg_data, f)

            def fake_atomic(path, content, mode=0o600, root_own=True):
                with open(path, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(content)

            with contextlib.ExitStack() as stack:
                for p in (
                    mock.patch.object(bot_ext, "XRAY_CFG", cfg_path),
                    mock.patch.object(bot_ext, "AI_FAST_META_FILE", meta_path),
                    mock.patch.object(bot_ext, "load_env_file", return_value={"AI_SUB_URL": "https://sub.example/1"}),
                    mock.patch.object(bot_ext, "cleanup_stale_probe_files"),
                    mock.patch.object(bot_ext, "_fetch_sub_nodes", return_value=(True, nodes, "")),
                    mock.patch.object(bot_ext, "_save_sub_fingerprint"),
                    mock.patch.object(bot_ext, "_filter_valid_xray_batch", side_effect=lambda b: b),
                    mock.patch.object(bot_ext, "_start_temp_xray", side_effect=fake_start),
                    mock.patch.object(bot_ext, "_stop_temp_xray"),
                    mock.patch.object(bot_ext, "_curl_head_probe", side_effect=fake_head),
                    mock.patch.object(bot_ext, "_curl_speed_probe", side_effect=fake_speed),
                    mock.patch.object(bot_ext, "_validate_xray_cfg_text", return_value=(True, "")),
                    mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()),
                    mock.patch.object(bot_ext, "ai_service_active", return_value=True),
                    mock.patch.object(bot_ext, "_atomic_write", side_effect=fake_atomic),
                    mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")),
                ):
                    stack.enter_context(p)
                ok, info = bot_ext.ai_scan_fast_node()

            self.assertTrue(ok, msg=info)
            self.assertEqual(info["tested_stage1"], 2)  # Limited node skipped up front
            self.assertEqual(info["chosen"]["remark"], "🇰🇿 Казахстан")
            self.assertEqual(info["chosen"]["country"], "KZ")
            self.assertTrue(info["chosen"]["no_yt_ads"])
            self.assertFalse(info["chosen"]["limited"])
            self.assertEqual(info["chosen"]["mbps"], 22.0)
            with open(meta_path, encoding="utf-8") as mf:
                saved_meta = json.load(mf)
            self.assertEqual(saved_meta["remark"], "🇰🇿 Казахстан")
            self.assertEqual(saved_meta["mbps"], 22.0)


class TestAutoFailoverAndManualProtection(unittest.TestCase):
    def test_manual_vs_auto_flags_and_rollback(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            flag_path = os.path.join(tmpdir, "xray-all.flag")
            auto_path = os.path.join(tmpdir, "xray-all-auto.flag")
            cfg_path = os.path.join(tmpdir, "config.json")
            cfg_data = _load_example_cfg()
            for ob in cfg_data["outbounds"]:
                if ob.get("tag") in ("best", "fast"):
                    ob["settings"]["address"] = "203.0.113.10"
                    ob["settings"]["id"] = "11111111-2222-3333-4444-555555555555"
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg_data, f)

            def fake_atomic(path, content, mode=0o600, root_own=True):
                with open(path, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(content)

            with mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag_path), \
                 mock.patch.object(bot_ext, "XRAY_ALL_AUTO_FLAG", auto_path), \
                 mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=fake_atomic), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_validate_xray_cfg_text", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
                # Auto ON sets both flags
                ok_a, _ = bot_ext.xray_all_set_mode(True, auto=True)
                self.assertTrue(ok_a)
                self.assertTrue(bot_ext.xray_all_get_mode())
                self.assertTrue(bot_ext.xray_all_is_auto())

                # Manual ON clears auto flag
                ok_m, _ = bot_ext.xray_all_set_mode(True, auto=False)
                self.assertTrue(ok_m)
                self.assertTrue(bot_ext.xray_all_get_mode())
                self.assertFalse(bot_ext.xray_all_is_auto())

                # Auto OFF refuses to disable manual mode
                ok_ref, msg_ref = bot_ext.xray_all_set_mode(False, auto=True)
                self.assertFalse(ok_ref)
                self.assertIn("вручную", msg_ref)
                self.assertTrue(bot_ext.xray_all_get_mode())

                # Manual OFF removes flag
                ok_off, _ = bot_ext.xray_all_set_mode(False, auto=False)
                self.assertTrue(ok_off)
                self.assertFalse(bot_ext.xray_all_get_mode())

                # Rollback restores both flags when vpn-route.sh fails
                with mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=1, stdout="", stderr="boom")):
                    ok_fail, _ = bot_ext.xray_all_set_mode(True, auto=True)
                self.assertFalse(ok_fail)
                self.assertFalse(os.path.exists(flag_path))
                self.assertFalse(os.path.exists(auto_path))

    def test_guard_wg_step_ignores_manual_xray_all(self):
        state = tg_bot._new_wg_guard_state()
        state["fail"] = 5
        alerts = []
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "xray_all_is_auto", return_value=False), \
             mock.patch.object(bot_ext, "wg_ok") as m_wg, \
             mock.patch.object(bot_ext, "xray_all_set_mode") as m_set, \
             mock.patch.object(tg_bot.subprocess, "run") as m_run:
            res = tg_bot._guard_wg_step(state, 1000.0, notify_fn=alerts.append)
        self.assertEqual(res, "manual_xray_all")
        self.assertEqual(state["fail"], 0)
        m_wg.assert_not_called()
        m_set.assert_not_called()
        m_run.assert_not_called()
        self.assertEqual(alerts, [])

    def test_guard_wg_step_failover_retry_and_hysteresis_return(self):
        env_state = {"xall": False, "auto": False, "wg_ok": False}
        alerts = []
        wg_state = tg_bot._new_wg_guard_state()

        def fake_set(enable, auto=False):
            env_state["xall"] = enable
            env_state["auto"] = enable and auto
            return True, "OK"

        with mock.patch.object(bot_ext, "xray_all_get_mode", side_effect=lambda: env_state["xall"]), \
             mock.patch.object(bot_ext, "xray_all_is_auto", side_effect=lambda: env_state["auto"]), \
             mock.patch.object(bot_ext, "xray_all_set_mode", side_effect=fake_set), \
             mock.patch.object(bot_ext, "wg_ok", side_effect=lambda: env_state["wg_ok"]), \
             mock.patch.object(bot_ext, "wg_handshake_age_sec", return_value=240), \
             mock.patch.object(bot_ext, "gateway_ok", return_value=True), \
             mock.patch.object(bot_ext, "isp_direct_ok", return_value=True), \
             mock.patch.object(bot_ext, "xray_all_candidate_ready", return_value=True), \
             mock.patch.object(bot_ext, "ai_fast_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_fast_summary", return_value="KZ (22.0 Мбит/с)"), \
             mock.patch.object(bot_ext, "_wg_file_lock", mock.MagicMock()), \
             mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")) as m_run:
            now = 1000.0
            # Tick 1 (~20s) -> degraded; Tick 2 (~40s) -> restart WG
            self.assertEqual(tg_bot._guard_wg_step(wg_state, now, alerts.append), "wg_degraded")
            self.assertEqual(tg_bot._guard_wg_step(wg_state, now + 20, alerts.append), "wg_restarted")
            # Ticks 3..5 (~60..100s) -> degraded; Tick 6 (~120s) -> suppressed by 120s restart cooldown (80s elapsed)
            for t in range(3, 6):
                self.assertEqual(tg_bot._guard_wg_step(wg_state, now + (t - 1) * 20, alerts.append), "wg_degraded")
            self.assertEqual(tg_bot._guard_wg_step(wg_state, now + 100, alerts.append), "wg_restart_cooldown")
            self.assertEqual(m_run.call_count, 1)
            # Ticks 7..9 (~140..180s) -> degraded; Tick 10 (~200s) -> auto-failover ON
            for t in range(7, 10):
                self.assertEqual(tg_bot._guard_wg_step(wg_state, now + (t - 1) * 20, alerts.append), "wg_degraded")
            self.assertEqual(tg_bot._guard_wg_step(wg_state, now + 180, alerts.append), "auto_failover_on")
            self.assertTrue(env_state["xall"] and env_state["auto"])
            self.assertTrue(any("KZ" in a for a in alerts))

            # Recovery hysteresis: 18/18 OKs BEFORE 10 min elapsed must NOT disable xray-all
            env_state["wg_ok"] = True
            t_rec = now + 200
            for i in range(18):
                self.assertEqual(tg_bot._guard_wg_step(wg_state, t_rec + i * 20, alerts.append), "auto_recovering")
            self.assertTrue(env_state["xall"])

            # Wait past 10 min (auto_since = now + 180 -> need >= now + 780) -> recovers!
            self.assertEqual(tg_bot._guard_wg_step(wg_state, now + 780, alerts.append), "auto_recovered")
            self.assertFalse(env_state["xall"])
            self.assertFalse(env_state["auto"])
            self.assertTrue(any("Авто-возврат" in a for a in alerts))

            # Verify retry inside auto failover at 90th down tick (~30 min)
            env_state.update({"xall": True, "auto": True, "wg_ok": False})
            wg_state["auto_since"] = now + 2000
            wg_state["auto_down_ticks"] = tg_bot._WG_AUTO_RETRY_TICKS - 1
            m_run_before = m_run.call_count
            self.assertEqual(tg_bot._guard_wg_step(wg_state, now + 2120, alerts.append), "auto_wg_retry")
            self.assertEqual(m_run.call_count, m_run_before + 1)

    def test_guard_wg_step_no_restart_when_wg_ok_despite_stale_handshake(self):
        wg_state = tg_bot._new_wg_guard_state()
        alerts = []
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "wg_ok", return_value=True), \
             mock.patch.object(bot_ext, "wg_handshake_age_sec", return_value=420), \
             mock.patch.object(tg_bot.subprocess, "run") as m_run:
            res = tg_bot._guard_wg_step(wg_state, 1000.0, notify_fn=alerts.append)
        self.assertEqual(res, "wg_ok")
        self.assertEqual(wg_state["fail"], 0)
        m_run.assert_not_called()
        self.assertEqual(alerts, [])

    def test_guard_wg_step_skips_when_gateway_down_or_wg_lock_held(self):
        wg_state = tg_bot._new_wg_guard_state()
        wg_state["fail"] = 1
        alerts = []
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "wg_ok", return_value=False), \
             mock.patch.object(bot_ext, "gateway_ok", return_value=False), \
             mock.patch.object(tg_bot.subprocess, "run") as m_run:
            self.assertEqual(tg_bot._guard_wg_step(wg_state, 1000.0, notify_fn=alerts.append), "no_gateway")
        self.assertEqual(wg_state["fail"], 0)
        m_run.assert_not_called()

        with bot_ext._wg_lock:
            with mock.patch.object(bot_ext, "wg_ok") as m_wg:
                self.assertEqual(tg_bot._guard_wg_step(wg_state, 1020.0, notify_fn=alerts.append), "wg_busy")
            m_wg.assert_not_called()

    def test_guard_wg_step_restart_alert_cooldown(self):
        wg_state = tg_bot._new_wg_guard_state()
        alerts = []
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "wg_ok", return_value=False), \
             mock.patch.object(bot_ext, "wg_handshake_age_sec", return_value=None), \
             mock.patch.object(bot_ext, "gateway_ok", return_value=True), \
             mock.patch.object(bot_ext, "isp_direct_ok", return_value=True), \
             mock.patch.object(bot_ext, "_wg_file_lock", mock.MagicMock()), \
             mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")) as m_run:
            # First restart at fail==2 sends 1 alert
            self.assertEqual(tg_bot._guard_wg_step(wg_state, 1000.0, alerts.append), "wg_degraded")
            self.assertEqual(tg_bot._guard_wg_step(wg_state, 1020.0, alerts.append), "wg_restarted")
            self.assertEqual(len(alerts), 1)
            self.assertEqual(m_run.call_count, 1)

            # Second restart at fail==6 (80s after first) -> suppressed by 120s restart cooldown
            for i in range(3):
                self.assertEqual(tg_bot._guard_wg_step(wg_state, 1040.0 + i * 20, alerts.append), "wg_degraded")
            self.assertEqual(tg_bot._guard_wg_step(wg_state, 1100.0, alerts.append), "wg_restart_cooldown")
            self.assertEqual(m_run.call_count, 1)
            self.assertEqual(len(alerts), 1)

            # Restart at 1139s (119s elapsed) still blocked; at 1140s (120s elapsed) runs silently (alert cooldown 600s)
            wg_state["fail"] = 1
            self.assertEqual(tg_bot._guard_wg_step(wg_state, 1139.0, alerts.append), "wg_restart_cooldown")
            self.assertEqual(m_run.call_count, 1)
            wg_state["fail"] = 1
            self.assertEqual(tg_bot._guard_wg_step(wg_state, 1140.0, alerts.append), "wg_restarted")
            self.assertEqual(m_run.call_count, 2)
            self.assertEqual(len(alerts), 1)

            # After 600s alert cooldown & 120s restart cooldown, alerts again
            wg_state["fail"] = 1
            self.assertEqual(tg_bot._guard_wg_step(wg_state, 1700.0, alerts.append), "wg_restarted")
            self.assertEqual(m_run.call_count, 3)
            self.assertEqual(len(alerts), 2)

    def test_guard_wg_step_hysteresis_and_toctou_lock_recheck(self):
        # 1) Hysteresis: single wg_ok() reduces fail by 2 instead of resetting to 0
        wg_state = tg_bot._new_wg_guard_state()
        wg_state["fail"] = 8
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "wg_ok", return_value=True), \
             mock.patch.object(bot_ext, "wg_handshake_age_sec", return_value=10):
            self.assertEqual(tg_bot._guard_wg_step(wg_state, 100.0, lambda *_: None), "wg_ok")
            self.assertEqual(wg_state["fail"], 6)
            for exp in (4, 2, 0, 0):
                self.assertEqual(tg_bot._guard_wg_step(wg_state, 120.0, lambda *_: None), "wg_ok")
                self.assertEqual(wg_state["fail"], exp)

        # 2) TOCTOU on restart: xray_all flips to True before restart lock -> must NOT restart wg-quick@wg0
        wg_state = tg_bot._new_wg_guard_state()
        wg_state["fail"] = 1
        xall_seq = iter([False, True])
        with mock.patch.object(bot_ext, "xray_all_get_mode", side_effect=lambda: next(xall_seq, True)), \
             mock.patch.object(bot_ext, "xray_all_is_auto", return_value=False), \
             mock.patch.object(bot_ext, "wg_ok", return_value=False), \
             mock.patch.object(bot_ext, "gateway_ok", return_value=True), \
             mock.patch.object(bot_ext, "isp_direct_ok", return_value=True), \
             mock.patch.object(bot_ext, "wg_handshake_age_sec", return_value=300), \
             mock.patch.object(tg_bot.subprocess, "run") as m_run:
            res = tg_bot._guard_wg_step(wg_state, 200.0, lambda *_: None)
        self.assertEqual(res, "manual_xray_all")
        m_run.assert_not_called()

        # 3) TOCTOU on failover: manual xray_all appears before failover lock -> must NOT call xray_all_set_mode
        wg_state = tg_bot._new_wg_guard_state()
        wg_state["fail"] = 9
        xall_seq2 = iter([False, True])
        with mock.patch.object(bot_ext, "xray_all_get_mode", side_effect=lambda: next(xall_seq2, True)), \
             mock.patch.object(bot_ext, "xray_all_is_auto", return_value=False), \
             mock.patch.object(bot_ext, "wg_ok", return_value=False), \
             mock.patch.object(bot_ext, "gateway_ok", return_value=True), \
             mock.patch.object(bot_ext, "isp_direct_ok", return_value=True), \
             mock.patch.object(bot_ext, "wg_handshake_age_sec", return_value=300), \
             mock.patch.object(bot_ext, "xray_all_candidate_ready", return_value=True), \
             mock.patch.object(bot_ext, "xray_all_set_mode") as m_set:
            res2 = tg_bot._guard_wg_step(wg_state, 300.0, lambda *_: None)
        self.assertEqual(res2, "manual_xray_all")
        self.assertEqual(wg_state["fail"], 0)
        m_set.assert_not_called()

        # 4) TOCTOU on auto_recover: mode switches to manual before recover lock -> must NOT call xray_all_set_mode
        wg_state = tg_bot._new_wg_guard_state()
        wg_state["auto_since"] = 100.0
        wg_state["wg_ok_streak"] = tg_bot._WG_AUTO_RECOVER_STREAK - 1
        state_holder = {"pair": (True, True), "calls": 0}

        def _get_xall():
            state_holder["calls"] += 1
            if state_holder["calls"] == 2:
                state_holder["pair"] = (True, False)
            return state_holder["pair"][0]

        def _get_auto():
            return state_holder["pair"][1]

        with mock.patch.object(bot_ext, "xray_all_get_mode", side_effect=_get_xall), \
             mock.patch.object(bot_ext, "xray_all_is_auto", side_effect=_get_auto), \
             mock.patch.object(bot_ext, "wg_ok", return_value=True), \
             mock.patch.object(bot_ext, "xray_all_set_mode") as m_set_rec:
            res3 = tg_bot._guard_wg_step(wg_state, 1000.0, lambda *_: None)
        self.assertEqual(res3, "manual_xray_all")
        m_set_rec.assert_not_called()

    def test_wg_direct_endpoint_resolution_and_refresh(self):
        # 1. Domain resolves via gateway first
        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="cname.example.\n203.0.113.10\n")) as m_run:
            self.assertEqual(bot_ext._resolve_wg_endpoint_target("vpn.example.test:51820"), "203.0.113.10:51820")
        self.assertIn("@192.168.0.1", m_run.call_args[0][0])

        # 2. Gateway fails -> fallback to 77.88.8.8
        def fake_dig(cmd, **_kw):
            if "@192.168.0.1" in cmd:
                return mock.Mock(returncode=9, stdout="")
            if "@77.88.8.8" in cmd:
                return mock.Mock(returncode=0, stdout="198.51.100.42\n")
            return mock.Mock(returncode=1, stdout="")

        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext.sp, "run", side_effect=fake_dig):
            self.assertEqual(bot_ext._resolve_wg_endpoint_target("vpn.example.test:51820"), "198.51.100.42:51820")

        # 3. Both DNS fail -> empty string (avoids blocking wg set on AdGuardHome)
        with mock.patch.object(bot_ext, "_lan_gateway_ip", return_value="192.168.0.1"), \
             mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=9, stdout="")):
            self.assertEqual(bot_ext._resolve_wg_endpoint_target("vpn.example.test:51820"), "")

        # 4. IPv4 endpoint bypasses DNS completely
        with mock.patch.object(bot_ext.sp, "run") as m_run_ip:
            self.assertEqual(bot_ext._resolve_wg_endpoint_target("203.0.113.5:51820"), "203.0.113.5:51820")
        m_run_ip.assert_not_called()

        # 5. _wg_refresh_endpoint_unlocked uses resolved IP:port
        with tempfile.TemporaryDirectory() as tmpdir:
            conf_path = os.path.join(tmpdir, "wg0.conf")
            test_pk = "A" * 42 + "A="
            with open(conf_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(f"[Peer]\nPublicKey = {test_pk}\nEndpoint = vpn.example.test:45000\n")
            with mock.patch.object(bot_ext, "WG_CONF", conf_path), \
                 mock.patch.object(bot_ext, "_resolve_wg_endpoint_target", return_value="203.0.113.77:45000"), \
                 mock.patch.object(bot_ext.sp, "run") as m_wg_set:
                self.assertTrue(bot_ext._wg_refresh_endpoint_unlocked())
            m_wg_set.assert_called_once()
            self.assertEqual(m_wg_set.call_args[0][0], ["wg", "set", "wg0", "peer", test_pk, "endpoint", "203.0.113.77:45000"])

    def test_sysctl_udp_conntrack_timeouts(self):
        path = os.path.join(REPO_ROOT, "etc", "sysctl.d", "99-net-tune.conf")
        with open(path, encoding="utf-8", newline="") as f:
            txt = f.read()
        self.assertNotIn("\r\n", txt)
        self.assertIn("net.netfilter.nf_conntrack_udp_timeout=60", txt)
        self.assertIn("net.netfilter.nf_conntrack_udp_timeout_stream=180", txt)

    def test_vpn_route_sh_adds_wg_ip_policy_rule(self):
        path = os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh")
        with open(path, encoding="utf-8", newline="") as f:
            script = f.read()
        self.assertNotIn("\r\n", script)
        self.assertIn('ip rule add from "${WG_IP}/32" table 100', script)
        self.assertIn("stale_from", script)

    def test_ai_sub_tick_refreshes_fast_only_when_needed(self):
        bot_ext._t_ai_sub = 0.0
        bot_ext._ai_sub_err_ts = 0.0
        with mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_sub_update", return_value=(True, False, "OK")), \
             mock.patch("os.path.exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_fast_needs_refresh", return_value=False), \
             mock.patch.object(bot_ext, "ai_scan_fast_node") as m_scan, \
             mock.patch("time.monotonic", return_value=5000.0):
            bot_ext.ai_sub_tick(lambda *_a, **_kw: None)
        m_scan.assert_not_called()

        bot_ext._t_ai_sub = 0.0
        with mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_sub_update", return_value=(True, False, "OK")), \
             mock.patch("os.path.exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_fast_needs_refresh", return_value=True), \
             mock.patch.object(bot_ext, "ai_scan_fast_node", return_value=(True, {"chosen": {"remark": "KZ", "mbps": 20.0, "ms": 150}})) as m_scan2, \
             mock.patch("time.monotonic", return_value=6000.0):
            bot_ext.ai_sub_tick(lambda *_a, **_kw: None)
        m_scan2.assert_called_once()

    def test_speed_uses_fast_10810_and_falls_back_to_10808(self):
        seen = []

        def fake_run(cmd, **_kw):
            seen.append(cmd)
            if "ip-api.com" in cmd[-1]:
                return mock.Mock(returncode=0, stdout='{"query":"203.0.113.1","country":"NL","city":"AMS"}', stderr="")
            return mock.Mock(returncode=0, stdout="1250000", stderr="")

        edits = []
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "ai_fast_exists", return_value=True), \
             mock.patch.object(tg_bot.socket, "create_connection", return_value=mock.MagicMock()), \
             mock.patch.object(tg_bot, "msg", return_value=1), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda _m, t, **_kw: edits.append(t)), \
             mock.patch.object(tg_bot.subprocess, "run", side_effect=fake_run):
            tg_bot.speed()
        self.assertIn("socks5h://127.0.0.1:10810", seen[0])
        self.assertIn("Всё через Xray (fast)", edits[-1])

        seen.clear()
        edits.clear()
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(tg_bot.socket, "create_connection", side_effect=ConnectionRefusedError()), \
             mock.patch.object(tg_bot, "msg", return_value=2), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda _m, t, **_kw: edits.append(t)), \
             mock.patch.object(tg_bot.subprocess, "run", side_effect=fake_run):
            tg_bot.speed()
        self.assertIn("socks5h://127.0.0.1:10808", seen[0])
        self.assertIn("Всё через Xray (fallback best)", edits[-1])


class TestRuZoneObservabilityAndCustomSh(unittest.TestCase):
    def setUp(self):
        tg_bot._ru_zone_alert_ts = 0.0

    def test_ru_zone_health_and_alert_cooldown(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rz = os.path.join(tmpdir, "ru.zone")
            st = os.path.join(tmpdir, "ru-zone.status")
            with open(rz, "w", encoding="utf-8") as f:
                f.write("198.51.100.0/24\n")
            now = 2_000_000_000.0
            os.utime(rz, (now - 3 * 86400, now - 3 * 86400))
            with open(st, "w", encoding="utf-8") as f:
                f.write(f"ts={int(now)} status=unchanged count=11500\n")
            with mock.patch.object(bot_ext, "RU_ZONE_FILE", rz), \
                 mock.patch.object(bot_ext, "RU_ZONE_STATUS_FILE", st):
                h_ok = bot_ext.ru_zone_health(now_ts=now)
                self.assertTrue(h_ok["ok"])
                self.assertEqual(h_ok["status"], "unchanged")
                self.assertEqual(h_ok["count"], 11500)
                self.assertEqual(bot_ext.format_ru_zone_age(h_ok), "сегодня")

                # status=error triggers alert with 24h cooldown
                with open(st, "w", encoding="utf-8") as f:
                    f.write(f"ts={int(now)} status=error count=11500\n")
                h_err = bot_ext.ru_zone_health(now_ts=now)
                self.assertFalse(h_err["ok"])
                self.assertIn("ошибка обновления", bot_ext.format_ru_zone_age(h_err))
                sent = []
                with mock.patch("time.monotonic", return_value=1000.0):
                    self.assertEqual(tg_bot._check_ru_zone_alert(lambda t, k=False: sent.append(t)), "alerted")
                    self.assertEqual(tg_bot._check_ru_zone_alert(lambda t, k=False: sent.append(t)), "cooldown")
                self.assertEqual(len(sent), 1)
                with mock.patch("time.monotonic", return_value=1000.0 + tg_bot._RU_ZONE_ALERT_COOLDOWN):
                    self.assertEqual(tg_bot._check_ru_zone_alert(lambda t, k=False: sent.append(t)), "alerted")
                self.assertEqual(len(sent), 2)

                # stale (> 14 days) flagged even when status=updated
                os.utime(rz, (now - 16 * 86400, now - 16 * 86400))
                with open(st, "w", encoding="utf-8") as f:
                    f.write(f"ts={int(now)} status=updated count=11500\n")
                h_stale = bot_ext.ru_zone_health(now_ts=now)
                self.assertTrue(h_stale["stale"])
                self.assertFalse(h_stale["ok"])
                self.assertIn(">14 дн.!", bot_ext.format_ru_zone_age(h_stale))

    def test_vpn_route_status_logging_and_custom_sh_pattern(self):
        with open(os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh"), encoding="utf-8") as f:
            vr = f.read()
        self.assertIn('RU_ZONE_STATUS="/run/ru-zone.status"', vr)
        self.assertIn("logger -t ru-zone", vr)
        self.assertIn('write_ru_zone_status "updated"', vr)
        self.assertIn('write_ru_zone_status "unchanged"', vr)
        self.assertIn('write_ru_zone_status "error"', vr)

        custom_path = os.path.join(REPO_ROOT, "etc", "wireguard", "custom.sh")
        if not os.path.exists(custom_path):
            custom_path = os.path.join(REPO_ROOT, "etc", "wireguard", "custom.example.sh")
        with open(custom_path, encoding="utf-8") as f:
            cs = f.read()
        self.assertIn("CUSTOM_MANGLE", cs)
        self.assertIn("BYPASS_MAC", cs)
        self.assertIn("ip -4 route show default", cs)
        self.assertNotIn("-I PREROUTING 1 ", cs)


if __name__ == "__main__":
    unittest.main()
