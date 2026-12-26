import contextlib
import copy
import importlib.util
import io
import json
import os
import sys
import threading
import time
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
    spec = importlib.util.spec_from_file_location("tg_bot_watchdog_mod", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tg_bot = _load_tg_bot()


def _load_example_cfg():
    with open(os.path.join(REPO_ROOT, "etc", "xray", "config.example.json"), encoding="utf-8") as f:
        return json.load(f)


class TestTgHealthStepAndLoop(unittest.TestCase):
    def setUp(self):
        tg_bot._tg_fail_alert_ts = 0.0

    def test_skip_when_tg_via_wg_enabled(self):
        with mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext, "_start_temp_xray") as m_start:
            status, info = bot_ext.ai_tg_health_step()

        self.assertEqual((status, info), ("skip", ""))
        m_start.assert_not_called()

    def test_skip_when_sub_not_configured(self):
        with mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=False), \
             mock.patch.object(bot_ext, "_start_temp_xray") as m_start, \
             mock.patch.object(bot_ext, "ai_scan_tg_fast") as m_scan:
            status, info = bot_ext.ai_tg_health_step()

        self.assertEqual((status, info), ("skip", ""))
        m_start.assert_not_called()
        m_scan.assert_not_called()

    def test_both_alive_returns_ok_without_scanning_or_probing_best(self):
        cfg = _load_example_cfg()
        fake_proc = mock.Mock()
        fake_proc.poll.return_value = None
        seen_tags = []

        def fake_start(obs, gomemlimit="24MiB"):
            self.assertEqual(gomemlimit, "24MiB")
            seen_tags.append([ob["tag"] for ob in obs])
            return fake_proc, "/run/xray-probe-tgh1.json", [(ob["tag"], 21000 + i) for i, ob in enumerate(obs)]

        with mock.patch("os.path.exists", return_value=True), \
             mock.patch("builtins.open", mock.mock_open(read_data=json.dumps(cfg))), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "cleanup_stale_probe_files"), \
             mock.patch.object(bot_ext, "_start_temp_xray", side_effect=fake_start), \
             mock.patch.object(bot_ext, "_stop_temp_xray") as m_stop, \
             mock.patch.object(bot_ext, "probe_node_quality", side_effect=AssertionError("Must not probe AI")), \
             mock.patch.object(bot_ext, "_curl_head_probe", return_value=("302", "", 85)) as m_head, \
             mock.patch.object(bot_ext, "ai_scan_tg_fast") as m_scan:
            status, info = bot_ext.ai_tg_health_step(timeout=6, retry_delay=15)

        self.assertEqual((status, info), ("ok", ""))
        self.assertEqual(seen_tags, [["tg1", "tg2"]])
        self.assertEqual(m_head.call_count, 2)
        m_stop.assert_called_once_with(fake_proc, "/run/xray-probe-tgh1.json")
        m_scan.assert_not_called()

    def test_single_transient_failure_retries_only_failed_and_returns_ok(self):
        cfg = _load_example_cfg()
        fake_proc = mock.Mock()
        fake_proc.poll.return_value = None
        seen_tags = []
        sleeps = []

        def fake_start(obs, gomemlimit="24MiB"):
            self.assertEqual(gomemlimit, "24MiB")
            seen_tags.append([ob["tag"] for ob in obs])
            base = 22000 if len(seen_tags) == 1 else 23000
            return fake_proc, f"/run/xray-probe-tgh-{len(seen_tags)}.json", [(ob["tag"], base + i) for i, ob in enumerate(obs)]

        def fake_head(url, proxy_url=None, timeout=6, **_kw):
            self.assertEqual(url, "https://api.telegram.org/")
            self.assertEqual(timeout, 6)
            # First run: tg1 (22000) OK, tg2 (22001) fail; retry run: tg2 (23000) recovers
            if proxy_url == "socks5h://127.0.0.1:22001":
                return ("000", "", 6000)
            return ("200", "", 70)

        with mock.patch("os.path.exists", return_value=True), \
             mock.patch("builtins.open", mock.mock_open(read_data=json.dumps(cfg))), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "cleanup_stale_probe_files"), \
             mock.patch.object(bot_ext, "_start_temp_xray", side_effect=fake_start), \
             mock.patch.object(bot_ext, "_stop_temp_xray") as m_stop, \
             mock.patch.object(bot_ext, "_curl_head_probe", side_effect=fake_head), \
             mock.patch.object(bot_ext, "ai_scan_tg_fast") as m_scan:
            status, info = bot_ext.ai_tg_health_step(timeout=6, retry_delay=15, sleep_fn=sleeps.append)

        self.assertEqual((status, info), ("ok", ""))
        self.assertEqual(sleeps, [15])
        self.assertEqual(seen_tags, [["tg1", "tg2"], ["tg2"]])
        self.assertEqual(m_stop.call_count, 2)
        m_scan.assert_not_called()

    def test_confirmed_failure_calls_ai_scan_tg_fast_and_returns_healed(self):
        cfg = _load_example_cfg()
        fake_proc = mock.Mock()
        fake_proc.poll.return_value = None
        seen_tags = []
        sleeps = []

        def fake_start(obs, gomemlimit="24MiB"):
            seen_tags.append([ob["tag"] for ob in obs])
            return fake_proc, "/run/xray-probe-dead.json", [(ob["tag"], 24000 + i) for i, ob in enumerate(obs)]

        installed = [
            {"tag": "tg1", "remark": "🇵🇱 Польша", "tg_ms": 95, "limited": False},
            {"tag": "tg2", "remark": "🇪🇪 Эстония", "tg_ms": 110, "limited": False},
        ]

        with mock.patch("os.path.exists", return_value=True), \
             mock.patch("builtins.open", mock.mock_open(read_data=json.dumps(cfg))), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "cleanup_stale_probe_files"), \
             mock.patch.object(bot_ext, "_start_temp_xray", side_effect=fake_start), \
             mock.patch.object(bot_ext, "_stop_temp_xray"), \
             mock.patch.object(bot_ext, "_curl_head_probe", return_value=("000", "", 6000)), \
             mock.patch.object(bot_ext, "ai_scan_tg_fast", return_value=(True, "TG-пул обновлён", installed, 7.2)) as m_scan:
            status, info = bot_ext.ai_tg_health_step(timeout=6, retry_delay=15, sleep_fn=sleeps.append)

        self.assertEqual(status, "healed")
        self.assertIn("tg1, tg2", info)
        self.assertIn("🇵🇱 Польша ~95 мс", info)
        self.assertIn("🇪🇪 Эстония ~110 мс", info)
        self.assertEqual(sleeps, [15])
        self.assertEqual(seen_tags, [["tg1", "tg2"], ["tg1", "tg2"]])
        m_scan.assert_called_once_with()

    def test_less_than_two_tg_slots_triggers_heal_after_delay(self):
        cfg = _load_example_cfg()
        cfg["outbounds"] = [ob for ob in cfg["outbounds"] if ob.get("tag") != "tg2"]
        fake_proc = mock.Mock()
        fake_proc.poll.return_value = None
        sleeps = []

        def fake_start(obs, gomemlimit="24MiB"):
            return fake_proc, "/run/xray-probe-one.json", [(ob["tag"], 24500 + i) for i, ob in enumerate(obs)]

        installed = [
            {"tag": "tg1", "remark": "🇵🇱 Польша", "tg_ms": 80, "limited": False},
            {"tag": "tg2", "remark": "🇫🇮 Финляндия", "tg_ms": 90, "limited": False},
        ]

        with mock.patch("os.path.exists", return_value=True), \
             mock.patch("builtins.open", mock.mock_open(read_data=json.dumps(cfg))), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "cleanup_stale_probe_files"), \
             mock.patch.object(bot_ext, "_start_temp_xray", side_effect=fake_start), \
             mock.patch.object(bot_ext, "_stop_temp_xray"), \
             mock.patch.object(bot_ext, "_curl_head_probe", return_value=("302", "", 80)), \
             mock.patch.object(bot_ext, "ai_scan_tg_fast", return_value=(True, "TG-пул обновлён", installed, 5.0)) as m_scan:
            status, info = bot_ext.ai_tg_health_step(timeout=6, retry_delay=15, sleep_fn=sleeps.append)

        self.assertEqual(status, "healed")
        self.assertIn("tg2", info)
        self.assertEqual(sleeps, [15])
        m_scan.assert_called_once_with(target_tags=["tg2"], avoid_hosts=["YOUR_TG1_SERVER_IP_OR_HOST".lower()])

    def test_install_tg_candidates_partial_preserves_alive_slot(self):
        import tempfile

        cfg = _load_example_cfg()
        orig_tg1 = copy.deepcopy(next(ob for ob in cfg["outbounds"] if ob.get("tag") == "tg1"))
        new_tg2_ob = copy.deepcopy(next(ob for ob in cfg["outbounds"] if ob.get("tag") == "tg2"))
        new_tg2_ob["settings"]["address"] = "198.51.100.77"
        new_cand = {
            "tag": "tg2",
            "remark": "NewTG2",
            "sub_key": "AI_SUB_URL",
            "src_label": "основная",
            "transport": "tcp/reality",
            "limited": False,
            "outbound": new_tg2_ob,
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = os.path.join(tmpdir, "config.json")
            meta_path = os.path.join(tmpdir, "ai-tg-meta.json")
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg, f)
            with open(meta_path, "w", encoding="utf-8") as f:
                json.dump({"tg1": {"remark": "AliveTG1", "limited": False}, "tg2": {"remark": "OldTG2", "limited": False}}, f)

            def _wr(p, c, **_k):
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(c)

            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "AI_TG_META_FILE", meta_path), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_apply_xray_cfg_unlocked", side_effect=lambda _o, n: (_wr(cfg_path, n), (True, ""))[1]), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_wr):
                ok, _ = bot_ext.ai_install_tg_candidates([new_cand], target_tags=["tg2"])

            self.assertTrue(ok)
            with open(cfg_path, encoding="utf-8") as f:
                saved_cfg = json.load(f)
            saved_tg1 = next(ob for ob in saved_cfg["outbounds"] if ob.get("tag") == "tg1")
            saved_tg2 = next(ob for ob in saved_cfg["outbounds"] if ob.get("tag") == "tg2")
            with open(meta_path, encoding="utf-8") as f:
                saved_meta = json.load(f)
            self.assertEqual(saved_tg1, orig_tg1)
            self.assertEqual(saved_tg2["settings"]["address"], "198.51.100.77")
            self.assertEqual(saved_meta["tg1"]["remark"], "AliveTG1")
            self.assertEqual(saved_meta["tg2"]["remark"], "NewTG2")

    def test_scan_zero_live_returns_fail(self):
        cfg = _load_example_cfg()
        fake_proc = mock.Mock()
        fake_proc.poll.return_value = None

        def fake_start(obs, gomemlimit="24MiB"):
            return fake_proc, "/run/xray-probe-fail.json", [(ob["tag"], 25000 + i) for i, ob in enumerate(obs)]

        with mock.patch("os.path.exists", return_value=True), \
             mock.patch("builtins.open", mock.mock_open(read_data=json.dumps(cfg))), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "cleanup_stale_probe_files"), \
             mock.patch.object(bot_ext, "_start_temp_xray", side_effect=fake_start), \
             mock.patch.object(bot_ext, "_stop_temp_xray"), \
             mock.patch.object(bot_ext, "_curl_head_probe", return_value=("000", "", 6000)), \
             mock.patch.object(bot_ext, "ai_scan_tg_fast", return_value=(False, "Рабочие узлы для Telegram не найдены.", [], 12.0)):
            status, info = bot_ext.ai_tg_health_step(timeout=6, retry_delay=0)

        self.assertEqual(status, "fail")
        self.assertIn("Сбой tg1, tg2", info)
        self.assertIn("Рабочие узлы для Telegram не найдены", info)

    def test_tg_bot_health_handler_healed_silent_and_fail_alert_with_cooldown(self):
        self.assertEqual(tg_bot._TG_HEALTH_INTERVAL, 21600.0)
        self.assertEqual(tg_bot._AI_WATCHDOG_INTERVAL, 43200.0)

        sent = []

        def fake_msg(text, k=False, inline_kb=None, silent=False):
            sent.append((text, k, inline_kb, silent))

        stdout_buf = io.StringIO()
        with mock.patch.object(bot_ext, "ai_tg_health_step", return_value=("healed", "после сбоя (tg2) -> tg1: PL ~80 мс")), \
             mock.patch.object(tg_bot, "reset_tg_conn_pool") as m_reset, \
             mock.patch.object(tg_bot, "msg", side_effect=fake_msg), \
             contextlib.redirect_stdout(stdout_buf):
            tg_bot._run_tg_health_check()

        m_reset.assert_called_once()
        self.assertEqual(sent, [])
        self.assertIn("[tg_health] Автолечение TG:", stdout_buf.getvalue())

        # Fail -> sends persistent alert with two action buttons
        with mock.patch.object(bot_ext, "ai_tg_health_step", return_value=("fail", "Сбой tg1, tg2: Рабочие узлы не найдены")), \
             mock.patch.object(tg_bot, "msg", side_effect=fake_msg), \
             mock.patch("time.monotonic", return_value=1000.0):
            tg_bot._run_tg_health_check()

        self.assertEqual(len(sent), 1)
        text, keep, kb, _ = sent[0]
        self.assertTrue(keep)
        self.assertIn("Автолечение каналов Telegram не удалось", text)
        flat_btns = [(b["text"], b["callback_data"]) for row in kb for b in row]
        self.assertEqual(
            flat_btns,
            [("✈️ Найти узлы TG", "ai:scan:tgfast"), ("✈️ Telegram → wg0", "tg:mode:wg0")],
        )

        # Within 6h cooldown -> no duplicate alert
        with mock.patch.object(bot_ext, "ai_tg_health_step", return_value=("fail", "Сбой tg1, tg2")), \
             mock.patch.object(tg_bot, "msg", side_effect=fake_msg), \
             mock.patch("time.monotonic", return_value=1000.0 + 3600.0):
            tg_bot._run_tg_health_check()
        self.assertEqual(len(sent), 1)

        # After 6h cooldown -> alert sent again
        with mock.patch.object(bot_ext, "ai_tg_health_step", return_value=("fail", "Сбой tg1, tg2")), \
             mock.patch.object(tg_bot, "msg", side_effect=fake_msg), \
             mock.patch("time.monotonic", return_value=1000.0 + 21600.0):
            tg_bot._run_tg_health_check()
        self.assertEqual(len(sent), 2)

    def test_ai_watchdog_loop_runs_6h_tg_and_12h_ai_independently(self):
        events = []
        clock = [1000.0]
        main_tid = threading.get_ident()
        real_sleep = time.sleep
        real_monotonic = time.monotonic

        class _StopLoop(BaseException):
            pass

        def fake_sleep(sec):
            if threading.get_ident() == main_tid:
                clock[0] += sec
            else:
                real_sleep(sec)

        def fake_monotonic():
            if threading.get_ident() == main_tid:
                return clock[0]
            return real_monotonic()

        def fake_tg_step():
            events.append(("tg", round(clock[0] - 1000.0)))
            if sum(1 for k, _ in events if k == "tg") >= 3:
                raise _StopLoop()
            return "ok", ""

        def fake_ai_step(_msg):
            events.append(("ai", round(clock[0] - 1000.0)))
            return "xray_ok"

        with mock.patch.object(tg_bot, "_read_uptime_sec", return_value=600.0), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=False), \
             mock.patch.object(bot_ext, "ai_tg_health_step", side_effect=fake_tg_step), \
             mock.patch.object(bot_ext, "ai_watchdog_step", side_effect=fake_ai_step), \
             mock.patch.object(bot_ext, "pop_self_update_result", return_value=None), \
             mock.patch.object(bot_ext, "ru_zone_health", return_value={"ok": True}), \
             mock.patch.object(bot_ext, "bin_updates_tick", return_value=None), \
             mock.patch.object(tg_bot, "send_alert") as m_alert, \
             mock.patch("time.sleep", side_effect=fake_sleep), \
             mock.patch("time.monotonic", side_effect=fake_monotonic):
            with self.assertRaises(_StopLoop):
                tg_bot.ai_watchdog_loop()

        m_alert.assert_not_called()
        self.assertEqual(
            events,
            [("tg", 21615), ("tg", 43215), ("ai", 43215), ("tg", 64815)],
        )


class TestAiWatchdogAutoReplace(unittest.TestCase):
    def setUp(self):
        bot_ext._ai_fail_alert_ts = 0.0

    def test_ai_watchdog_auto_replaces_dead_best_node(self):
        fail_probe = {
            "google_ok": False,
            "google_ru": True,
            "google_captcha": False,
            "nb_code": "302",
            "gem_code": "200",
        }
        scan_info = {
            "top": [{
                "idx": 1, "remark": "NewUS", "limited": False, "google_ok": False,
                "chatgpt_ok": True, "chatgpt_status": "ok", "claude_ok": True, "ms": 340,
            }]
        }
        sent = []

        def fake_notify(text, k=False, inline_kb=None, silent=False):
            sent.append((text, k, inline_kb, silent))

        with mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="OldNode"), \
             mock.patch.object(bot_ext, "probe_node_quality", return_value=copy.deepcopy(fail_probe)), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_scan_nodes", return_value=(True, scan_info)) as m_scan, \
             mock.patch.object(bot_ext, "ai_install_best_candidate", return_value=(True, "OK")) as m_inst:
            res = bot_ext.ai_watchdog_step(fake_notify, sleep_fn=lambda _s: None)

        self.assertEqual(res, "auto_replaced")
        m_scan.assert_called_once()
        m_inst.assert_called_once_with(1)
        self.assertEqual(len(sent), 1)
        self.assertTrue(sent[0][1])
        self.assertIn("Автозамена ИИ-узла", sent[0][0])
        self.assertIn("NewUS", sent[0][0])
        self.assertIn("NotebookLM ⚠️", sent[0][0])

    def test_ai_watchdog_alerts_with_cooldown_when_no_live_nodes(self):
        fail_probe = {
            "google_ok": False,
            "google_ru": False,
            "google_captcha": False,
            "nb_code": "000",
            "gem_code": "000",
        }
        sent = []

        def fake_notify(text, k=False, inline_kb=None, silent=False):
            sent.append((text, k, inline_kb, silent))

        with mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="OldNode"), \
             mock.patch.object(bot_ext, "probe_node_quality", return_value=copy.deepcopy(fail_probe)), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_scan_nodes", return_value=(True, {"top": []})), \
             mock.patch("time.monotonic", return_value=5000.0):
            res1 = bot_ext.ai_watchdog_step(fake_notify, sleep_fn=lambda _s: None)
            res2 = bot_ext.ai_watchdog_step(fake_notify, sleep_fn=lambda _s: None)

        self.assertEqual(res1, "replace_failed")
        self.assertEqual(res2, "replace_failed")
        self.assertEqual(len(sent), 1)  # cooldown suppressed duplicate alert

        # After cooldown expires -> alerts again
        with mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="OldNode"), \
             mock.patch.object(bot_ext, "probe_node_quality", return_value=copy.deepcopy(fail_probe)), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_scan_nodes", return_value=(True, {"top": []})), \
             mock.patch("time.monotonic", return_value=5000.0 + bot_ext._AI_FAIL_ALERT_COOLDOWN):
            res3 = bot_ext.ai_watchdog_step(fake_notify, sleep_fn=lambda _s: None)
        self.assertEqual(res3, "replace_failed")
        self.assertEqual(len(sent), 2)

    def test_ai_watchdog_no_sub_and_scan_busy(self):
        fail_probe = {"google_ok": False, "google_ru": True, "google_captcha": False, "nb_code": "302", "gem_code": "200"}
        sent = []
        with mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="OldNode"), \
             mock.patch.object(bot_ext, "probe_node_quality", return_value=copy.deepcopy(fail_probe)), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=False), \
             mock.patch("time.monotonic", return_value=1000.0):
            res_ns = bot_ext.ai_watchdog_step(lambda t, **kw: sent.append(t), sleep_fn=lambda _s: None)
        self.assertEqual(res_ns, "no_sub")
        self.assertEqual(len(sent), 1)

        with mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="OldNode"), \
             mock.patch.object(bot_ext, "probe_node_quality", return_value=copy.deepcopy(fail_probe)), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_scan_nodes", return_value=(False, {"busy": True, "err": "busy"})):
            res_b = bot_ext.ai_watchdog_step(lambda t, **kw: sent.append(t), sleep_fn=lambda _s: None)
        self.assertEqual(res_b, "scan_busy")

    def test_cold_boot_stagger_and_local_dns_wait(self):
        with mock.patch.object(tg_bot, "_read_uptime_sec", return_value=18.0):
            self.assertEqual(tg_bot._cold_boot_delay(tg_bot._WG_GUARD_INTERVAL, tg_bot._WG_GUARD_BOOT_DELAY), 45.0)
            self.assertEqual(tg_bot._cold_boot_delay(15.0, tg_bot._AI_WATCHDOG_BOOT_DELAY), 35.0)
        with mock.patch.object(tg_bot, "_read_uptime_sec", return_value=3600.0):
            self.assertEqual(tg_bot._cold_boot_delay(tg_bot._WG_GUARD_INTERVAL, tg_bot._WG_GUARD_BOOT_DELAY), 20.0)
            self.assertEqual(tg_bot._cold_boot_delay(15.0, tg_bot._AI_WATCHDOG_BOOT_DELAY), 15.0)

        # wg_watchdog_loop waits _WG_GUARD_BOOT_DELAY on cold boot
        sleeps = []
        class _StopLoop(BaseException):
            pass
        clock = [100.0]
        def _fake_sleep(sec):
            sleeps.append(sec)
            clock[0] += sec
        with mock.patch.object(tg_bot, "_read_uptime_sec", return_value=12.0), \
             mock.patch.object(tg_bot.time, "monotonic", side_effect=lambda: clock[0]), \
             mock.patch.object(tg_bot.time, "sleep", side_effect=_fake_sleep), \
             mock.patch.object(tg_bot, "_guard_wg_step", side_effect=_StopLoop):
            with self.assertRaises(_StopLoop):
                tg_bot.wg_watchdog_loop()
        self.assertEqual(sleeps, [45.0])

        # _wait_for_local_dns returns True when port becomes ready, False on timeout
        attempts = [0]
        def _fake_conn(_addr, timeout=0.5):
            attempts[0] += 1
            if attempts[0] < 2:
                raise OSError("refused")
            return mock.MagicMock(__enter__=lambda s: s, __exit__=lambda *a: False)
        with mock.patch.object(tg_bot.socket, "create_connection", side_effect=_fake_conn), \
             mock.patch.object(tg_bot.time, "sleep", return_value=None):
            self.assertTrue(tg_bot._wait_for_local_dns(timeout=2.0))
        self.assertEqual(attempts[0], 2)

        t_vals = iter([0.0, 0.5, 1.1])
        with mock.patch.object(tg_bot.socket, "create_connection", side_effect=OSError("refused")), \
             mock.patch.object(tg_bot.time, "monotonic", side_effect=lambda: next(t_vals, 5.0)), \
             mock.patch.object(tg_bot.time, "sleep", return_value=None):
            self.assertFalse(tg_bot._wait_for_local_dns(timeout=1.0))


if __name__ == "__main__":
    unittest.main()
