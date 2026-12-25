import importlib.util
import os
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

os.environ.setdefault("TG_BOT_TOKEN", "123456:TEST_TOKEN_SECRET_XYZ")
os.environ.setdefault("TG_ADMIN_ID", "99999999")
os.environ.setdefault("DASH_PIN", "123456")

import bot_ext  # noqa: E402


def _load(name, filename):
    path = os.path.join(OPT_DIR, filename)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tg_bot = _load("tg_bot_polish_mod", "tg-bot.py")
pi_dash = _load("pi_dash_polish_mod", "pi-dash.py")

SAMPLE_WG_CONF = (
    "[Interface]\n"
    "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
    "Address = 10.0.0.2/32\n"
    "\n"
    "[Peer]\n"
    "PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
    "Endpoint = 203.0.113.1:51820\n"
    "AllowedIPs = 0.0.0.0/0\n"
)


class TestDashboardPolish(unittest.TestCase):
    def test_pause_ag_timeout_silent_msg_p2p_style_and_confirms(self):
        html = pi_dash.P
        self.assertIn("timeout:45000", html)
        self.assertNotIn("timeout:25000", html)
        self.assertIn("timeout:55000", html)
        self.assertIn("body:{enable:!isXall}", html)
        self.assertIn("body:{enable:!isP2p}", html)
        self.assertIn("if(!cfg.silentMsg)toast(msgTxt,\"ok\")", html)
        self.assertIn("button.actbtn.p2p-on", html)
        self.assertIn('p2pOn?"p2p-on":"xall-off"', html)
        self.assertIn("sessionStorage.setItem(PROBE_STORAGE_KEY", html)
        self.assertIn("lastProbe=loadLastProbe()", html)
        self.assertIn("openConfirmModal", html)
        self.assertNotIn("confirm(", html)
        self.assertIn("Переключить WireGuard на профиль", html)
        self.assertIn("id=diskv", html)
        self.assertIn("id=diskb", html)
        self.assertIn("id=disks", html)
        self.assertNotIn("innerHTML", html)
        csp = pi_dash._build_csp_header(html)
        script_src = [part.strip() for part in csp.split(";") if part.strip().startswith("script-src ")][0]
        self.assertNotIn("unsafe-inline", script_src)
        self.assertIn("script-src 'sha256-", script_src)

    def test_dat_includes_ru_health_and_disk(self):
        fake_ru = {"ok": True, "status": "updated", "age_days": 1, "age_txt": "1 дн.", "count": 12000}
        fake_disk = {"total_gb": 29.0, "used_gb": 4.2, "free_gb": 24.8, "free_pct": 85.5, "used_pct": 14.5}
        with mock.patch.object(pi_dash, "_cache", {**pi_dash._cache, "ts": 9e18, "ru_health": fake_ru, "disk": fake_disk}):
            d = pi_dash.dat()
        self.assertEqual(d["ru_health"], fake_ru)
        self.assertEqual(d["disk"], fake_disk)

    def test_collect_disk_info_and_ru_health(self):
        fake_du = mock.Mock(total=10 * 1024 ** 3, used=9 * 1024 ** 3, free=1 * 1024 ** 3)
        with mock.patch.object(pi_dash.shutil, "disk_usage", return_value=fake_du):
            dk = pi_dash._collect_disk_info("/")
        self.assertEqual(dk["total_gb"], 10.0)
        self.assertEqual(dk["free_gb"], 1.0)
        self.assertEqual(dk["free_pct"], 10.0)
        with mock.patch.object(bot_ext, "ru_zone_health", return_value={"ok": False, "status": "error", "age_days": 16, "count": 0}), \
             mock.patch.object(bot_ext, "format_ru_zone_age", return_value="16 дн. (ошибка)"):
            rh = pi_dash._collect_ru_health()
        self.assertFalse(rh["ok"])
        self.assertEqual(rh["status"], "error")
        self.assertEqual(rh["age_txt"], "16 дн. (ошибка)")


class TestBotPolish(unittest.TestCase):
    def _cq(self, data, mid=500):
        return {"id": "cq_p", "from": {"id": tg_bot.ADM}, "data": data, "message": {"message_id": mid}}

    def test_status_text_shows_extra_flags_only_on_deviation(self):
        common = [
            mock.patch.object(tg_bot, "_read_uptime", return_value="1д"),
            mock.patch.object(tg_bot, "_read_mem_mb", return_value=("100", "462")),
            mock.patch.object(tg_bot, "_read_wg_and_ru", return_value={"active": True, "hs": "5с назад", "rx": "1 MiB", "tx": "1 MiB", "ru": "100", "ru_health": {"ok": True}}),
            mock.patch.object(bot_ext, "format_ru_zone_age", return_value="1 дн."),
            mock.patch.object(bot_ext, "get_services_status", return_value=(6, 6, [], {})),
            mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False),
            mock.patch.object(bot_ext, "ai_fast_exists", return_value=False),
            mock.patch.object(bot_ext, "ai_get_mode", return_value="best"),
            mock.patch.object(bot_ext, "ai_best_exists", return_value=True),
            mock.patch.object(bot_ext, "ai_best_label", return_value="DE"),
            mock.patch.object(bot_ext, "ai_best_is_limited", return_value=False),
            mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"),
        ]
        # Normal state: no deviation lines
        with common[0], common[1], common[2], common[3], common[4], common[5], common[6], common[7], common[8], common[9], common[10], common[11], \
             mock.patch.object(tg_bot, "_ag_pause_remaining_sec", return_value=0), \
             mock.patch.object(bot_ext, "p2p_block_enabled", return_value=False), \
             mock.patch.object(bot_ext, "wg_list_profiles", return_value={"active": "home", "profiles": ["home"]}), \
             mock.patch.object(bot_ext, "new_devices_muted", return_value=False), \
             mock.patch.object(bot_ext, "get_disk_usage", return_value={"free_pct": 60.0, "free_gb": 18.0}):
            txt_norm = tg_bot.get_status_text()
        self.assertNotIn("AdGuard на паузе", txt_norm)
        self.assertNotIn("Торренты", txt_norm)
        self.assertNotIn("Профиль WG", txt_norm)
        self.assertNotIn("Новые устройства", txt_norm)
        self.assertNotIn("Диск:", txt_norm)

        # Deviation state: all 5 compact lines appear
        with common[0], common[1], common[2], common[3], common[4], common[5], common[6], common[7], common[8], common[9], common[10], common[11], \
             mock.patch.object(tg_bot, "_ag_pause_remaining_sec", return_value=610), \
             mock.patch.object(bot_ext, "p2p_block_enabled", return_value=True), \
             mock.patch.object(bot_ext, "wg_list_profiles", return_value={"active": "de-fast", "profiles": ["home", "de-fast"]}), \
             mock.patch.object(bot_ext, "new_devices_muted", return_value=True), \
             mock.patch.object(bot_ext, "get_disk_usage", return_value={"free_pct": 11.2, "free_gb": 3.2}):
            txt_dev = tg_bot.get_status_text()
        self.assertIn("AdGuard на паузе", txt_dev)
        self.assertIn("Торренты (wg0): <code>БЛОК</code>", txt_dev)
        self.assertIn("Профиль WG: <code>de-fast</code>", txt_dev)
        self.assertIn("Новые устройства: <code>ВЫКЛ</code>", txt_dev)
        self.assertIn("Диск: свободно <code>11.2%</code>", txt_dev)
        self.assertEqual(txt_dev.count("<blockquote>"), 2)

    def test_manage_services_and_ai_menu_dedup(self):
        _, mgr_kb = tg_bot.manage_menu_data()
        mgr_cbs = [b["callback_data"] for row in mgr_kb for b in row]
        self.assertNotIn("ai:scan:fast", mgr_cbs)
        self.assertIn("sys:svcmenu", mgr_cbs)
        self.assertIn("sys:logs:all", mgr_cbs)
        self.assertLessEqual(len(mgr_kb), 6)

        with mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="DE"), \
             mock.patch.object(bot_ext, "ai_best_is_limited", return_value=False), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=False), \
             mock.patch.object(bot_ext, "ai_sub_status", return_value={}), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(bot_ext, "ai_tg_meta", return_value={}):
            _, ai_kb = tg_bot.ai_menu_data()
        ai_cbs = [b["callback_data"] for row in ai_kb for b in row]
        self.assertNotIn("ai:test", ai_cbs)
        self.assertIn("ai:ping", ai_cbs)

    def test_wg_profile_switch_requires_confirmation(self):
        edits = []
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: edits.append((mid, t, inline_kb))), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(tg_bot, "wg_profiles_menu_data", return_value=("PROFS", [])), \
             mock.patch.object(tg_bot, "reset_tg_conn_pool"), \
             mock.patch.object(bot_ext, "wg_switch_profile", return_value=(True, "OK")) as m_sw:
            tg_bot.handle_callback(self._cq("wg:prof:home-de", mid=601))
            m_sw.assert_not_called()
            cbs = [b["callback_data"] for row in edits[-1][2] for b in row]
            self.assertIn("wg:prof:go:home-de", cbs)
            self.assertIn("wg:profiles", cbs)
            tg_bot.handle_callback(self._cq("wg:prof:go:home-de", mid=601))
            m_sw.assert_called_once_with("home-de")

    def test_diag_outputs_html_with_best_label_isp_and_ru_age(self):
        sent = []
        with mock.patch.object(bot_ext, "gateway_ok", return_value=True), \
             mock.patch.object(bot_ext, "wg_ok", return_value=True), \
             mock.patch.object(bot_ext, "isp_direct_ok", return_value=True), \
             mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_best_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="NL <edge>"), \
             mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
             mock.patch.object(bot_ext, "ru_zone_health", return_value={"ok": True, "status": "updated"}), \
             mock.patch.object(bot_ext, "format_ru_zone_age", return_value="2 дн."), \
             mock.patch.object(bot_ext, "_run_out", return_value="HTTP/2 200"):
            bot_ext.diag(lambda t, **_kw: sent.append(t))
        out = sent[-1]
        self.assertIn("<blockquote>", out)
        self.assertIn("NL &lt;edge&gt;", out)
        self.assertNotIn("Найденный", out)
        self.assertIn("Провайдер (прямо): 🟢 ОК", out)
        self.assertIn("База РФ: <code>2 дн.</code>", out)

    def test_logs_menu_filters_pass_unit_and_reject_bad_unit(self):
        with mock.patch.object(bot_ext, "get_journal_entries", return_value=(True, [], "")) as m_j:
            txt, kb = tg_bot.logs_menu_data(unit="xray-ai")
        m_j.assert_called_once_with(unit="xray-ai", level="warn", limit=20, extra_secrets=(tg_bot.TOK,))
        self.assertIn("xray-ai", txt)
        flat = [b["text"] for row in kb for b in row]
        self.assertIn("✅ xray-ai", flat)

        with mock.patch.object(bot_ext, "get_journal_entries", return_value=(True, [], "")) as m_j2:
            tg_bot.logs_menu_data(unit="evil-unit")
        m_j2.assert_called_once_with(unit="all", level="warn", limit=20, extra_secrets=(tg_bot.TOK,))

    def test_wg_save_profile_and_handle_document_caption(self):
        with tempfile.TemporaryDirectory() as tmp:
            prof_dir = os.path.join(tmp, "profiles")
            wg_conf = os.path.join(tmp, "wg0.conf")
            with open(wg_conf, "w", encoding="utf-8") as f:
                f.write("ORIGINAL")
            with mock.patch.object(bot_ext, "WG_PROFILES_DIR", prof_dir), \
                 mock.patch.object(bot_ext, "WG_CONF", wg_conf):
                ok, info = bot_ext.wg_save_profile("eu-1", SAMPLE_WG_CONF)
                self.assertTrue(ok, info)
                saved = os.path.join(prof_dir, "eu-1.conf")
                self.assertTrue(os.path.isfile(saved))
                with open(saved, encoding="utf-8") as f:
                    content = f.read()
                self.assertIn("Table = off", content)
                self.assertIn("MTU = 1280", content)
                with open(wg_conf, encoding="utf-8") as f:
                    self.assertEqual(f.read(), "ORIGINAL")

                # Reject IPv6 and bad name
                ok_v6, _ = bot_ext.wg_save_profile("v6bad", SAMPLE_WG_CONF.replace("0.0.0.0/0", "0.0.0.0/0, ::/0"))
                self.assertFalse(ok_v6)
                ok_bad, _ = bot_ext.wg_save_profile("../evil", SAMPLE_WG_CONF)
                self.assertFalse(ok_bad)

        # handle_document routes "профиль myprof" to wg_save_profile instead of swap_wg
        fake_resp = mock.Mock(status=200)
        fake_resp.read.return_value = SAMPLE_WG_CONF.encode("utf-8")
        fake_conn = mock.Mock(sock=mock.Mock())
        fake_conn.getresponse.return_value = fake_resp
        with mock.patch.object(tg_bot, "api", return_value={"ok": True, "result": {"file_path": "docs/p.conf"}}), \
             mock.patch.object(tg_bot, "_open_tg_conn", return_value=fake_conn), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "msg", return_value=10), \
             mock.patch.object(tg_bot, "edit_msg"), \
             mock.patch.object(bot_ext, "swap_wg") as m_swap, \
             mock.patch.object(bot_ext, "wg_save_profile", return_value=(True, "ok")) as m_save:
            tg_bot.handle_document({"file_id": "fid1", "file_size": len(SAMPLE_WG_CONF)}, caption="профиль myprof")
        m_swap.assert_not_called()
        m_save.assert_called_once()
        self.assertEqual(m_save.call_args[0][0], "myprof")

        # Invalid profile caption does NOT fall through to swap_wg
        sent = []
        with mock.patch.object(tg_bot, "api", return_value={"ok": True, "result": {"file_path": "docs/p.conf"}}), \
             mock.patch.object(tg_bot, "_open_tg_conn", return_value=fake_conn), \
             mock.patch.object(tg_bot, "msg", side_effect=lambda t, **_kw: sent.append(t) or 11), \
             mock.patch.object(bot_ext, "swap_wg") as m_swap2:
            tg_bot.handle_document({"file_id": "fid1", "file_size": len(SAMPLE_WG_CONF)}, caption="профиль ../bad")
        m_swap2.assert_not_called()
        self.assertTrue(any("Некорректное имя профиля" in s for s in sent))

    def test_diag_callback_and_command_send_unescaped_html_parse_mode(self):
        calls = []

        def fake_api(method, data=None):
            calls.append((method, dict(data or {})))
            return {"ok": True, "result": {"message_id": 777}}

        diag_mocks = [
            mock.patch.object(tg_bot, "api", side_effect=fake_api),
            mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)),
            mock.patch.object(tg_bot, "_ack_alerts_on_interaction"),
            mock.patch.object(bot_ext, "gateway_ok", return_value=True),
            mock.patch.object(bot_ext, "wg_ok", return_value=True),
            mock.patch.object(bot_ext, "isp_direct_ok", return_value=True),
            mock.patch.object(bot_ext, "ai_get_mode", return_value="best"),
            mock.patch.object(bot_ext, "ai_best_exists", return_value=True),
            mock.patch.object(bot_ext, "ai_best_label", return_value="DE <1>"),
            mock.patch.object(bot_ext, "ai_service_active", return_value=True),
            mock.patch.object(bot_ext, "ru_zone_health", return_value={"ok": True, "status": "unchanged"}),
            mock.patch.object(bot_ext, "format_ru_zone_age", return_value="сегодня"),
            mock.patch.object(bot_ext, "smoke_probe", return_value=[]),
            mock.patch.object(bot_ext, "_run_out", return_value="HTTP/2 200"),
        ]
        # st:diag callback edits message with parse_mode=HTML and real tags
        with diag_mocks[0], diag_mocks[1], diag_mocks[2], diag_mocks[3], diag_mocks[4], diag_mocks[5], \
             diag_mocks[6], diag_mocks[7], diag_mocks[8], diag_mocks[9], diag_mocks[10], diag_mocks[11], \
             diag_mocks[12], diag_mocks[13]:
            tg_bot.handle_callback(self._cq("st:diag", mid=701))
        edit_calls = [c for c in calls if c[0] == "editMessageText"]
        self.assertTrue(edit_calls)
        final_edit = edit_calls[-1][1]
        self.assertEqual(final_edit["parse_mode"], "HTML")
        self.assertIn("<blockquote>", final_edit["text"])
        self.assertNotIn("&lt;blockquote&gt;", final_edit["text"])
        self.assertIn("DE &lt;1&gt;", final_edit["text"])

        # /diag command sends/edits message with parse_mode=HTML and real tags
        calls.clear()
        with diag_mocks[0], diag_mocks[1], diag_mocks[2], diag_mocks[3], diag_mocks[4], diag_mocks[5], \
             diag_mocks[6], diag_mocks[7], diag_mocks[8], diag_mocks[9], diag_mocks[10], diag_mocks[11], \
             diag_mocks[12], diag_mocks[13]:
            tg_bot.handle_text("/diag")
        send_calls = [c for c in calls if c[0] == "sendMessage"]
        edit_calls2 = [c for c in calls if c[0] == "editMessageText"]
        self.assertTrue(send_calls)
        self.assertTrue(edit_calls2)
        self.assertEqual(send_calls[0][1]["parse_mode"], "HTML")
        self.assertEqual(edit_calls2[-1][1]["parse_mode"], "HTML")
        self.assertIn("<b>", edit_calls2[-1][1]["text"])
        self.assertNotIn("&lt;b&gt;", edit_calls2[-1][1]["text"])

    def test_ru_zone_health_parses_status_without_ts_and_fallbacks_when_missing(self):
        now = 2_000_000_000.0
        with tempfile.TemporaryDirectory() as td:
            rz = os.path.join(td, "ru.zone")
            st = os.path.join(td, "ru-zone.status")
            with open(rz, "w", encoding="utf-8") as f:
                f.write("198.51.100.0/24\n203.0.113.0/24\n")
            os.utime(rz, (now - 10 * 86400, now - 10 * 86400))
            with open(st, "w", encoding="utf-8") as f:
                f.write("status=unchanged count=11482\n")
            os.utime(st, (now - 3 * 3600, now - 3 * 3600))
            with mock.patch.object(bot_ext, "RU_ZONE_FILE", rz), \
                 mock.patch.object(bot_ext, "RU_ZONE_STATUS_FILE", st):
                h = bot_ext.ru_zone_health(now_ts=now)
                self.assertTrue(h["ok"])
                self.assertFalse(h["stale"])
                self.assertEqual(h["status"], "unchanged")
                self.assertEqual(h["count"], 11482)
                self.assertAlmostEqual(h["age_days"], 3.0 / 24.0, places=3)
                self.assertEqual(bot_ext.format_ru_zone_age(h), "3 ч")

            # Missing /run/ru-zone.status falls back to ru.zone mtime, line count, and status='cached'
            with mock.patch.object(bot_ext, "RU_ZONE_FILE", rz), \
                 mock.patch.object(bot_ext, "RU_ZONE_STATUS_FILE", os.path.join(td, "missing")):
                hm = bot_ext.ru_zone_health(now_ts=now)
                self.assertTrue(hm["ok"])
                self.assertEqual(hm["status"], "cached")
                self.assertEqual(hm["count"], 2)
                self.assertAlmostEqual(hm["age_days"], 10.0, places=3)
                self.assertEqual(bot_ext.format_ru_zone_age(hm), "10 дн.")


if __name__ == "__main__":
    unittest.main()
