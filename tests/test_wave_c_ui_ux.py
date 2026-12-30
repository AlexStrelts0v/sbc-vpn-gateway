import json
import os
import re
import unittest
from unittest import mock

from _helpers import REPO_ROOT, load_module, load_tg_bot

_ENV_PATCH = {
    "TG_BOT_TOKEN": "123456:TEST_TOKEN:WAVEC_SECRET",
    "TG_ADMIN_ID": "42",
    "DASH_PIN": "654321",
}

import bot_ext  # noqa: E402

pi_dash = load_module("pi_dash_wave_c_test", "pi-dash.py", env=_ENV_PATCH)
tg_bot = load_tg_bot("tg_bot_wave_c_test")

_STATIC_DIR = os.path.join(REPO_ROOT, "opt", "pi_dash_static")


def _read_repo(rel_path):
    with open(os.path.join(REPO_ROOT, rel_path), encoding="utf-8") as f:
        return f.read()


class TestWaveCRebrandAndCompat(unittest.TestCase):
    def test_ui_rebranded_to_netgate_and_internal_ids_preserved(self):
        index_html = _read_repo("opt/pi_dash_static/index.html")
        manifest = json.loads(_read_repo("opt/pi_dash_static/manifest.webmanifest"))
        app_js = _read_repo("opt/pi_dash_static/app.js")
        guide = _read_repo("etc/bot-guide.txt")
        feats = _read_repo("etc/bot-features.txt")
        alerts_bak = _read_repo("opt/vpnpi_core/alerts_backup.py")
        ai_subs = _read_repo("opt/vpnpi_core/ai_subs.py")

        self.assertIn("<span class=brand-name>NetGate</span>", index_html)
        self.assertIn("Нет связи со шлюзом NetGate", index_html)
        self.assertIn("data-val=vpnpi-cert aria-selected=false>TLS-серт.</button>", index_html)
        self.assertEqual(manifest["name"], "NetGate")
        self.assertEqual(manifest["short_name"], "NetGate")
        self.assertIn("<title>NetGate", pi_dash.P)
        self.assertIn("<title>NetGate</title>", pi_dash.P_DEMO)
        self.assertIn("netgate-snapshot-", app_js)
        self.assertIn('"vpnpi-cert":"TLS-серт."', app_js)
        self.assertIn('PROBE_STORAGE_KEY="vpnpi_last_probe"', app_js)
        self.assertIn("vpnpi-sub:", ai_subs)
        self.assertIn("Бэкап настроек NetGate", alerts_bak)
        self.assertIn("NETGATE", guide)
        self.assertIn("NETGATE", feats)
        self.assertIn("Exit Node → ваш шлюз", guide)
        self.assertIn("/start", guide)
        self.assertIn("подписка доп сброс подтвердить", guide)
        self.assertNotIn("VPNPI", guide)
        self.assertNotIn("VPNPI", feats)

        help_txt, _ = tg_bot.help_menu_data()
        self.assertIn("по шлюзу NetGate", help_txt)
        with mock.patch.object(tg_bot, "_read_wg_and_ru", return_value={"active": False, "hs": "—", "rx": "0 B", "tx": "0 B", "ru": "0", "ru_health": None}), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "ai_fast_exists", return_value=False), \
             mock.patch.object(bot_ext, "get_services_status", return_value=(6, 6, [], {})), \
             mock.patch.object(bot_ext, "read_cpu_temp_c", return_value=42.0), \
             mock.patch.object(tg_bot, "_read_uptime", return_value="1 д"), \
             mock.patch.object(tg_bot, "_read_mem_mb", return_value=("100", "512")), \
             mock.patch.object(tg_bot, "_ag_pause_remaining_sec", return_value=0), \
             mock.patch.object(bot_ext, "p2p_block_enabled", return_value=False), \
             mock.patch.object(bot_ext, "wg_list_profiles", return_value={"active": "", "profiles": []}), \
             mock.patch.object(bot_ext, "new_devices_muted", return_value=False), \
             mock.patch.object(bot_ext, "get_disk_usage", return_value={"free_pct": 50.0, "free_gb": 10.0}):
            st_txt = tg_bot.get_status_text()
        self.assertIn("Статус шлюза NetGate", st_txt)


class TestWaveCDashboardUx(unittest.TestCase):
    def test_logsince_theme_color_sw_origin_and_ux_guards(self):
        index_html = _read_repo("opt/pi_dash_static/index.html")
        theme_js = _read_repo("opt/pi_dash_static/theme.js")
        sw_js = _read_repo("opt/pi_dash_static/sw.js")
        app_js = _read_repo("opt/pi_dash_static/app.js")
        style_css = _read_repo("opt/pi_dash_static/style.css")

        self.assertIn("id=logsince", index_html)
        for val in ("24h", "boot", "all"):
            self.assertIn(f"data-since={val}", index_html)
        self.assertIn("since:logSince", app_js)
        self.assertIn('aria-busy","true"', app_js)
        self.assertIn(".log-row.stale", style_css)
        self.assertIn('meta[name="theme-color"]', theme_js)
        self.assertIn("#e9eff8", theme_js)
        self.assertIn("#05070e", theme_js)
        self.assertIn("url.origin!==self.location.origin", sw_js)
        self.assertIn("if(histCtrl!==ctrl)return;", app_js)
        self.assertIn("if(curPin)clearStoredPin();", app_js)
        self.assertIn("if(updatesCtrl){try{updatesCtrl.abort()}", app_js)
        self.assertIn("const pendingBypassMacs=new Set();", app_js)
        self.assertIn("busyXall", app_js)
        self.assertIn("busyP2p", app_js)
        self.assertIn("busyProbe", app_js)
        self.assertIn('"touchmove"', app_js)
        self.assertIn('"mouseleave"', app_js)
        self.assertIn('return "Внешний";', app_js)
        self.assertIn("selfRestartUntilMs", app_js)
        self.assertIn("font-size:16px", style_css)
        self.assertIn("@media (pointer:coarse)", style_css)
        self.assertNotIn(".ov-bottom.single", style_css)
        self.assertIn("--text-dim:#92a4bc", style_css)
        self.assertIn("--orange:#9a3412", style_css)
        self.assertIn("--ok:#065f46", style_css)
        self.assertNotIn("Strict-Transport-Security", _read_repo("opt/pi-dash.py"))
        self.assertIsNone(re.search(r"<script\b(?![^>]*\bsrc=)[^>]*>", index_html, re.I))
        self.assertIsNone(re.search(r"<style\b", index_html, re.I))
        for fn in ("index.html", "style.css", "app.js", "theme.js", "sw.js", "manifest.webmanifest"):
            raw = _read_repo(f"opt/pi_dash_static/{fn}")
            self.assertNotIn("\r\n", raw, fn)


class TestWaveCBotUx(unittest.TestCase):
    def test_logs_menu_two_columns_and_rebranded_labels(self):
        with mock.patch.object(bot_ext, "get_journal_entries", return_value=(True, [], "")):
            _txt, kb = tg_bot.logs_menu_data(unit="all", level="warn")
        filter_rows = [r for r in kb if all(b["callback_data"].startswith("sys:logs:") for b in r)][:-1]
        self.assertEqual(len(filter_rows), 5)
        self.assertTrue(all(len(r) <= 2 for r in filter_rows), filter_rows)
        lbls = {b["callback_data"].split(":")[2]: b["text"] for r in filter_rows for b in r}
        self.assertEqual(lbls["pi-dash"], "Веб-панель")
        self.assertEqual(lbls["tailscaled"], "Tailscale")
        self.assertEqual(lbls["ru-zone"], "База РФ")
        self.assertEqual(lbls["vpnpi-cert"], "TLS")

    def test_devices_menu_disambiguates_shared_truncated_prefix(self):
        devs = [
            {"mac": "aa:bb:cc:00:00:15", "ip": "192.168.0.15", "hostname": "", "name": "LivingRoomTV", "online": True, "bypass": False},
            {"mac": "aa:bb:cc:00:00:42", "ip": "192.168.0.42", "hostname": "", "name": "LivingRoomPC", "online": True, "bypass": False},
        ]
        with mock.patch.object(bot_ext, "get_dhcp_enabled", return_value=True), \
             mock.patch.object(bot_ext, "get_lan_devices", return_value=devs), \
             mock.patch.object(bot_ext, "new_devices_muted", return_value=False):
            _txt, kb = tg_bot.devices_menu_data(page=1)
        b1, b2 = kb[0][0]["text"], kb[0][1]["text"]
        self.assertIn(".15", b1)
        self.assertIn(".42", b2)
        self.assertNotEqual(b1, b2)

    def test_ai_menu_hides_tg_wg0_toggle_when_xray_all_active(self):
        with mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="DE"), \
             mock.patch.object(bot_ext, "ai_best_is_limited", return_value=False), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=False), \
             mock.patch.object(bot_ext, "ai_sub_status", return_value={}), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(bot_ext, "ai_tg_meta", return_value={}), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "xray_all_is_auto", return_value=False), \
             mock.patch.object(bot_ext, "ai_fast_summary", return_value="NL"):
            txt, kb = tg_bot.ai_menu_data()
        cbs = [b["callback_data"] for r in kb for b in r]
        self.assertNotIn("tg:mode:wg0", cbs)
        self.assertIn("автоматически", txt)

    def test_heat_kb_and_mass_device_alert_and_dead_ends(self):
        cbs_60 = [b["callback_data"] for r in tg_bot._heat_kb(60) for b in r]
        cbs_70 = [b["callback_data"] for r in tg_bot._heat_kb(70) for b in r]
        self.assertNotIn("sys:poweroff:alert", cbs_60)
        self.assertIn("pi:ask:alert", cbs_60)
        self.assertIn("sys:poweroff:alert", cbs_70)

        # Mass alert (>= 3 new devices) includes mute button
        leases = {
            f"00:11:22:33:44:0{i}": {"mac": f"00:11:22:33:44:0{i}", "ip": f"192.168.0.{60 + i}", "hostname": f"Dev{i}"}
            for i in range(1, 4)
        }
        sent = []
        with mock.patch.object(bot_ext, "new_devices_muted", return_value=False), \
             mock.patch.object(tg_bot, "load_devices", return_value={}), \
             mock.patch.object(bot_ext, "_read_agh_leases", return_value=leases), \
             mock.patch.object(bot_ext, "read_ip_neigh", return_value=[]), \
             mock.patch.object(bot_ext, "auto_name_device", return_value=""), \
             mock.patch.object(bot_ext, "save_devices_updates"), \
             mock.patch.object(bot_ext, "describe_mac", return_value=""):
            tg_bot._check_new_devices(False, {}, notify_fn=lambda t, **kw: sent.append((t, kw)), now_int=1000, now_m=100.0)
        self.assertEqual(len(sent), 1)
        mass_cbs = [b["callback_data"] for r in sent[0][1]["inline_kb"] for b in r]
        self.assertIn("nd:mute:toggle:1", mass_cbs)

        # Dead-end scan reports include st:refresh
        _, ai_kb_ok = tg_bot._format_ai_scan_report(True, {"top": [], "tg_candidates": []})
        _, f_kb_ok = tg_bot._format_fast_scan_report(True, {"chosen": {"remark": "NL", "mbps": 10.0, "ms": 50}, "elapsed": 3})
        _, f_kb_err = tg_bot._format_fast_scan_report(False, {"err": "nope"})
        for kb in (ai_kb_ok, f_kb_ok, f_kb_err):
            self.assertIn("st:refresh", [b["callback_data"] for r in kb for b in r])

        # ru.zone alert attaches log button instead of journalctl command
        ru_sent = []

        def _cap_ru(text, k=True, inline_kb=None):
            ru_sent.append((text, inline_kb))

        _cap_ru._accepts_kb = True
        tg_bot._ru_zone_alert_ts = 0.0
        with mock.patch.object(bot_ext, "ru_zone_health", return_value={"ok": False, "status": "error", "age_days": 20}), \
             mock.patch.object(bot_ext, "format_ru_zone_age", return_value="20 дн."):
            res_ru = tg_bot._check_ru_zone_alert(notify_fn=_cap_ru)
        self.assertEqual(res_ru, "alerted")
        self.assertNotIn("journalctl", ru_sent[0][0])
        self.assertEqual(ru_sent[0][1][0][0]["callback_data"], "sys:logs:ru-zone:warn:24h")

        # Self-update preview uses <blockquote expandable><pre> and apply hides unit name
        edits = []
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: edits.append((t, inline_kb))), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(bot_ext, "prepare_project_update", return_value={"ok": True, "version": "v2.1.0", "preview": "diff line", "bins_changed": False, "prepared_at": 1700001111}), \
             mock.patch.object(bot_ext, "apply_prepared_project_update", return_value={"ok": True, "version": "v2.1.0", "unit": "vpnpi-self-update"}):
            tg_bot.handle_callback({"id": "1", "from": {"id": tg_bot.ADM}, "data": "act:selfupd:prep", "message": {"message_id": 10}})
            self.assertIn("<blockquote expandable><pre>diff line</pre></blockquote>", edits[-1][0])
            tg_bot.handle_callback({"id": "2", "from": {"id": tg_bot.ADM}, "data": "act:selfupd:apply:code:1700001111", "message": {"message_id": 10}})
            self.assertNotIn("vpnpi-self-update", edits[-1][0])

        # Long reply TTL passed for /guide and /updates
        self.assertEqual(tg_bot._LONG_REPLY_TTL_SEC, 1800)
        seen_delays = []
        with mock.patch.object(tg_bot, "_ui", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_read_bot_info_file", return_value="guide text"), \
             mock.patch.object(tg_bot, "msg", side_effect=lambda *a, **kw: seen_delays.append(kw.get("dl_delay"))):
            tg_bot._txt_guide("/guide", "/guide", 1)
        self.assertEqual(seen_delays, [1800])


if __name__ == "__main__":
    unittest.main()
