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
    spec = importlib.util.spec_from_file_location("tg_bot_ui_mod", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tg_bot = _load_tg_bot()


class TestNewDeviceAntispamAndCard(unittest.TestCase):
    def test_random_mac_suppressed_from_push_but_visible_in_devices(self):
        # 02:11:22:33:44:55 has locally administered bit (0x02) -> random MAC
        # d8:bb:c1:11:22:33 is a normal hardware MAC
        rand_mac = "02:11:22:33:44:55"
        real_mac = "d8:bb:c1:11:22:33"
        leases = {
            rand_mac: {"mac": rand_mac, "ip": "192.168.0.77", "hostname": "iPhone"},
            real_mac: {"mac": real_mac, "ip": "192.168.0.88", "hostname": "192-168-0-88"},
        }
        neighs = [
            {"mac": rand_mac, "ip": "192.168.0.77", "state": "REACHABLE", "online": True},
            {"mac": real_mac, "ip": "192.168.0.88", "state": "REACHABLE", "online": True},
        ]
        sent = []

        def fake_notify(text, k=False, inline_kb=None, silent=False, is_html=False):
            sent.append({"text": text, "k": k, "inline_kb": inline_kb, "is_html": is_html})

        with tempfile.TemporaryDirectory() as tmpdir:
            flag_path = os.path.join(tmpdir, "mute-new-devices")
            with mock.patch.object(bot_ext, "MUTE_NEW_DEVICES_FLAG", flag_path), \
                 mock.patch.object(tg_bot, "load_devices", return_value={}), \
                 mock.patch.object(bot_ext, "_read_agh_leases", return_value=leases), \
                 mock.patch.object(bot_ext, "read_ip_neigh", return_value=neighs), \
                 mock.patch.object(bot_ext, "lookup_vendor_name", return_value=""), \
                 mock.patch.object(bot_ext, "save_devices_updates"), \
                 mock.patch.object(bot_ext, "get_bypass_macs", return_value=set()):
                alerts = tg_bot._check_new_devices(True, {}, notify_fn=fake_notify, now_int=1000, now_m=100.0)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0][0], real_mac)
        self.assertEqual(len(sent), 1)
        self.assertIn(real_mac, sent[0]["text"])
        self.assertNotIn(rand_mac, sent[0]["text"])

        # Card keyboard must have 3 compact rows without "Назвать ..."
        kb = sent[0]["inline_kb"]
        self.assertEqual(len(kb), 3)
        self.assertEqual([b["text"] for b in kb[0]], ["⚪ Мимо VPN", "🟢 Через VPN"])
        self.assertEqual([b["text"] for b in kb[1]], ["📱 Телефон", "💻 Ноутбук", "📺 ТВ"])
        self.assertEqual([b["text"] for b in kb[2]], ["🔇 Запомнить без имени"])
        flat_texts = [b["text"] for row in kb for b in row]
        self.assertFalse(any("Назвать" in t for t in flat_texts))

        # Random MAC must still be listed in unified Devices menu while online
        with mock.patch.object(bot_ext, "get_dhcp_enabled", return_value=True), \
             mock.patch.object(bot_ext, "get_lan_devices", return_value=[
                 {"mac": rand_mac, "ip": "192.168.0.77", "hostname": "iPhone", "name": "iPhone", "bypass": False, "online": True},
                 {"mac": real_mac, "ip": "192.168.0.88", "hostname": "", "name": "192.168.0.88", "bypass": True, "online": False},
             ]):
            dev_txt, _ = tg_bot.devices_menu_data(page=1)
        self.assertIn("iPhone", dev_txt)
        self.assertIn("192.168.0.77", dev_txt)

    def test_mute_new_devices_flag_suppresses_all_push_alerts(self):
        real_mac = "d8:bb:c1:11:22:33"
        leases = {real_mac: {"mac": real_mac, "ip": "192.168.0.88", "hostname": "Laptop"}}
        sent = []

        def _write(p, c, mode=0o644):
            with open(p, "w", encoding="utf-8") as f:
                f.write(c)

        with tempfile.TemporaryDirectory() as tmpdir:
            flag_path = os.path.join(tmpdir, "mute-new-devices")
            with mock.patch.object(bot_ext, "MUTE_NEW_DEVICES_FLAG", flag_path), \
                 mock.patch.object(bot_ext, "_devices_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_write):
                self.assertFalse(bot_ext.new_devices_muted())
                bot_ext.set_new_devices_muted(True)
                self.assertTrue(bot_ext.new_devices_muted())

                with mock.patch.object(tg_bot, "load_devices", return_value={}), \
                     mock.patch.object(bot_ext, "_read_agh_leases", return_value=leases), \
                     mock.patch.object(bot_ext, "read_ip_neigh", return_value=[]), \
                     mock.patch.object(bot_ext, "save_devices_updates"):
                    alerts = tg_bot._check_new_devices(False, {}, notify_fn=lambda *a, **kw: sent.append(a), now_int=2000, now_m=200.0)
                self.assertEqual(alerts, [])
                self.assertEqual(sent, [])

                bot_ext.set_new_devices_muted(False)
                self.assertFalse(bot_ext.new_devices_muted())


class TestMenusStatusAndPagination(unittest.TestCase):
    def test_main_reply_keyboard_removed_and_commands_registered(self):
        self.assertFalse(hasattr(tg_bot, "KB"))
        self.assertEqual(json.loads(tg_bot.REMOVE_KB), {"remove_keyboard": True})
        self.assertEqual(
            [c["command"] for c in tg_bot.BOT_COMMANDS],
            ["status", "ai", "devices", "rules", "manage", "diag", "speed", "updates", "help"],
        )

    def test_status_hides_wg_server_ip_and_formats_short_ru_handshake(self):
        self.assertEqual(tg_bot.format_wg_handshake("1 minute, 58 seconds ago"), "1м 58с назад")
        self.assertEqual(tg_bot.format_wg_handshake("42 seconds ago"), "42с назад")
        self.assertEqual(tg_bot.format_wg_handshake("2 hours, 5 minutes, 10 seconds ago"), "2ч 5м 10с назад")
        self.assertEqual(tg_bot.format_wg_handshake("(none)"), "нет данных")

        secret_wg_ip = "203.0.113.77"
        wg_out = (
            "interface: wg0\n"
            "  public key: PUBKEY\n"
            "peer: PEERKEY\n"
            f"  endpoint: {secret_wg_ip}:51820\n"
            "  latest handshake: 1 minute, 58 seconds ago\n"
            "  transfer: 1.50 GiB received, 250.00 MiB sent\n"
        )
        ipset_out = "Name: ru_ips\nNumber of entries: 11520\n"

        def fake_run(cmd, **_kw):
            if cmd[:2] == ["wg", "show"]:
                return mock.Mock(stdout=wg_out)
            if cmd[:2] == ["ipset", "-t"]:
                return mock.Mock(stdout=ipset_out)
            return mock.Mock(stdout="")

        with mock.patch.object(tg_bot.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(tg_bot, "_read_uptime", return_value="2 д 3 ч"), \
             mock.patch.object(tg_bot, "_read_mem_mb", return_value=("190", "415")), \
             mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_best_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="🇩🇪 Германия"), \
             mock.patch.object(bot_ext, "ai_best_is_limited", return_value=True), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(bot_ext, "ai_tg_meta", return_value={
                 "tg1": {"remark": "🇪🇪 Эстония", "limited": False},
                 "tg2": {"remark": "🇫🇮 Финляндия", "limited": False},
             }):
            txt = tg_bot.get_status_text()

        self.assertNotIn(secret_wg_ip, txt)
        self.assertNotIn("51820", txt)
        self.assertIn("1м 58с назад", txt)
        self.assertIn("↓ 1.50 GiB / ↑ 250.00 MiB", txt)
        self.assertIn("🇩🇪 Германия) ⚠️ лимит", txt)
        self.assertIn("🇪🇪 Эстония, 🇫🇮 Финляндия", txt)
        self.assertIn("<code>11520</code> сетей", txt)
        self.assertEqual(txt.count("<blockquote>"), 2)
        self.assertEqual(txt.count("</blockquote>"), 2)

        kb = tg_bot.status_kb()
        self.assertEqual(len(kb), 3)
        self.assertEqual([b["text"] for b in kb[0]], ["⚙️ Управление", "🩺 Диагностика"])
        self.assertEqual([b["text"] for b in kb[1]], ["⚡ Узлы Xray", "📱 Устройства"])
        self.assertEqual([b["text"] for b in kb[2]], ["🔄 Обновить", "📜 Правила", "ℹ️ Справка"])

    def test_rules_pagination_8_per_page(self):
        rules = [(f"site{i}.example.com", "впн" if i % 2 else "мимо") for i in range(1, 20)]
        with mock.patch.object(bot_ext, "get_rules", return_value=rules):
            t1, kb1 = tg_bot.get_rules_data(page=1)
            t2, kb2 = tg_bot.get_rules_data(page=2)
            t3, kb3 = tg_bot.get_rules_data(page=3)

        self.assertIn("Стр. <code>1/3</code>", t1)
        self.assertIn("Добавить: <code>впн site.com</code> или <code>мимо site.com</code>", t1)
        self.assertIn("site1.example.com", t1)
        self.assertIn("site8.example.com", t1)
        self.assertNotIn("site9.example.com", t1)
        # 8 rule rows + nav row + refresh/back row = 10 rows
        self.assertEqual(len(kb1), 10)
        self.assertEqual(kb1[0][1]["text"], "🗑")
        self.assertEqual([b["text"] for b in kb1[8]], ["◀️", "1/3", "▶️"])
        self.assertEqual([b["text"] for b in kb1[9]], ["🔄 Обновить", "◀️ Статус"])

        self.assertIn("Стр. <code>2/3</code>", t2)
        self.assertIn("site9.example.com", t2)
        self.assertIn("site16.example.com", t2)
        self.assertEqual([b["text"] for b in kb2[8]], ["◀️", "2/3", "▶️"])

        self.assertIn("Стр. <code>3/3</code>", t3)
        self.assertIn("site17.example.com", t3)
        self.assertIn("site19.example.com", t3)
        # 3 rule rows + nav row + refresh/back row = 5 rows
        self.assertEqual(len(kb3), 5)

    def test_devices_unified_screen_online_first_and_pagination(self):
        devs = [
            {"mac": f"00:11:22:33:44:{i:02x}", "ip": f"192.168.0.{50 + i}", "hostname": "", "name": f"Dev{i}", "bypass": (i % 2 == 0), "online": (i > 10)}
            for i in range(1, 13)
        ]
        with mock.patch.object(bot_ext, "get_dhcp_enabled", return_value=True), \
             mock.patch.object(bot_ext, "get_lan_devices", return_value=devs):
            t1, kb1 = tg_bot.devices_menu_data(page=1)
            t2, kb2 = tg_bot.devices_menu_data(page=2)

        self.assertIn("Стр. <code>1/2</code>", t1)
        self.assertIn("<code>имя IP Название</code>", t1)
        # Dev11 and Dev12 are online -> must appear first on page 1
        self.assertIn("🟢 Dev11 (<code>192.168.0.61</code>)", t1)
        self.assertIn("🟢 Dev12 (<code>192.168.0.62</code>)", t1)
        self.assertIn("Стр. <code>2/2</code>", t2)
        self.assertEqual([b["text"] for b in kb1[-2]], ["◀️", "1/2", "▶️"])
        self.assertEqual([b["text"] for b in kb1[-1]], ["🔄 Обновить", "◀️ Статус"])

    def test_ai_menu_has_no_duplicate_extra_subs_line_and_hubs_work(self):
        with mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="🇩🇪 DE"), \
             mock.patch.object(bot_ext, "ai_best_is_limited", return_value=False), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_sub_describe", return_value="3 источника"), \
             mock.patch.object(bot_ext, "ai_sub_status", return_value={"ts": 1700000000}), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(bot_ext, "ai_tg_meta", return_value={}):
            ai_txt, _ = tg_bot.ai_menu_data()

        self.assertIn("Настроена (3 источника)", ai_txt)
        self.assertNotIn("Доп. подписки:", ai_txt)

        with mock.patch.object(bot_ext, "new_devices_muted", return_value=True):
            mgr_txt, mgr_kb = tg_bot.manage_menu_data()
        self.assertIn("Новые устройства: <code>ВЫКЛ</code>", mgr_txt)
        mgr_flat = [b["text"] for row in mgr_kb for b in row]
        self.assertIn("🔔 Новые устр.: ВЫКЛ", mgr_flat)
        self.assertIn("📋 Логи", mgr_flat)
        self.assertIn("🔧 Службы и питание", mgr_flat)
        self.assertNotIn("⚡ Найти fast", mgr_flat)
        self.assertEqual(len(mgr_kb), 6)
        mgr_cb_map = {b["text"]: b.get("callback_data") for row in mgr_kb for b in row}
        self.assertEqual(mgr_cb_map.get("🔧 Службы и питание"), "sys:svcmenu")
        self.assertEqual(mgr_cb_map.get("◀️ Статус"), "st:refresh")

        svc_txt, svc_kb = tg_bot.services_menu_data()
        self.assertIn("Службы и питание", svc_txt)
        svc_flat = [b["text"] for row in svc_kb for b in row]
        self.assertIn("↩️ Откат конфига", svc_flat)
        self.assertIn("🔄 xray-ai", svc_flat)
        self.assertIn("🔄 pi-dash", svc_flat)
        self.assertIn("♻️ Перезагрузить", svc_flat)
        self.assertIn("⏻ Выключить", svc_flat)
        svc_cb_map = {b["text"]: b.get("callback_data") for row in svc_kb for b in row}
        self.assertEqual(svc_cb_map.get("⏻ Выключить"), "sys:poweroff")
        self.assertEqual(svc_cb_map.get("◀️ Назад"), "sys:manage")

        help_txt, help_kb = tg_bot.help_menu_data()
        self.assertIn("Справка", help_txt)
        self.assertEqual(
            [[b["text"] for b in row] for row in help_kb],
            [["📖 Инструкция", "⚡ Возможности"], ["🔗 Полезные ссылки"], ["◀️ Статус"]],
        )


class TestGuideAndFeaturesDocs(unittest.TestCase):
    def test_guide_and_features_are_nonempty_compact_and_jargon_free(self):
        for fname in ("bot-guide.txt", "bot-features.txt"):
            path = os.path.join(REPO_ROOT, "etc", fname)
            with open(path, encoding="utf-8") as f:
                content = f.read()
            self.assertTrue(content.strip())
            self.assertLess(len(content), 4000)
            for jargon in ("xt_mac", "flock", "GOMEMLIMIT", "TCPMSS"):
                self.assertNotIn(jargon, content)

        with open(os.path.join(REPO_ROOT, "etc", "bot-guide.txt"), encoding="utf-8") as f:
            guide = f.read()
        for btn in ("📊 Статус", "⚡ Узлы Xray", "📱 Устройства", "📜 Правила", "⚙️ Управление", "ℹ️ Справка"):
            self.assertIn(btn, guide)
        self.assertNotIn("Raspberry Pi", guide)


class TestAghLeasesExpiration(unittest.TestCase):
    def test_read_agh_leases_filters_expired_dynamic_and_keeps_valid_static_and_invalid(self):
        now_utc = datetime.now(timezone.utc)
        past_offset = (now_utc - timedelta(days=3)).astimezone(timezone(timedelta(hours=3))).isoformat(timespec="seconds")
        past_z = (now_utc - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        future_offset = (now_utc + timedelta(hours=12)).astimezone(timezone(timedelta(hours=3))).isoformat(timespec="seconds")
        future_z = (now_utc + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")

        sample_leases = [
            {"mac": "aa:bb:cc:00:00:01", "ip": "192.168.0.54", "hostname": "old-phone", "expires": past_offset, "static": False},
            {"mac": "aa:bb:cc:00:00:02", "ip": "192.168.0.55", "hostname": "old-z", "expires": past_z},
            {"mac": "aa:bb:cc:00:00:03", "ip": "192.168.0.56", "hostname": "fresh-offset", "expires": future_offset, "static": False},
            {"mac": "aa:bb:cc:00:00:04", "ip": "192.168.0.57", "hostname": "fresh-z", "expires": future_z},
            {"mac": "aa:bb:cc:00:00:05", "ip": "192.168.0.100", "hostname": "laptop-static-past", "expires": past_offset, "static": True},
            {"mac": "aa:bb:cc:00:00:06", "ip": "192.168.0.101", "hostname": "nas-static-empty", "expires": "", "static": True},
            {"mac": "aa:bb:cc:00:00:07", "ip": "192.168.0.58", "hostname": "no-expires"},
            {"mac": "aa:bb:cc:00:00:08", "ip": "192.168.0.59", "hostname": "bad-date", "expires": "not-a-date"},
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            leases_path = os.path.join(tmpdir, "leases.json")
            with open(leases_path, "w", encoding="utf-8") as f:
                json.dump(sample_leases, f)
            with mock.patch.object(bot_ext, "AGH_LEASES", leases_path):
                res = bot_ext._read_agh_leases(include_gateway=False)

        self.assertNotIn("aa:bb:cc:00:00:01", res)
        self.assertNotIn("aa:bb:cc:00:00:02", res)
        self.assertEqual(res["aa:bb:cc:00:00:03"]["ip"], "192.168.0.56")
        self.assertEqual(res["aa:bb:cc:00:00:04"]["ip"], "192.168.0.57")
        self.assertEqual(res["aa:bb:cc:00:00:05"]["ip"], "192.168.0.100")
        self.assertEqual(res["aa:bb:cc:00:00:06"]["ip"], "192.168.0.101")
        self.assertEqual(res["aa:bb:cc:00:00:07"]["ip"], "192.168.0.58")
        self.assertEqual(res["aa:bb:cc:00:00:08"]["ip"], "192.168.0.59")


class TestPoweroffFlow(unittest.TestCase):
    def _make_cq(self, data, mid=555):
        return {
            "id": "cq-test-1",
            "from": {"id": tg_bot.ADM},
            "data": data,
            "message": {"message_id": mid},
        }

    def test_poweroff_button_and_commands_always_require_confirmation(self):
        sent = []
        edited = []
        with mock.patch.object(tg_bot, "api") as m_api, \
             mock.patch.object(tg_bot, "msg", side_effect=lambda txt, k=False, inline_kb=None: sent.append((txt, inline_kb))), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, txt, inline_kb=None: edited.append((mid, txt, inline_kb))), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(tg_bot.subprocess, "Popen") as m_popen:
            # Button in manage menu -> confirmation screen edited in place, NO poweroff
            tg_bot.handle_callback(self._make_cq("sys:poweroff"))
            # Text commands -> confirmation screen sent as new msg, NO poweroff
            tg_bot.handle_text("выключить")
            tg_bot.handle_text("/poweroff")
            # Legacy heat alert callback -> confirmation screen edited in place, NO poweroff
            tg_bot.handle_callback(self._make_cq("pi:off_ask"))

        m_popen.assert_not_called()
        self.assertEqual(len(sent), 2)
        self.assertEqual(len(edited), 2)
        for txt, kb in sent:
            self.assertIn("DHCP", txt)
            self.assertIn("питани", txt.lower())
            self.assertEqual(
                [(b["text"], b["callback_data"]) for b in kb[0]],
                [("✅ Да, выключить", "sys:poweroff:confirm"), ("❌ Отмена", "ui:cancel")],
            )
        for mid, txt, kb in edited:
            self.assertEqual(mid, 555)
            self.assertIn("DHCP", txt)
            self.assertIn("питани", txt.lower())
            self.assertEqual(
                [(b["text"], b["callback_data"]) for b in kb[0]],
                [("✅ Да, выключить", "sys:poweroff:confirm"), ("❌ Отмена", "sys:svcmenu")],
            )
        self.assertEqual(m_api.call_count, 2)

    def test_poweroff_confirm_executes_systemctl_poweroff_after_notice(self):
        events = []

        def fake_edit(mid, txt, **_kw):
            events.append(("edit", mid, txt))

        def fake_popen(cmd, **_kw):
            events.append(("popen", cmd))
            return mock.Mock()

        # Ensure one-shot lock starts free for test
        if tg_bot._ctl_power_lock.locked():
            tg_bot._ctl_power_lock.release()
        with mock.patch.object(tg_bot, "api") as m_api, \
             mock.patch.object(tg_bot, "edit_msg", side_effect=fake_edit), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(tg_bot.subprocess, "Popen", side_effect=fake_popen):
            cq_ok = self._make_cq("sys:poweroff:confirm", mid=777)
            cq_ok["message"]["date"] = int(tg_bot.time.time())
            tg_bot.handle_callback(cq_ok)

        try:
            m_api.assert_called_once()
            self.assertEqual(len(events), 2)
            self.assertEqual(events[0][0], "edit")
            self.assertEqual(events[0][1], 777)
            self.assertIn("15–20 секунд", events[0][2])
            self.assertIn("индикатор", events[0][2])
            self.assertEqual(events[1], ("popen", ["sh", "-c", "sleep 2 && systemctl poweroff"]))

            # Second click hits one-shot _ctl_power_lock and does NOT spawn another poweroff
            with mock.patch.object(tg_bot, "api"), \
                 mock.patch.object(tg_bot, "edit_msg"), \
                 mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
                 mock.patch.object(tg_bot.subprocess, "Popen") as m_popen_dup:
                cq_dup = self._make_cq("sys:poweroff:confirm", mid=777)
                cq_dup["message"]["date"] = int(tg_bot.time.time())
                tg_bot.handle_callback(cq_dup)
            m_popen_dup.assert_not_called()
        finally:
            if tg_bot._ctl_power_lock.locked():
                tg_bot._ctl_power_lock.release()

        # Legacy pi:poweroff is removed and never executes
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg"), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(tg_bot.subprocess, "Popen") as m_popen2:
            cq_leg = self._make_cq("pi:poweroff", mid=778)
            cq_leg["message"]["date"] = int(tg_bot.time.time())
            tg_bot.handle_callback(cq_leg)
        m_popen2.assert_not_called()


if __name__ == "__main__":
    unittest.main()
