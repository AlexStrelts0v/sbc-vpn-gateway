import contextlib
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

from _helpers import OPT_DIR, REPO_ROOT, load_tg_bot

os.environ.setdefault("TG_BOT_TOKEN", "123456:TEST_TOKEN_SECRET_XYZ")
os.environ.setdefault("TG_ADMIN_ID", "99999999")

import bot_ext  # noqa: E402

tg_bot = load_tg_bot("tg_bot_ui_merged_mod")

SAMPLE_WG_CONF = (
    "[Interface]\n"
    "PrivateKey = " + "A" * 43 + "=\n"
    "Address = 10.0.0.2/32\n"
    "\n"
    "[Peer]\n"
    "PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
    "Endpoint = 203.0.113.1:51820\n"
    "AllowedIPs = 0.0.0.0/0\n"
)


class TestHtmlEscapingAndChunking(unittest.TestCase):
    def test_html_escape_dynamic_fields_everywhere(self):
        xss = '<script>alert("x")</script> & <url>'
        with mock.patch.object(bot_ext, "get_dhcp_enabled", return_value=True), \
             mock.patch.object(bot_ext, "get_lan_devices", return_value=[
                 {"mac": "aa:bb:cc:11:22:33", "ip": "192.168.0.55", "hostname": xss, "name": xss, "bypass": False, "online": True}
             ]):
            dev_txt, _ = tg_bot.devices_menu_data(page=1)
        self.assertNotIn("<script>", dev_txt)
        self.assertNotIn("<url>", dev_txt)
        self.assertIn("&lt;script&gt;", dev_txt)
        self.assertIn("&amp;", dev_txt)

        with mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="<b>bad</b> & <tag>"), \
             mock.patch.object(bot_ext, "ai_best_is_limited", return_value=False), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=False), \
             mock.patch.object(bot_ext, "ai_sub_status", return_value={}), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(bot_ext, "ai_tg_meta", return_value={"tg1": {"remark": "<i>tg&1</i>", "limited": False}}), \
             mock.patch.object(bot_ext, "ai_fast_summary", return_value="fast <1>"):
            ai_txt, _ = tg_bot.ai_menu_data()
        self.assertNotIn("<i>tg&1</i>", ai_txt)
        self.assertIn("&lt;i&gt;tg&amp;1&lt;/i&gt;", ai_txt)
        self.assertIn("&lt;1&gt;", ai_txt)

    def test_split_tg_chunks_preserves_html_tags_and_entities(self):
        lines = [f"line {i}: value &amp; &lt;{i}&gt;" for i in range(180)]
        html_doc = "<b>Header</b>\n<blockquote expandable><code>" + "\n".join(lines) + "</code></blockquote>"
        chunks = bot_ext._split_tg_chunks(html_doc, limit=1000)
        self.assertGreater(len(chunks), 1)
        for ch in chunks:
            self.assertLessEqual(len(ch), 4096)
            self.assertEqual(ch.count("<code>"), ch.count("</code>"))
            self.assertEqual(ch.count("<blockquote"), ch.count("</blockquote>"))
            self.assertNotIn("<cod", ch.replace("<code>", "").replace("</code>", ""))
            self.assertNotIn("&am\n", ch)

    def test_msg_and_send_alert_always_use_html_and_escape_plain_alerts(self):
        calls = []

        def fake_api(method, data=None):
            calls.append((method, dict(data or {})))
            return {"ok": True, "result": {"message_id": 101}}

        with mock.patch.object(tg_bot, "api", side_effect=fake_api):
            tg_bot.send_alert("Error: <url> & <uuid> -> fail")
            tg_bot.msg("<b>OK</b>", k=True, inline_kb=tg_bot.status_kb(), alert=False)

        self.assertEqual(calls[0][1]["parse_mode"], "HTML")
        self.assertIn("&lt;url&gt;", calls[0][1]["text"])
        self.assertIn("&lt;uuid&gt;", calls[0][1]["text"])
        self.assertIn("&amp;", calls[0][1]["text"])
        self.assertEqual(calls[1][1]["parse_mode"], "HTML")
        self.assertEqual(calls[1][1]["text"], "<b>OK</b>")
        # Permanent hub sent with alert=False must NOT include alert:ack button
        hub_kb = json.loads(calls[1][1]["reply_markup"])["inline_keyboard"]
        self.assertFalse(any(b.get("callback_data") == "alert:ack" for row in hub_kb for b in row))

    def test_remove_keyboard_and_set_my_commands(self):
        calls = []

        def fake_api(method, data=None):
            calls.append((method, dict(data or {})))
            return {"ok": True, "result": {"message_id": 200 + len(calls)}}

        with mock.patch.object(tg_bot, "api", side_effect=fake_api), \
             mock.patch.object(tg_bot, "get_status_text", return_value="<b>Статус</b>"), \
             mock.patch.object(tg_bot, "dl"):
            self.assertTrue(tg_bot._register_bot_commands())
            tg_bot._send_start_hub()

        self.assertEqual(calls[0][0], "setMyCommands")
        cmds = json.loads(calls[0][1]["commands"])
        self.assertEqual(
            [c["command"] for c in cmds],
            ["status", "vpn", "ai", "devices", "rules", "diag", "system", "updates", "help"],
        )
        # First start message removes bottom reply keyboard
        self.assertEqual(calls[1][0], "sendMessage")
        self.assertEqual(json.loads(calls[1][1]["reply_markup"]), {"remove_keyboard": True})
        # Second start message is permanent inline Status Hub
        self.assertEqual(calls[2][0], "sendMessage")
        self.assertEqual(calls[2][1]["parse_mode"], "HTML")
        self.assertIn("inline_keyboard", json.loads(calls[2][1]["reply_markup"]))


class TestNewFeaturesAndCallbacks(unittest.TestCase):

    def _cq(self, data, mid=333):
        return {"id": "cq1", "from": {"id": tg_bot.ADM}, "data": data, "message": {"message_id": mid}}

    def test_logs_menu_masks_secrets_and_uses_expandable_blockquote(self):
        tok = tg_bot.TOK
        fake_entries = [
            {"ts": 1734940801, "unit": "tg-bot", "level": "err", "msg": f"/bot987654:ABCDEFGH1234567890/getUpdates {tok} <tag>"},
            {"ts": 1734940800, "unit": "tg-bot", "level": "warn", "msg": "err https://example.com/sub?t=abc uuid 12345678-1234-1234-1234-1234567890ab"},
        ]
        with mock.patch.object(bot_ext, "get_journal_entries", return_value=(True, fake_entries, "")):
            txt, kb = tg_bot.logs_menu_data(unit="all")
        self.assertIn("<blockquote expandable><code>", txt)
        self.assertIn("</code></blockquote>", txt)
        self.assertIn("&lt;tag&gt;", txt)
        cbs = [b["callback_data"] for row in kb for b in row]
        self.assertIn("sys:manage", cbs)
        self.assertIn("sys:logs:wg-quick@wg0:warn:24h", cbs)
        self.assertIn("sys:logs:AdGuardHome:warn:24h", cbs)
        self.assertIn("sys:logs:xray-ai:warn:24h", cbs)
        self.assertIn("sys:logs:tg-bot:warn:24h", cbs)
        self.assertIn("sys:logs:pi-dash:warn:24h", cbs)
        self.assertIn("sys:logs:tailscaled:warn:24h", cbs)
        self.assertIn("sys:logs:all:info:24h", cbs)

    def test_smoke_probe_and_diag_edit_in_place(self):
        fake_results = [
            {"name": "DNS :53", "ok": True, "ms": 4, "code": "OK"},
            {"name": "wg0", "ok": True, "ms": 62, "code": "204"},
            {"name": "best :10808", "ok": True, "ms": 140, "code": "204"},
            {"name": "fast :10810", "ok": False, "ms": 2001, "code": "000"},
            {"name": "TG :10809", "ok": True, "ms": 115, "code": "302"},
        ]
        with mock.patch.object(bot_ext, "smoke_probe", return_value=fake_results):
            txt, kb = tg_bot.smoke_probe_data()
        self.assertIn("<code>4/5</code>", txt)
        self.assertIn("DNS :53", txt)
        self.assertIn("<code>4 мс</code>", txt)
        self.assertIn("fast :10810", txt)
        probe_cbs = [b["callback_data"] for row in kb for b in row]
        self.assertEqual(probe_cbs, ["st:probe", "st:diag", "st:refresh"])

        # ag:menu synced to 15m / 30m / 1h and edits in place
        edits = []
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: edits.append((mid, t, inline_kb))), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"):
            tg_bot.ag_pause_until = 0
            tg_bot.handle_callback(self._cq("ag:menu", mid=444))
        self.assertEqual(edits[0][0], 444)
        cbs = [b["callback_data"] for row in edits[0][2] for b in row]
        self.assertIn("ag:pause:900", cbs)
        self.assertIn("ag:pause:1800", cbs)
        self.assertIn("ag:pause:3600", cbs)
        self.assertNotIn("ag:pause:300", cbs)
        self.assertIn("net:menu", cbs)

    def test_targeted_service_restart_allowlist_and_confirmation(self):
        ok, err = bot_ext.restart_service("ssh")
        self.assertFalse(ok)
        self.assertIn("недоступна", err)

        edits = []
        with mock.patch.object(tg_bot, "api") as m_api, \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: edits.append((mid, t, inline_kb))), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(tg_bot, "services_menu_data", return_value=("SVC", [])), \
             mock.patch.object(tg_bot, "reset_tg_conn_pool") as m_reset, \
             mock.patch.object(bot_ext, "restart_service", return_value=(True, "Служба xray-ai перезапущена и активна.")) as m_rst:
            # Disallowed service rejected
            tg_bot.handle_callback(self._cq("svc:restart:ssh"))
            m_rst.assert_not_called()
            # Confirmation screen first
            tg_bot.handle_callback(self._cq("svc:ask:xray-ai"))
            m_rst.assert_not_called()
            self.assertIn("Xray", edits[-1][1])
            # Execute allowed restart
            cq_xr = self._cq("svc:restart:xray-ai")
            cq_xr["message"]["date"] = int(tg_bot.time.time())
            tg_bot.handle_callback(cq_xr)
            m_rst.assert_called_once_with("xray-ai")
            m_reset.assert_called_once()
        self.assertTrue(m_api.called)

        # wg-quick@wg0 uses non-blocking _try_wg_file_lock and resets TG pool, returns to services_menu_data
        wg_edits = []
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: wg_edits.append((mid, t, inline_kb))), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(tg_bot, "services_menu_data", return_value=("SVC", [])), \
             mock.patch.object(tg_bot, "reset_tg_conn_pool") as m_wg_reset, \
             mock.patch.object(bot_ext, "_try_wg_file_lock", return_value=mock.MagicMock(__enter__=lambda s: True, __exit__=lambda s, *a: False)) as m_wg_lock, \
             mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=0, stderr="")):
            cq_wg = self._cq("svc:restart:wg-quick@wg0")
            cq_wg["message"]["date"] = int(tg_bot.time.time())
            tg_bot.handle_callback(cq_wg)
            m_wg_lock.assert_called_once()
            m_wg_reset.assert_called_once()
        self.assertIn("SVC", wg_edits[-1][1])

        # Busy WG lock returns immediately without running systemctl restart
        wg_busy_edits = []
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: wg_busy_edits.append((mid, t, inline_kb))), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(tg_bot, "services_menu_data", return_value=("SVC", [])), \
             mock.patch.object(bot_ext, "_try_wg_file_lock", return_value=mock.MagicMock(__enter__=lambda s: False, __exit__=lambda s, *a: False)), \
             mock.patch.object(tg_bot.subprocess, "run") as m_busy_run:
            cq_wg_b = self._cq("svc:restart:wg-quick@wg0")
            cq_wg_b["message"]["date"] = int(tg_bot.time.time())
            tg_bot.handle_callback(cq_wg_b)
            m_busy_run.assert_not_called()
        self.assertIn("занят", wg_busy_edits[-1][1])

        # tg-bot edits message FIRST, then spawns delayed restart
        order = []
        try:
            with mock.patch.object(tg_bot, "api"), \
                 mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: order.append(("edit", t))), \
                 mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
                 mock.patch.object(tg_bot, "_spawn_power_cmd", side_effect=lambda cmd, on_done=None: order.append(("spawn", cmd))):
                cq_tg = self._cq("svc:restart:tg-bot")
                cq_tg["message"]["date"] = int(tg_bot.time.time())
                tg_bot.handle_callback(cq_tg)
        finally:
            if tg_bot._ctl_svc_lock.locked():
                tg_bot._ctl_svc_lock.release()
        self.assertEqual([x[0] for x in order], ["edit", "spawn"])
        self.assertIn("Telegram-бот", order[0][1])
        self.assertEqual(order[1][1], "sleep 1 && systemctl restart tg-bot")

    def test_rollback_wg_and_xray_validation_and_restore_on_failure(self):
        with tempfile.TemporaryDirectory() as td:
            wg_p = os.path.join(td, "wg0.conf")
            wg_bak = wg_p + ".bak"
            xr_p = os.path.join(td, "config.json")
            xr_bak = xr_p + ".bak"
            old_wg = "[Interface]\nPrivateKey = OLD\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = PUB\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n"
            bak_wg = "[Interface]\nPrivateKey = BAK\nAddress = 10.0.0.3/32\n[Peer]\nPublicKey = PUB2\nEndpoint = 5.6.7.8:51820\nAllowedIPs = 0.0.0.0/0\n"
            with open(wg_p, "w", encoding="utf-8") as f:
                f.write(old_wg)
            with open(wg_bak, "w", encoding="utf-8") as f:
                f.write(bak_wg)
            with open(xr_p, "w", encoding="utf-8") as f:
                f.write('{"outbounds":[{"tag":"a"}]}')
            with open(xr_bak, "w", encoding="utf-8") as f:
                f.write("{not-json")

            def _write(p, c, mode=None, root_own=False):
                with open(p, "w", encoding="utf-8") as f:
                    f.write(c)

            with mock.patch.object(bot_ext, "WG_CONF", wg_p), \
                 mock.patch.object(bot_ext, "XRAY_CFG", xr_p), \
                 mock.patch.object(bot_ext, "_wg_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_write), \
                 mock.patch.object(bot_ext, "_wg_ok_unlocked", return_value=False), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stderr="")), \
                 mock.patch.object(bot_ext.time, "sleep"):
                ok_w, msg_w = bot_ext.rollback_wg()
                ok_x, msg_x = bot_ext.rollback_xray()

            self.assertFalse(ok_w)
            self.assertIn("возвращён прежний", msg_w)
            with open(wg_p, encoding="utf-8") as f:
                self.assertEqual(f.read(), old_wg)
            self.assertFalse(ok_x)
            self.assertIn("JSON", msg_x)

    def test_rollback_callbacks_require_confirm(self):
        edits = []
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: edits.append((mid, t, inline_kb))), \
             mock.patch.object(tg_bot, "_ui", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(bot_ext, "rollback_status", return_value={"wg": {"exists": True, "size": 500, "mtime": 1700000000}, "xray": {"exists": True, "size": 2048, "mtime": 1700000000}}), \
             mock.patch.object(bot_ext, "rollback_wg", return_value=(True, "OK WG")) as m_rbw:
            tg_bot.handle_callback(self._cq("rb:menu"))
            m_rbw.assert_not_called()
            tg_bot.handle_callback(self._cq("rb:ask:wg"))
            m_rbw.assert_not_called()
            self.assertIn("rb:do:wg:1700000000", [b["callback_data"] for row in edits[-1][2] for b in row])
            fresh_cq = self._cq("rb:do:wg:1700000000")
            fresh_cq["message"]["date"] = int(tg_bot.time.time())
            tg_bot.handle_callback(fresh_cq)
            m_rbw.assert_called_once()


class TestAuditedBugfixes(unittest.TestCase):
    def test_ack_single_alert_zero_or_none_does_not_ack_all(self):
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(bot_ext, "ack_tg_alerts") as m_ack, \
             mock.patch.object(tg_bot, "dl") as m_dl:
            tg_bot._ack_single_alert("cq1", 0, None)
            tg_bot._ack_single_alert("cq2", None, None)
            tg_bot._ack_single_alert("cq3", -5, None)
        m_ack.assert_not_called()
        m_dl.assert_not_called()

    def test_rule_del_and_switch_do_not_swallow_errors(self):
        edits = []
        kbs = []
        now_ts = 1_800_000_000.0
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot.time, "time", return_value=now_ts), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: (edits.append(t), kbs.append(inline_kb))), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(tg_bot, "get_rules_data", return_value=("RULES", [])), \
             mock.patch.object(bot_ext, "del_rule", return_value=False) as m_del, \
             mock.patch.object(bot_ext, "route_cmd", side_effect=lambda cmd, cb: cb("❌ Не удалось применить правило site.test: boom (выполнен откат)")):
            # Step 1: rule:del: asks for confirmation without deleting
            tg_bot.handle_callback({"id": "c1", "from": {"id": tg_bot.ADM}, "data": "rule:del:site.test:1", "message": {"message_id": 10, "date": now_ts - 5}})
            m_del.assert_not_called()
            self.assertIn("Удалить правило?", edits[0])
            confirm_cbs = [b["callback_data"] for r in kbs[0] for b in r]
            self.assertIn("rule:delok:site.test:1", confirm_cbs)
            # Step 2: stale rule:delok: is rejected
            with mock.patch.object(tg_bot, "_CQ_CONFIRM_MONO", {}):
                tg_bot.handle_callback({"id": "c1s", "from": {"id": tg_bot.ADM}, "data": "rule:delok:site.test:1", "message": {"message_id": 10, "date": now_ts - 500}})
            m_del.assert_not_called()
            # Step 3: fresh rule:delok: performs deletion and surfaces error
            tg_bot.handle_callback({"id": "c1ok", "from": {"id": tg_bot.ADM}, "data": "rule:delok:site.test:1", "message": {"message_id": 10, "date": now_ts - 5}})
            m_del.assert_called_once_with("site.test")
            tg_bot.handle_callback({"id": "c2", "from": {"id": tg_bot.ADM}, "data": "rule:впн:site.test:1", "message": {"message_id": 10, "date": now_ts - 5}})

        self.assertIn("Не удалось удалить", edits[1])
        self.assertIn("выполнен откат", edits[2])

    def test_null_fields_in_callback_handled_safely(self):
        with mock.patch.object(tg_bot, "api"):
            tg_bot.handle_callback(None)
            tg_bot.handle_callback({"id": "c1", "from": None, "message": None, "data": None})
            tg_bot.handle_callback({"id": "c2", "from": {"id": tg_bot.ADM}, "message": None, "data": None})
            tg_bot.handle_callback({"id": "c3", "from": {"id": tg_bot.ADM}, "message": {"message_id": None}, "data": "alert:ack"})

    def test_backup_lock_prevents_duplicates(self):
        answers = []
        tg_bot._ctl_backup_lock.acquire()
        try:
            with mock.patch.object(tg_bot, "api", side_effect=lambda m, d=None: answers.append(d) or {"ok": True}), \
                 mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
                 mock.patch.object(bot_ext, "backup") as m_bak:
                tg_bot.handle_callback({"id": "c1", "from": {"id": tg_bot.ADM}, "data": "sys:backup", "message": {"message_id": 10}})
                m_bak.assert_not_called()
        finally:
            tg_bot._ctl_backup_lock.release()
        self.assertTrue(any("уже создаётся" in (a.get("text") or "") for a in answers))


class TestNewDeviceAntispamAndCard(unittest.TestCase):
    def test_random_mac_suppressed_from_push_but_visible_in_devices(self):
        # 02:11:22:33:44:55 has locally administered bit (0x02) -> random MAC
        # 00:11:22:11:22:33 is a normal globally-administered hardware MAC (bit 0x02 clear)
        rand_mac = "02:11:22:33:44:55"
        real_mac = "00:11:22:11:22:33"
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
        real_mac = "00:11:22:11:22:33"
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
            ["status", "vpn", "ai", "devices", "rules", "diag", "system", "updates", "help"],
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
        self.assertEqual(len(kb), 4)
        self.assertEqual([b["text"] for b in kb[0]], ["🌐 VPN и DNS", "⚡ Узлы Xray"])
        self.assertEqual([b["text"] for b in kb[1]], ["📱 Устройства", "📜 Правила"])
        self.assertEqual([b["text"] for b in kb[2]], ["🩺 Диагностика", "🖥️ Система"])
        self.assertEqual([b["text"] for b in kb[3]], ["🔄 Обновить", "ℹ️ Справка"])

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
        self.assertEqual(kb1[0][1]["text"], "🗑️")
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
        self.assertIn("<code>имя IP|MAC Название</code>", t1)
        self.assertIn("Мимо VPN идёт через DNS роутера", t1)
        # Dev11 and Dev12 are online -> must appear first on page 1
        self.assertIn("🟢 Dev11 (<code>192.168.0.61</code>)", t1)
        self.assertIn("🟢 Dev12 (<code>192.168.0.62</code>)", t1)
        self.assertIn("Стр. <code>2/2</code>", t2)
        self.assertEqual([b["text"] for b in kb1[-3]], ["◀️", "1/2", "▶️"])
        self.assertEqual([b["callback_data"] for b in kb1[-2]], ["nd:mute:toggle:1"])
        self.assertEqual([b["callback_data"] for b in kb2[-2]], ["nd:mute:toggle:2"])
        self.assertEqual([b["text"] for b in kb1[-1]], ["🔄 Обновить", "◀️ Статус"])

    def test_ai_menu_has_no_duplicate_extra_subs_line_and_hubs_work(self):
        # Status hub is a symmetric 4x2 grid
        st_kb = tg_bot.status_kb()
        self.assertEqual([len(r) for r in st_kb], [2, 2, 2, 2])
        self.assertEqual(
            [[b["callback_data"] for b in r] for r in st_kb],
            [
                ["net:menu", "ai:node:status"],
                ["devmac:page:1", "rule:list:1"],
                ["st:diag", "sys:manage"],
                ["st:refresh", "nav:help"],
            ],
        )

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
            ai_txt, ai_kb_act = tg_bot.ai_menu_data()

        self.assertIn("Настроена (3 источника)", ai_txt)
        self.assertNotIn("Доп. подписки:", ai_txt)
        # When best IS active, conditional row 0 is hidden (4 rows total)
        self.assertEqual(len(ai_kb_act), 4)
        self.assertNotIn("ai:node:best", [b["callback_data"] for r in ai_kb_act for b in r])

        # When best exists and is NOT active, conditional row 0 appears (5 rows total)
        with mock.patch.object(bot_ext, "ai_get_mode", return_value="other"), \
             mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="🇩🇪 DE"), \
             mock.patch.object(bot_ext, "ai_best_is_limited", return_value=False), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=False), \
             mock.patch.object(bot_ext, "ai_sub_status", return_value={}), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext, "ai_tg_meta", return_value={}):
            _, ai_kb_inact = tg_bot.ai_menu_data()
        self.assertEqual(len(ai_kb_inact), 5)
        self.assertEqual(ai_kb_inact[-2][0]["callback_data"], "ai:node:best")

        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "p2p_block_enabled", return_value=False), \
             mock.patch.object(bot_ext, "ai_fast_summary", return_value="—"), \
             mock.patch.object(tg_bot, "_ag_pause_remaining_sec", return_value=0):
            net_txt, net_kb = tg_bot.net_menu_data()
        self.assertIn("VPN и DNS", net_txt)
        self.assertEqual(len(net_kb), 4)
        self.assertEqual(
            [[b["callback_data"] for b in r] for r in net_kb],
            [["vpn:xall:toggle", "wg:profiles"], ["ag:menu", "ag:flush"], ["p2p:toggle", "vpn:ask"], ["st:refresh"]],
        )

        mgr_txt, mgr_kb = tg_bot.manage_menu_data()
        self.assertIn("Система", mgr_txt)
        self.assertEqual(len(mgr_kb), 4)
        self.assertEqual(
            [[b["callback_data"] for b in r] for r in mgr_kb],
            [["sys:logs:all", "act:updates"], ["sys:backup", "rb:menu"], ["sys:svcmenu"], ["st:refresh"]],
        )

        svc_txt, svc_kb = tg_bot.services_menu_data()
        self.assertIn("Службы и питание", svc_txt)
        self.assertEqual(len(svc_kb), 4)
        svc_flat = [b["text"] for row in svc_kb for b in row]
        for lbl in ("🔄 wg0", "🔄 AdGuard", "🔄 xray-ai", "🔄 tg-bot", "🔄 Веб-панель", "♻️ Ребут", "🔌 Выключить"):
            self.assertIn(lbl, svc_flat)
        svc_cb_map = {b["text"]: b.get("callback_data") for row in svc_kb for b in row}
        self.assertEqual(svc_cb_map.get("🔌 Выключить"), "sys:poweroff")
        self.assertEqual(svc_cb_map.get("◀️ Система"), "sys:manage")

        help_txt, help_kb = tg_bot.help_menu_data()
        self.assertIn("Справка", help_txt)
        self.assertEqual(
            [[b["text"] for b in row] for row in help_kb],
            [["📖 Инструкция", "⚡ Возможности"], ["🔗 Полезные ссылки"], ["◀️ Статус"]],
        )


class TestGuideAndFeaturesDocs(unittest.TestCase):
    def test_guide_and_features_are_nonempty_compact_synced_and_jargon_free(self):
        for fname in ("bot-guide.txt", "bot-features.txt"):
            path = os.path.join(REPO_ROOT, "etc", fname)
            with open(path, encoding="utf-8") as f:
                content = f.read()
            self.assertTrue(content.strip(), fname)
            self.assertLess(len(content), 4000, fname)
            for jargon in ("xt_mac", "flock", "GOMEMLIMIT", "TCPMSS", "iptables", "ipset", "conntrack", "Raspberry Pi"):
                self.assertNotIn(jargon, content, f"{jargon} found in {fname}")

        with open(os.path.join(REPO_ROOT, "etc", "bot-guide.txt"), encoding="utf-8") as f:
            guide = f.read()
        with open(os.path.join(REPO_ROOT, "etc", "bot-features.txt"), encoding="utf-8") as f:
            feats = f.read()

        for btn in ("📊 Статус", "🌐 VPN и DNS", "⚡ Узлы Xray", "📱 Устройства", "📜 Правила", "🩺 Диагностика", "🖥️ Система", "ℹ️ Справка"):
            self.assertIn(btn, guide)
        for cmd in (
            "/status", "/vpn", "/ai", "/devices", "/rules", "/diag", "/system",
            "/updates", "/help", "/manage", "/speed", "/nettop", "/wgprofiles",
            "/aiscan", "/fastscan", "/tgscan", "/aiping", "/aisub",
            "/tgxray", "/tgwg0", "/xrayall", "/wgmode", "/links", "/guide", "/features", "/poweroff",
        ):
            self.assertIn(cmd, guide, f"Missing {cmd} in bot-guide.txt")
        for phrase in ("подписка доп", "подписка сброс подтвердить", "имя MAC Название", "Службы и питание", "Новые устр.", "tailscaled", "→ Все логи / → Только важные", "«Инструкция»", "«Полезные ссылки»", "🔌 Выключить"):
            self.assertIn(phrase, guide, f"Missing {phrase!r} in bot-guide.txt")

        feats_low = feats.lower()
        for token in (
            "проверка связи", "откат", "лог", "wg0", "adguard", "xray-ai", "tg-bot", "веб-панель", "tailscaled",
            "→ все логи / → только важные", "15м / 30м / 1ч", "кто шумит", "профил", "торрент",
            "обновлен", "10 мин", "6 мин", "службы и питание", "новые устр.",
            "штатный (wg)", "всё через xray", "vpn и dns", "система", "🔌 выключить",
        ):
            self.assertIn(token, feats_low, f"Missing {token!r} in bot-features.txt")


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
            # Button in services menu -> confirmation screen edited in place, NO poweroff
            tg_bot.handle_callback(self._make_cq("sys:poweroff"))
            # Text commands -> confirmation screen sent as new msg, NO poweroff
            tg_bot.handle_text("выключить")
            tg_bot.handle_text("/poweroff")
            # Heat alert callback -> confirmation screen edited in place, Cancel closes alert (ui:cancel)
            tg_bot.handle_callback(self._make_cq("sys:poweroff:alert"))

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
        self.assertEqual(edited[0][0], 555)
        self.assertEqual(
            [(b["text"], b["callback_data"]) for b in edited[0][2][0]],
            [("✅ Да, выключить", "sys:poweroff:confirm"), ("❌ Отмена", "sys:svcmenu")],
        )
        self.assertEqual(edited[1][0], 555)
        self.assertEqual(
            [(b["text"], b["callback_data"]) for b in edited[1][2][0]],
            [("✅ Да, выключить", "sys:poweroff:confirm"), ("❌ Отмена", "ui:cancel")],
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
             mock.patch.object(tg_bot.shutil, "which", return_value="/usr/bin/systemd-run"), \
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
            self.assertEqual(
                events[1],
                ("popen", ["/usr/bin/systemd-run", "--no-block", "--collect", "--", "/bin/sh", "-c", "sleep 2 && systemctl poweroff"]),
            )

            # Second click hits one-shot _ctl_power_lock and does NOT spawn another poweroff
            with mock.patch.object(tg_bot, "api"), \
                 mock.patch.object(tg_bot, "edit_msg"), \
                 mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
                 mock.patch.object(tg_bot.shutil, "which", return_value="/usr/bin/systemd-run"), \
                 mock.patch.object(tg_bot.subprocess, "Popen") as m_popen_dup:
                cq_dup = self._make_cq("sys:poweroff:confirm", mid=777)
                cq_dup["message"]["date"] = int(tg_bot.time.time())
                tg_bot.handle_callback(cq_dup)
            m_popen_dup.assert_not_called()
        finally:
            if tg_bot._ctl_power_lock.locked():
                tg_bot._ctl_power_lock.release()

        # Fallback branch when systemd-run is unavailable
        events.clear()
        with mock.patch.object(tg_bot, "api") as m_api_fb, \
             mock.patch.object(tg_bot, "edit_msg", side_effect=fake_edit), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(tg_bot.shutil, "which", return_value=None), \
             mock.patch.object(tg_bot.subprocess, "Popen", side_effect=fake_popen):
            cq_fb = self._make_cq("sys:poweroff:confirm", mid=779)
            cq_fb["message"]["date"] = int(tg_bot.time.time())
            tg_bot.handle_callback(cq_fb)
        try:
            m_api_fb.assert_called_once()
            self.assertEqual(len(events), 2)
            self.assertEqual(events[1], ("popen", ["sh", "-c", "sleep 2 && systemctl poweroff"]))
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


class TestTgBotXrayAllTwoStepConfirm(unittest.TestCase):
    def test_net_menu_is_4_rows_and_toggle_requires_confirmation(self):
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "p2p_block_enabled", return_value=False), \
             mock.patch.object(bot_ext, "ai_fast_summary", return_value="—"), \
             mock.patch.object(tg_bot, "_ag_pause_remaining_sec", return_value=0):
            _, kb = tg_bot.net_menu_data()
        self.assertEqual(len(kb), 4)

        # Callback OFF -> asks to enable
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "xray_all_set_mode") as m_set, \
             mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg") as m_edit, \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"):
            tg_bot.handle_callback({"id": "c1", "from": {"id": tg_bot.ADM}, "data": "vpn:xall:toggle", "message": {"message_id": 42}})
        m_set.assert_not_called()
        kb_on = m_edit.call_args.kwargs["inline_kb"]
        txt_on = m_edit.call_args.args[1]
        self.assertIn("Всё через Xray", txt_on)
        self.assertEqual(kb_on[0][0]["callback_data"], "vpn:xall:confirm:on")
        self.assertEqual(kb_on[0][1]["callback_data"], "net:menu")

        # Callback ON -> asks to disable
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "xray_all_set_mode") as m_set, \
             mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg") as m_edit, \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"):
            tg_bot.handle_callback({"id": "c2", "from": {"id": tg_bot.ADM}, "data": "vpn:xall:toggle", "message": {"message_id": 43}})
        m_set.assert_not_called()
        kb_off = m_edit.call_args.kwargs["inline_kb"]
        txt_off = m_edit.call_args.args[1]
        self.assertIn("WireGuard", txt_off)
        self.assertEqual(kb_off[0][0]["callback_data"], "vpn:xall:confirm:off")
        self.assertEqual(kb_off[0][1]["callback_data"], "net:menu")

        # Text commands also require confirmation and never switch immediately
        for cmd, exp_cb in (("/xrayall", "vpn:xall:confirm:on"), ("/wgmode", "vpn:xall:confirm:off")):
            with mock.patch.object(bot_ext, "xray_all_set_mode") as m_set, \
                 mock.patch.object(tg_bot, "msg") as m_msg:
                tg_bot.handle_text(cmd)
            m_set.assert_not_called()
            kb_txt = m_msg.call_args.kwargs["inline_kb"]
            self.assertEqual(kb_txt[0][0]["callback_data"], exp_cb)
            self.assertEqual(kb_txt[0][1]["callback_data"], "ui:cancel")

        # Confirm callbacks perform switch and reset conn pool
        with mock.patch.object(bot_ext, "xray_all_set_mode", return_value=(True, "OK")) as m_set, \
             mock.patch.object(tg_bot, "reset_tg_conn_pool") as m_rst, \
             mock.patch.object(tg_bot, "net_menu_data", return_value=("NET", [])), \
             mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg"), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"):
            tg_bot.handle_callback({"id": "c3", "from": {"id": tg_bot.ADM}, "data": "vpn:xall:confirm:on", "message": {"message_id": 44, "date": int(tg_bot.time.time())}})
            tg_bot.handle_callback({"id": "c4", "from": {"id": tg_bot.ADM}, "data": "vpn:xall:confirm:off", "message": {"message_id": 45, "date": int(tg_bot.time.time())}})
        self.assertEqual(m_set.call_args_list, [mock.call(True), mock.call(False)])
        self.assertEqual(m_rst.call_count, 2)


class TestBotSmokeProbeWarn(unittest.TestCase):
    def test_bot_smoke_probe_renders_yellow_marker_for_warn_route_ai(self):
        probe_items = [
            {"id": "dns", "name": "DNS :53", "ok": True, "ms": 2, "code": "OK"},
            {
                "id": "route_ai", "name": "Маршрут ИИ", "label": "Маршрут ИИ",
                "ok": True, "status": "warn", "ms": 5, "code": "WARN",
                "detail": "ai_ips пуст (ждёт DNS-запрос)",
            },
        ]
        with mock.patch.object(bot_ext, "smoke_probe", return_value=probe_items):
            txt, _ = tg_bot.smoke_probe_data()
        self.assertIn("🟡 Маршрут ИИ", txt)
        self.assertNotIn("🔴 Маршрут ИИ", txt)
        self.assertIn("1/1", txt)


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
        with contextlib.ExitStack() as stack:
            for p in common + [
                mock.patch.object(tg_bot, "_ag_pause_remaining_sec", return_value=0),
                mock.patch.object(bot_ext, "p2p_block_enabled", return_value=False),
                mock.patch.object(bot_ext, "wg_list_profiles", return_value={"active": "home", "profiles": ["home"]}),
                mock.patch.object(bot_ext, "new_devices_muted", return_value=False),
                mock.patch.object(bot_ext, "get_disk_usage", return_value={"free_pct": 60.0, "free_gb": 18.0}),
            ]:
                stack.enter_context(p)
            txt_norm = tg_bot.get_status_text()
        self.assertNotIn("AdGuard на паузе", txt_norm)
        self.assertNotIn("Торренты", txt_norm)
        self.assertNotIn("Профиль WG", txt_norm)
        self.assertNotIn("Новые устройства", txt_norm)
        self.assertNotIn("Диск:", txt_norm)

        # Deviation state: all 5 compact lines appear
        with contextlib.ExitStack() as stack:
            for p in common + [
                mock.patch.object(tg_bot, "_ag_pause_remaining_sec", return_value=610),
                mock.patch.object(bot_ext, "p2p_block_enabled", return_value=True),
                mock.patch.object(bot_ext, "wg_list_profiles", return_value={"active": "de-fast", "profiles": ["home", "de-fast"]}),
                mock.patch.object(bot_ext, "new_devices_muted", return_value=True),
                mock.patch.object(bot_ext, "get_disk_usage", return_value={"free_pct": 11.2, "free_gb": 3.2}),
            ]:
                stack.enter_context(p)
            txt_dev = tg_bot.get_status_text()
        self.assertIn("AdGuard на паузе", txt_dev)
        self.assertIn("Блок торрентов: <code>ВКЛ</code>", txt_dev)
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
        self.assertEqual(len(mgr_kb), 4)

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
            cq_go = self._cq("wg:prof:go:home-de", mid=601)
            cq_go["message"]["date"] = int(tg_bot.time.time())
            tg_bot.handle_callback(cq_go)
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
        m_j.assert_called_once_with(unit="xray-ai", level="warn", limit=20, extra_secrets=(tg_bot.TOK,), since="24h")
        self.assertIn("xray-ai", txt)
        flat = [b["text"] for row in kb for b in row]
        self.assertIn("✅ xray-ai", flat)

        with mock.patch.object(bot_ext, "get_journal_entries", return_value=(True, [], "")) as m_j2:
            tg_bot.logs_menu_data(unit="evil-unit")
        m_j2.assert_called_once_with(unit="all", level="warn", limit=20, extra_secrets=(tg_bot.TOK,), since="24h")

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


class TestBotUiPolishPass(unittest.TestCase):
    def _cq(self, data, mid=701):
        return {
            "id": "cq-1",
            "from": {"id": tg_bot.ADM},
            "data": data,
            "message": {"message_id": mid, "date": int(tg_bot.time.time()), "chat": {"id": tg_bot.ADM}},
        }

    def test_ai_menu_sub_error_and_fast_reserve_label(self):
        with mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="DE"), \
             mock.patch.object(bot_ext, "ai_best_is_limited", return_value=False), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_sub_describe", return_value="2 источника"), \
             mock.patch.object(bot_ext, "ai_sub_status", return_value={"ok": False, "ts": 1700000000}), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "ai_fast_summary", return_value="NL"):
            txt, kb = tg_bot.ai_menu_data()
        self.assertIn("⚠️ Настроена (ошибка последней проверки", txt)
        self.assertNotIn("✅ Настроена", txt)
        self.assertIn("Fast (резерв):", txt)
        self.assertNotIn("Xray-All", txt)
        self.assertIn("🛡️ Напрямую", txt)
        self.assertTrue(any(b["text"].startswith("🛡️ TG: wg0") for r in kb for b in r))

    def test_net_menu_and_logs_unified_glossary(self):
        with mock.patch.object(tg_bot, "_ag_pause_remaining_sec", return_value=0), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "p2p_block_enabled", return_value=False), \
             mock.patch.object(bot_ext, "ai_fast_summary", return_value="NL"):
            txt, kb = tg_bot.net_menu_data()
        self.assertIn("Штатный (WG)", txt)
        self.assertIn("Fast (резерв):", txt)
        self.assertIn("Блок торрентов: <code>ВЫКЛ</code>", txt)
        self.assertNotIn("Обычный (WG", txt)
        self.assertNotIn("РАЗРЕШ.", txt)
        self.assertTrue(any(b["text"] == "🚫 Блок торрентов: ВЫКЛ" for r in kb for b in r))

        with mock.patch.object(bot_ext, "get_journal_entries", return_value=(True, [], "")):
            ltxt, lkb = tg_bot.logs_menu_data(unit="tailscaled", level="warn")
        self.assertIn("Tailscale", ltxt)
        flat = [b["text"] for r in lkb for b in r]
        self.assertIn("✅ Tailscale", flat)
        self.assertIn("→ Все логи", flat)

    def test_device_buttons_short_and_no_missing_fe0f(self):
        long_dev = {"name": "VeryLongDeviceNameHere", "ip": "192.168.0.42", "mac": "aa:bb:cc:dd:ee:42", "online": True, "bypass": True}
        with mock.patch.object(bot_ext, "get_dhcp_enabled", return_value=False), \
             mock.patch.object(bot_ext, "get_lan_devices", return_value=[long_dev]), \
             mock.patch.object(bot_ext, "new_devices_muted", return_value=False):
            _txt, kb = tg_bot.devices_menu_data(page=1)
        dev_btn_txt = kb[0][0]["text"]
        self.assertTrue(dev_btn_txt.endswith(" (Мимо)"), dev_btn_txt)
        self.assertLessEqual(len(dev_btn_txt), 22, dev_btn_txt)

    def test_callbacks_progress_edits_alerts_and_ai_sub_order(self):
        api_calls = []
        edits = []
        with mock.patch.object(tg_bot, "api", side_effect=lambda m, p=None: api_calls.append((m, p or {}))), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: edits.append(t)), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"):
            # Reboot confirm button renamed & human service name in svc:ask
            tg_bot.handle_callback(self._cq("pi:ask"))
            self.assertIn("~1–2 мин", edits[-1])
            tg_bot.handle_callback(self._cq("svc:ask:wg-quick@wg0"))
            self.assertIn("WireGuard (wg0)", edits[-1])
            self.assertNotIn("<code>wg-quick@wg0</code>", edits[-1])

            # Stale button returns show_alert=True
            stale = self._cq("pi:reboot")
            stale["message"]["date"] = int(tg_bot.time.time()) - 999
            tg_bot.handle_callback(stale)
            self.assertTrue(api_calls[-1][1].get("show_alert"))

            # Intermediate progress edits
            with mock.patch.object(tg_bot, "_restart_agh_and_wait", return_value=(True, "")), \
                 mock.patch.object(tg_bot, "net_menu_data", return_value=("NET", [])):
                edits.clear()
                tg_bot.handle_callback(self._cq("ag:flush"))
                self.assertTrue(edits and edits[0].startswith("⏳"))

            with mock.patch.object(tg_bot, "pause_ag", return_value=True):
                edits.clear()
                tg_bot.handle_callback(self._cq("ag:pause:900"))
                self.assertTrue(edits and edits[0].startswith("⏳"))

            with mock.patch.object(tg_bot, "resume_ag", return_value=True), \
                 mock.patch.object(tg_bot, "net_menu_data", return_value=("NET", [])):
                edits.clear()
                tg_bot.handle_callback(self._cq("ag:resume"))
                self.assertTrue(edits and edits[0].startswith("⏳"))

            with mock.patch.object(tg_bot, "net_top_data", return_value=("TOP", [])):
                edits.clear()
                tg_bot.handle_callback(self._cq("st:nettop"))
                self.assertTrue(edits and edits[0].startswith("⏳"))

            with mock.patch.object(bot_ext, "toggle_bypass_mac", return_value=(False, False, "err")), \
                 mock.patch.object(tg_bot, "devices_menu_data", return_value=("DEVS", [])):
                edits.clear()
                tg_bot.handle_callback(self._cq("devmac:swp:1:aa:bb:cc:dd:ee:01"))
                self.assertTrue(edits and edits[0].startswith("⏳"))
                self.assertTrue(api_calls[-1][1].get("show_alert"))

            # ai:sub puts result at top
            with mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
                 mock.patch.object(bot_ext, "ai_sub_update", return_value=(True, {}, "Обновлено 2 узла")), \
                 mock.patch.object(tg_bot, "ai_menu_data", return_value=("AIMENU", [])):
                edits.clear()
                tg_bot.handle_callback(self._cq("ai:sub"))
                self.assertTrue(edits[-1].startswith("✅ Обновлено 2 узла"))
                self.assertTrue(edits[-1].endswith("AIMENU"))

        # Check reboot button text directly
        kb_edits = []
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: kb_edits.append(inline_kb)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"):
            tg_bot.handle_callback(self._cq("pi:ask"))
        self.assertEqual(kb_edits[-1][0][0]["text"], "✅ Да, перезагрузить")


class TestStressAndUxFixes(unittest.TestCase):
    def _fresh_cq(self, data, mid=900):
        return {
            "id": f"cq-{data}",
            "from": {"id": tg_bot.ADM},
            "data": data,
            "message": {"message_id": mid, "date": int(tg_bot.time.time()), "chat": {"id": tg_bot.ADM}},
        }

    def test_backup_max_bytes_strictly_under_50m(self):
        self.assertLess(bot_ext._BACKUP_MAX_BYTES, 50_000_000)

    def test_split_tg_chunks_nested_tags_and_limit_2000(self):
        doc = "<blockquote expandable><code>" + ("😀" * 1600 + "\n") * 2 + "</code></blockquote>"
        chunks = bot_ext._split_tg_chunks(doc, limit=2000)
        self.assertGreater(len(chunks), 1)
        for ch in chunks:
            self.assertLessEqual(bot_ext._utf16_len(ch), 2000)
        # Short doc exceeding limit=2000 (but < 4096) must still split
        mid_doc = "<b>" + ("а" * 2600) + "</b>"
        mid_chunks = bot_ext._split_tg_chunks(mid_doc, limit=2000)
        self.assertGreater(len(mid_chunks), 1)
        for ch in mid_chunks:
            self.assertLessEqual(bot_ext._utf16_len(ch), 2000)

    def test_logs_menu_data_emoji_utf16_within_4096(self):
        entries = [
            {"ts": 1734940800 + i, "unit": "tg-bot", "level": "warn", "msg": "🔥🚀⚠️ " * 60 + "<&>"}
            for i in range(25)
        ]
        with mock.patch.object(bot_ext, "get_journal_entries", return_value=(True, entries, "")):
            txt, kb = tg_bot.logs_menu_data(unit="all", level="warn")
        self.assertLessEqual(bot_ext._utf16_len(txt), 4096)
        flat = [b["text"] for r in kb for b in r]
        self.assertIn("→ Все логи", flat)
        with mock.patch.object(bot_ext, "get_journal_entries", return_value=(True, [], "")):
            _t2, kb2 = tg_bot.logs_menu_data(unit="all", level="info")
        self.assertIn("→ Только важные", [b["text"] for r in kb2 for b in r])

    def test_delayed_power_and_svc_locks_release_on_nonzero_rc(self):
        lock = tg_bot._ctl_svc_lock
        tg_bot._unlock_lock_safe(lock)
        self.assertTrue(lock.acquire(blocking=False))
        fake_proc = mock.Mock()
        fake_proc.wait.return_value = 1
        with mock.patch.object(tg_bot.subprocess, "Popen", return_value=fake_proc):
            tg_bot._spawn_power_cmd("sleep 1 && systemctl restart tg-bot", on_done=tg_bot._make_delayed_lock_reaper(lock))
        deadline = tg_bot.time.time() + 2.0
        while lock.locked() and tg_bot.time.time() < deadline:
            tg_bot.time.sleep(0.01)
        self.assertFalse(lock.locked())

    def test_reset_tg_conn_pool_shuts_down_active_poll_socket(self):
        fake_sock = mock.Mock()
        fake_conn = mock.Mock()
        fake_conn.sock = fake_sock
        with tg_bot._POLL_LOCK:
            tg_bot._POLL_ACTIVE_CONN = fake_conn
        tg_bot.reset_tg_conn_pool()
        fake_sock.shutdown.assert_called_once_with(tg_bot.socket.SHUT_RDWR)
        fake_conn.close.assert_not_called()
        with tg_bot._POLL_LOCK:
            self.assertIsNone(tg_bot._POLL_ACTIVE_CONN)

    def test_edit_msg_hub_multichunk_keeps_kb_and_no_autodl(self):
        calls = []
        tail_calls = []

        def fake_api(m, d=None):
            calls.append((m, dict(d or {})))
            return {"ok": True, "result": {"message_id": 100}}

        kb = [[{"text": "OK", "callback_data": "st:refresh"}]]
        with mock.patch.object(tg_bot, "_is_hub_mid", return_value=True), \
             mock.patch.object(bot_ext, "_split_tg_chunks", return_value=["chunk1", "chunk2"]), \
             mock.patch.object(tg_bot, "api", side_effect=fake_api), \
             mock.patch.object(tg_bot, "_send_tail_chunks", side_effect=lambda *a, **kw: tail_calls.append((a, kw))), \
             mock.patch.object(bot_ext, "ack_tg_alerts"), \
             mock.patch.object(tg_bot, "cancel_dl"):
            tg_bot.edit_msg(100, "body", inline_kb=kb)
        self.assertIn("reply_markup", calls[0][1])
        self.assertEqual(tail_calls[0][1].get("auto_dl"), True)
        self.assertIsNone(tail_calls[0][1].get("inline_kb"))

    def test_heavy_full_does_not_erase_keyboard_and_releases_lock(self):
        edits = []
        api_calls = []
        with mock.patch.object(tg_bot, "api", side_effect=lambda m, d=None: api_calls.append((m, d or {}))), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda *a, **kw: edits.append((a, kw))), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(tg_bot, "_heavy", return_value=False):
            tg_bot.handle_callback(self._fresh_cq("vpn:restart"))
            tg_bot.handle_callback(self._fresh_cq("ai:scan:fast"))
            tg_bot.handle_callback(self._fresh_cq("devmac:swp:1:aa:bb:cc:dd:ee:01"))
        self.assertEqual(edits, [])
        self.assertFalse(tg_bot._ctl_restart_lock.locked())
        self.assertFalse(tg_bot._ctl_ai_scan_lock.locked())
        self.assertFalse(tg_bot._ctl_devmac_lock.locked())
        self.assertTrue(all(c[1].get("show_alert") for c in api_calls))

    def test_stale_confirm_callbacks_rejected(self):
        stale_ts = int(tg_bot.time.time()) - 300
        for cb in ("vpn:restart", "wg:prof:go:home-de", "svc:restart:xray-ai"):
            api_calls = []
            cq = {
                "id": "old",
                "from": {"id": tg_bot.ADM},
                "data": cb,
                "message": {"message_id": 500, "date": stale_ts, "chat": {"id": tg_bot.ADM}},
            }
            with mock.patch.object(tg_bot, "api", side_effect=lambda m, d=None: api_calls.append((m, d or {}))), \
                 mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
                 mock.patch.object(tg_bot, "_heavy") as m_hv:
                tg_bot.handle_callback(cq)
            m_hv.assert_not_called()
            self.assertTrue(api_calls and api_calls[0][1].get("show_alert"))

    def test_ux_hints_pause_ag_nav_and_new_dev_preset_keeps_route(self):
        # pause_ag success has return row; error keeps inline_kb
        edits = []
        with mock.patch.object(tg_bot, "_pause_ag_core", return_value=(True, "", 9999999999)), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: edits.append((t, inline_kb))):
            tg_bot.pause_ag(900, mid=10)
        cbs = [b["callback_data"] for r in edits[-1][1] for b in r]
        self.assertEqual(cbs, ["ag:resume", "net:menu", "st:refresh"])

        edits.clear()
        with mock.patch.object(tg_bot, "_pause_ag_core", return_value=(False, "ipt fail", 0)), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: edits.append((t, inline_kb))):
            tg_bot.pause_ag(900, mid=10)
        self.assertIsNotNone(edits[-1][1])

        # wg_profiles_menu_data hides raw path and shows upload hint
        with mock.patch.object(bot_ext, "wg_list_profiles", return_value={"active": "", "profiles": []}):
            wgt, _ = tg_bot.wg_profiles_menu_data()
        self.assertNotIn("/etc/wireguard/profiles/", wgt)
        self.assertIn("профиль имя", wgt)

        # ai_menu_data always shows subscription hint
        with mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="DE"), \
             mock.patch.object(bot_ext, "ai_best_is_limited", return_value=False), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_sub_describe", return_value="1"), \
             mock.patch.object(bot_ext, "ai_sub_status", return_value={}), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext, "ai_tg_meta", return_value={}):
            ait, _ = tg_bot.ai_menu_data()
        self.assertIn("подписка сброс подтвердить", ait)

        # rules menu mentions checking domain in chat
        with mock.patch.object(bot_ext, "get_rules", return_value=[]):
            rt, _ = tg_bot.get_rules_data(page=1)
        self.assertIn("проверить сайт: просто отправьте домен в чат", rt)

        # devices menu shows DHCP: роутер when disabled
        with mock.patch.object(bot_ext, "get_dhcp_enabled", return_value=False), \
             mock.patch.object(bot_ext, "get_lan_devices", return_value=[]), \
             mock.patch.object(bot_ext, "new_devices_muted", return_value=False):
            dt, _ = tg_bot.devices_menu_data(page=1)
        self.assertIn("DHCP: роутер", dt)
        self.assertIn("Мимо VPN идёт через DNS роутера", dt)

        # new device preset keeps route choice buttons visible
        nd_edits = []
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "_ui", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(tg_bot, "load_devices", return_value={"aa:bb:cc:dd:ee:01": {"name": "Телефон", "manual": True}}), \
             mock.patch.object(bot_ext, "_read_agh_leases", return_value={}), \
             mock.patch.object(bot_ext, "get_bypass_macs", return_value=set()), \
             mock.patch.object(bot_ext, "save_device_record"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: nd_edits.append((t, inline_kb))):
            tg_bot.handle_callback(self._fresh_cq("nd:p1:aabbccddee01"))
        nd_cbs = [b["callback_data"] for r in nd_edits[-1][1] for b in r]
        self.assertIn("nd:byp:aabbccddee01", nd_cbs)
        self.assertIn("nd:vpn:aabbccddee01", nd_cbs)

    def test_status_xray_dot_and_diag_xall_no_dup_probe(self):
        with mock.patch.object(bot_ext, "read_cpu_temp_c", return_value=45), \
             mock.patch.object(tg_bot, "_read_uptime", return_value="1 ч"), \
             mock.patch.object(tg_bot, "_read_mem_mb", return_value=("100", "462")), \
             mock.patch.object(tg_bot, "_read_wg_and_ru", return_value={"active": False, "hs": "", "rx": "0", "tx": "0", "ru": "100", "ru_health": {}}), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "xray_all_is_auto", return_value=False), \
             mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
             mock.patch.object(bot_ext, "ai_fast_summary", return_value="F"), \
             mock.patch.object(bot_ext, "get_services_status", return_value=(6, 6, [], [])), \
             mock.patch.object(tg_bot, "_ag_pause_remaining_sec", return_value=0), \
             mock.patch.object(bot_ext, "p2p_block_enabled", return_value=False), \
             mock.patch.object(bot_ext, "wg_list_profiles", return_value={"profiles": [], "active": ""}), \
             mock.patch.object(bot_ext, "new_devices_muted", return_value=False), \
             mock.patch.object(bot_ext, "get_disk_usage", return_value={"free_pct": 80.0, "free_gb": 10.0}):
            st = tg_bot.get_status_text()
        self.assertIn("🟡 выключен (идёт Xray)", st)
        self.assertIn("ИИ (Xray): 🟢 ", st)

        diag_out = []
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "gateway_ok", return_value=True), \
             mock.patch.object(bot_ext, "wg_ok", return_value=False), \
             mock.patch.object(bot_ext, "isp_direct_ok", return_value=True), \
             mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_best_exists", return_value=False), \
             mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
             mock.patch.object(bot_ext, "ru_zone_health", return_value={"ok": True}), \
             mock.patch.object(bot_ext, "format_ru_zone_age", return_value="сегодня"), \
             mock.patch.object(bot_ext, "_run_out", return_value="HTTP/2 200"), \
             mock.patch.object(bot_ext, "smoke_probe", return_value=[]):
            bot_ext.diag(lambda t, inline_kb=None: diag_out.append((t, inline_kb)))
        self.assertIn("🟡 выключен (идёт Xray)", diag_out[-1][0])
        diag_cbs = [b["callback_data"] for r in diag_out[-1][1] for b in r]
        self.assertNotIn("st:probe", diag_cbs)

    def test_is_cq_fresh_edit_date_fallback_and_monotonic(self):
        now = 1_800_000_000.0
        with mock.patch.object(tg_bot, "_CQ_CONFIRM_MONO", {}):
            with mock.patch.object(tg_bot.time, "time", return_value=now):
                # Old date (permanent hub) + fresh edit_date -> True
                self.assertTrue(tg_bot._is_cq_fresh({"message_id": 10, "date": now - 86400, "edit_date": now - 5}))
                # Stale edit_date (even if date is fresh) -> False
                self.assertFalse(tg_bot._is_cq_fresh({"message_id": 11, "date": now - 5, "edit_date": now - 300}))
                # Invalid edit_date (bool/str/None) falls back to date
                self.assertTrue(tg_bot._is_cq_fresh({"message_id": 12, "date": now - 5, "edit_date": True}))
                self.assertFalse(tg_bot._is_cq_fresh({"message_id": 13, "date": now - 300, "edit_date": None}))
                # Without edit_date: fresh date -> True, stale date -> False
                self.assertTrue(tg_bot._is_cq_fresh({"message_id": 14, "date": now - 10}))
                self.assertFalse(tg_bot._is_cq_fresh({"message_id": 15, "date": now - 300}))

            # Monotonic mark survives NTP wall-clock jump (both backward and forward)
            with mock.patch.object(tg_bot.time, "monotonic", return_value=1000.0):
                tg_bot._mark_cq_confirm(42)
            with mock.patch.object(tg_bot.time, "monotonic", return_value=1030.0), \
                 mock.patch.object(tg_bot.time, "time", return_value=now + 3600):
                self.assertTrue(tg_bot._is_cq_fresh({"message_id": 42, "date": now - 86400, "edit_date": now - 500}))
            # After monotonic TTL expires, expired entry is evicted and wall-clock edit_date/date is checked
            with mock.patch.object(tg_bot.time, "monotonic", return_value=1200.0), \
                 mock.patch.object(tg_bot.time, "time", return_value=now):
                self.assertFalse(tg_bot._is_cq_fresh({"message_id": 42, "date": now - 86400, "edit_date": now - 500}))
                self.assertNotIn(42, tg_bot._CQ_CONFIRM_MONO)
            # Capacity bounded at _CQ_CONFIRM_MONO_MAX (~64)
            with mock.patch.object(tg_bot.time, "monotonic", side_effect=[float(i) for i in range(1, 100)]):
                for mid_i in range(1, 90):
                    tg_bot._mark_cq_confirm(1000 + mid_i)
            self.assertLessEqual(len(tg_bot._CQ_CONFIRM_MONO), tg_bot._CQ_CONFIRM_MONO_MAX)
            # Clearing on non-confirm screen removes mark (independent of host uptime)
            tg_bot._CQ_CONFIRM_MONO.clear()
            with mock.patch.object(tg_bot.time, "monotonic", return_value=200.0):
                tg_bot._mark_cq_confirm(777)
                tg_bot._track_confirm_kb(777, [[{"text": "OK", "callback_data": "net:menu"}]])
                self.assertNotIn(777, tg_bot._CQ_CONFIRM_MONO)
                tg_bot._track_confirm_kb(777, [[{"text": "Yes", "callback_data": "vpn:restart"}]])
                self.assertIn(777, tg_bot._CQ_CONFIRM_MONO)

    def test_abort_conn_only_calls_shutdown_not_close(self):
        fake_sock = mock.Mock()
        fake_conn = mock.Mock(sock=fake_sock)
        tg_bot._abort_conn(fake_conn)
        fake_sock.shutdown.assert_called_once_with(tg_bot.socket.SHUT_RDWR)
        fake_conn.close.assert_not_called()
        # OSError in shutdown is suppressed and close is still not called
        fake_sock.shutdown.side_effect = OSError("not connected")
        tg_bot._abort_conn(fake_conn)
        fake_conn.close.assert_not_called()

    def test_split_tg_chunks_surrogate_pair_at_budget_one(self):
        # 94 ASCII + "&amp;" (5) = 99 UTF-16 units; next token starts with non-BMP emoji (2 UTF-16 units)
        doc = ("a" * 94) + "&amp;" + ("😀" * 5)
        chunks = bot_ext._split_tg_chunks(doc, limit=100)
        self.assertGreaterEqual(len(chunks), 2)
        self.assertEqual(chunks[0], ("a" * 94) + "&amp;")
        self.assertEqual("".join(chunks), doc)
        for ch in chunks:
            self.assertLessEqual(bot_ext._utf16_len(ch), 100)
        # With open/close tags leaving avail == 1 before emoji: <b> (3) + 88 a + &amp; (5) = 96, wait close </b> (4) => 100!
        # So 87 a -> cur_len=95, close_budget=4 => avail=1 right before emoji
        tagged = "<b>" + ("a" * 87) + "&amp;" + "😀" + "z</b>"
        t_chunks = bot_ext._split_tg_chunks(tagged, limit=100)
        self.assertGreaterEqual(len(t_chunks), 2)
        for ch in t_chunks:
            self.assertLessEqual(bot_ext._utf16_len(ch), 100)
            self.assertEqual(ch.count("<b>"), ch.count("</b>"))
        self.assertEqual(t_chunks[0], "<b>" + ("a" * 87) + "&amp;</b>")
        self.assertEqual(t_chunks[1], "<b>😀z</b>")

    def test_pass3_log_filters_nd_mute_page_and_ai_pick_freshness(self):
        # 1) ru-zone and vpnpi-cert in _LOG_FILTERS and logs_menu_data
        keys = [k for k, _ in tg_bot._LOG_FILTERS]
        self.assertIn("ru-zone", keys)
        self.assertIn("vpnpi-cert", keys)
        with mock.patch.object(bot_ext, "get_journal_entries", return_value=(True, [], "")):
            _txt, kb = tg_bot.logs_menu_data(unit="ru-zone", level="warn")
        cbs = [b["callback_data"] for r in kb for b in r]
        self.assertIn("sys:logs:ru-zone:warn:24h", cbs)
        self.assertIn("sys:logs:vpnpi-cert:warn:24h", cbs)

        # 2) nd:mute:toggle:2 preserves page 2
        pages_seen = []
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg"), \
             mock.patch.object(tg_bot, "_ui", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(bot_ext, "new_devices_muted", return_value=False), \
             mock.patch.object(bot_ext, "set_new_devices_muted", return_value=True), \
             mock.patch.object(tg_bot, "devices_menu_data", side_effect=lambda page=1: (pages_seen.append(page) or ("DEV", []))):
            tg_bot.handle_callback({"id": "m1", "from": {"id": tg_bot.ADM}, "data": "nd:mute:toggle:2", "message": {"message_id": 55}})
        self.assertEqual(pages_seen, [2])

        # 3) ai:pick:<idx> rejects stale message or superseded scan
        now_ts = 1_800_000_000.0
        answers = []
        orig_map = dict(tg_bot._ai_scan_msg_ts)
        orig_latest = tg_bot._ai_scan_latest_mid
        try:
            tg_bot._ai_scan_msg_ts.clear()
            tg_bot._ai_scan_latest_mid = None
            with mock.patch.object(tg_bot, "api", side_effect=lambda _m, d=None: answers.append(d)), \
                 mock.patch.object(tg_bot.time, "time", return_value=now_ts), \
                 mock.patch.object(tg_bot, "_CQ_CONFIRM_MONO", {}), \
                 mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
                 mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
                 mock.patch.object(bot_ext, "ai_install_best_candidate") as m_inst:
                # Stale > AI_SCAN_TTL
                tg_bot.handle_callback({"id": "p1", "from": {"id": tg_bot.ADM}, "data": "ai:pick:1", "message": {"message_id": 70, "date": now_ts - bot_ext._AI_SCAN_TTL - 10}})
                m_inst.assert_not_called()
                self.assertTrue(answers[-1].get("show_alert"))
                # Superseded by newer scan on msg 72
                tg_bot._record_ai_scan_msg(71, 1000)
                tg_bot._record_ai_scan_msg(72, 2000)
                tg_bot.handle_callback({"id": "p2", "from": {"id": tg_bot.ADM}, "data": "ai:pick:1", "message": {"message_id": 71, "date": now_ts - 5}})
                m_inst.assert_not_called()
                self.assertTrue(answers[-1].get("show_alert"))
                # Latest scan message with mismatched payload ts
                with mock.patch.object(bot_ext, "ai_load_scan_payload", return_value=(True, {"ts": 3000, "candidates": []}, "")):
                    tg_bot.handle_callback({"id": "p3", "from": {"id": tg_bot.ADM}, "data": "ai:pick:1", "message": {"message_id": 72, "date": now_ts - 5}})
                m_inst.assert_not_called()
                # Latest scan message with matching payload ts -> allowed
                with mock.patch.object(bot_ext, "ai_load_scan_payload", return_value=(True, {"ts": 2000, "candidates": []}, "")), \
                     mock.patch.object(tg_bot, "edit_msg"), \
                     mock.patch.object(tg_bot, "ai_menu_data", return_value=("AI", [])), \
                     mock.patch.object(bot_ext, "ai_install_best_candidate", return_value=(True, "OK")) as m_inst_ok:
                    tg_bot.handle_callback({"id": "p4", "from": {"id": tg_bot.ADM}, "data": "ai:pick:1", "message": {"message_id": 72, "date": now_ts - 5}})
                m_inst_ok.assert_called_once_with(1)
        finally:
            tg_bot._ai_scan_msg_ts.clear()
            tg_bot._ai_scan_msg_ts.update(orig_map)
            tg_bot._ai_scan_latest_mid = orig_latest

    def test_prefinal_ai_pick_ttl_scan_tg_freshness_unknown_and_vpn_restart_lock(self):
        # 1) ai:pick message survives 120s eviction in _mark_cq_confirm until _AI_SCAN_TTL (1800s)
        orig_map = dict(tg_bot._ai_scan_msg_ts)
        orig_latest = tg_bot._ai_scan_latest_mid
        orig_mono = dict(tg_bot._CQ_CONFIRM_MONO)
        try:
            tg_bot._ai_scan_msg_ts.clear()
            tg_bot._CQ_CONFIRM_MONO.clear()
            tg_bot._record_ai_scan_msg(9001, 12345)
            tg_bot._CQ_CONFIRM_MONO[9001] = 100.0
            for idx in range(1, tg_bot._CQ_CONFIRM_MONO_MAX + 5):
                tg_bot._mark_cq_confirm(2000 + idx, now_m=400.0)
            self.assertIn(9001, tg_bot._CQ_CONFIRM_MONO)
            # After > _AI_SCAN_TTL (1800s) it may be evicted cleanly
            tg_bot._mark_cq_confirm(3999, now_m=100.0 + bot_ext._AI_SCAN_TTL + 50.0)
            self.assertNotIn(9001, tg_bot._CQ_CONFIRM_MONO)

            # 2) ai:scan:tg checks _is_ai_pick_valid(cq_msg)
            now_ts = 1_800_000_000.0
            answers = []
            tg_bot._ai_scan_msg_ts.clear()
            tg_bot._ai_scan_latest_mid = None
            tg_bot._CQ_CONFIRM_MONO.clear()
            with mock.patch.object(tg_bot, "api", side_effect=lambda _m, d=None: answers.append(d)), \
                 mock.patch.object(tg_bot.time, "time", return_value=now_ts), \
                 mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
                 mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
                 mock.patch.object(bot_ext, "ai_install_tg_from_scan") as m_tg_inst:
                tg_bot.handle_callback({"id": "t1", "from": {"id": tg_bot.ADM}, "data": "ai:scan:tg", "message": {"message_id": 80, "date": now_ts - bot_ext._AI_SCAN_TTL - 10}})
                m_tg_inst.assert_not_called()
                self.assertTrue(answers[-1].get("show_alert"))
                tg_bot._record_ai_scan_msg(81, 100)
                tg_bot._record_ai_scan_msg(82, 200)
                tg_bot.handle_callback({"id": "t2", "from": {"id": tg_bot.ADM}, "data": "ai:scan:tg", "message": {"message_id": 81, "date": now_ts - 5}})
                m_tg_inst.assert_not_called()
                self.assertTrue(answers[-1].get("show_alert"))
                with mock.patch.object(bot_ext, "ai_load_scan_payload", return_value=(True, {"ts": 200}, "")), \
                     mock.patch.object(tg_bot, "edit_msg"), \
                     mock.patch.object(tg_bot, "ai_menu_data", return_value=("AI", [])), \
                     mock.patch.object(bot_ext, "ai_install_tg_from_scan", return_value=(True, "OK")) as m_tg_ok:
                    tg_bot.handle_callback({"id": "t3", "from": {"id": tg_bot.ADM}, "data": "ai:scan:tg", "message": {"message_id": 82, "date": now_ts - 5}})
                m_tg_ok.assert_called_once()
        finally:
            tg_bot._ai_scan_msg_ts.clear()
            tg_bot._ai_scan_msg_ts.update(orig_map)
            tg_bot._ai_scan_latest_mid = orig_latest
            tg_bot._CQ_CONFIRM_MONO.clear()
            tg_bot._CQ_CONFIRM_MONO.update(orig_mono)

        # 3) "unknown" AI mode displays as "не настроен" in status and ai_menu_data
        with mock.patch.object(bot_ext, "ai_get_mode", return_value="unknown"), \
             mock.patch.object(bot_ext, "ai_service_active", return_value=False), \
             mock.patch.object(bot_ext, "ai_best_exists", return_value=False), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=False), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "ai_fast_summary", return_value="—"):
            self.assertEqual(tg_bot._format_ai_status_line(), "не настроен")
            ai_txt, _kb = tg_bot.ai_menu_data()
            self.assertIn("не настроен", ai_txt)
            self.assertNotIn("unknown", ai_txt)

        # 4) vpn:restart uses non-blocking _try_wg_file_lock and returns busy fast
        edits = []
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: edits.append(t)), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(tg_bot, "net_menu_data", return_value=("NET", [])), \
             mock.patch.object(bot_ext, "_try_wg_file_lock", return_value=mock.MagicMock(__enter__=lambda s: False, __exit__=lambda s, *a: False)), \
             mock.patch.object(tg_bot.subprocess, "run") as m_vpn_run:
            tg_bot.handle_callback(self._fresh_cq("vpn:restart"))
        m_vpn_run.assert_not_called()
        self.assertFalse(tg_bot._ctl_restart_lock.locked())
        self.assertIn("занят", edits[-1])

    def test_callback_dispatch_tables_order_and_coverage(self):
        self.assertTrue(tg_bot._CB_EXACT)
        for key, handler in tg_bot._CB_EXACT.items():
            self.assertIsInstance(key, str)
            self.assertTrue(callable(handler), key)

        prefix_index = {}
        for idx, (prefix, handler) in enumerate(tg_bot._CB_PREFIXES):
            self.assertTrue(callable(handler), repr(prefix))
            for item in (prefix if isinstance(prefix, tuple) else (prefix,)):
                self.assertNotIn(item, prefix_index)
                prefix_index[item] = idx

        self.assertLess(prefix_index["wg:prof:go:"], prefix_index["wg:prof:"])
        for specific in ("rule:list:", "rule:delok:", "rule:del:"):
            self.assertLess(prefix_index[specific], prefix_index["rule:"])
        self.assertLess(prefix_index["nd:mute:toggle:"], prefix_index["nd:"])

        with mock.patch.object(tg_bot, "api") as m_api, \
             mock.patch.object(tg_bot, "edit_msg") as m_edit, \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction") as m_ack:
            tg_bot.handle_callback(self._fresh_cq("unknown:noop:test"))
        m_ack.assert_called_once_with(skip_markup_mid=None)
        m_api.assert_called_once_with(
            "answerCallbackQuery",
            {"callback_query_id": "cq-unknown:noop:test", "text": "Неизвестная или устаревшая кнопка"},
        )
        m_edit.assert_not_called()

    def test_text_dispatch_tables_coverage_and_case_sensitivity(self):
        self.assertTrue(tg_bot._TEXT_EXACT_CASE)
        self.assertTrue(tg_bot._TEXT_EXACT)
        self.assertTrue(tg_bot._TEXT_PREFIXES)
        for key, handler in tg_bot._TEXT_EXACT_CASE.items():
            self.assertIsInstance(key, str)
            self.assertTrue(callable(handler), key)
        for key, handler in tg_bot._TEXT_EXACT.items():
            self.assertIsInstance(key, str)
            self.assertEqual(key, key.lower(), key)
            self.assertTrue(callable(handler), key)

        prefixes = []
        for prefix, handler in tg_bot._TEXT_PREFIXES:
            self.assertTrue(callable(handler), repr(prefix))
            for item in (prefix if isinstance(prefix, tuple) else (prefix,)):
                self.assertEqual(item, item.lower(), item)
                self.assertNotIn(item, prefixes)
                prefixes.append(item)
        for key in tg_bot._TEXT_EXACT:
            for item in prefixes:
                self.assertFalse(key.startswith(item), f"{key!r} overlaps prefix {item!r}")
            self.assertIsNone(tg_bot._TEXT_SUB_RE.match(key), f"{key!r} overlaps _TEXT_SUB_RE")

        with mock.patch.object(tg_bot, "_ui") as m_ui, \
             mock.patch.object(tg_bot, "_heavy") as m_heavy, \
             mock.patch.object(tg_bot, "msg") as m_msg, \
             mock.patch.object(bot_ext, "is_xray_target", return_value=False):
            self.assertIs(tg_bot.handle_text("/START"), False)
            m_ui.assert_not_called()
            m_heavy.assert_not_called()
            m_msg.assert_not_called()
            self.assertIs(tg_bot.handle_text("completely unknown text"), False)
            m_ui.assert_not_called()
            m_heavy.assert_not_called()
            m_msg.assert_not_called()
            self.assertIs(tg_bot.handle_text("/start"), False)
            m_ui.assert_called_once_with(tg_bot._send_start_hub)


if __name__ == "__main__":
    unittest.main()
