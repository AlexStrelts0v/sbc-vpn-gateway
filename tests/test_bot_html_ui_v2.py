import importlib.util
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

os.environ.setdefault("TG_BOT_TOKEN", "123456:TEST_TOKEN_SECRET_XYZ")
os.environ.setdefault("TG_ADMIN_ID", "99999999")

import bot_ext  # noqa: E402


def _load_tg_bot():
    path = os.path.join(OPT_DIR, "tg-bot.py")
    spec = importlib.util.spec_from_file_location("tg_bot_html_v2_mod", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tg_bot = _load_tg_bot()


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
            ["status", "ai", "devices", "rules", "manage", "diag", "speed", "updates", "help"],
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

    def test_logs_tail_masks_secrets_and_uses_expandable_blockquote(self):
        tok = tg_bot.TOK
        fake_log = (
            f"Dec 23 08:00:00 pi tg-bot[1]: err https://example.com/sub?t=abc uuid 12345678-1234-1234-1234-1234567890ab\n"
            f"Dec 23 08:00:01 pi tg-bot[1]: /bot987654:ABCDEFGH1234567890/getUpdates {tok} <tag>"
        )
        with mock.patch.object(bot_ext, "load_env_file", return_value={"AI_SUB_URL": "https://secret.example/feed"}), \
             mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout=fake_log, stderr="")):
            ok, masked = bot_ext.get_logs_tail(lines=20, extra_secrets=(tok,))
        self.assertTrue(ok)
        self.assertNotIn(tok, masked)
        self.assertNotIn("ABCDEFGH1234567890", masked)
        self.assertNotIn("12345678-1234-1234-1234-1234567890ab", masked)
        self.assertNotIn("https://example.com", masked)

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
        self.assertIn("sys:logs:wg-quick@wg0:warn", cbs)
        self.assertIn("sys:logs:AdGuardHome:warn", cbs)
        self.assertIn("sys:logs:xray-ai:warn", cbs)
        self.assertIn("sys:logs:tg-bot:warn", cbs)
        self.assertIn("sys:logs:pi-dash:warn", cbs)
        self.assertIn("sys:logs:tailscaled:warn", cbs)
        self.assertIn("sys:logs:all:info", cbs)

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
        self.assertTrue(any(b["callback_data"] == "st:speed" for row in kb for b in row))
        self.assertTrue(any(b["callback_data"] == "st:diag" for row in kb for b in row))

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
        self.assertIn("sys:manage", cbs)

    def test_targeted_service_restart_allowlist_and_confirmation(self):
        ok, err = bot_ext.restart_service("ssh")
        self.assertFalse(ok)
        self.assertIn("недоступна", err)

        edits = []
        with mock.patch.object(tg_bot, "api") as m_api, \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: edits.append((mid, t, inline_kb))), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(tg_bot, "manage_menu_data", return_value=("MGR", [])), \
             mock.patch.object(tg_bot, "reset_tg_conn_pool") as m_reset, \
             mock.patch.object(bot_ext, "restart_service", return_value=(True, "Служба xray-ai перезапущена и активна.")) as m_rst:
            # Disallowed service rejected
            tg_bot.handle_callback(self._cq("svc:restart:ssh"))
            m_rst.assert_not_called()
            # Confirmation screen first
            tg_bot.handle_callback(self._cq("svc:ask:xray-ai"))
            m_rst.assert_not_called()
            self.assertIn("xray-ai", edits[-1][1])
            # Execute allowed restart
            tg_bot.handle_callback(self._cq("svc:restart:xray-ai"))
            m_rst.assert_called_once_with("xray-ai")
            m_reset.assert_called_once()
        self.assertTrue(m_api.called)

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
        with mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, inline_kb=None: edits.append(t)), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"), \
             mock.patch.object(tg_bot, "get_rules_data", return_value=("RULES", [])), \
             mock.patch.object(bot_ext, "del_rule", return_value=False), \
             mock.patch.object(bot_ext, "route_cmd", side_effect=lambda cmd, cb: cb("❌ Не удалось применить правило site.test: boom (выполнен откат)")):
            tg_bot.handle_callback({"id": "c1", "from": {"id": tg_bot.ADM}, "data": "rule:del:site.test:1", "message": {"message_id": 10}})
            tg_bot.handle_callback({"id": "c2", "from": {"id": tg_bot.ADM}, "data": "rule:впн:site.test:1", "message": {"message_id": 10}})

        self.assertIn("Не удалось удалить", edits[0])
        self.assertIn("выполнен откат", edits[1])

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


class TestDocsUpdated(unittest.TestCase):
    def test_guide_and_features_cover_new_ui_and_have_no_jargon(self):
        with open(os.path.join(REPO_ROOT, "etc", "bot-guide.txt"), encoding="utf-8") as f:
            guide = f.read()
        with open(os.path.join(REPO_ROOT, "etc", "bot-features.txt"), encoding="utf-8") as f:
            feats = f.read()
        for cmd in ("/status", "/ai", "/devices", "/rules", "/manage", "/diag", "/speed", "/help"):
            self.assertIn(cmd, guide)
        feats_low = feats.lower()
        for token in ("проверка связи", "откат", "лог", "xray-ai", "pi-dash", "15м / 30м / 1ч", "кто шумит", "профил", "торрент"):
            self.assertIn(token, feats_low)
        for jargon in ("xt_mac", "flock", "GOMEMLIMIT", "TCPMSS", "iptables", "ipset", "conntrack", "Raspberry Pi"):
            self.assertNotIn(jargon, guide)
            self.assertNotIn(jargon, feats)


if __name__ == "__main__":
    unittest.main()
