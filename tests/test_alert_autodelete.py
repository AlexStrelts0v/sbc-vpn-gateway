import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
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
    spec = importlib.util.spec_from_file_location("tg_bot_alert_del_mod", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tg_bot = _load_tg_bot()


def _simple_atomic_write(path, content, mode=0o600, root_own=False):
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


class TestAlertTrackerAndPostReadDeletion(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.alerts_file = os.path.join(self.tmpdir.name, "tg-alerts.json")
        self._p_alerts = mock.patch.object(bot_ext, "TG_ALERTS_FILE", self.alerts_file)
        self._p_lock = mock.patch.object(bot_ext, "_alerts_file_lock", mock.MagicMock)
        self._p_write = mock.patch.object(bot_ext, "_atomic_write", side_effect=_simple_atomic_write)
        self._p_alerts.start()
        self._p_lock.start()
        self._p_write.start()
        with tg_bot.del_cv:
            tg_bot.del_heap.clear()
            tg_bot.del_deadlines.clear()
            tg_bot.del_seq = 0

    def tearDown(self):
        with tg_bot.del_cv:
            tg_bot.del_heap.clear()
            tg_bot.del_deadlines.clear()
        self._p_write.stop()
        self._p_lock.stop()
        self._p_alerts.stop()
        self.tmpdir.cleanup()

    def _read_alerts_store(self):
        if not os.path.exists(self.alerts_file):
            return {}
        with open(self.alerts_file, encoding="utf-8") as f:
            return json.load(f)

    def test_main_menu_anchor_and_temp_reply_vs_send_alert(self):
        calls = []
        next_mid = [100]

        def fake_api(method, data=None):
            next_mid[0] += 1
            calls.append((method, dict(data or {})))
            return {"ok": True, "result": {"message_id": next_mid[0]}}

        orig_retry_kb = json.dumps(bot_ext.AI_SUB_RETRY_KB)
        with mock.patch.object(tg_bot, "api", side_effect=fake_api):
            m_menu = tg_bot.msg("Пульт Малинки активен! Кнопки закреплены.", True)
            m_temp = tg_bot.msg("Временный ответ")
            m_alert = tg_bot.send_alert(
                "Автозамена ИИ-узла: установлен новый узел",
                inline_kb=bot_ext.AI_SUB_RETRY_KB,
            )

        # Caller's global keyboard must never be mutated
        self.assertEqual(json.dumps(bot_ext.AI_SUB_RETRY_KB), orig_retry_kb)

        # Main menu anchor stays permanently: not in del_deadlines and not in alerts store
        self.assertNotIn(m_menu, tg_bot.del_deadlines)
        # Temporary reply is scheduled in del_deadlines immediately (300s) and not in alerts store
        self.assertIn(m_temp, tg_bot.del_deadlines)
        # Alert is NOT scheduled for deletion yet; saved as unread with ✅ Прочитано
        self.assertNotIn(m_alert, tg_bot.del_deadlines)

        store = self._read_alerts_store()
        self.assertNotIn(str(m_menu), store)
        self.assertNotIn(str(m_temp), store)
        self.assertIn(str(m_alert), store)
        rec = store[str(m_alert)]
        self.assertEqual(rec["state"], "unread")
        self.assertEqual(rec["base_kb"], bot_ext.AI_SUB_RETRY_KB)

        # Verify sent alert markup has domain button + "✅ Прочитано" row
        alert_payload = calls[-1][1]
        kb = json.loads(alert_payload["reply_markup"])["inline_keyboard"]
        self.assertEqual(kb[0], bot_ext.AI_SUB_RETRY_KB[0])
        self.assertEqual(kb[1], [{"text": "✅ Прочитано", "callback_data": "alert:ack"}])

    def test_ack_button_marks_single_alert_read_strips_button_and_schedules_5m_delete(self):
        next_mid = [200]
        api_calls = []

        def fake_api(method, data=None):
            api_calls.append((method, dict(data or {})))
            if method == "sendMessage":
                next_mid[0] += 1
                return {"ok": True, "result": {"message_id": next_mid[0]}}
            return {"ok": True, "result": True}

        with mock.patch.object(tg_bot, "api", side_effect=fake_api):
            m1 = tg_bot.send_alert(
                "Автозамена ИИ-узла -> BestNode",
                inline_kb=[[{"text": "🔎 Найти замену", "callback_data": "ai:scan"}]],
            )
            m2 = tg_bot.send_alert("Авто-сторож: VPN перезапущен!")

        self.assertNotIn(m1, tg_bot.del_deadlines)
        self.assertNotIn(m2, tg_bot.del_deadlines)

        # Unauthorized user clicking alert:ack must be ignored
        with mock.patch.object(tg_bot, "api", side_effect=fake_api):
            tg_bot.handle_callback({
                "id": "cq-bad",
                "from": {"id": 111111},
                "data": "alert:ack",
                "message": {"message_id": m1},
            })
        self.assertEqual(self._read_alerts_store()[str(m1)]["state"], "unread")

        # Admin clicks "✅ Прочитано" under m1 -> only m1 becomes read and keeps domain button
        api_calls.clear()
        with mock.patch.object(tg_bot, "api", side_effect=fake_api):
            tg_bot.handle_callback({
                "id": "cq-ack-1",
                "from": {"id": 99999999},
                "data": "alert:ack",
                "message": {"message_id": m1},
            })

        store = self._read_alerts_store()
        self.assertEqual(store[str(m1)]["state"], "read")
        self.assertEqual(store[str(m2)]["state"], "unread")
        self.assertIn(m1, tg_bot.del_deadlines)
        self.assertNotIn(m2, tg_bot.del_deadlines)
        # Scheduled ~300s from now
        delay_rem = tg_bot.del_deadlines[m1][0] - time.monotonic()
        self.assertGreater(delay_rem, 290.0)
        self.assertLessEqual(delay_rem, 301.0)

        edit_calls = [d for m, d in api_calls if m == "editMessageReplyMarkup"]
        self.assertEqual(len(edit_calls), 1)
        self.assertEqual(edit_calls[0]["message_id"], m1)
        self.assertEqual(
            json.loads(edit_calls[0]["reply_markup"]),
            {"inline_keyboard": [[{"text": "🔎 Найти замену", "callback_data": "ai:scan"}]]},
        )

        # Admin clicks "✅ Прочитано" under m2 (no domain buttons -> inline_keyboard=[])
        api_calls.clear()
        with mock.patch.object(tg_bot, "api", side_effect=fake_api):
            tg_bot.handle_callback({
                "id": "cq-ack-2",
                "from": {"id": 99999999},
                "data": "alert:ack",
                "message": {"message_id": m2},
            })
        edit_calls2 = [d for m, d in api_calls if m == "editMessageReplyMarkup"]
        self.assertEqual(len(edit_calls2), 1)
        self.assertEqual(json.loads(edit_calls2[0]["reply_markup"]), {"inline_keyboard": []})
        self.assertIn(m2, tg_bot.del_deadlines)

    def test_any_next_command_acks_external_and_internal_unread_alerts(self):
        api_calls = []

        def fake_post(method, payload, tok, use_proxy=True, timeout=15.0):
            return {"ok": True, "result": {"message_id": 555}}

        def fake_api(method, data=None):
            api_calls.append((method, dict(data or {})))
            if method == "sendMessage":
                return {"ok": True, "result": {"message_id": 556}}
            return {"ok": True, "result": True}

        # External module/cron sends alert via bot_ext.send_tg_alert
        with mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext, "_tg_post_api", side_effect=fake_post):
            ext_mid = bot_ext.send_tg_alert("Внешнее уведомление", tok="123456:TEST_TOKEN", adm="99999999")
        self.assertEqual(ext_mid, 555)
        self.assertEqual(self._read_alerts_store()["555"]["state"], "unread")

        # Admin sends any command in tg-bot -> external alert gets acked, button stripped, and 5m timer started
        submitted = []
        with mock.patch.object(tg_bot, "api", side_effect=fake_api), \
             mock.patch.object(tg_bot, "_ui", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "handle_text", side_effect=lambda t, mid=None: submitted.append((t, mid)) or False):
            tg_bot._process_text_msg("статус", 701)

        self.assertEqual(submitted, [("статус", 701)])
        self.assertEqual(self._read_alerts_store()["555"]["state"], "read")
        self.assertIn(555, tg_bot.del_deadlines)
        self.assertIn(701, tg_bot.del_deadlines)
        strip_calls = [d for m, d in api_calls if m == "editMessageReplyMarkup"]
        self.assertEqual(len(strip_calls), 1)
        self.assertEqual(strip_calls[0]["message_id"], 555)

    def test_clicking_action_on_alert_avoids_markup_race_and_strips_other_alerts(self):
        next_mid = [300]
        api_calls = []

        def fake_api(method, data=None):
            api_calls.append((method, dict(data or {})))
            if method == "sendMessage":
                next_mid[0] += 1
                return {"ok": True, "result": {"message_id": next_mid[0]}}
            return {"ok": True, "result": True}

        with mock.patch.object(tg_bot, "api", side_effect=fake_api):
            m_other = tg_bot.send_alert("Авто-сторож: служба xray-ai не запущена!")
            m_ai = tg_bot.send_alert(
                "Автозамена ИИ-узла -> BestNode",
                inline_kb=[[{"text": "🔎 Найти замену", "callback_data": "ai:scan"}]],
            )

        api_calls.clear()
        with mock.patch.object(tg_bot, "api", side_effect=fake_api), \
             mock.patch.object(tg_bot, "_ui", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(bot_ext, "ai_scan_nodes", return_value=(False, {"err": "stop"})):
            tg_bot.handle_callback({
                "id": "cq-scan",
                "from": {"id": 99999999},
                "data": "ai:scan",
                "message": {"message_id": m_ai},
            })

        # Both alerts must become read and get scheduled for 5m deletion
        self.assertIn(m_other, tg_bot.del_deadlines)
        self.assertIn(m_ai, tg_bot.del_deadlines)
        # editMessageReplyMarkup must run ONLY on m_other (not m_ai, which is edited by editMessageText)
        stripped_mids = [d["message_id"] for m, d in api_calls if m == "editMessageReplyMarkup"]
        self.assertEqual(stripped_mids, [m_other])
        edited_mids = [d["message_id"] for m, d in api_calls if m == "editMessageText"]
        self.assertIn(m_ai, edited_mids)

    def test_48h_limit_400_cleanup_429_retry_and_timeout_backoff(self):
        now_int = int(time.time())
        old_sent = now_int - (48 * 3600 + 60)

        # 1) >48h alert is skipped without calling deleteMessage and dropped from store
        bot_ext.register_tg_alert(801, sent_ts=old_sent)
        with mock.patch.object(tg_bot, "api") as m_api:
            tg_bot._delete_one_message(801, tries=0, sent_ts=old_sent)
        m_api.assert_not_called()
        self.assertNotIn("801", self._read_alerts_store())

        # 2) HTTP 400 "message to delete not found" / "message can't be deleted" -> no stderr spam, dropped
        bot_ext.register_tg_alert(802, sent_ts=now_int)
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            parsed_400 = tg_bot._parse_api_response(
                "deleteMessage",
                400,
                '{"ok":false,"error_code":400,"description":"Bad Request: message to delete not found"}',
            )
            tg_bot._parse_api_response(
                "deleteMessage",
                400,
                '{"ok":false,"error_code":400,"description":"Bad Request: message can\'t be deleted for everyone"}',
            )
            tg_bot._parse_api_response(
                "editMessageText",
                400,
                '{"ok":false,"error_code":400,"description":"Bad Request: message to edit not found"}',
            )
        self.assertEqual(err_buf.getvalue(), "")

        with mock.patch.object(tg_bot, "api", return_value=parsed_400):
            tg_bot._delete_one_message(802, tries=0, sent_ts=now_int)
        self.assertNotIn("802", tg_bot.del_deadlines)
        self.assertNotIn("802", self._read_alerts_store())

        # 3) HTTP 429 Too Many Requests -> reschedules at retry_after + 1
        with mock.patch.object(tg_bot, "api", return_value={"ok": False, "error_code": 429, "parameters": {"retry_after": 12}}):
            tg_bot._delete_one_message(803, tries=0, sent_ts=now_int)
        self.assertIn(803, tg_bot.del_deadlines)
        rem_429 = tg_bot.del_deadlines[803][0] - time.monotonic()
        self.assertGreater(rem_429, 11.0)
        self.assertLessEqual(rem_429, 14.0)

        # 4) Transient SSL/network timeout ({}) -> retries with backoff up to max attempts, then stops
        for attempt_idx, expected_delay in enumerate(tg_bot._DEL_RETRY_DELAYS):
            with tg_bot.del_cv:
                tg_bot.del_deadlines.pop(804, None)
            with mock.patch.object(tg_bot, "api", return_value={}):
                tg_bot._delete_one_message(804, tries=attempt_idx, sent_ts=now_int)
            self.assertIn(804, tg_bot.del_deadlines)
            rem_to = tg_bot.del_deadlines[804][0] - time.monotonic()
            self.assertGreater(rem_to, expected_delay - 2.0)
            self.assertLessEqual(rem_to, expected_delay + 1.0)

        with tg_bot.del_cv:
            tg_bot.del_deadlines.pop(804, None)
        with mock.patch.object(tg_bot, "api", return_value={}):
            tg_bot._delete_one_message(804, tries=len(tg_bot._DEL_RETRY_DELAYS), sent_ts=now_int)
        self.assertNotIn(804, tg_bot.del_deadlines)

    def test_edit_msg_refreshes_ttl_and_falls_back_on_missing_msg(self):
        clock = [1000.0]
        with mock.patch("time.monotonic", side_effect=lambda: clock[0]):
            tg_bot.dl(901, delay=300)
            self.assertEqual(tg_bot.del_deadlines[901][0], 1300.0)
            # Within 5s coalesce window -> does not duplicate heap entry
            clock[0] = 1002.0
            tg_bot.dl(901, delay=300)
            self.assertEqual(len(tg_bot.del_heap), 1)
            # After 60s, edit_msg extends deadline to 1360.0
            clock[0] = 1060.0
            with mock.patch.object(tg_bot, "api", return_value={"ok": True, "result": {}}):
                tg_bot.edit_msg(901, "Обновлено")
            self.assertEqual(tg_bot.del_deadlines[901][0], 1360.0)

            # On HTTP 400 message to edit not found -> cancels old mid and sends fresh message
            api_seq = [
                {"ok": False, "error_code": 400, "description": "Bad Request: message to edit not found"},
                {"ok": True, "result": {"message_id": 902}},
            ]
            with mock.patch.object(tg_bot, "api", side_effect=api_seq):
                tg_bot.edit_msg(901, "Новое меню")
            self.assertNotIn(901, tg_bot.del_deadlines)
            self.assertIn(902, tg_bot.del_deadlines)

    def test_startup_recovery_and_backup_never_deleted(self):
        now_int = int(time.time())
        bot_ext.register_tg_alert(951, sent_ts=now_int - 10)
        bot_ext.register_tg_alert(952, sent_ts=now_int - 20)
        bot_ext.register_tg_alert(953, sent_ts=now_int - (49 * 3600))
        bot_ext.ack_tg_alerts(mids=[951], delay_sec=120, now_ts=now_int)

        tg_bot._init_alerts_tracker()

        # 951 (read, <48h) restored to del_deadlines; 952 (unread) waits; 953 (>48h) pruned
        self.assertIn(951, tg_bot.del_deadlines)
        self.assertNotIn(952, tg_bot.del_deadlines)
        self.assertNotIn(953, tg_bot.del_deadlines)
        store = self._read_alerts_store()
        self.assertIn("952", store)
        self.assertNotIn("953", store)

        # Backup (sendDocument) must never enter del_deadlines or alerts store
        fake_resp = mock.Mock(status=200)
        fake_resp.read.return_value = b'{"ok":true,"result":{"message_id":999}}'
        fake_conn = mock.Mock(sock=mock.Mock())
        fake_conn.getresponse.return_value = fake_resp
        sample_file = os.path.join(self.tmpdir.name, "sample.txt")
        with open(sample_file, "w", encoding="utf-8") as f:
            f.write("ok\n")
        with mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext, "_open_tg_https_conn", return_value=fake_conn), \
             mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
            bot_ext.backup(tok="123456:TEST_TOKEN", adm="99999999")
        self.assertNotIn(999, tg_bot.del_deadlines)
        self.assertNotIn("999", self._read_alerts_store())

    def test_heap_compaction_non_editing_alert_button_and_ai_parachute_alert(self):
        # 1) Heap compaction keeps live entries when superseded entries reach _DEL_HEAP_MAX
        clock = [100.0]
        with mock.patch("time.monotonic", side_effect=lambda: clock[0]), \
             mock.patch.object(tg_bot, "_DEL_HEAP_MAX", 4):
            for idx in range(1, 6):
                clock[0] += 10.0
                tg_bot.dl(1000, delay=300)
            tg_bot.dl(1001, delay=300)
        self.assertLessEqual(len(tg_bot.del_heap), 4)
        self.assertIn(1001, tg_bot.del_deadlines)

        # 2) Clicking pi:ask on CPU heat alert (does not edit cq_mid) strips ✅ Прочитано and schedules 5m delete
        next_mid = [1100]
        api_calls = []

        def fake_api(method, data=None):
            api_calls.append((method, dict(data or {})))
            if method == "sendMessage":
                next_mid[0] += 1
                return {"ok": True, "result": {"message_id": next_mid[0]}}
            return {"ok": True, "result": True}

        with mock.patch.object(tg_bot, "api", side_effect=fake_api):
            m_heat = tg_bot.send_alert("🔥 Перегрев CPU: 73 C!", inline_kb=tg_bot._heat_kb())
            api_calls.clear()
            with mock.patch.object(tg_bot, "_ui", side_effect=lambda fn, *a: fn(*a)):
                tg_bot.handle_callback({
                    "id": "cq-heat",
                    "from": {"id": 99999999},
                    "data": "pi:ask:alert",
                    "message": {"message_id": m_heat},
                })
        self.assertIn(m_heat, tg_bot.del_deadlines)
        edited = [d for m, d in api_calls if m == "editMessageText"]
        self.assertEqual(len(edited), 1)
        self.assertEqual(edited[0]["message_id"], m_heat)
        self.assertEqual(edited[0]["parse_mode"], "HTML")
        self.assertEqual([b["callback_data"] for b in json.loads(edited[0]["reply_markup"])["inline_keyboard"][0]], ["pi:reboot", "ui:cancel"])
        stripped = [d for m, d in api_calls if m == "editMessageReplyMarkup"]
        self.assertEqual(len(stripped), 0)

        # 3) ai_watchdog_step auto-replace via send_alert saves unread alert with ✅ Прочитано
        fail_probe = {"google_ok": False, "google_ru": True, "google_captcha": False, "nb_code": "302", "gem_code": "200"}
        fake_scan_info = {
            "top": [{
                "idx": 1, "remark": "NewNode", "limited": False, "google_ok": True,
                "chatgpt_ok": True, "chatgpt_status": "ok", "claude_ok": True, "ms": 180,
            }]
        }
        api_calls.clear()
        with mock.patch.object(tg_bot, "api", side_effect=fake_api), \
             mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="ES"), \
             mock.patch.object(bot_ext, "probe_node_quality", return_value=fail_probe), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_scan_nodes", return_value=(True, fake_scan_info)), \
             mock.patch.object(bot_ext, "ai_install_best_candidate", return_value=(True, "OK")):
            res = bot_ext.ai_watchdog_step(tg_bot.send_alert, sleep_fn=lambda _s: None)
        self.assertEqual(res, "auto_replaced")
        sent_msg = [d for m, d in api_calls if m == "sendMessage"][-1]
        kb = json.loads(sent_msg["reply_markup"])["inline_keyboard"]
        self.assertEqual(kb[-1], [{"text": "✅ Прочитано", "callback_data": "alert:ack"}])
        self.assertEqual(self._read_alerts_store()[str(next_mid[0])]["state"], "unread")

    def test_sub_cmd_delete_timeout_falls_back_to_dl_and_multichunk_alert(self):
        # 1) subscription command schedules short retry deletion if immediate deleteMessage times out
        with mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "api", return_value={}), \
             mock.patch.object(bot_ext, "set_ai_sub_url", return_value=(False, "bad url")):
            already = tg_bot.handle_text("подписка https://example.com/secret", mid=1201)
        self.assertTrue(already)
        self.assertIn(1201, tg_bot.del_deadlines)

        # 2) Multi-chunk alert (>4096 chars) registers all chunks and acks both on next interaction
        long_text = ("Строка уведомления об ошибке маршрута.\n" * 150)
        next_mid = [1300]
        api_calls = []

        def fake_api(method, data=None):
            api_calls.append((method, dict(data or {})))
            if method == "sendMessage":
                next_mid[0] += 1
                return {"ok": True, "result": {"message_id": next_mid[0]}}
            return {"ok": True, "result": True}

        with mock.patch.object(tg_bot, "api", side_effect=fake_api):
            last_mid = tg_bot.send_alert(long_text)
        self.assertEqual(last_mid, 1302)
        store = self._read_alerts_store()
        self.assertIn("1301", store)
        self.assertIn("1302", store)
        self.assertFalse(store["1301"]["has_btn"])
        self.assertTrue(store["1302"]["has_btn"])


if __name__ == "__main__":
    unittest.main()
