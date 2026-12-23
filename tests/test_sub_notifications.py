import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

os.environ["TG_BOT_TOKEN"] = "123456:TEST_TOKEN"
os.environ["TG_ADMIN_ID"] = "99999999"

import bot_ext  # noqa: E402


def _load_tg_bot():
    path = os.path.join(OPT_DIR, "tg-bot.py")
    spec = importlib.util.spec_from_file_location("tg_bot_mod", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tg_bot = _load_tg_bot()


def _make_sample_node(remark, addr, uid="11111111-2222-3333-4444-555555555555"):
    return {
        "remark": remark,
        "address": addr,
        "sni": "example.net",
        "outbound": {
            "protocol": "vless",
            "settings": {"vnext": [{"address": addr, "port": 443, "users": [{"id": uid, "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "reality", "sockopt": {"mark": 255}},
        },
    }


def _win_safe_atomic_write(path, content, mode=0o644, root_own=False):
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


class TestAutoSubNotifications(unittest.TestCase):
    def setUp(self):
        bot_ext._t_ai_sub = 0.0
        bot_ext._ai_sub_err_ts = 0.0

    def test_auto_update_success_does_not_send_message_and_logs_to_stdout(self):
        sent = []

        def fake_msg(text, k=False, inline_kb=None, silent=False):
            sent.append((text, k, inline_kb, silent))

        stdout_buf = io.StringIO()
        with mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_sub_update", return_value=(True, True, "Обновлены узлы: best, tg2")), \
             mock.patch("time.monotonic", return_value=50000.0), \
             contextlib.redirect_stdout(stdout_buf):
            bot_ext.ai_sub_tick(fake_msg)

        self.assertEqual(sent, [])
        self.assertIn("[ai_sub_tick] OK (обновлено): Обновлены узлы: best, tg2", stdout_buf.getvalue())
        self.assertEqual(bot_ext._ai_sub_err_ts, 0.0)

        # Within 12 hours (< 43200s) tick must be skipped
        with mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_sub_update") as m_skip, \
             mock.patch("time.monotonic", return_value=50000.0 + 3600.0):
            bot_ext.ai_sub_tick(fake_msg)
        m_skip.assert_not_called()

        # After 12 hours (>= 43200s) tick runs again
        stdout_buf2 = io.StringIO()
        with mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_sub_update", return_value=(True, False, "Изменений нет (проверено 4 узлов).")), \
             mock.patch("time.monotonic", return_value=50000.0 + 43201.0), \
             contextlib.redirect_stdout(stdout_buf2):
            bot_ext.ai_sub_tick(fake_msg)

        self.assertEqual(sent, [])
        self.assertIn("[ai_sub_tick] OK (без изменений):", stdout_buf2.getvalue())

    def test_auto_update_error_sends_persistent_message_with_retry_button(self):
        sent = []

        def fake_msg(text, k=False, inline_kb=None, silent=False):
            sent.append({"text": text, "k": k, "inline_kb": inline_kb, "silent": silent})

        secret_url = "https://secret-panel.example.org/sub/super-secret-token"
        secret_uuid = "123e4567-e89b-12d3-a456-426614174000"
        raw_err = f"доп#1 [AI_SUB_URL_EXTRA_1]: ошибка загрузки ({secret_url} uid={secret_uuid})"

        stderr_buf = io.StringIO()
        with mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_sub_update", return_value=(False, False, raw_err)), \
             mock.patch("time.monotonic", return_value=120.0), \
             contextlib.redirect_stderr(stderr_buf):
            bot_ext.ai_sub_tick(fake_msg)

        self.assertEqual(len(sent), 1)
        alert = sent[0]
        self.assertTrue(alert["k"])
        self.assertIn("доп#1 [AI_SUB_URL_EXTRA_1]", alert["text"])
        self.assertNotIn(secret_url, alert["text"])
        self.assertNotIn(secret_uuid, alert["text"])
        self.assertEqual(
            alert["inline_kb"],
            [[{"text": "🔄 Обновить подписки", "callback_data": "ai:sub:retry"}]],
        )
        self.assertIn("[ai_sub_tick] Ошибка:", stderr_buf.getvalue())

        # Within 6 hours cooldown, repeated failure should not send another Telegram message
        bot_ext._t_ai_sub = 0.0
        with mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_sub_update", return_value=(False, False, "доп#1 [AI_SUB_URL_EXTRA_1]: curl код 28")), \
             mock.patch("time.monotonic", return_value=3800.0), \
             contextlib.redirect_stderr(io.StringIO()):
            bot_ext.ai_sub_tick(fake_msg)

        self.assertEqual(len(sent), 1)

    def test_partial_error_and_xray_test_error_redact_secrets(self):
        secret_main = "https://main.secret/sub/token-111"
        secret_extra = "https://extra.secret/sub/token-222"
        secret_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = os.path.join(tmpdir, "config.json")
            status_path = os.path.join(tmpdir, "status.json")
            fp_path = os.path.join(tmpdir, "fp.json")
            cfg = {
                "inbounds": [{"tag": "redir-in", "listen": "0.0.0.0", "port": 12345, "protocol": "dokodemo-door", "settings": {"network": "tcp"}}],
                "outbounds": [
                    _make_sample_node("best", "1.1.1.1")["outbound"] | {"tag": "best"},
                    _make_sample_node("tg1", "2.2.2.2")["outbound"] | {"tag": "tg1"},
                    _make_sample_node("tg2", "3.3.3.3")["outbound"] | {"tag": "tg2"},
                ],
                "routing": {"rules": []},
            }
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg, f)

            tg_meta_path = os.path.join(tmpdir, "tg-meta.json")
            with open(tg_meta_path, "w", encoding="utf-8") as f:
                json.dump({
                    "tg1": {"remark": "🇪🇪 Эстония", "sub_key": "AI_SUB_URL_AI", "limited": False},
                    "tg2": {"remark": "🇩🇪 Германия", "sub_key": "AI_SUB_URL_AI", "limited": False},
                }, f)

            env = {
                "AI_SUB_URL_AI": secret_main,
                "AI_SUB_URL_EXTRA_1": secret_extra,
            }

            def fake_fetch(url, _env):
                if url == secret_main:
                    return True, [
                        _make_sample_node("🇪🇸 Испания", "1.1.1.1", uid=secret_uuid),
                        _make_sample_node("🇪🇪 Эстония", "2.2.2.2", uid=secret_uuid),
                        _make_sample_node("🇩🇪 Германия", "3.3.3.3", uid=secret_uuid),
                    ], ""
                return False, [], f"ошибка загрузки (curl failed {secret_extra} {secret_uuid})"

            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "AI_SUB_STATUS_FILE", status_path), \
                 mock.patch.object(bot_ext, "AI_SUB_FP_FILE", fp_path), \
                 mock.patch.object(bot_ext, "AI_BEST_META_FILE", os.path.join(tmpdir, "best-meta.json")), \
                 mock.patch.object(bot_ext, "AI_TG_META_FILE", tg_meta_path), \
                 mock.patch.object(bot_ext, "load_env_file", return_value=env), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_win_safe_atomic_write), \
                 mock.patch.object(bot_ext, "_validate_xray_cfg_text", return_value=(True, "")), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext.time, "sleep"), \
                 mock.patch.object(bot_ext, "_fetch_sub_nodes", side_effect=fake_fetch):
                ok, changed, info = bot_ext.ai_sub_update()

            self.assertFalse(ok)
            self.assertIn("доп#1 [AI_SUB_URL_EXTRA_1]", info)
            self.assertNotIn(secret_extra, info)
            self.assertNotIn(secret_main, info)
            self.assertNotIn(secret_uuid, info)

            # Also verify xray run -test failure masks UUID and returns ok=False
            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "AI_SUB_STATUS_FILE", status_path), \
                 mock.patch.object(bot_ext, "AI_SUB_FP_FILE", fp_path), \
                 mock.patch.object(bot_ext, "AI_BEST_META_FILE", os.path.join(tmpdir, "best-meta.json")), \
                 mock.patch.object(bot_ext, "AI_TG_META_FILE", tg_meta_path), \
                 mock.patch.object(bot_ext, "load_env_file", return_value={"AI_SUB_URL": secret_main}), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_win_safe_atomic_write), \
                 mock.patch.object(bot_ext, "_fetch_sub_nodes", return_value=(True, [
                     _make_sample_node("🇪🇪 Эстония", "9.9.9.9", uid=secret_uuid),
                     _make_sample_node("🇩🇪 Германия", "8.8.8.8", uid=secret_uuid),
                 ], "")), \
                 mock.patch.object(bot_ext, "_validate_xray_cfg_text", return_value=(False, f"invalid id {secret_uuid} at {secret_main}")):
                ok2, changed2, info2 = bot_ext.ai_sub_update()

            self.assertFalse(ok2)
            self.assertFalse(changed2)
            self.assertIn("xray run -test", info2)
            self.assertNotIn(secret_uuid, info2)
            self.assertNotIn(secret_main, info2)

            # Also verify extras-only partial failure returns ok=False
            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "AI_SUB_STATUS_FILE", status_path), \
                 mock.patch.object(bot_ext, "AI_SUB_FP_FILE", fp_path), \
                 mock.patch.object(bot_ext, "AI_BEST_META_FILE", os.path.join(tmpdir, "best-meta.json")), \
                 mock.patch.object(bot_ext, "AI_TG_META_FILE", tg_meta_path), \
                 mock.patch.object(bot_ext, "load_env_file", return_value={"AI_SUB_URL_EXTRA_1": secret_main, "AI_SUB_URL_EXTRA_2": secret_extra}), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_win_safe_atomic_write), \
                 mock.patch.object(bot_ext, "_fetch_sub_nodes", side_effect=fake_fetch):
                ok3, _, info3 = bot_ext.ai_sub_update()

            self.assertFalse(ok3)
            self.assertIn("доп#2 [AI_SUB_URL_EXTRA_2]", info3)

    def test_legacy_sub_keys_deduplicated_and_described(self):
        env = {
            "AI_SUB_URL_PL": "https://sub3.example/a",
            "AI_SUB_URL_US": "https://sub3.example/a",
            "AI_SUB_URL_AI": "https://sub1.example/b",
            "AI_SUB_URL_EXTRA_1": "https://sub2.example/c",
        }
        jobs = bot_ext._collect_all_sub_jobs(env)
        self.assertEqual(len(jobs), 3)
        self.assertEqual(jobs[0]["sub_keys"], ["AI_SUB_URL_AI"])
        self.assertEqual(jobs[1]["sub_keys"], ["AI_SUB_URL_PL", "AI_SUB_URL_US"])
        self.assertEqual(jobs[2]["sub_keys"], ["AI_SUB_URL_EXTRA_1"])
        with mock.patch.object(bot_ext, "load_env_file", return_value=env):
            self.assertTrue(bot_ext.ai_sub_configured())
            self.assertEqual(bot_ext.ai_sub_describe(), "3 источника")

    def test_retry_button_success_updates_message_and_removes_button(self):
        api_calls = []
        started = threading.Event()
        release = threading.Event()
        done = threading.Event()

        def fake_api(method, data=None):
            api_calls.append((method, dict(data or {})))
            if method == "editMessageText" and "Подписки ИИ обновлены" in (data or {}).get("text", ""):
                done.set()
            return {"ok": True, "result": {}}

        def fake_update():
            started.set()
            release.wait(timeout=2.0)
            return True, True, "Обновлены узлы: tg2 (проверено 4 узлов)"

        cq = {
            "id": "cq-1",
            "from": {"id": 99999999},
            "data": "ai:sub:retry",
            "message": {"message_id": 777, "chat": {"id": 99999999}},
        }
        bot_ext._ai_sub_err_ts = 1234.0

        with mock.patch.object(tg_bot, "api", side_effect=fake_api), \
             mock.patch.object(bot_ext, "ai_sub_update", side_effect=fake_update):
            # handle_callback returns without waiting for ai_sub_update (non-blocking)
            tg_bot.handle_callback(cq)
            self.assertTrue(started.wait(timeout=1.0))
            self.assertFalse(done.is_set())
            release.set()
            self.assertTrue(done.wait(timeout=2.0))

        # Wait briefly for lock release in finally
        for _ in range(20):
            if not tg_bot._ai_sub_retry_lock.locked():
                break
            threading.Event().wait(0.02)

        self.assertEqual(bot_ext._ai_sub_err_ts, 0.0)
        edits = [d for m, d in api_calls if m == "editMessageText"]
        self.assertGreaterEqual(len(edits), 2)
        final_edit = edits[-1]
        self.assertEqual(final_edit["message_id"], 777)
        self.assertIn("Подписки ИИ обновлены", final_edit["text"])
        self.assertIn("Обновлены узлы: tg2", final_edit["text"])
        self.assertEqual(json.loads(final_edit["reply_markup"]), {"inline_keyboard": []})

    def test_retry_button_repeated_error_updates_text_time_and_keeps_button(self):
        api_calls = []
        done = threading.Event()

        def fake_api(method, data=None):
            api_calls.append((method, dict(data or {})))
            if method == "editMessageText" and "Попытка:" in (data or {}).get("text", ""):
                done.set()
            return {"ok": True, "result": {}}

        cq = {
            "id": "cq-2",
            "from": {"id": 99999999},
            "data": "ai:sub:retry",
            "message": {"message_id": 888, "chat": {"id": 99999999}},
        }

        with mock.patch.object(tg_bot, "api", side_effect=fake_api), \
             mock.patch.object(bot_ext, "ai_sub_update", return_value=(False, False, "общая [AI_SUB_URL]: curl код 28")):
            tg_bot.handle_callback(cq)
            self.assertTrue(done.wait(timeout=2.0))

        for _ in range(20):
            if not tg_bot._ai_sub_retry_lock.locked():
                break
            threading.Event().wait(0.02)

        edits = [d for m, d in api_calls if m == "editMessageText"]
        final_edit = edits[-1]
        self.assertEqual(final_edit["message_id"], 888)
        self.assertIn("общая [AI_SUB_URL]: curl код 28", final_edit["text"])
        self.assertIn("Попытка:", final_edit["text"])
        self.assertEqual(
            json.loads(final_edit["reply_markup"]),
            {"inline_keyboard": [[{"text": "🔄 Обновить подписки", "callback_data": "ai:sub:retry"}]]},
        )

    def test_manual_ai_sub_button_still_replies_with_menu(self):
        api_calls = []
        done = threading.Event()

        def fake_api(method, data=None):
            api_calls.append((method, dict(data or {})))
            if method == "editMessageText" and "Изменений нет" in (data or {}).get("text", ""):
                done.set()
            return {"ok": True, "result": {}}

        cq = {
            "id": "cq-3",
            "from": {"id": 99999999},
            "data": "ai:sub",
            "message": {"message_id": 999, "chat": {"id": 99999999}},
        }

        with mock.patch.object(tg_bot, "api", side_effect=fake_api), \
             mock.patch.object(tg_bot, "ai_menu_data", return_value=("🤖 ИИ-прокси", [[{"text": "Назад", "callback_data": "ai:node:status"}]])), \
             mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_sub_update", return_value=(True, False, "Изменений нет")):
            tg_bot.handle_callback(cq)
            self.assertTrue(done.wait(timeout=2.0))

        edits = [d for m, d in api_calls if m == "editMessageText"]
        final_edit = edits[-1]
        self.assertEqual(final_edit["message_id"], 999)
        self.assertIn("🤖 ИИ-прокси", final_edit["text"])
        self.assertIn("Изменений нет", final_edit["text"])


class TestDynamicTgAndMetaSubUpdate(unittest.TestCase):
    def test_sub_update_matches_tg_by_meta_and_preserves_missing(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = os.path.join(tmpdir, "config.json")
            tg_meta_path = os.path.join(tmpdir, "ai-tg-meta.json")
            cfg = {
                "inbounds": [{"tag": "redir-in", "listen": "0.0.0.0", "port": 12345, "protocol": "dokodemo-door", "settings": {"network": "tcp"}}],
                "outbounds": [
                    _make_sample_node("tg1", "1.1.1.1")["outbound"] | {"tag": "tg1"},
                    _make_sample_node("tg2", "2.2.2.2")["outbound"] | {"tag": "tg2"},
                ],
                "routing": {"rules": []},
            }
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg, f)
            with open(tg_meta_path, "w", encoding="utf-8") as f:
                json.dump({
                    "tg1": {"remark": "🇪🇪 Эстония", "sub_key": "AI_SUB_URL_PL", "limited": False},
                    "tg2": {"remark": "🇩🇪 Германия", "sub_key": "AI_SUB_URL_PL", "limited": False},
                }, f)

            # Subscription updates tg1 IP to 1.1.1.9, while tg2 temporarily disappears -> tg2 must stay intact
            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "AI_TG_META_FILE", tg_meta_path), \
                 mock.patch.object(bot_ext, "AI_BEST_META_FILE", os.path.join(tmpdir, "best-meta.json")), \
                 mock.patch.object(bot_ext, "AI_SUB_STATUS_FILE", os.path.join(tmpdir, "status.json")), \
                 mock.patch.object(bot_ext, "AI_SUB_FP_FILE", os.path.join(tmpdir, "fp.json")), \
                 mock.patch.object(bot_ext, "load_env_file", return_value={"AI_SUB_URL_PL": "https://sub.example/1"}), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_win_safe_atomic_write), \
                 mock.patch.object(bot_ext, "_validate_xray_cfg_text", return_value=(True, "")), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext.time, "sleep"), \
                 mock.patch.object(bot_ext, "_fetch_sub_nodes", return_value=(True, [
                     _make_sample_node("🇪🇪 Эстония", "1.1.1.9"),
                 ], "")):
                ok, changed, info = bot_ext.ai_sub_update()

            self.assertTrue(ok)
            self.assertTrue(changed)
            self.assertIn("tg1", info)
            with open(cfg_path, encoding="utf-8") as f:
                new_cfg = json.load(f)
            by_tag = {ob.get("tag"): ob for ob in new_cfg["outbounds"]}
            self.assertEqual(by_tag["tg1"]["settings"]["vnext"][0]["address"], "1.1.1.9")
            self.assertEqual(by_tag["tg2"]["settings"]["vnext"][0]["address"], "2.2.2.2")

    def test_install_tg_candidates_drops_tg3_and_writes_meta(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = os.path.join(tmpdir, "config.json")
            tg_meta_path = os.path.join(tmpdir, "ai-tg-meta.json")
            cfg = {
                "observatory": {"subjectSelector": ["tg1", "tg2", "tg3"], "probeURL": "http://www.gstatic.com/generate_204"},
                "inbounds": [{"tag": "redir-in", "listen": "0.0.0.0", "port": 12345, "protocol": "dokodemo-door", "settings": {"network": "tcp"}}],
                "outbounds": [
                    _make_sample_node("best", "9.9.9.9")["outbound"] | {"tag": "best"},
                    _make_sample_node("tg1", "1.1.1.1")["outbound"] | {"tag": "tg1"},
                    _make_sample_node("tg2", "2.2.2.2")["outbound"] | {"tag": "tg2"},
                    _make_sample_node("tg3", "3.3.3.3")["outbound"] | {"tag": "tg3"},
                ],
                "routing": {"rules": []},
            }
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg, f)

            tg_cands = [
                {
                    "remark": "🇪🇪 Эстония",
                    "sub_key": "AI_SUB_URL_PL",
                    "src_label": "PL/US",
                    "transport": "tcp/reality",
                    "limited": False,
                    "outbound": _make_sample_node("🇪🇪 Эстония", "5.5.5.5")["outbound"],
                },
                {
                    "remark": "🇩🇪 Германия",
                    "sub_key": "AI_SUB_URL_AI",
                    "src_label": "AI",
                    "transport": "xhttp/tls",
                    "limited": False,
                    "outbound": _make_sample_node("🇩🇪 Германия", "6.6.6.6")["outbound"],
                },
            ]

            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "AI_TG_META_FILE", tg_meta_path), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_win_safe_atomic_write), \
                 mock.patch.object(bot_ext, "_validate_xray_cfg_text", return_value=(True, "")), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext.time, "sleep"):
                ok, msg = bot_ext.ai_install_tg_candidates(tg_cands)

            self.assertTrue(ok)
            self.assertIn("🇪🇪 Эстония, 🇩🇪 Германия", msg)
            with open(cfg_path, encoding="utf-8") as f:
                new_cfg = json.load(f)
            tags = [ob.get("tag") for ob in new_cfg["outbounds"]]
            self.assertNotIn("tg3", tags)
            self.assertEqual(new_cfg["observatory"]["subjectSelector"], ["tg1", "tg2"])
            self.assertEqual(new_cfg["routing"]["balancers"][0]["selector"], ["tg1", "tg2"])
            with open(tg_meta_path, encoding="utf-8") as f:
                meta = json.load(f)
            self.assertEqual(meta["tg1"]["remark"], "🇪🇪 Эстония")
            self.assertEqual(meta["tg2"]["remark"], "🇩🇪 Германия")
            self.assertFalse(meta["tg1"]["limited"])

    def test_best_meta_backward_compat_and_install_best_updates_tg_once(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = os.path.join(tmpdir, "config.json")
            best_meta_path = os.path.join(tmpdir, "ai-best-meta.json")
            tg_meta_path = os.path.join(tmpdir, "ai-tg-meta.json")
            scan_path = os.path.join(tmpdir, "scan.json")

            # Legacy ai-best-meta.json without 'limited' field must compute it via is_limited_node
            with open(best_meta_path, "w", encoding="utf-8") as f:
                json.dump({"remark": "🇩🇪 Белые списки #12"}, f)
            with mock.patch.object(bot_ext, "AI_BEST_META_FILE", best_meta_path):
                self.assertTrue(bot_ext.ai_best_is_limited())

            cfg = {
                "observatory": {"subjectSelector": ["tg1", "tg2", "tg3"], "probeURL": "http://www.gstatic.com/generate_204"},
                "inbounds": [{"tag": "redir-in", "listen": "0.0.0.0", "port": 12345, "protocol": "dokodemo-door", "settings": {"network": "tcp"}}],
                "outbounds": [
                    _make_sample_node("best", "9.9.9.9")["outbound"] | {"tag": "best"},
                    _make_sample_node("tg1", "1.1.1.1")["outbound"] | {"tag": "tg1"},
                    _make_sample_node("tg2", "2.2.2.2")["outbound"] | {"tag": "tg2"},
                    _make_sample_node("tg3", "3.3.3.3")["outbound"] | {"tag": "tg3"},
                ],
                "routing": {"rules": [{"type": "field", "inboundTag": ["redir-in", "socks-in"], "outboundTag": "best"}]},
            }
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg, f)
            scan_payload = {
                "ts": 9999999999,
                "candidates": [
                    {
                        "idx": 1,
                        "remark": "🇪🇸 Испания",
                        "sub_key": "AI_SUB_URL_PL",
                        "src_label": "PL/US",
                        "transport": "tcp/reality",
                        "limited": False,
                        "outbound": _make_sample_node("🇪🇸 Испания", "4.4.4.4")["outbound"],
                    }
                ],
                "tg_candidates": [
                    {
                        "remark": "🇪🇪 Эстония",
                        "sub_key": "AI_SUB_URL_PL",
                        "src_label": "PL/US",
                        "transport": "tcp/reality",
                        "limited": False,
                        "outbound": _make_sample_node("🇪🇪 Эстония", "5.5.5.5")["outbound"],
                    }
                ],
            }
            with open(scan_path, "w", encoding="utf-8") as f:
                json.dump(scan_payload, f)

            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "AI_BEST_META_FILE", best_meta_path), \
                 mock.patch.object(bot_ext, "AI_TG_META_FILE", tg_meta_path), \
                 mock.patch.object(bot_ext, "AI_SCAN_CANDIDATES_FILE", scan_path), \
                 mock.patch.object(bot_ext.time, "time", return_value=9999999999), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_win_safe_atomic_write), \
                 mock.patch.object(bot_ext, "_validate_xray_cfg_text", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "_ai_set_mode_unlocked", return_value=(True, "Активен режим ⚡ Найденный")) as m_sw:
                ok, info = bot_ext.ai_install_best_candidate(1)

            self.assertTrue(ok)
            self.assertIn("🇪🇸 Испания", info)
            self.assertIn("🇪🇪 Эстония", info)
            m_sw.assert_called_once_with("best")
            with open(cfg_path, encoding="utf-8") as f:
                new_cfg = json.load(f)
            by_tag = {ob.get("tag"): ob for ob in new_cfg["outbounds"]}
            self.assertNotIn("tg3", by_tag)
            self.assertNotIn("tg2", by_tag)
            self.assertEqual(by_tag["best"]["settings"]["vnext"][0]["address"], "4.4.4.4")
            self.assertEqual(by_tag["tg1"]["settings"]["vnext"][0]["address"], "5.5.5.5")
            self.assertEqual(new_cfg["observatory"]["subjectSelector"], ["tg1"])
            self.assertEqual(new_cfg["routing"]["balancers"][0]["selector"], ["tg1"])
            with open(best_meta_path, encoding="utf-8") as f:
                self.assertFalse(json.load(f)["limited"])
            with open(tg_meta_path, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["tg1"]["remark"], "🇪🇪 Эстония")

    def test_tg_bot_limit_badges_and_scan_tg_button(self):
        info = {
            "unique_tested": 3,
            "total_valid": 4,
            "alt_only_count": 0,
            "fetch_errors": [],
            "top": [
                {
                    "idx": 1,
                    "remark": "🇩🇪 Белые списки #1",
                    "src_label": "PL/US",
                    "transport": "tcp/reality",
                    "limited": True,
                    "chatgpt_ok": True,
                    "claude_ok": True,
                    "ms": 110,
                }
            ],
            "tg_candidates": [
                {"remark": "🇪🇪 Эстония", "limited": False},
                {"remark": "🇩🇪 Германия", "limited": False},
            ],
        }
        txt, btns = tg_bot._format_ai_scan_report(True, info)
        self.assertIn("1. <b>🇩🇪 Белые списки #1</b> ⚠️ лимит", txt)
        self.assertIn("✈️ TG-пул (безлимит): 🇪🇪 Эстония, 🇩🇪 Германия", txt)
        flat_btns = [b for row in btns for b in row]
        self.assertTrue(any(b["text"] == "⚡ Поставить #1 ⚠️ лимит" and b["callback_data"] == "ai:pick:1" for b in flat_btns))
        self.assertTrue(any(b["text"] == "✈️ Обновить только TG" and b["callback_data"] == "ai:scan:tg" for b in flat_btns))

    def test_sub_update_reports_routing_when_no_node_tag_changed(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = os.path.join(tmpdir, "config.json")
            tg_meta_path = os.path.join(tmpdir, "ai-tg-meta.json")
            cfg = {
                "inbounds": [{"tag": "redir-in", "listen": "0.0.0.0", "port": 12345, "protocol": "dokodemo-door", "settings": {"network": "tcp"}}],
                "outbounds": [
                    _make_sample_node("best", "1.1.1.1")["outbound"] | {"tag": "best"},
                    _make_sample_node("tg1", "2.2.2.2")["outbound"] | {"tag": "tg1"},
                ],
                "routing": {"rules": []},
            }
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg, f)
            with open(tg_meta_path, "w", encoding="utf-8") as f:
                json.dump({"tg1": {"remark": "🇪🇪 Эстония", "sub_key": "AI_SUB_URL_PL", "limited": False}}, f)

            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "AI_TG_META_FILE", tg_meta_path), \
                 mock.patch.object(bot_ext, "AI_BEST_META_FILE", os.path.join(tmpdir, "best-meta.json")), \
                 mock.patch.object(bot_ext, "AI_FAST_META_FILE", os.path.join(tmpdir, "fast-meta.json")), \
                 mock.patch.object(bot_ext, "AI_SUB_STATUS_FILE", os.path.join(tmpdir, "status.json")), \
                 mock.patch.object(bot_ext, "AI_SUB_FP_FILE", os.path.join(tmpdir, "fp.json")), \
                 mock.patch.object(bot_ext, "load_env_file", return_value={"AI_SUB_URL_PL": "https://sub.example/1"}), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_win_safe_atomic_write), \
                 mock.patch.object(bot_ext, "_validate_xray_cfg_text", return_value=(True, "")), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext.time, "sleep"), \
                 mock.patch.object(bot_ext, "_fetch_sub_nodes", return_value=(True, [_make_sample_node("🇪🇪 Эстония", "2.2.2.2")], "")):
                ok, changed, info = bot_ext.ai_sub_update()

            self.assertTrue(ok)
            self.assertTrue(changed)
            self.assertIn("правила/routing", info)
            self.assertNotIn("wg-direct", info)


if __name__ == "__main__":
    unittest.main()
