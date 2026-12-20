import io
import json
import os
import subprocess as sp
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

os.environ.setdefault("TG_BOT_TOKEN", "123456:TEST_TOKEN")
os.environ.setdefault("TG_ADMIN_ID", "99999999")
os.environ.setdefault("DASH_PIN", "test-pin-1234")

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

import bot_ext  # noqa: E402
import importlib.util  # noqa: E402

def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod

tg_bot = sys.modules.get("tg_bot") or _load_module("tg_bot", os.path.join(OPT_DIR, "tg-bot.py"))
pi_dash = sys.modules.get("pi_dash") or _load_module("pi_dash", os.path.join(OPT_DIR, "pi-dash.py"))


class TestBotExtAuditFixes(unittest.TestCase):
    def test_xray_all_disables_malw_when_only_fast_exists(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            flag_path = os.path.join(tmpdir, "xray-all.flag")
            auto_path = os.path.join(tmpdir, "xray-all-auto.flag")
            dns_flag = os.path.join(tmpdir, "ai-dns-bypass")
            cfg_path = os.path.join(tmpdir, "config.json")
            with open(dns_flag, "w", encoding="utf-8") as f:
                f.write("1\n")
            cfg = {
                "outbounds": [
                    {"tag": "fast", "protocol": "vless", "settings": {"vnext": []}, "streamSettings": {"sockopt": {"mark": 255}}},
                    {"tag": "wg-direct", "protocol": "freedom", "streamSettings": {"sockopt": {"mark": 100}}},
                ],
                "routing": {"rules": []},
            }
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg, f)

            calls = []

            def _write(p, c, **_k):
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(c)

            with mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag_path), \
                 mock.patch.object(bot_ext, "XRAY_ALL_AUTO_FLAG", auto_path), \
                 mock.patch.object(bot_ext, "AI_DNS_FLAG", dns_flag), \
                 mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_disable_dns_bypass_without_best_unlocked", side_effect=lambda: (calls.append("disable_dns"), os.unlink(dns_flag))[0] and (True, "") or (True, "")), \
                 mock.patch.object(bot_ext, "_sync_xray_observatory_unlocked", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_write), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
                ok, _ = bot_ext.xray_all_set_mode(True)

            self.assertTrue(ok)
            self.assertEqual(calls, ["disable_dns"])
            self.assertFalse(os.path.exists(dns_flag))
            self.assertTrue(os.path.exists(flag_path))

    def test_xray_all_timeout_rolls_back_and_manual_protected_from_auto(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            flag_path = os.path.join(tmpdir, "xray-all.flag")
            auto_path = os.path.join(tmpdir, "xray-all-auto.flag")
            cfg_path = os.path.join(tmpdir, "config.json")
            with open(os.path.join(REPO_ROOT, "etc", "xray", "config.example.json"), encoding="utf-8") as f:
                cfg = json.load(f)
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg, f)

            def _write(p, c, **_k):
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(c)

            # Manual flag must not be overwritten by auto=True
            with open(flag_path, "w", encoding="utf-8") as f:
                f.write("1\n")
            with mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag_path), \
                 mock.patch.object(bot_ext, "XRAY_ALL_AUTO_FLAG", auto_path), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()):
                ok_ov, msg_ov = bot_ext.xray_all_set_mode(True, auto=True)
            self.assertFalse(ok_ov)
            self.assertIn("вручную", msg_ov)
            self.assertFalse(os.path.exists(auto_path))
            os.unlink(flag_path)

            # Timeout on vpn-route.sh must roll back flag and malw.link
            rb_modes = []
            with mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag_path), \
                 mock.patch.object(bot_ext, "XRAY_ALL_AUTO_FLAG", auto_path), \
                 mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "ai_get_mode", return_value="dns"), \
                 mock.patch.object(bot_ext, "_ai_set_mode_unlocked", side_effect=lambda m: (rb_modes.append((m, getattr(bot_ext._xray_all_tls, "target_xray_all", None))), (True, "ok"))[1]), \
                 mock.patch.object(bot_ext, "_sync_xray_observatory_unlocked", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_write), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=sp.TimeoutExpired("/etc/wireguard/vpn-route.sh", 45)):
                ok_to, msg_to = bot_ext.xray_all_set_mode(True, auto=True)

            self.assertFalse(ok_to)
            self.assertIn("Таймаут", msg_to)
            self.assertEqual(rb_modes, [("best", True), ("dns", None)])
            self.assertFalse(os.path.exists(flag_path))
            self.assertFalse(os.path.exists(auto_path))

    def test_timeout_rollbacks_agh_xray_bypass_and_ai_check(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            agh_path = os.path.join(tmpdir, "AdGuardHome.yaml")
            orig_yaml = "dns:\n  upstream_dns:\n    - https://dns.google/dns-query\n"
            with open(agh_path, "w", encoding="utf-8") as f:
                f.write(orig_yaml)
            agh_cmds = []

            def fake_agh_run(cmd, **kw):
                agh_cmds.append(cmd)
                if cmd[:2] == ["systemctl", "stop"]:
                    raise sp.TimeoutExpired(cmd, 20)
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(bot_ext, "AGH_YAML", agh_path), \
                 mock.patch.object(bot_ext, "_get_ai_domains", return_value=["gemini.google.com"]), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_agh_run):
                ok_agh, _ = bot_ext._update_agh_ai_dns(True)
            self.assertFalse(ok_agh)
            self.assertIn(["systemctl", "start", "AdGuardHome"], agh_cmds)
            with open(agh_path, encoding="utf-8") as f:
                self.assertEqual(f.read(), orig_yaml)

            # _apply_xray_cfg_unlocked TimeoutExpired rollback
            cfg_path = os.path.join(tmpdir, "config.json")
            written = {}

            def _cap_write(p, c, **_k):
                written[p] = c

            xr_calls = []

            def fake_xr_run(cmd, **kw):
                xr_calls.append(cmd)
                if len(xr_calls) == 1:
                    raise sp.TimeoutExpired(cmd, 20)
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "_validate_xray_cfg_text", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_cap_write), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_xr_run):
                ok_xr, msg_xr = bot_ext._apply_xray_cfg_unlocked('{"old":1}', '{"new":2}')
            self.assertFalse(ok_xr)
            self.assertIn("откат", msg_xr)
            self.assertEqual(written[cfg_path], '{"old":1}')
            self.assertEqual(len(xr_calls), 2)

            # _sync_agh_after_ag_ipset_change_unlocked TimeoutExpired
            with mock.patch.object(bot_ext, "AI_DNS_FLAG", os.path.join(tmpdir, "no-dns")), \
                 mock.patch.object(bot_ext, "_agh_has_malw_dns", return_value=False), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=sp.TimeoutExpired("systemctl", 20)):
                ok_s, _ = bot_ext._sync_agh_after_ag_ipset_change_unlocked()
            self.assertFalse(ok_s)

            # _sync_bypass_mac_iptables TimeoutExpired
            with mock.patch.object(bot_ext.sp, "run", side_effect=sp.TimeoutExpired("iptables", 10)):
                ok_bm, _ = bot_ext._sync_bypass_mac_iptables("00:11:22:33:44:55", True)
            self.assertFalse(ok_bm)

            # ai_check TimeoutExpired must not crash
            alerts = []
            with mock.patch.object(bot_ext, "t_ai", 0.0), \
                 mock.patch.object(bot_ext, "_ai_alert_ts", -2000.0), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=False), \
                 mock.patch.object(bot_ext.time, "sleep"), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=sp.TimeoutExpired("systemctl", 15)):
                bot_ext.ai_check(alerts.append)
            self.assertEqual(len(alerts), 1)

    def test_tg_set_mode_wg0_blocked_in_xray_all(self):
        with mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True):
            ok, msg_txt = bot_ext.tg_set_mode("wg0")
        self.assertFalse(ok)
        self.assertIn("Всё через Xray", msg_txt)

    def test_sanitize_allow_insecure_case_insensitive(self):
        raw_ob = {
            "protocol": "vless",
            "settings": {"vnext": [{"address": "203.0.113.10", "port": 443, "users": [{"id": "11111111-2222-3333-4444-555555555555"}]}]},
            "streamsettings": {
                "network": "tcp",
                "security": "tls",
                "tlssettings": {"serverName": "vpn.example.com", "allowinsecure": True, "AllowInsecure": True},
                "SockOpt": {"mark": 0},
            },
        }
        clean = bot_ext._sanitize_outbound(raw_ob, tag="best")
        self.assertNotIn("streamsettings", clean)
        self.assertIn("streamSettings", clean)
        tls_cfg = clean["streamSettings"]["tlsSettings"]
        self.assertFalse(any(k.lower() == "allowinsecure" for k in tls_cfg))
        self.assertEqual(clean["streamSettings"]["sockopt"], {"mark": 255})

        extracted = bot_ext._extract_xray_json_nodes(json.dumps({"remarks": "Node1", "outbounds": [raw_ob]}))
        self.assertEqual(len(extracted), 1)
        ex_ss = extracted[0]["outbound"]["streamSettings"]
        self.assertFalse(any(k.lower() == "allowinsecure" for k in ex_ss["tlsSettings"]))
        self.assertEqual(ex_ss["sockopt"], {"mark": 255})

    def test_curl_limits_and_backup_streaming_multipart(self):
        seen_cmds = []

        def fake_curl(cmd, **kw):
            seen_cmds.append(cmd)
            return mock.Mock(returncode=0, stdout="HTTP/1.1 200 OK\r\n\r\nok", stderr="")

        with mock.patch.object(bot_ext.sp, "run", side_effect=fake_curl):
            bot_ext._fetch_sub_text("https://sub.example.org/list")
            bot_ext._probe_chatgpt(timeout=5)

        self.assertEqual(len(seen_cmds), 2)
        for idx, max_sz in ((0, "2097152"), (1, "262144")):
            cmd = seen_cmds[idx]
            self.assertIn("--proto", cmd)
            self.assertIn("=http,https", cmd)
            self.assertIn("--proto-redir", cmd)
            self.assertIn("--max-filesize", cmd)
            self.assertIn(max_sz, cmd)

        # Backup streams multipart via file handle (not bytes)
        captured_bodies = []

        def fake_request(method, path, body=None, headers=None):
            captured_bodies.append(body)
            self.assertFalse(isinstance(body, (bytes, bytearray)))
            self.assertTrue(hasattr(body, "read"))
            body.read()

        fake_conn = mock.Mock()
        fake_conn.request.side_effect = fake_request
        fake_conn.getresponse.return_value = mock.Mock(status=200, read=lambda: b'{"ok":true}')

        def fake_tar(cmd, **kw):
            if cmd[:2] == ["crontab", "-l"]:
                return mock.Mock(returncode=1, stdout="", stderr="")
            if cmd[0] == "tar":
                with open(cmd[2], "wb") as f:
                    f.write(b"fake-archive-bytes" * 100)
                return mock.Mock(returncode=0, stdout="", stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmpdir, \
             mock.patch("tempfile.TemporaryDirectory", return_value=mock.MagicMock(__enter__=lambda s: tmpdir, __exit__=lambda s, *a: False)), \
             mock.patch("os.path.exists", side_effect=lambda p: p == "/etc/sysctl.d/98-rpi.conf"), \
             mock.patch("glob.glob", return_value=[]), \
             mock.patch.object(bot_ext.sp, "run", side_effect=fake_tar), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext, "_open_tg_https_conn", return_value=fake_conn) as m_open:
            self.assertTrue(bot_ext.backup(tok="123:ABC", adm="999"))
        self.assertEqual(len(captured_bodies), 1)
        m_open.assert_called_once_with(use_proxy=True, timeout=30.0)

    def test_temp_xray_cleanup_and_probe_lock(self):
        proc = mock.Mock()
        proc.wait.side_effect = [sp.TimeoutExpired("xray", 3), 0]
        bot_ext._stop_temp_xray(proc, "")
        proc.kill.assert_called_once()
        self.assertEqual(proc.wait.call_count, 2)

        lock_held = []

        def fake_val(_txt):
            acquired = bot_ext._ai_probe_lock.acquire(blocking=False)
            lock_held.append(not acquired)
            if acquired:
                bot_ext._ai_probe_lock.release()
            return True, ""

        item = {"node": {"outbound": {"protocol": "vless", "streamSettings": {}}}}
        with mock.patch.object(bot_ext, "_validate_xray_cfg_text", side_effect=fake_val):
            res = bot_ext._filter_valid_xray_batch([item])
        self.assertEqual(len(res), 1)
        self.assertEqual(lock_held, [True])

    def test_del_rule_protects_ai_ips_and_skips_noop(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ag_path = os.path.join(tmpdir, "ag-ipset.txt")
            with open(ag_path, "w", encoding="utf-8") as f:
                f.write("gemini.google.com/ai_ips\nshared.example.org/vpn_ips\n")
            with mock.patch.object(bot_ext, "AG_IPSET_FILE", ag_path), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_sync_agh_after_ag_ipset_change_unlocked") as m_sync:
                self.assertFalse(bot_ext.del_rule("gemini.google.com"))
                self.assertFalse(bot_ext.del_rule("missing.example.org"))
                m_sync.assert_not_called()

            cmds = []

            def fake_run(cmd, **kw):
                cmds.append(cmd)
                if cmd[:2] == ["ipset", "test"]:
                    return mock.Mock(returncode=0 if cmd[2] in ("ai_ips", "vpn_ips") else 1, stdout="", stderr="")
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(bot_ext, "AG_IPSET_FILE", ag_path), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_resolve_ipv4s", return_value=["198.51.100.5"]), \
                 mock.patch.object(bot_ext, "_sync_agh_after_ag_ipset_change_unlocked", return_value=(False, "fail")), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
                self.assertFalse(bot_ext.del_rule("shared.example.org"))
            self.assertNotIn(["ipset", "del", "ai_ips", "198.51.100.5"], cmds)
            self.assertIn(["ipset", "add", "vpn_ips", "198.51.100.5", "-exist"], cmds)
            self.assertIn(["ipset", "add", "ai_ips", "198.51.100.5", "-exist"], cmds)

    def test_candidate_ready_sub_tick_and_tg_health_reread(self):
        with mock.patch.object(bot_ext, "ai_fast_exists", return_value=True), \
             mock.patch.object(bot_ext, "_probe_fast_outbound_alive", return_value=False), \
             mock.patch.object(bot_ext, "ai_best_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_service_active", return_value=False), \
             mock.patch.object(bot_ext, "_probe_outbound_tag_temp", return_value=True) as m_tmp:
            self.assertTrue(bot_ext.xray_all_candidate_ready())
        m_tmp.assert_called_once_with("best", timeout=5)

        # ai_sub_tick: failed update must NOT advance _t_ai_sub and must wait 6h cooldown
        alerts = []
        with mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "_t_ai_sub", 0.0), \
             mock.patch.object(bot_ext, "_ai_sub_err_ts", 0.0), \
             mock.patch.object(bot_ext, "ai_sub_update", return_value=(False, False, "boom")) as m_upd, \
             mock.patch.object(bot_ext.time, "monotonic", return_value=1000.0):
            bot_ext.ai_sub_tick(lambda m, **_k: alerts.append(m))
            self.assertEqual(bot_ext._t_ai_sub, 0.0)
            self.assertEqual(bot_ext._ai_sub_err_ts, 1000.0)
            # Second tick within 6h must skip
            bot_ext.ai_sub_tick(lambda m, **_k: alerts.append(m))
            self.assertEqual(m_upd.call_count, 1)

        # ai_tg_health_step: re-reads config after sleep
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = os.path.join(tmpdir, "config.json")
            cfg1 = {"outbounds": [{"tag": "tg1", "protocol": "vless"}, {"tag": "tg2", "protocol": "vless"}]}
            cfg2 = {"outbounds": [{"tag": "tg1", "protocol": "vless"}, {"tag": "tg2", "protocol": "vless"}]}
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg1, f)
            probe_calls = []

            def fake_sleep(_s):
                cfg2["outbounds"][1]["settings"] = {"updated": True}
                with open(cfg_path, "w", encoding="utf-8") as f:
                    json.dump(cfg2, f)

            def fake_probe(obs, timeout=6):
                probe_calls.append(obs)
                if len(probe_calls) == 1:
                    return {"tg1": {"ok": True}, "tg2": {"ok": False}}
                return {"tg2": {"ok": True}}

            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
                 mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
                 mock.patch.object(bot_ext, "_probe_tg_slots_temp", side_effect=fake_probe):
                st, _ = bot_ext.ai_tg_health_step(retry_delay=1, sleep_fn=fake_sleep)
            self.assertEqual(st, "ok")
            self.assertEqual(probe_calls[1][0].get("settings"), {"updated": True})

        # ai_install_tg_candidates must read ai_tg_meta inside ai_node_file_lock
        lock_state = {"held": False}
        meta_inside = []

        import contextlib
        @contextlib.contextmanager
        def track_lock():
            lock_state["held"] = True
            try:
                yield
            finally:
                lock_state["held"] = False

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = os.path.join(tmpdir, "config.json")
            with open(os.path.join(REPO_ROOT, "etc", "xray", "config.example.json"), encoding="utf-8") as f:
                ex_cfg = json.load(f)
            with open(cfg_path, "w", encoding="utf-8") as out_f:
                json.dump(ex_cfg, out_f)
            cand = [{"remark": "TG-1", "outbound": {"protocol": "vless", "settings": {"vnext": []}, "streamSettings": {}}}]
            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", track_lock), \
                 mock.patch.object(bot_ext, "ai_tg_meta", side_effect=lambda: (meta_inside.append(lock_state["held"]), {})[1]), \
                 mock.patch.object(bot_ext, "_apply_xray_cfg_unlocked", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "_atomic_write"):
                bot_ext.ai_install_tg_candidates(cand, target_tags=["tg1"])
        self.assertEqual(meta_inside, [True])


class TestTgBotAuditFixes(unittest.TestCase):
    def test_restart_wg_failure_and_pool_reset_not_blocked_by_poll(self):
        state = tg_bot._new_wg_guard_state()
        alerts = []
        with mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=1, stderr="unit failed")):
            res = tg_bot._restart_wg_with_alert(state, 1000.0, alerts.append, reason="fail=2")
        self.assertFalse(res)
        self.assertEqual(len(alerts), 1)
        self.assertNotIn("VPN перезапущен!", alerts[0])
        self.assertIn("не удалось", alerts[0])

        with mock.patch.object(tg_bot.subprocess, "run", side_effect=sp.TimeoutExpired("systemctl", 35)):
            res_to = tg_bot._restart_wg_with_alert(state, 2000.0, alerts.append, reason="fail=6")
        self.assertFalse(res_to)
        self.assertEqual(len(alerts), 2)
        self.assertNotIn("VPN перезапущен!", alerts[1])

        # _POLL_LOCK must not block reset_tg_conn_pool() while getUpdates is waiting
        entered = threading.Event()
        release = threading.Event()
        done_reset = threading.Event()

        def slow_post(conn, path, body, read_to):
            entered.set()
            release.wait(timeout=2.0)
            return 200, False, '{"ok":true,"result":[]}'

        fake_conn = mock.Mock(sock=mock.Mock(), _via_proxy=True)
        with mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(tg_bot, "_open_tg_conn", return_value=fake_conn), \
             mock.patch.object(tg_bot, "_do_tg_post", side_effect=slow_post):
            t_poll = threading.Thread(target=lambda: tg_bot.api("getUpdates", {"timeout": 25}))
            t_poll.start()
            self.assertTrue(entered.wait(timeout=1.0))
            t_rst = threading.Thread(target=lambda: (tg_bot.reset_tg_conn_pool(), done_reset.set()))
            t_rst.start()
            self.assertTrue(done_reset.wait(timeout=0.5))
            release.set()
            t_poll.join(timeout=2.0)
            t_rst.join(timeout=1.0)
        # Old poll connection must be closed instead of put back into _POLL_CONN
        fake_conn.close.assert_called()

    def test_pool_task_masks_token_on_exception(self):
        err_buf = io.StringIO()

        def boom():
            raise RuntimeError(f"leaked {tg_bot.TOK}")

        with mock.patch("sys.stderr", err_buf):
            tg_bot._run_pool_task("bot-ui", boom, ())
        out = err_buf.getvalue()
        self.assertNotIn(tg_bot.TOK, out)
        self.assertIn("***", out)


class TestPiDashAndScriptsAuditFixes(unittest.TestCase):
    def _mk_handler(self, method, path, headers=None, body=b"", ip="192.168.0.100"):
        h = pi_dash.H.__new__(pi_dash.H)
        h.path = path
        h.client_address = (ip, 55555)
        h.headers = dict(headers or {})
        if body and "Content-Length" not in h.headers:
            h.headers["Content-Length"] = str(len(body))
        h.rfile = io.BytesIO(body)
        h.wfile = io.BytesIO()
        h._status = None
        h._resp_headers = {}
        h.send_response = lambda code: setattr(h, "_status", code)
        h.send_header = lambda k, v: h._resp_headers.__setitem__(k.lower(), v)
        h.end_headers = lambda: None
        return h

    def test_host_check_dns_rebinding_and_sec_headers(self):
        for good in ("localhost", "localhost:8888", "127.0.0.1:8888", "[::1]", "[::1]:8888", "192.168.0.2:8888", "10.0.0.5", "100.64.0.10:8888"):
            self.assertTrue(pi_dash._is_allowed_host(good), f"should allow {good}")
        for bad in ("", "evil.com", "evil.com:8888", "192.168.0.2:9999", "198.51.100.1:8888", "192.168.0.2@evil.com", "localhost/foo"):
            self.assertFalse(pi_dash._is_allowed_host(bad), f"should reject {bad}")

        h_bad = self._mk_handler("GET", "/api", headers={"Host": "evil.com"})
        h_bad.do_GET()
        self.assertEqual(h_bad._status, 403)
        self.assertEqual(h_bad._resp_headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(h_bad._resp_headers.get("referrer-policy"), "no-referrer")
        self.assertIn("no-store", h_bad._resp_headers.get("cache-control", ""))

        h_ok = self._mk_handler("GET", "/", headers={"Host": "192.168.0.2:8888"})
        h_ok.do_GET()
        self.assertEqual(h_ok._status, 200)
        self.assertEqual(h_ok._resp_headers.get("x-content-type-options"), "nosniff")
        self.assertIn("no-store", h_ok._resp_headers.get("cache-control", ""))

    def test_bypass_rejects_non_string_and_gateway_mac_and_xray_all_bad_body(self):
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()
        hdr = {"Host": "192.168.0.2:8888", "X-Auth-Token": os.environ["DASH_PIN"]}

        h_non_str = self._mk_handler("POST", "/bypass", headers=hdr, body=b'{"mac":123,"enable":true}')
        h_non_str.do_POST()
        self.assertEqual(h_non_str._status, 400)

        with mock.patch.object(pi_dash, "_get_gateway_mac", return_value="00:11:22:33:44:01"):
            h_gw = self._mk_handler("POST", "/bypass", headers=hdr, body=b'{"mac":"00:11:22:33:44:01","enable":true}')
            h_gw.do_POST()
        self.assertEqual(h_gw._status, 400)

        h_neg = self._mk_handler("POST", "/xray_all", headers={**hdr, "Content-Length": "-1"})
        h_neg.do_POST()
        self.assertEqual(h_neg._status, 400)

        h_chunk = self._mk_handler("POST", "/xray_all", headers={**hdr, "Transfer-Encoding": "chunked"})
        h_chunk.do_POST()
        self.assertEqual(h_chunk._status, 400)

    def test_dat_non_blocking_triggers_bg_refresh(self):
        with pi_dash._cache_lock:
            pi_dash._cache["ts"] = -999.0
        with mock.patch.object(pi_dash, "_trigger_cache_refresh_bg", return_value=True) as m_bg, \
             mock.patch.object(pi_dash, "refresh_cache", side_effect=AssertionError("must not block")), \
             mock.patch.object(pi_dash, "get_temp", return_value=45.0), \
             mock.patch.object(pi_dash, "get_uptime", return_value="1 ч"), \
             mock.patch.object(pi_dash, "get_mem", return_value=("M", "1", "2", 50.0)), \
             mock.patch.object(pi_dash, "_read_mem_metrics", return_value=(415, 50, 200, 100, 200, 414, 10, 404, 50.0)), \
             mock.patch.object(pi_dash, "get_conntrack", return_value="10"):
            snap = pi_dash.dat()
        self.assertIn("net_mode", snap)
        m_bg.assert_called_once()

    def test_scripts_sysctl_and_systemd_hardening(self):
        with open(os.path.join(REPO_ROOT, "usr", "local", "bin", "ai-node.sh"), encoding="utf-8") as f:
            ai_sh = f.read()
        self.assertIn('inb == ["socks-in"]', ai_sh)
        self.assertIn("get_redir_mode", ai_sh)
        self.assertIn(') || st="inactive"', ai_sh)

        with open(os.path.join(REPO_ROOT, "etc", "sysctl.d", "99-net-tune.conf"), encoding="utf-8") as f:
            sysctl_txt = f.read()
        self.assertNotIn(".eth0.", sysctl_txt)
        self.assertIn("net.ipv4.conf.all.send_redirects=0", sysctl_txt)
        self.assertIn("net.ipv4.conf.default.accept_redirects=0", sysctl_txt)

        with open(os.path.join(REPO_ROOT, "etc", "systemd", "system", "tailscaled.service.d", "vpn-route.conf"), encoding="utf-8") as f:
            ts_drop = f.read()
        self.assertIn("SKIP_RU_DOWNLOAD=1", ts_drop)

        with open(os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh"), encoding="utf-8") as f:
            vr = f.read()
        for tok in ("pref 5100", "pref 5101", "pref 5102", "--proto '=https'", "--max-filesize 5M", "([89]|[12][0-9]|3[0-2])"):
            self.assertIn(tok, vr)

        with open(os.path.join(REPO_ROOT, "restore.sh"), encoding="utf-8") as f:
            rsh = f.read()
        for tok in ("set -euo pipefail", "tar -tvzf", "--no-same-owner --no-same-permissions", ') || status="not-found"', "chmod 700 /etc/xray"):
            self.assertIn(tok, rsh)

    def test_p2_privacy_parsers_bak_yaml_and_resilience(self):
        # 1) OUI-only sent to api.macvendors.com; network error (None) not cached; TTL/size respected
        seen_ouis = []

        def fake_mv(oui, timeout=3.0):
            seen_ouis.append(oui)
            return None if len(seen_ouis) == 1 else "Acme Corp"

        with mock.patch.dict(bot_ext._vendor_cache, {}, clear=True), \
             mock.patch.object(bot_ext, "_fetch_macvendor_api", side_effect=fake_mv):
            self.assertEqual(bot_ext.lookup_vendor_name("00:11:22:33:44:55"), "")
            self.assertEqual(bot_ext.lookup_vendor_name("00:11:22:66:77:88"), "Acme")
            self.assertEqual(bot_ext.lookup_vendor_name("00:11:22:99:aa:bb"), "Acme")
        self.assertEqual(seen_ouis, ["00:11:22", "00:11:22"])

        # 2) Empty remark must not leak raw server IP/domain into metadata
        js_node = json.dumps({
            "outbounds": [{
                "protocol": "vless",
                "settings": {"vnext": [{"address": "203.0.113.55", "port": 443, "users": [{"id": "11111111-2222-3333-4444-555555555555"}]}]},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "vpn.example.com"}},
            }]
        })
        nodes = bot_ext._extract_xray_json_nodes(js_node)
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0]["remark"], "VLESS node")
        self.assertNotIn("203.0.113.55", nodes[0]["remark"])

        # 3) security=none and RFC1918/loopback/CGNAT/link-local filtered
        bad_uris = (
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.55:443?type=tcp&security=none#NoTls",
            "vless://11111111-2222-3333-4444-555555555555@192.168.1.10:443?type=tcp&security=tls#Lan",
            "vless://11111111-2222-3333-4444-555555555555@100.64.0.5:443?type=tcp&security=tls#Cgnat",
            "vless://11111111-2222-3333-4444-555555555555@127.0.0.1:443?type=tcp&security=tls#Loopback",
        )
        for u in bad_uris:
            self.assertIsNone(bot_ext._parse_vless_uri(u), f"must reject {u}")
        self.assertIsNotNone(bot_ext._parse_vless_uri(
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.55:443?type=tcp&security=tls#Ok"
        ))

        # 4) Control chars rejected in _build_curl_stdin_config and stripped in _sanitize_ctrl
        for bad_u in ("https://sub.example.org/\x07bad", "https://sub.example.org/\x7fbad", "https://sub.example.org/a\nb"):
            with self.assertRaises(ValueError):
                bot_ext._build_curl_stdin_config(bad_u)
        self.assertEqual(bot_ext._sanitize_ctrl("Phone\r\n\x1b[31m\u202eEvil\x00"), "PhoneEvil")

        # 5) _build_agh_ai_dns_yaml keeps list items at the same indent as upstream_dns:
        yaml_zero_ind = (
            "dns:\n"
            "  upstream_dns:\n"
            "  - https://dns.google/dns-query\n"
            "  - https://cloudflare-dns.com/dns-query\n"
            "  bootstrap_dns:\n"
            "  - 77.88.8.8\n"
        )
        with mock.patch.object(bot_ext, "_get_ai_domains", return_value=["gemini.google.com"]):
            y_on = bot_ext._build_agh_ai_dns_yaml(yaml_zero_ind, True)
            y_off = bot_ext._build_agh_ai_dns_yaml(y_on, False)
        self.assertIn("dns.malw.link/dns-query", y_on)
        self.assertIn("https://dns.google/dns-query", y_on)
        self.assertIn("https://cloudflare-dns.com/dns-query", y_on)
        self.assertNotIn("dns.malw.link", y_off)
        self.assertEqual(y_off, yaml_zero_ind)

        # 6) Corrupt meta JSON count/ms/mbps do not crash
        with mock.patch.object(bot_ext, "ai_fast_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_fast_meta", return_value={"remark": "F1", "ms": "bad", "mbps": "bad"}):
            self.assertEqual(bot_ext.ai_fast_summary(), "F1")
        with mock.patch.object(bot_ext, "_load_sub_fingerprint", return_value={"hash": "h", "count": "bad"}), \
             mock.patch.object(bot_ext, "_save_sub_fingerprint"):
            self.assertEqual(bot_ext._save_sub_fingerprint_if_changed("h", 3), ("h", 0))

        # 7) _ai_set_mode_unlocked("dns") fails cleanly when q_dns_all is empty & rolls back vpn_out_ips
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "_agh_has_malw_dns", return_value=False), \
             mock.patch.object(bot_ext, "_sync_vpn_out_ips", return_value=(False, "no dns")):
            ok_vo, err_vo = bot_ext._ai_set_mode_unlocked("dns")
        self.assertFalse(ok_vo)
        self.assertIn("no dns", err_vo)

        # 8) ai_install_best_candidate preserves OLD config in config.json.bak
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = os.path.join(tmpdir, "config.json")
            bak_path = cfg_path + ".bak"
            best_meta = os.path.join(tmpdir, "best.json")
            with open(os.path.join(REPO_ROOT, "etc", "xray", "config.example.json"), encoding="utf-8") as f:
                old_cfg = json.load(f)
            old_cfg["outbounds"][0]["settings"]["vnext"][0]["address"] = "198.51.100.1"
            old_text = json.dumps(old_cfg, indent=2, ensure_ascii=False) + "\n"
            with open(cfg_path, "w", encoding="utf-8") as f:
                f.write(old_text)
            cand_file = os.path.join(tmpdir, "cands.json")
            new_ob = json.loads(json.dumps(old_cfg["outbounds"][0]))
            new_ob["settings"]["vnext"][0]["address"] = "203.0.113.2"
            with open(cand_file, "w", encoding="utf-8") as f:
                json.dump({"ts": time.time(), "candidates": [{"idx": 1, "remark": "NewNode", "outbound": new_ob}], "tg_candidates": []}, f)

            def _w(p, c, **_k):
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(c)

            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "AI_BEST_META_FILE", best_meta), \
                 mock.patch.object(bot_ext, "AI_SCAN_CANDIDATES_FILE", cand_file), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
                 mock.patch.object(bot_ext, "_validate_xray_cfg_text", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "_sync_ai_mangle_direct", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "_sync_ai_nat_redirect", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "_update_agh_ai_dns", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_w), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
                ok_inst, _ = bot_ext.ai_install_best_candidate(1)
            self.assertTrue(ok_inst)
            with open(bak_path, encoding="utf-8") as f:
                bak_txt = f.read()
            self.assertIn("198.51.100.1", bak_txt)
            self.assertNotIn("203.0.113.2", bak_txt)

    def test_p2_tg_bot_edit_429_pause_ag_and_pi_dash_fixes(self):
        # 1) edit_msg on 429 must NOT fallback to msg()
        with mock.patch.object(tg_bot, "api", return_value={"ok": False, "error_code": 429, "description": "Too Many Requests"}), \
             mock.patch.object(tg_bot, "msg") as m_msg:
            tg_bot.edit_msg(42, "hello")
        m_msg.assert_not_called()

        # 2) _nat_pause_insert_pos returns None when BYPASS_MAC_DNS is missing -> pause_ag refuses (never pos 1)
        with mock.patch.object(bot_ext, "_run_out", return_value="-A PREROUTING -i eth0 -p udp --dport 53 -j REDIRECT --to-ports 53\n"):
            self.assertIsNone(tg_bot._nat_pause_insert_pos())
        with mock.patch.object(bot_ext, "_lan_if_name", return_value="eth0"), \
             mock.patch.object(bot_ext, "_run_out", return_value="-A PREROUTING -i eth0 -p udp --dport 53 -j REDIRECT --to-ports 53\n"), \
             mock.patch.object(tg_bot.subprocess, "run", return_value=mock.Mock(returncode=1, stderr="")), \
             mock.patch.object(tg_bot, "edit_msg") as m_ed:
            self.assertFalse(tg_bot.pause_ag(300, mid=10))
        m_ed.assert_called_once()
        self.assertIn("BYPASS_MAC_DNS", m_ed.call_args[0][1])

        # 3) _nat_pause_insert_pos inserts strictly after BYPASS_MAC_DNS with -i lan_if
        ipt_cmds = []

        def fake_ipt(cmd, **kw):
            ipt_cmds.append(cmd)
            if "-C" in cmd:
                return mock.Mock(returncode=1, stderr="")
            return mock.Mock(returncode=0, stderr="")

        with mock.patch.object(bot_ext, "_lan_if_name", return_value="eth0"), \
             mock.patch.object(bot_ext, "_run_out", return_value="-A PREROUTING -i eth0 -j BYPASS_MAC_DNS\n-A PREROUTING -i eth0 -p udp --dport 53 -j REDIRECT --to-ports 53\n"), \
             mock.patch.object(tg_bot.subprocess, "run", side_effect=fake_ipt):
            ok_p, _ = tg_bot._ensure_ag_pause_iptables()
        self.assertTrue(ok_p)
        ins_cmds = [c for c in ipt_cmds if "-I" in c]
        self.assertEqual(len(ins_cmds), 2)
        for c in ins_cmds:
            self.assertEqual(c[c.index("-I") + 2], "2")
            self.assertIn("-i", c)
            self.assertIn("eth0", c)

        # 4) _is_ascii_digits rejects Unicode superscript digits
        self.assertFalse(tg_bot._is_ascii_digits("²"))
        self.assertTrue(tg_bot._is_ascii_digits("12"))

        # 5) _guard_wg_step throttles wg_ok() during auto_waiting
        wg_state = tg_bot._new_wg_guard_state()
        wg_state["auto_since"] = 100.0
        wg_state["auto_down_ticks"] = 1
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "xray_all_is_auto", return_value=True), \
             mock.patch.object(bot_ext, "gateway_ok", return_value=True), \
             mock.patch.object(bot_ext, "wg_ok", side_effect=AssertionError("should be throttled")):
            self.assertEqual(tg_bot._guard_wg_step(wg_state, 120.0, notify_fn=lambda *a, **k: None), "auto_waiting")
        self.assertEqual(wg_state["auto_down_ticks"], 2)

        # 6) pi-dash /api calls _read_mem_metrics once and not get_mem()
        with pi_dash._cache_lock:
            pi_dash._cache["ts"] = time.monotonic()
        with mock.patch.object(pi_dash, "get_temp", return_value=45.0), \
             mock.patch.object(pi_dash, "get_uptime", return_value="1 ч"), \
             mock.patch.object(pi_dash, "get_mem", side_effect=AssertionError("double meminfo read")), \
             mock.patch.object(pi_dash, "_read_mem_metrics", return_value=(415, 50, 200, 100, 215, 414, 10, 404, 51.8)) as m_mm, \
             mock.patch.object(pi_dash, "get_conntrack", return_value="10"):
            snap = pi_dash.dat()
        self.assertEqual(snap["mu"], "215")
        m_mm.assert_called_once()

        # 7) pi-dash POST /routes passes SKIP_RU_DOWNLOAD=1 and POST /dns waits for port 53
        hdr = {"Host": "192.168.0.2:8888", "X-Auth-Token": os.environ["DASH_PIN"]}
        with mock.patch.object(pi_dash, "_run_bg_action") as m_bg:
            hr = self._mk_handler("POST", "/routes", headers=hdr)
            hr.do_POST()
            hd = self._mk_handler("POST", "/dns", headers=hdr)
            hd.do_POST()
        self.assertEqual(hr._status, 204)
        self.assertEqual(hd._status, 204)
        self.assertEqual(m_bg.call_args_list[0].kwargs.get("extra_env"), {"SKIP_RU_DOWNLOAD": "1"})
        self.assertTrue(m_bg.call_args_list[1].kwargs.get("wait_agh_53"))

        # 8) vpn-route.sh checks MALW_IPS octets and scopes pause DNAT to $LAN_IF
        with open(os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh"), encoding="utf-8") as f:
            vr = f.read()
        self.assertIn('$1<=255 && $2<=255 && $3<=255 && $4<=255', vr)
        self.assertIn('[ "${SKIP_RU_DOWNLOAD:-0}" != "1" ]', vr)
        self.assertIn('PREROUTING -i "$LAN_IF" -p udp --dport 53 -j DNAT --to-destination 8.8.8.8:53', vr)



if __name__ == "__main__":
    unittest.main()
