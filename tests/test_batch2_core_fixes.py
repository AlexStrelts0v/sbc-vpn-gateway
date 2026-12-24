import errno
import importlib.util
import io
import json
import os
import pathlib
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

import bot_ext  # noqa: E402


def _load_tg_bot():
    spec = importlib.util.spec_from_file_location("tg_bot_b2", os.path.join(OPT_DIR, "tg-bot.py"))
    mod = importlib.util.module_from_spec(spec)
    with mock.patch.dict(os.environ, {"TG_BOT_TOKEN": "123:TEST", "TG_ADMIN_ID": "999"}):
        spec.loader.exec_module(mod)
    return mod


tg_bot = _load_tg_bot()


class TestBatch2TgBotCoreFixes(unittest.TestCase):
    def _cq(self, data, mid=50):
        return {
            "id": "cq1",
            "from": {"id": tg_bot.ADM},
            "data": data,
            "message": {"message_id": mid, "chat": {"id": tg_bot.ADM}},
        }

    def test_ctl_locks_released_when_heavy_returns_false(self):
        notified = []
        with mock.patch.object(tg_bot, "_heavy", return_value=False), \
             mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, **_k: notified.append(t)), \
             mock.patch.object(tg_bot, "msg", side_effect=lambda t, **_k: notified.append(t) or 77), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"):
            self.assertFalse(tg_bot._run_backup_bg(notify_busy=notified.append))
            self.assertFalse(tg_bot._ctl_backup_lock.locked())

            cases = [
                ("wg:prof:go:home-de", tg_bot._ctl_wg_profile_lock),
                ("p2p:toggle", tg_bot._ctl_p2p_lock),
                ("vpn:xall:toggle", tg_bot._ctl_xray_all_lock),
                ("svc:restart:xray-ai", tg_bot._ctl_svc_lock),
                ("rb:do:wg", tg_bot._ctl_rollback_lock),
                ("vpn:restart", tg_bot._ctl_restart_lock),
                ("ag:flush", tg_bot._ctl_dns_lock),
                ("ag:pause:900", tg_bot._ctl_ag_pause_lock),
                ("ag:resume", tg_bot._ctl_ag_pause_lock),
                ("ag:resume:mgr", tg_bot._ctl_ag_pause_lock),
            ]
            for cb, lock in cases:
                tg_bot.handle_callback(self._cq(cb))
                self.assertFalse(lock.locked(), f"Lock leaked for callback {cb}")

            tg_bot.handle_text("всё через xray")
            self.assertFalse(tg_bot._ctl_xray_all_lock.locked())
            tg_bot.handle_text("штатный режим")
            self.assertFalse(tg_bot._ctl_xray_all_lock.locked())
            tg_bot.handle_text("сброс dns")
            self.assertFalse(tg_bot._ctl_dns_lock.locked())
        self.assertTrue(any("переполнена" in str(x) for x in notified))

    def test_handle_document_has_no_nested_heavy_call(self):
        fake_resp = mock.Mock(status=200)
        fake_resp.read.return_value = b"[Interface]\nPrivateKey = A\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = B\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n"
        fake_conn = mock.Mock()
        fake_conn.sock = mock.Mock()
        fake_conn.getresponse.return_value = fake_resp

        with mock.patch.object(tg_bot, "api", return_value={"ok": True, "result": {"file_path": "documents/wg0.conf"}}), \
             mock.patch.object(tg_bot, "_open_tg_conn", return_value=fake_conn), \
             mock.patch.object(tg_bot, "msg", return_value=10), \
             mock.patch.object(tg_bot, "edit_msg"), \
             mock.patch.object(tg_bot, "_heavy") as m_heavy, \
             mock.patch.object(bot_ext, "wg_save_profile", return_value=(True, "ok")) as m_save, \
             mock.patch.object(bot_ext, "swap_wg") as m_swap:
            tg_bot.handle_document({"file_id": "f1", "file_size": 100}, caption="профиль nl")
            m_save.assert_called_once()
            m_heavy.assert_not_called()

            tg_bot.handle_document({"file_id": "f2", "file_size": 100}, caption="")
            m_swap.assert_called_once()
            m_heavy.assert_not_called()

    def test_resume_ag_false_handled_in_callback_and_ipc(self):
        edits = []
        with mock.patch.object(tg_bot, "resume_ag", return_value=False), \
             mock.patch.object(tg_bot, "manage_menu_data", return_value=("MGR", [])), \
             mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg", side_effect=lambda mid, t, **_k: edits.append(t)), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a) or True), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"):
            tg_bot.handle_callback(self._cq("ag:resume:mgr"))
        self.assertTrue(edits)
        self.assertNotIn("снова включена", edits[-1])
        self.assertIn("Не удалось снять", edits[-1])

        with mock.patch.object(tg_bot, "resume_ag", return_value=False), \
             mock.patch.object(tg_bot, "_notify_ag_pause_bg") as m_notify:
            code, body = tg_bot._handle_ctl_payload({"action": "ag_pause", "minutes": 0})
        self.assertEqual(code, 500)
        self.assertFalse(body["ok"])
        self.assertNotIn("включена", body["info"])
        m_notify.assert_not_called()

    def test_ag_pause_timer_resets_flag_and_rejects_inf(self):
        with tg_bot._ag_pause_cv:
            tg_bot.ag_pause_until = 0
            tg_bot.ag_pause_until_mono = 0.0
            tg_bot._ag_pause_timer_alive = True
        tg_bot._ag_resume_timer_worker()
        with tg_bot._ag_pause_cv:
            self.assertFalse(tg_bot._ag_pause_timer_alive)

        with tempfile.TemporaryDirectory() as td:
            pfile = os.path.join(td, "ag-pause.ts")
            with open(pfile, "w", encoding="utf-8") as f:
                f.write("inf\n")
            with mock.patch.object(tg_bot, "AG_PAUSE_FILE", pfile), \
                 mock.patch.object(tg_bot, "_has_ag_pause_rules", return_value=False), \
                 mock.patch.object(tg_bot, "resume_ag") as m_res, \
                 mock.patch.object(tg_bot, "_spawn_ag_resume_timer") as m_spawn:
                tg_bot._init_ag_pause()
            m_spawn.assert_not_called()
            m_res.assert_called_once_with(notify=False)

    def test_ag_pause_caps_huge_value_to_86400(self):
        with tempfile.TemporaryDirectory() as td:
            pfile = os.path.join(td, "ag-pause.ts")
            with open(pfile, "w", encoding="utf-8") as f:
                f.write(str(time.time() + 10_000_000))
            with mock.patch.object(tg_bot, "AG_PAUSE_FILE", pfile), \
                 mock.patch.object(tg_bot, "_ensure_ag_pause_iptables", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(tg_bot, "_spawn_ag_resume_timer") as m_spawn:
                tg_bot._init_ag_pause()
            m_spawn.assert_called_once()
            self.assertLessEqual(tg_bot._ag_pause_remaining_sec(), 86400)

    def test_devices_menu_data_tolerates_ipv6_and_invalid_ip(self):
        fake_devs = [
            {"mac": "aa:bb:cc:dd:ee:01", "ip": "fe80::1", "name": "IPv6Dev", "online": True, "bypass": False},
            {"mac": "aa:bb:cc:dd:ee:02", "ip": "not-an-ip", "name": "BadDev", "online": True, "bypass": True},
            {"mac": "aa:bb:cc:dd:ee:03", "ip": "192.168.0.10", "name": "PC", "online": True, "bypass": False},
        ]
        with mock.patch.object(bot_ext, "get_dhcp_enabled", return_value=True), \
             mock.patch.object(bot_ext, "get_lan_devices", return_value=fake_devs):
            txt, btns = tg_bot.devices_menu_data(page=1)
        self.assertIn("IPv6Dev", txt)
        self.assertIn("BadDev", txt)
        self.assertIn("PC", txt)
        self.assertTrue(btns)

    def test_ctl_send_reply_truncates_profiles_keeping_keys(self):
        sent = bytearray()
        fake_conn = mock.Mock()
        fake_conn.sendall.side_effect = lambda data: sent.extend(data)
        many = [f"profile-{i:03d}-longname" for i in range(400)]
        tg_bot._ctl_send_reply(fake_conn, 200, {"ok": True, "active": "profile-001", "profiles": many})
        self.assertLessEqual(len(sent), bot_ext.CTL_MAX_LINE_BYTES)
        parsed = json.loads(sent.decode("utf-8"))
        self.assertEqual(parsed["status"], 200)
        body = parsed["body"]
        self.assertEqual(body["active"], "profile-001")
        self.assertIsInstance(body["profiles"], list)
        self.assertTrue(body.get("profiles_truncated"))
        self.assertGreater(len(body["profiles"]), 0)

    def test_file_path_regex_rejects_bad_chars(self):
        with mock.patch.object(tg_bot, "api", return_value={"ok": True, "result": {"file_path": "documents/a?b=1"}}), \
             mock.patch.object(tg_bot, "msg") as m_msg, \
             mock.patch.object(tg_bot, "_open_tg_conn") as m_open:
            tg_bot.handle_document({"file_id": "f1", "file_size": 100})
        m_open.assert_not_called()
        m_msg.assert_called_once()
        self.assertIn("Некорректный путь", m_msg.call_args[0][0])

    def test_edit_msg_hub_multichunk_plaintext_fallback_keeps_only_last_chunk(self):
        sent_mids = iter([101, 102, 103])
        dl_calls = []
        hub_sets = []

        def fake_api(method, payload=None):
            if method == "editMessageText":
                if (payload or {}).get("parse_mode") == "HTML":
                    return {"ok": False, "error_code": 400, "description": "Bad Request: can't parse entities"}
                return {"ok": False, "error_code": 400, "description": "Bad Request: message to edit not found"}
            if method == "sendMessage":
                return {"ok": True, "result": {"message_id": next(sent_mids)}}
            return {"ok": True}

        with mock.patch.object(tg_bot, "_is_hub_mid", return_value=True), \
             mock.patch.object(bot_ext, "_split_tg_chunks", return_value=["c1", "c2", "c3"]), \
             mock.patch.object(tg_bot, "api", side_effect=fake_api), \
             mock.patch.object(tg_bot, "dl", side_effect=lambda mid, **_k: dl_calls.append(mid)), \
             mock.patch.object(tg_bot, "cancel_dl"), \
             mock.patch.object(tg_bot, "_set_hub_mid", side_effect=hub_sets.append), \
             mock.patch.object(bot_ext, "remove_tg_alerts"):
            tg_bot.edit_msg(55, "dummy", inline_kb=[[{"text": "ok", "callback_data": "x"}]])
        self.assertEqual(dl_calls, [101, 102])
        self.assertEqual(hub_sets, [103])


class TestBatch2BotExtCoreFixes(unittest.TestCase):
    def test_probe_chatgpt_streams_and_kills_over_limit(self):
        big_data = b"HTTP/1.1 200 OK\r\n\r\n" + (b"x" * 200000)

        class _FakeProc:
            def __init__(self):
                self.stdout = io.BytesIO(big_data)
                self.killed = False

            def kill(self):
                self.killed = True

            def wait(self, timeout=None):
                return -9 if self.killed else 0

        fp = _FakeProc()
        with mock.patch.object(bot_ext.sp, "Popen", return_value=fp):
            res = bot_ext._probe_chatgpt(timeout=5)
        self.assertTrue(fp.killed)
        self.assertEqual(res["code"], "200")
        self.assertTrue(res["ok"])

    def test_backup_streams_without_multipart_body_and_handles_missing_crontab(self):
        sent = bytearray()
        fake_conn = mock.Mock()
        fake_conn.send.side_effect = lambda d: sent.extend(d)
        fake_conn.getresponse.return_value = mock.Mock(status=200, read=lambda *a: b'{"ok":true}')

        def fake_run(cmd, **_kw):
            if cmd[:2] == ["crontab", "-l"]:
                raise FileNotFoundError("crontab missing")
            if cmd[0] == "tar":
                with open(cmd[2], "wb") as f:
                    f.write(b"ARCHIVE-DATA")
                return mock.Mock(returncode=0, stdout="", stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmpdir, \
             mock.patch("tempfile.TemporaryDirectory", return_value=mock.MagicMock(__enter__=lambda s: tmpdir, __exit__=lambda s, *a: False)), \
             mock.patch("os.path.exists", side_effect=lambda p: p == "/etc/sysctl.d/98-low-mem.conf"), \
             mock.patch("glob.glob", return_value=[]), \
             mock.patch.object(bot_ext.sp, "run", side_effect=fake_run), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext, "_open_tg_https_conn", return_value=fake_conn):
            self.assertTrue(bot_ext.backup(tok="123:TOK", adm="999"))
            self.assertFalse(os.path.exists(os.path.join(tmpdir, "multipart.body")))
        self.assertIn(b"ARCHIVE-DATA", bytes(sent))

    def test_dump_conntrack_flows_caps_and_recomputes_timeout(self):
        timeouts_seen = []
        fake_sock = mock.Mock()
        fake_sock.settimeout.side_effect = lambda t: timeouts_seen.append(t)
        calls = [0]

        def fake_recv(_n):
            calls[0] += 1
            if calls[0] <= 2:
                return b"chunk"
            raise OSError(errno.ENOBUFS, "No buffer space")

        fake_sock.recv.side_effect = fake_recv
        many = [("192.168.0.10", 6, 443)] * 5000
        with mock.patch.object(bot_ext.socket, "AF_NETLINK", 16, create=True), \
             mock.patch.object(bot_ext.socket, "socket", return_value=fake_sock), \
             mock.patch.object(bot_ext, "_parse_conntrack_netlink_msgs", return_value=(many, False)):
            flows = bot_ext._dump_conntrack_flows(timeout=1.5)
        self.assertEqual(len(flows), bot_ext._CONNTRACK_MAX_FLOWS)
        self.assertGreaterEqual(len(timeouts_seen), 2)

    def test_wg_switch_profile_rolls_back_on_wg_ok_failure_and_forbids_ipv6_endpoint(self):
        good_prof = (
            "[Interface]\nPrivateKey = " + ("A" * 42 + "A=") + "\nAddress = 10.0.0.2/32\n"
            "[Peer]\nPublicKey = " + ("B" * 42 + "B=") + "\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0\n"
        )
        v6_ep_prof = good_prof.replace("203.0.113.10:51820", "[2001:db8::1]:51820")
        self.assertIn("IPv6", bot_ext._validate_wg_profile_strict(v6_ep_prof))

        with tempfile.TemporaryDirectory() as td:
            pdir = os.path.join(td, "profiles")
            os.makedirs(pdir)
            wg_conf = os.path.join(td, "wg0.conf")
            name_file = os.path.join(td, "wg-profile.name")
            with open(wg_conf, "w", encoding="utf-8") as f:
                f.write("OLD_WG_CONF\n")
            with open(name_file, "w", encoding="utf-8") as f:
                f.write("oldprof\n")
            with open(os.path.join(pdir, "de.conf"), "w", encoding="utf-8") as f:
                f.write(good_prof)

            with mock.patch.object(bot_ext, "WG_PROFILES_DIR", pdir), \
                 mock.patch.object(bot_ext, "WG_CONF", wg_conf), \
                 mock.patch.object(bot_ext, "WG_PROFILE_NAME_FILE", name_file), \
                 mock.patch.object(bot_ext, "_wg_ok_unlocked", return_value=False), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
                ok, err = bot_ext.wg_switch_profile("de")
            self.assertFalse(ok)
            self.assertIn("откат", err)
            with open(wg_conf, encoding="utf-8") as f:
                self.assertEqual(f.read(), "OLD_WG_CONF\n")
            with open(name_file, encoding="utf-8") as f:
                self.assertEqual(f.read().strip(), "oldprof")

    def test_wg_switch_profile_uses_o_nofollow(self):
        good_prof = (
            "[Interface]\nPrivateKey = " + ("A" * 42 + "A=") + "\nAddress = 10.0.0.2/32\n"
            "[Peer]\nPublicKey = " + ("B" * 42 + "B=") + "\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0\n"
        )
        seen_flags = []
        real_open = os.open

        def spy_open(path, flags, *args, **kwargs):
            if str(path).endswith("nl.conf"):
                seen_flags.append(flags)
                flags = flags & ~0x20000
            return real_open(path, flags, *args, **kwargs)

        with tempfile.TemporaryDirectory() as td:
            pdir = os.path.join(td, "profiles")
            os.makedirs(pdir)
            wg_conf = os.path.join(td, "wg0.conf")
            name_file = os.path.join(td, "wg-profile.name")
            with open(os.path.join(pdir, "nl.conf"), "w", encoding="utf-8") as f:
                f.write(good_prof)
            with mock.patch.object(bot_ext, "WG_PROFILES_DIR", pdir), \
                 mock.patch.object(bot_ext, "WG_CONF", wg_conf), \
                 mock.patch.object(bot_ext, "WG_PROFILE_NAME_FILE", name_file), \
                 mock.patch.object(bot_ext, "_wg_ok_unlocked", return_value=True), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")), \
                 mock.patch.object(os, "O_NOFOLLOW", 0x20000, create=True), \
                 mock.patch("os.open", side_effect=spy_open):
                ok, _ = bot_ext.wg_switch_profile("nl")
        self.assertTrue(ok)
        self.assertTrue(seen_flags and (seen_flags[0] & 0x20000))

    def test_fetch_sub_text_normalizes_trailing_dot_for_resolve(self):
        seen_stdin = []
        seen_cmds = []

        def fake_run_bounded(cmd, stdin_text, max_bytes=0, timeout=0):
            seen_cmds.append(cmd)
            seen_stdin.append(stdin_text)
            return 0, "HTTP/1.1 200 OK\r\n\r\nvless://ok", ""

        with mock.patch.object(bot_ext, "_check_sub_dns_not_private", return_value=(True, "93.184.216.34", "")), \
             mock.patch.object(bot_ext, "_run_curl_sub_bounded", side_effect=fake_run_bounded):
            ok, body = bot_ext._fetch_sub_text("https://sub.example.org./list")
        self.assertTrue(ok)
        self.assertIn("sub.example.org:443:93.184.216.34", seen_cmds[0])
        self.assertIn("https://sub.example.org/list", seen_stdin[0])
        self.assertNotIn("sub.example.org./", seen_stdin[0])

    def test_devices_json_no_corrupt_backup_on_oserror_or_bad_int(self):
        with tempfile.TemporaryDirectory() as td:
            dpath = os.path.join(td, "devices.json")
            with open(dpath, "w", encoding="utf-8") as f:
                json.dump({"aa:bb:cc:dd:ee:11": {"name": "TV", "first_seen": "oops", "last_seen": "bad", "last_alert": "nan"}}, f)
            with mock.patch.object(bot_ext, "DEVICES_JSON", dpath):
                dv = bot_ext._load_devices_unlocked()
            self.assertIn("aa:bb:cc:dd:ee:11", dv)
            self.assertFalse(os.path.exists(dpath + ".corrupt"))

            with mock.patch.object(bot_ext, "DEVICES_JSON", dpath), \
                 mock.patch("builtins.open", side_effect=PermissionError("denied")):
                self.assertEqual(bot_ext._load_devices_unlocked(), {})
            self.assertFalse(os.path.exists(dpath + ".corrupt"))

            with open(dpath, "w", encoding="utf-8") as f:
                f.write("{broken")
            with mock.patch.object(bot_ext, "DEVICES_JSON", dpath):
                self.assertEqual(bot_ext._load_devices_unlocked(), {})
            self.assertTrue(os.path.exists(dpath + ".corrupt"))

    def test_isp_direct_ok_skips_host_when_bindtodevice_fails(self):
        fake_sock = mock.Mock()
        fake_sock.setsockopt.side_effect = OSError(errno.ENODEV, "no such device")
        with mock.patch.object(bot_ext.sys, "platform", "linux"), \
             mock.patch.object(bot_ext.socket, "SO_BINDTODEVICE", 25, create=True), \
             mock.patch.object(bot_ext, "_lan_if_name", return_value="eth0"), \
             mock.patch.object(bot_ext.socket, "socket", return_value=fake_sock):
            ok = bot_ext.isp_direct_ok(timeout=1.0)
        self.assertFalse(ok)
        fake_sock.connect.assert_not_called()

    def test_redact_sub_secrets_masks_preshared_key(self):
        raw = "PresharedKey = SUPERSECRETPSK123456=\nPrivateKey = SUPERSECRETPRIV="
        red = bot_ext._redact_sub_secrets(raw)
        self.assertNotIn("SUPERSECRETPSK123456=", red)
        self.assertNotIn("SUPERSECRETPRIV=", red)
        self.assertIn("PresharedKey = <secret>", red)
        self.assertIn("PrivateKey = <secret>", red)

    def test_ai_fast_exists_distinguishes_corrupt_json(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_p = os.path.join(td, "config.json")
            with open(cfg_p, "w", encoding="utf-8") as f:
                f.write("{corrupt")
            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_p):
                self.assertIsNone(bot_ext.ai_fast_exists())
            with open(cfg_p, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "outbounds": [
                            {
                                "tag": "best",
                                "protocol": "vless",
                                "settings": {
                                    "vnext": [
                                        {
                                            "address": "203.0.113.10",
                                            "port": 443,
                                            "users": [{"id": "11111111-2222-3333-4444-555555555555"}],
                                        }
                                    ]
                                },
                            }
                        ]
                    },
                    f,
                )
            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_p):
                self.assertIs(bot_ext.ai_fast_exists(), False)

    def test_wg_switch_profile_uses_flush_only_not_conntrack_F(self):
        good_prof = (
            "[Interface]\nPrivateKey = " + ("A" * 42 + "A=") + "\nAddress = 10.0.0.2/32\n"
            "[Peer]\nPublicKey = " + ("B" * 42 + "B=") + "\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0\n"
        )
        seen_cmds = []

        def fake_run(cmd, **kw):
            seen_cmds.append((cmd, kw.get("timeout")))
            return mock.Mock(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as td:
            pdir = os.path.join(td, "profiles")
            os.makedirs(pdir)
            wg_conf = os.path.join(td, "wg0.conf")
            name_file = os.path.join(td, "wg-profile.name")
            with open(os.path.join(pdir, "nl.conf"), "w", encoding="utf-8") as f:
                f.write(good_prof)
            with mock.patch.object(bot_ext, "WG_PROFILES_DIR", pdir), \
                 mock.patch.object(bot_ext, "WG_CONF", wg_conf), \
                 mock.patch.object(bot_ext, "WG_PROFILE_NAME_FILE", name_file), \
                 mock.patch.object(bot_ext, "_wg_ok_unlocked", return_value=True), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
                ok, _ = bot_ext.wg_switch_profile("nl")
        self.assertTrue(ok)
        self.assertNotIn(["conntrack", "-F"], [c for c, _ in seen_cmds])
        self.assertIn((["/etc/wireguard/vpn-route.sh", "--flush-only"], 20), seen_cmds)

        # Rollback if --flush-only fails
        with tempfile.TemporaryDirectory() as td:
            pdir = os.path.join(td, "profiles")
            os.makedirs(pdir)
            wg_conf = os.path.join(td, "wg0.conf")
            name_file = os.path.join(td, "wg-profile.name")
            with open(wg_conf, "w", encoding="utf-8") as f:
                f.write("PREV_WG\n")
            with open(os.path.join(pdir, "nl.conf"), "w", encoding="utf-8") as f:
                f.write(good_prof)

            def fake_fail_flush(cmd, **kw):
                if cmd == ["/etc/wireguard/vpn-route.sh", "--flush-only"]:
                    return mock.Mock(returncode=1, stdout="", stderr="flush err")
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(bot_ext, "WG_PROFILES_DIR", pdir), \
                 mock.patch.object(bot_ext, "WG_CONF", wg_conf), \
                 mock.patch.object(bot_ext, "WG_PROFILE_NAME_FILE", name_file), \
                 mock.patch.object(bot_ext, "_wg_ok_unlocked", return_value=True), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_fail_flush):
                ok, err = bot_ext.wg_switch_profile("nl")
            self.assertFalse(ok)
            self.assertIn("--flush-only", err)
            with open(wg_conf, encoding="utf-8") as f:
                self.assertEqual(f.read(), "PREV_WG\n")

    def test_vpn_route_flush_only_flag_contract(self):
        vr_path = os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh")
        with open(vr_path, encoding="utf-8", newline="") as f:
            vr = f.read()
        self.assertNotIn("\r\n", vr)
        self.assertIn("--flush-only) FLUSH_ONLY=1 ;;", vr)
        self.assertIn('if [ "$FLUSH_ONLY" -eq 0 ]; then', vr)
        flock_pos = vr.index("flock -x 9")
        flush_only_block = 'if [ "$FLUSH_ONLY" -eq 1 ]; then\n    flush_transit_conntrack\n    exit 0\nfi'
        self.assertIn(flush_only_block, vr)
        self.assertLess(flock_pos, vr.index(flush_only_block))
        self.assertLess(vr.index(flush_only_block), vr.index('UPDATE_RU_ZONE:-0'))

    def test_xray_all_set_mode_uses_30s_vpn_route_timeout(self):
        vr_timeouts = []

        def fake_run(cmd, **kw):
            if cmd == ["/etc/wireguard/vpn-route.sh"]:
                vr_timeouts.append(kw.get("timeout"))
            return mock.Mock(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as td:
            cfg_p = os.path.join(td, "config.json")
            flag_p = os.path.join(td, "xray-all.flag")
            auto_p = os.path.join(td, "xray-all-auto.flag")
            with open(cfg_p, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "outbounds": [
                            {
                                "tag": "best",
                                "protocol": "vless",
                                "settings": {
                                    "vnext": [
                                        {
                                            "address": "203.0.113.10",
                                            "port": 443,
                                            "users": [{"id": "11111111-2222-3333-4444-555555555555"}],
                                        }
                                    ]
                                },
                            }
                        ]
                    },
                    f,
                )
            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_p), \
                 mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag_p), \
                 mock.patch.object(bot_ext, "XRAY_ALL_AUTO_FLAG", auto_p), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_sync_xray_observatory_unlocked", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext, "_fsync_dir"), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
                ok, _ = bot_ext.xray_all_set_mode(True)
        self.assertTrue(ok)
        self.assertEqual(vr_timeouts, [30])


if __name__ == "__main__":
    unittest.main()
