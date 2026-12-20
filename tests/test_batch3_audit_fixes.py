import copy
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

os.environ.setdefault("TG_BOT_TOKEN", "123456:TEST_TOKEN")
os.environ.setdefault("TG_ADMIN_ID", "99999999")
os.environ.setdefault("DASH_PIN", "1234")

import bot_ext  # noqa: E402


def _load_mod(name, filename):
    path = os.path.join(OPT_DIR, filename)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tg_bot = _load_mod("tg_bot_b3_mod", "tg-bot.py")
pi_dash = _load_mod("pi_dash_b3_mod", "pi-dash.py")


class _FakeConn:
    def __init__(self, via_proxy, fail_on_post=False, resp_body='{"ok":true,"result":[]}'):
        self._via_proxy = via_proxy
        self.fail_on_post = fail_on_post
        self.resp_body = resp_body
        self.sock = mock.Mock()
        self.timeout = None

    def close(self):
        self.sock = None

    def request(self, method, path, body=None, headers=None):
        if self.fail_on_post:
            raise OSError("idle pool disconnect")

    def getresponse(self):
        resp = mock.Mock()
        resp.status = 200
        resp.will_close = False
        resp.read.return_value = self.resp_body.encode("utf-8")
        return resp


class TestBatch3BotExtDurabilityAndRouting(unittest.TestCase):
    def test_atomic_write_real_fs_and_fsync_order(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            target = os.path.join(tmpdir, "cfg.json")
            bot_ext._atomic_write(target, "first\n", mode=0o600, root_own=False)
            bot_ext._atomic_write(target, "second\n", mode=0o600, root_own=False)
            with open(target, encoding="utf-8") as f:
                self.assertEqual(f.read(), "second\n")
            if os.name != "nt":
                self.assertEqual(os.stat(target).st_mode & 0o777, 0o600)
            leftovers = [n for n in os.listdir(tmpdir) if n.startswith(".tmp-")]
            self.assertEqual(leftovers, [])

            # Trace real _atomic_write call ordering: fsync(file) -> os.replace -> fsync(dir)
            events = []
            real_open = os.open
            real_close = os.close
            real_fsync = os.fsync
            real_replace = os.replace
            dummy_dir_fd = 987654

            def traced_open(path, flags, *args, **kwargs):
                if os.path.abspath(path) == os.path.abspath(tmpdir) and flags == os.O_RDONLY:
                    try:
                        return real_open(path, flags, *args, **kwargs)
                    except OSError:
                        return dummy_dir_fd
                return real_open(path, flags, *args, **kwargs)

            def traced_close(fd):
                if fd == dummy_dir_fd:
                    events.append(("close_dir", fd))
                    return None
                return real_close(fd)

            def traced_fsync(fd):
                if fd == dummy_dir_fd:
                    events.append(("fsync_dir", fd))
                    return None
                kind = "fsync_dir" if ("replace", os.path.abspath(target)) in events else "fsync_file"
                events.append((kind, fd))
                return real_fsync(fd)

            def traced_replace(src, dst):
                events.append(("replace", os.path.abspath(dst)))
                return real_replace(src, dst)

            with mock.patch("os.open", side_effect=traced_open), \
                 mock.patch("os.close", side_effect=traced_close), \
                 mock.patch("os.fsync", side_effect=traced_fsync), \
                 mock.patch("os.replace", side_effect=traced_replace):
                bot_ext._atomic_write(target, "third\n", mode=0o600, root_own=False)

            with open(target, encoding="utf-8") as f:
                self.assertEqual(f.read(), "third\n")
            tags = [e[0] for e in events]
            self.assertIn("fsync_file", tags)
            self.assertIn("replace", tags)
            self.assertIn("fsync_dir", tags)
            self.assertLess(tags.index("fsync_file"), tags.index("replace"))
            self.assertLess(tags.index("replace"), tags.index("fsync_dir"))

    def test_apply_ip_route_never_touches_table_main(self):
        cmds = []

        def fake_run(cmd, **_kw):
            cmds.append(cmd)
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
            bot_ext._apply_ip_route("203.0.113.5", "впн")
            bot_ext._apply_ip_route("203.0.113.5", "мимо")
            bot_ext._apply_ip_route("203.0.113.5", "del")

        self.assertFalse(any(c[:2] == ["ip", "route"] for c in cmds))
        self.assertIn(["ipset", "add", "vpn_ips", "203.0.113.5", "-exist"], cmds)
        self.assertIn(["ipset", "add", "ru_ips", "203.0.113.5", "-exist"], cmds)

    def test_ai_watchdog_skips_malw_under_xray_all_and_xray_all_disables_dns(self):
        fail_probe = {"google_ok": False, "google_ru": True, "google_captcha": False, "nb_code": "302", "gem_code": "200"}
        sent = []
        with mock.patch.object(bot_ext, "ai_get_mode", return_value="best"), \
             mock.patch.object(bot_ext, "ai_best_label", return_value="NL"), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True), \
             mock.patch.object(bot_ext, "probe_node_quality", return_value=copy.deepcopy(fail_probe)), \
             mock.patch.object(bot_ext, "ai_set_mode") as m_set, \
             mock.patch.object(bot_ext, "check_malw_dns_health") as m_malw:
            res = bot_ext.ai_watchdog_step(lambda txt, k=False, inline_kb=None: sent.append((txt, k, inline_kb)), sleep_fn=lambda _s: None)

        self.assertEqual(res, "xray_all_no_parachute")
        m_set.assert_not_called()
        m_malw.assert_not_called()
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0][2], [[{"text": "🔎 Найти замену", "callback_data": "ai:scan"}]])

        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=True):
            ok_dns, err_dns = bot_ext._ai_set_mode_unlocked("dns")
        self.assertFalse(ok_dns)
        self.assertIn("Всё через Xray", err_dns)

        # xray_all_set_mode(True) turns off dns bypass -> best before setting xray-all flag
        with tempfile.TemporaryDirectory() as tmpdir:
            flag_path = os.path.join(tmpdir, "xray-all.flag")
            cfg_path = os.path.join(tmpdir, "config.json")
            with open(os.path.join(REPO_ROOT, "etc", "xray", "config.example.json"), encoding="utf-8") as f:
                base_cfg = json.load(f)
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(base_cfg, f)

            call_seq = []

            def fake_switch_best(m):
                call_seq.append(("switch_ai", m, os.path.exists(flag_path)))
                return True, "OK"

            def _write_clean(p, c, **_k):
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(c)

            with mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag_path), \
                 mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "ai_get_mode", return_value="dns"), \
                 mock.patch.object(bot_ext, "_ai_set_mode_unlocked", side_effect=fake_switch_best), \
                 mock.patch.object(bot_ext, "_sync_xray_observatory_unlocked", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_write_clean), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
                ok_x, _ = bot_ext.xray_all_set_mode(True)

        self.assertTrue(ok_x)
        self.assertEqual(call_seq, [("switch_ai", "best", False)])

        # Also verify rollback restores malw.link (dns) when vpn-route.sh fails after disabling dns
        with tempfile.TemporaryDirectory() as tmpdir:
            flag_path = os.path.join(tmpdir, "xray-all.flag")
            cfg_path = os.path.join(tmpdir, "config.json")
            with open(os.path.join(REPO_ROOT, "etc", "xray", "config.example.json"), encoding="utf-8") as f:
                base_cfg = json.load(f)
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(base_cfg, f)
            rb_seq = []

            def fake_switch_rb(m):
                rb_seq.append(m)
                return True, "OK"

            def _write_rb(p, c, **_k):
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(c)

            with mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag_path), \
                 mock.patch.object(bot_ext, "XRAY_CFG", cfg_path), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "ai_get_mode", return_value="dns"), \
                 mock.patch.object(bot_ext, "_ai_set_mode_unlocked", side_effect=fake_switch_rb), \
                 mock.patch.object(bot_ext, "_sync_xray_observatory_unlocked", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_write_rb), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=1, stdout="", stderr="route fail")):
                ok_rb, _ = bot_ext.xray_all_set_mode(True)

            self.assertFalse(ok_rb)
            self.assertEqual(rb_seq, ["best", "dns"])
            self.assertFalse(os.path.exists(flag_path))

    def test_route_cmd_rollback_preserves_existing_ipset_and_diag_missing_vcgencmd(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ag_path = os.path.join(tmpdir, "ag-ipset.txt")
            with open(ag_path, "w", encoding="utf-8") as f:
                f.write("existing.ru/ru_ips\n")
            cmds = []

            def fake_sp(cmd, **_kw):
                cmds.append(cmd)
                if cmd[:3] == ["ipset", "test", "ru_ips"] and cmd[3] == "198.51.100.10":
                    return mock.Mock(returncode=0, stdout="", stderr="")
                if cmd[:2] == ["ipset", "test"]:
                    return mock.Mock(returncode=1, stdout="", stderr="")
                return mock.Mock(returncode=0, stdout="", stderr="")

            def _write_ag(p, c, **_k):
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(c)

            with mock.patch.object(bot_ext, "AG_IPSET_FILE", ag_path), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_resolve_ipv4s", return_value=["198.51.100.10"]), \
                 mock.patch.object(bot_ext, "_sync_agh_after_ag_ipset_change_unlocked", return_value=(False, "agh fail")), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_write_ag), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_sp):
                bot_ext.route_cmd("впн example.org", lambda *_a, **_kw: None)

            self.assertIn(["ipset", "del", "vpn_ips", "198.51.100.10"], cmds)
            self.assertIn(["ipset", "add", "ru_ips", "198.51.100.10", "-exist"], cmds)

        sent = []
        with mock.patch.object(bot_ext, "gateway_ok", return_value=True), \
             mock.patch.object(bot_ext, "wg_ok", return_value=True), \
             mock.patch.object(bot_ext, "ai_get_mode", return_value="dns"), \
             mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
             mock.patch.object(bot_ext, "ai_probe", return_value=("198.51.100.1", "HTTP/2 200", 120)), \
             mock.patch.object(bot_ext, "_run_out", return_value=""):
            bot_ext.diag(lambda t, **_kw: sent.append(t))
        self.assertIn("Питание: Н/Д", sent[-1])

    def test_ai_fast_needs_refresh_retries_and_sub_tick_skips_on_sub_error(self):
        sleeps = []
        with mock.patch.object(bot_ext, "XRAY_CFG", __file__), \
             mock.patch.object(bot_ext, "ai_fast_exists", return_value=True), \
             mock.patch.object(bot_ext, "ai_fast_is_limited", return_value=False), \
             mock.patch.object(bot_ext, "_probe_fast_outbound_alive", side_effect=[False, True]) as m_pr:
            self.assertFalse(bot_ext.ai_fast_needs_refresh(retries=2, retry_delay=5.0, sleep_fn=sleeps.append))
        self.assertEqual(m_pr.call_count, 2)
        self.assertEqual(sleeps, [5.0])

        bot_ext._t_ai_sub = 0.0
        bot_ext._ai_sub_err_ts = 0.0
        with mock.patch.object(bot_ext, "ai_sub_configured", return_value=True), \
             mock.patch.object(bot_ext, "ai_sub_update", return_value=(False, False, "sub down")), \
             mock.patch.object(bot_ext, "ai_fast_needs_refresh") as m_need, \
             mock.patch.object(bot_ext, "ai_scan_fast_node") as m_scan, \
             mock.patch("time.monotonic", return_value=9000.0):
            bot_ext.ai_sub_tick(lambda *_a, **_kw: None)
        m_need.assert_not_called()
        m_scan.assert_not_called()

    def test_refresh_sub_fingerprint_skips_write_when_unchanged(self):
        nodes = [{"host": "1.1.1.1", "port": 443, "net": "tcp", "path": "", "sni": "example.com"}]
        h_val, cnt_val = bot_ext._compute_sub_fingerprint(nodes)
        with mock.patch.object(bot_ext, "_collect_all_sub_jobs", return_value=[{"url": "https://sub.example"}]), \
             mock.patch.object(bot_ext, "_fetch_sub_nodes", return_value=(True, nodes, "")), \
             mock.patch.object(bot_ext, "_load_sub_fingerprint", return_value={"hash": h_val, "count": cnt_val}), \
             mock.patch.object(bot_ext, "_save_sub_fingerprint") as m_save:
            ok, changed, old_c, new_c, _ = bot_ext.refresh_sub_fingerprint(env={})
        self.assertTrue(ok)
        self.assertFalse(changed)
        self.assertEqual((old_c, new_c), (cnt_val, cnt_val))
        m_save.assert_not_called()

    def test_update_agh_ai_dns_rolls_back_when_port_53_not_ready_even_if_active(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            agh_path = os.path.join(tmpdir, "AdGuardHome.yaml")
            orig = "dns:\n  upstream_dns:\n    - https://dns.google/dns-query\n  port: 53\n"
            with open(agh_path, "w", encoding="utf-8") as f:
                f.write(orig)

            cmds = []

            def fake_run(cmd, **_kw):
                cmds.append(cmd)
                return mock.Mock(returncode=0, stdout="", stderr="")

        # Verify rollback preserves orig YAML
            def _write_yaml(p, c, **_k):
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(c)

            with mock.patch.object(bot_ext, "AGH_YAML", agh_path), \
                 mock.patch.object(bot_ext, "_get_ai_domains", return_value=["chatgpt.com"]), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_write_yaml), \
                 mock.patch.object(bot_ext, "_wait_agh_port_53", return_value=False), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
                ok, err = bot_ext._update_agh_ai_dns(True)

            self.assertFalse(ok)
            self.assertIn("откат", err)
            with open(agh_path, encoding="utf-8") as f:
                self.assertEqual(f.read(), orig)
            self.assertIn(["systemctl", "restart", "AdGuardHome"], cmds)

    def test_validate_xray_cfg_text_passes_gomemlimit_and_ai_check_locks(self):
        seen_envs = []

        def fake_run(cmd, **kw):
            seen_envs.append((cmd, kw.get("env")))
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(bot_ext.sp, "run", side_effect=fake_run):
            ok, err = bot_ext._validate_xray_cfg_text("{}")
        self.assertTrue(ok, msg=err)
        self.assertEqual(seen_envs[0][1].get("GOMEMLIMIT"), "24MiB")

        lock_events = []

        class _TraceLock:
            def __enter__(self):
                lock_events.append("enter")
            def __exit__(self, *a):
                lock_events.append("exit")

        bot_ext.t_ai = 0.0
        with mock.patch.object(bot_ext, "ai_node_file_lock", return_value=_TraceLock()), \
             mock.patch.object(bot_ext, "ai_service_active", side_effect=[False, True]), \
             mock.patch.object(bot_ext.sp, "run", side_effect=lambda *a, **k: (lock_events.append(a[0][0]), mock.Mock(returncode=0))[1]), \
             mock.patch("time.sleep"):
            bot_ext.ai_check(lambda *_a: None)
        self.assertEqual(lock_events[:2], ["enter", "ipset"])
        self.assertEqual(lock_events[-1], "exit")


class TestBatch3TgBotAndPiDashFixes(unittest.TestCase):
    def setUp(self):
        tg_bot.reset_tg_conn_pool()

    def test_pause_ag_inserts_after_bypass_mac_dns_with_w5(self):
        nat_s = (
            "-P PREROUTING ACCEPT\n"
            "-A PREROUTING -i eth0 -j BYPASS_MAC_DNS\n"
            "-A PREROUTING -i eth0 -p udp -m udp --dport 53 -j REDIRECT --to-ports 53\n"
        )
        sp_calls = []

        def fake_sp(cmd, **_kw):
            sp_calls.append(cmd)
            if "-C" in cmd:
                return mock.Mock(returncode=1, stdout="", stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
             mock.patch.object(bot_ext, "_run_out", return_value=nat_s), \
             mock.patch.object(bot_ext, "_atomic_write"), \
             mock.patch.object(tg_bot, "edit_msg"), \
             mock.patch.object(tg_bot, "_spawn_ag_resume_timer"), \
             mock.patch.object(tg_bot.subprocess, "run", side_effect=fake_sp):
            tg_bot.pause_ag(sec=300, mid=10)

        inserts = [c for c in sp_calls if "-I" in c]
        self.assertEqual(len(inserts), 2)
        for cmd in sp_calls:
            self.assertEqual(cmd[:3], ["iptables", "-w", "5"])
        for cmd in inserts:
            idx_pos = cmd.index("PREROUTING") + 1
            self.assertEqual(cmd[idx_pos], "2")

    def test_getupdates_pool_disconnect_keeps_proxy_on_retry(self):
        tg_bot._POLL_CONN = _FakeConn(via_proxy=True, fail_on_post=True)
        open_calls = []

        def fake_open(handshake_timeout=10.0, use_proxy=True):
            open_calls.append(use_proxy)
            return _FakeConn(via_proxy=use_proxy, fail_on_post=False, resp_body='{"ok":true,"result":[{"update_id":1}]}')

        with mock.patch.object(bot_ext, "tg_get_mode", return_value="xray"), \
             mock.patch.object(tg_bot, "_open_tg_conn", side_effect=fake_open), \
             mock.patch("time.sleep"):
            res = tg_bot.api("getUpdates", {"timeout": 25})

        self.assertEqual(open_calls, [True])
        self.assertEqual(res.get("result"), [{"update_id": 1}])

    def test_handle_document_handles_missing_file_id_and_null_result(self):
        sent = []
        with mock.patch.object(tg_bot, "msg", side_effect=lambda txt, **_kw: sent.append(txt)), \
             mock.patch.object(tg_bot, "api", return_value={"ok": True, "result": None}):
            tg_bot.handle_document({"file_size": 10})
            tg_bot.handle_document({"file_id": "fid1", "file_size": 100})

        self.assertEqual(len(sent), 2)
        self.assertIn("file_id", sent[0])
        self.assertIn("Не удалось получить файл", sent[1])

    def test_dev_callback_rejects_empty_name_and_rename_handles_multispaces(self):
        cb_answers = []
        with mock.patch.object(tg_bot, "api", side_effect=lambda m, d=None: cb_answers.append((m, d))), \
             mock.patch.object(tg_bot, "save_device") as m_save, \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"):
            tg_bot.handle_callback({
                "id": "cq1",
                "from": {"id": tg_bot.ADM},
                "message": {"message_id": 55},
                "data": "dev:192.168.0.50:   ",
            })
        m_save.assert_not_called()
        self.assertEqual(cb_answers[-1][1]["text"], "Пустое имя")

        saved_args = []
        with mock.patch.object(tg_bot, "_ui", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "save_device", side_effect=lambda t, n: saved_args.append((t, n)) or {"ip": "192.168.0.50"}), \
             mock.patch.object(bot_ext, "resolve_device_mac", return_value="aa:bb:cc:dd:ee:ff"), \
             mock.patch.object(tg_bot, "msg"):
            tg_bot.handle_text("имя   192.168.0.50   Рабочий ПК", mid=99)
        self.assertEqual(saved_args, [("192.168.0.50", "Рабочий ПК")])

    def test_pi_dash_logging_headers_dns_lock_and_vcgencmd_reset(self):
        with pi_dash._pin_fail_lock:
            pi_dash._pin_fails.clear()

        def _mk_post(path, pin, ip="192.168.0.100"):
            h = pi_dash.H.__new__(pi_dash.H)
            h.path = path
            h.client_address = (ip, 55570)
            h.headers = {"Host": "192.168.0.2:8888", "X-Auth-Token": pin}
            h.wfile = io.BytesIO()
            h._status = None
            h._hdrs = {}
            h.send_response = lambda code: setattr(h, "_status", code)
            h.send_header = lambda k, v: h._hdrs.__setitem__(k.lower(), v)
            h.end_headers = lambda: None
            return h

        err_buf = io.StringIO()
        with mock.patch("sys.stderr", err_buf):
            for _ in range(5):
                h401 = _mk_post("/restart", "BADPIN_999", ip="192.168.0.100")
                h401.do_POST()
                self.assertEqual(h401._status, 401)
                self.assertEqual(h401._hdrs.get("x-frame-options"), "DENY")
            h429 = _mk_post("/restart", "BADPIN_999", ip="192.168.0.100")
            h429.do_POST()
            self.assertEqual(h429._status, 429)
            self.assertEqual(h429._hdrs.get("x-frame-options"), "DENY")

        logs = err_buf.getvalue()
        self.assertIn("401 unauthorized PIN", logs)
        self.assertIn("429 rate-limit PIN", logs)
        self.assertNotIn("BADPIN_999", logs)

        # /dns lock -> 409; unlocked -> 204 + X-Frame-Options: DENY (use unblocked client IP)
        pi_dash._dns_lock.acquire()
        try:
            h_busy = _mk_post("/dns", os.environ["DASH_PIN"], ip="192.168.0.101")
            h_busy.do_POST()
            self.assertEqual(h_busy._status, 409)
            self.assertEqual(h_busy._hdrs.get("x-frame-options"), "DENY")
        finally:
            pi_dash._dns_lock.release()

        with mock.patch.object(pi_dash, "_run_bg_action") as m_bg:
            h_ok = _mk_post("/dns", os.environ["DASH_PIN"], ip="192.168.0.101")
            h_ok.do_POST()
        self.assertEqual(h_ok._status, 204)
        self.assertEqual(h_ok._hdrs.get("x-frame-options"), "DENY")
        self.assertEqual(m_bg.call_args.kwargs.get("release_lock"), pi_dash._dns_lock)

        # GET / and 404 carry X-Frame-Options: DENY
        for p in ("/", "/nope"):
            hg = _mk_post(p, os.environ["DASH_PIN"])
            hg.do_GET()
            self.assertEqual(hg._hdrs.get("x-frame-options"), "DENY")

        # mon(): failing vcgencmd resets cached pw="ОК" -> "Н/Д"
        with pi_dash._cache_lock:
            pi_dash._cache["ts"] = -999.0
            pi_dash._cache["pw"] = "ОК"
        with mock.patch.object(pi_dash, "get_temp", return_value=45.0), \
             mock.patch.object(pi_dash, "get_uptime", return_value="1 д"), \
             mock.patch.object(pi_dash, "get_mem", return_value=("MEM", "100", "415", 24.0)), \
             mock.patch.object(pi_dash, "get_conntrack", return_value="10"), \
             mock.patch.object(bot_ext, "_run_out", return_value=""), \
             mock.patch.object(bot_ext, "load_devices", return_value={}), \
             mock.patch.object(bot_ext, "read_ip_neigh", return_value=[]), \
             mock.patch.object(pi_dash.sp, "run", side_effect=OSError("vcgencmd missing")):
            pi_dash.refresh_cache()
            snap = pi_dash.dat()
        self.assertEqual(snap["pw"], "Н/Д")

    def test_shell_scripts_pass_real_bash_n(self):
        bash_bin = shutil.which("bash")
        if not bash_bin and os.path.exists(r"C:\Program Files\Git\bin\bash.exe"):
            bash_bin = r"C:\Program Files\Git\bin\bash.exe"
        if not bash_bin:
            self.skipTest("bash binary not installed")
        for rel in (os.path.join("etc", "wireguard", "vpn-route.sh"), "restore.sh"):
            full = os.path.join(REPO_ROOT, rel)
            res = subprocess.run([bash_bin, "-n", full], capture_output=True, text=True, timeout=10)
            self.assertEqual(res.returncode, 0, msg=f"bash -n failed for {rel}: {res.stderr}")


if __name__ == "__main__":
    unittest.main()
