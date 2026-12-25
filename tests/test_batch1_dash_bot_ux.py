import base64
import hashlib
import importlib.util
import io
import json
import os
import re
import sys
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

os.environ.setdefault("TG_BOT_TOKEN", "123456:TEST_TOKEN_SECRET_UX")
os.environ.setdefault("TG_ADMIN_ID", "99999999")
os.environ.setdefault("DASH_PIN", "654321")

import bot_ext  # noqa: E402


def _load(name, filename):
    path = os.path.join(OPT_DIR, filename)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pi_dash = _load("pi_dash_b1_ux_mod", "pi-dash.py")
tg_bot = _load("tg_bot_b1_ux_mod", "tg-bot.py")


def _mk_handler(method, path, headers=None, body=None, is_tls=True, client_ip="192.168.0.50"):
    h = pi_dash.H.__new__(pi_dash.H)
    h.command = method
    h.path = path
    h.client_address = (client_ip, 54321)
    hdrs = dict(headers or {})
    hdrs.setdefault("Host", "192.168.0.2:443" if is_tls else "192.168.0.2:8888")
    raw_body = b""
    if body is not None:
        raw_body = body if isinstance(body, (bytes, bytearray)) else json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
        hdrs.setdefault("Content-Length", str(len(raw_body)))
    h.headers = hdrs
    h.rfile = io.BytesIO(raw_body)
    h.wfile = io.BytesIO()
    h.close_connection = False
    h._status = None
    h._resp_headers = {}
    h._is_tls_request = lambda: is_tls
    h.send_response = lambda code, message=None: setattr(h, "_status", code)
    h.send_header = lambda k, v: h._resp_headers.__setitem__(k.lower(), v)
    h.end_headers = lambda: None
    return h


def _resp_json(h):
    return json.loads(h.wfile.getvalue().decode("utf-8"))


class TestPiDashConfirmModalAndStaticSecurity(unittest.TestCase):
    def test_no_native_confirm_alert_or_inner_html_and_strict_csp(self):
        html = pi_dash.P
        self.assertNotIn("innerHTML", html)
        self.assertIsNone(re.search(r"window\.confirm\b", html))
        self.assertIsNone(re.search(r"window\.alert\b", html))
        self.assertIsNone(re.search(r"\bconfirm\s*\(", html))
        self.assertIsNone(re.search(r"\balert\s*\(", html))

        # Check CSP SHA-256 matches inline <script>
        csp = pi_dash._build_csp_header(html)
        script_src = [part.strip() for part in csp.split(";") if part.strip().startswith("script-src ")][0]
        self.assertNotIn("unsafe-inline", script_src)
        scripts = re.findall(r"<script>(.*?)</script>", html, re.S)
        self.assertGreaterEqual(len(scripts), 1)
        for body in scripts:
            digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii")
            self.assertIn(f"'sha256-{digest}'", script_src)
        self.assertEqual(csp, pi_dash._CSP_HEADER)

    def test_confirm_modal_wired_to_both_xray_all_toggles_services_and_reboot(self):
        html = pi_dash.P
        self.assertIn("id=confirm-modal", html)
        self.assertIn("function openConfirmModal(opts)", html)
        self.assertIn("function closeConfirmModal(result)", html)
        self.assertIn("closeConfirmModal(false);", html)
        self.assertIn('document.getElementById("modepill").addEventListener("click",()=>{\n  confirmToggleXrayAll(', html)
        self.assertIn('document.getElementById("xallbtn").addEventListener("click",function(){confirmToggleXrayAll(this)});', html)
        self.assertIn('run:()=>confirmToggleXrayAll(document.getElementById("xallbtn"))', html)
        self.assertIn("const okConf=await openConfirmModal(", html)
        self.assertIn("const ok=await openConfirmModal(meta);", html)
        self.assertIn("rebootSystemConfirm(this)", html)
        for svc in ("AdGuardHome", "xray-ai", "wg-quick@wg0", "tg-bot", "pi-dash"):
            self.assertIn(f"data-svc={svc}", html)
        self.assertIn("id=rebootbtn", html)
        self.assertIn("id=updcard", html)
        self.assertIn("id=updcheckbtn", html)
        self.assertIn('target="_blank"', html)
        self.assertIn('rel="noopener noreferrer"', html)
        self.assertIn('a.target="_blank";', html)
        self.assertIn('a.rel="noopener noreferrer";', html)
        self.assertIn("isSafeGithubReleaseUrl(it.url)", html)
        self.assertIn("status===\"warn\"||x.code===\"WARN\"", html)
        self.assertIn("status===\"warn\"||r.code===\"WARN\"", html)
        for demo_hidden in ('"svcmgrcard"', '"updcheckbtn"', '"rebootbtn"'):
            self.assertIn(demo_hidden, html)


class TestPiDashServiceRebootAndUpdatesAPI(unittest.TestCase):
    def setUp(self):
        self._orig_tls = pi_dash._tls_active
        self._orig_demo = pi_dash.DASH_HTTP_DEMO
        self._orig_auth_get = pi_dash.DASH_REQUIRE_AUTH_GET
        self._orig_pin = pi_dash._get_dash_pin()
        self._orig_reboot_ts = pi_dash._sys_reboot_last_ts
        pi_dash._tls_active = True
        pi_dash.DASH_HTTP_DEMO = False
        pi_dash.DASH_REQUIRE_AUTH_GET = False
        pi_dash._set_dash_pin("654321")
        pi_dash._sys_reboot_last_ts = 0.0
        pi_dash._pin_fails.clear()

    def tearDown(self):
        pi_dash._tls_active = self._orig_tls
        pi_dash.DASH_HTTP_DEMO = self._orig_demo
        pi_dash.DASH_REQUIRE_AUTH_GET = self._orig_auth_get
        pi_dash._set_dash_pin(self._orig_pin)
        pi_dash._sys_reboot_last_ts = self._orig_reboot_ts
        pi_dash._pin_fails.clear()

    def test_service_restart_whitelist_auth_csrf_and_demo_block(self):
        # Missing PIN -> 401
        h401 = _mk_handler("POST", "/api/service/restart", body={"service": "xray-ai"})
        h401.do_POST()
        self.assertEqual(h401._status, 401)

        # Cross-origin CSRF -> 403
        h_csrf = _mk_handler(
            "POST", "/api/service/restart",
            headers={"X-Auth-Token": "654321", "Origin": "https://evil.example"},
            body={"service": "xray-ai"},
        )
        h_csrf.do_POST()
        self.assertEqual(h_csrf._status, 403)

        # Demo mode (even with _tls_active=False and valid PIN) -> 403, no systemctl
        pi_dash._tls_active = False
        pi_dash.DASH_HTTP_DEMO = True
        with mock.patch.object(pi_dash, "_run_systemctl_restart") as m_rst, \
             mock.patch.object(pi_dash, "_schedule_delayed_systemctl") as m_del:
            h_demo = _mk_handler("POST", "/api/service/restart", headers={"X-Auth-Token": "654321"}, body={"service": "xray-ai"}, is_tls=False)
            h_demo.do_POST()
        self.assertEqual(h_demo._status, 403)
        m_rst.assert_not_called()
        m_del.assert_not_called()

        # Restore TLS normal mode
        pi_dash._tls_active = True
        pi_dash.DASH_HTTP_DEMO = False

        # Non-whitelisted units -> 400
        for bad_svc in ("sshd", "tailscaled", "cron", "", "../xray-ai", 123, None):
            with mock.patch.object(pi_dash, "_run_systemctl_restart") as m_rst:
                h_bad = _mk_handler("POST", "/api/service/restart", headers={"X-Auth-Token": "654321"}, body={"service": bad_svc})
                h_bad.do_POST()
            self.assertEqual(h_bad._status, 400, f"Expected 400 for service={bad_svc!r}")
            m_rst.assert_not_called()

        # Allowed non-self units call _run_systemctl_restart
        for good_svc in ("AdGuardHome", "xray-ai", "wg-quick@wg0", "tg-bot"):
            with mock.patch.object(pi_dash, "_run_systemctl_restart", return_value=(True, f"OK {good_svc}")) as m_rst:
                h_ok = _mk_handler("POST", "/api/service/restart", headers={"X-Auth-Token": "654321"}, body={"service": good_svc})
                h_ok.do_POST()
            self.assertEqual(h_ok._status, 200)
            self.assertTrue(_resp_json(h_ok)["ok"])
            m_rst.assert_called_once_with(good_svc)

    def test_pi_dash_self_restart_and_reboot_respond_before_delayed_systemctl(self):
        events = []

        def _fake_schedule(action, target=None, delay=1.5):
            events.append(("schedule", action, target, delay, len(cur_h.wfile.getvalue())))

        # 1) pi-dash self-restart
        cur_h = _mk_handler("POST", "/api/service/restart", headers={"X-Auth-Token": "654321"}, body={"service": "pi-dash"})
        with mock.patch.object(pi_dash, "_schedule_delayed_systemctl", side_effect=_fake_schedule):
            cur_h.do_POST()
        self.assertEqual(cur_h._status, 200)
        body = _resp_json(cur_h)
        self.assertTrue(body["ok"])
        self.assertTrue(body["delayed"])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][1:4], ("restart", "pi-dash", 1.5))
        self.assertGreater(events[0][4], 0, "HTTP 200 JSON must be written before scheduling pi-dash restart")

        # 2) System reboot demo block (even without TLS flag)
        pi_dash._tls_active = False
        pi_dash.DASH_HTTP_DEMO = True
        with mock.patch.object(pi_dash, "_schedule_delayed_systemctl") as m_del:
            h_demo = _mk_handler("POST", "/api/system/reboot", headers={"X-Auth-Token": "654321"}, body={}, is_tls=False)
            h_demo.do_POST()
        self.assertEqual(h_demo._status, 403)
        m_del.assert_not_called()

        # 3) System reboot auth & CSRF
        pi_dash._tls_active = True
        pi_dash.DASH_HTTP_DEMO = False
        h_401 = _mk_handler("POST", "/api/system/reboot", body={})
        h_401.do_POST()
        self.assertEqual(h_401._status, 401)
        h_csrf = _mk_handler("POST", "/api/system/reboot", headers={"X-Auth-Token": "654321", "Origin": "https://evil.example"}, body={})
        h_csrf.do_POST()
        self.assertEqual(h_csrf._status, 403)

        # 4) System reboot sends 200 BEFORE scheduling delayed reboot
        events.clear()
        cur_h = _mk_handler("POST", "/api/system/reboot", headers={"X-Auth-Token": "654321"}, body={})
        with mock.patch.object(pi_dash, "_schedule_delayed_systemctl", side_effect=_fake_schedule):
            cur_h.do_POST()
        self.assertEqual(cur_h._status, 200)
        self.assertTrue(_resp_json(cur_h)["delayed"])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][1:4], ("reboot", None, 1.5))
        self.assertGreater(events[0][4], 0, "HTTP 200 JSON must be written before scheduling reboot")

        # 5) Immediate second reboot hits cooldown -> 409
        h_409 = _mk_handler("POST", "/api/system/reboot", headers={"X-Auth-Token": "654321"}, body={})
        with mock.patch.object(pi_dash, "_schedule_delayed_systemctl") as m_del2:
            h_409.do_POST()
        self.assertEqual(h_409._status, 409)
        m_del2.assert_not_called()

    def test_updates_get_and_post_demo_sanitization_and_force_cooldown(self):
        fake_res = {
            "checked_at": 1700000000,
            "cached": False,
            "cooldown": False,
            "adguard": {
                "name": "AdGuard Home",
                "installed": "v1.0.3",
                "latest": "v1.0.4",
                "status": "update_available",
                "url": "https://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.4",
                "published_at": "2026-12-25T10:00:00Z",
                "error": "",
            },
            "xray": {
                "name": "Xray-core",
                "installed": "v26.12.22",
                "latest": "v26.12.22",
                "status": "up_to_date",
                "url": "https://evil.example/phish",
                "published_at": "2026-12-22T00:00:00Z",
                "error": "",
            },
        }

        # GET /api/updates in demo mode -> safe stub, zero network call
        pi_dash.DASH_HTTP_DEMO = True
        with mock.patch.object(bot_ext, "check_bin_updates") as m_chk:
            h_gd = _mk_handler("GET", "/api/updates", is_tls=False)
            h_gd.do_GET()
        self.assertEqual(h_gd._status, 200)
        gd_body = _resp_json(h_gd)
        self.assertTrue(gd_body["demo"])
        m_chk.assert_not_called()

        # POST /api/updates/check in demo mode -> 403, zero network call
        pi_dash._tls_active = False
        with mock.patch.object(bot_ext, "check_bin_updates") as m_chk2:
            h_pd = _mk_handler("POST", "/api/updates/check", headers={"X-Auth-Token": "654321"}, body={}, is_tls=False)
            h_pd.do_POST()
        self.assertEqual(h_pd._status, 403)
        m_chk2.assert_not_called()

        # Normal GET /api/updates -> calls force=False and strips untrusted URL
        pi_dash._tls_active = True
        pi_dash.DASH_HTTP_DEMO = False
        with mock.patch.object(bot_ext, "check_bin_updates", return_value=fake_res) as m_get:
            h_g = _mk_handler("GET", "/api/updates", is_tls=True)
            h_g.do_GET()
        self.assertEqual(h_g._status, 200)
        m_get.assert_called_once_with(force=False)
        g_body = _resp_json(h_g)
        self.assertEqual(g_body["adguard"]["url"], fake_res["adguard"]["url"])
        self.assertEqual(g_body["xray"]["url"], "")

        # Normal POST /api/updates/check requires PIN + CSRF
        h_401 = _mk_handler("POST", "/api/updates/check", body={})
        h_401.do_POST()
        self.assertEqual(h_401._status, 401)
        h_csrf = _mk_handler("POST", "/api/updates/check", headers={"X-Auth-Token": "654321", "Origin": "https://evil.example"}, body={})
        h_csrf.do_POST()
        self.assertEqual(h_csrf._status, 403)

        # Normal POST /api/updates/check calls force=True and preserves cooldown flag
        cool_res = dict(fake_res, cached=True, cooldown=True)
        with mock.patch.object(bot_ext, "check_bin_updates", return_value=cool_res) as m_post:
            h_p = _mk_handler("POST", "/api/updates/check", headers={"X-Auth-Token": "654321"}, body={})
            h_p.do_POST()
        self.assertEqual(h_p._status, 200)
        m_post.assert_called_once_with(force=True)
        p_body = _resp_json(h_p)
        self.assertTrue(p_body["cooldown"])
        self.assertTrue(p_body["cached"])


class TestTgBotXrayAllTwoStepConfirm(unittest.TestCase):
    def test_manage_menu_stays_6_rows_and_toggle_requires_confirmation(self):
        with mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "new_devices_muted", return_value=False), \
             mock.patch.object(bot_ext, "p2p_block_enabled", return_value=False), \
             mock.patch.object(bot_ext, "ai_fast_summary", return_value="—"), \
             mock.patch.object(tg_bot, "_ag_pause_remaining_sec", return_value=0):
            _, kb = tg_bot.manage_menu_data()
        self.assertEqual(len(kb), 6)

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
        self.assertEqual(kb_on[0][1]["callback_data"], "sys:manage")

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
        self.assertEqual(kb_off[0][1]["callback_data"], "sys:manage")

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
             mock.patch.object(tg_bot, "manage_menu_data", return_value=("MGR", [])), \
             mock.patch.object(tg_bot, "api"), \
             mock.patch.object(tg_bot, "edit_msg"), \
             mock.patch.object(tg_bot, "_heavy", side_effect=lambda fn, *a: fn(*a)), \
             mock.patch.object(tg_bot, "_ack_alerts_on_interaction"):
            tg_bot.handle_callback({"id": "c3", "from": {"id": tg_bot.ADM}, "data": "vpn:xall:confirm:on", "message": {"message_id": 44, "date": int(tg_bot.time.time())}})
            tg_bot.handle_callback({"id": "c4", "from": {"id": tg_bot.ADM}, "data": "vpn:xall:confirm:off", "message": {"message_id": 45, "date": int(tg_bot.time.time())}})
        self.assertEqual(m_set.call_args_list, [mock.call(True), mock.call(False)])
        self.assertEqual(m_rst.call_count, 2)


class TestColdAiIpsDiagnostics(unittest.TestCase):
    def test_check_route_ai_distinguishes_empty_set_from_missing_set_and_rule(self):
        nat_ok = "-A PREROUTING -i eth0 -p tcp -m set --match-set ai_ips dst -j REDIRECT --to-ports 12345\n"
        ipset_empty = "Name: ai_ips\nType: hash:net\nNumber of entries: 0\n"
        ipset_nonempty = "Name: ai_ips\nType: hash:net\nNumber of entries: 17\n"

        # Empty existing set + rule present -> warn (not red fail)
        with mock.patch.object(bot_ext, "_run_out", return_value=ipset_empty):
            res_empty = bot_ext._check_route_ai(nat_out=nat_ok)
        self.assertTrue(res_empty["ok"])
        self.assertEqual(res_empty["status"], "warn")
        self.assertEqual(res_empty["code"], "WARN")
        self.assertIn("ждёт DNS-запрос", res_empty["detail"])

        # Missing set -> fail
        with mock.patch.object(bot_ext, "_run_out", return_value=""):
            res_missing = bot_ext._check_route_ai(nat_out=nat_ok)
        self.assertFalse(res_missing["ok"])
        self.assertEqual(res_missing["status"], "fail")
        self.assertEqual(res_missing["code"], "FAIL")

        # Existing set without REDIRECT rule -> fail
        with mock.patch.object(bot_ext, "_run_out", return_value=ipset_empty):
            res_norule = bot_ext._check_route_ai(nat_out="-A PREROUTING -i eth0 -j ACCEPT\n")
        self.assertFalse(res_norule["ok"])
        self.assertEqual(res_norule["status"], "fail")
        self.assertEqual(res_norule["code"], "FAIL")

        # Populated set + rule -> ok
        with mock.patch.object(bot_ext, "_run_out", return_value=ipset_nonempty):
            res_ok = bot_ext._check_route_ai(nat_out=nat_ok)
        self.assertTrue(res_ok["ok"])
        self.assertEqual(res_ok["status"], "ok")
        self.assertEqual(res_ok["code"], "OK")
        self.assertEqual(res_ok["detail"], "ai_ips=17 -> :12345")

    def test_bot_and_dash_render_yellow_marker_for_warn_route_ai(self):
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

        with mock.patch.object(pi_dash, "_probe_dns_udp", return_value=(True, 1.0, "OK")), \
             mock.patch.object(pi_dash, "_probe_wg0_circuit", return_value=(True, 20.0, "OK")), \
             mock.patch.object(pi_dash, "_probe_socks_slot", return_value=(True, 50.0, "OK")), \
             mock.patch.object(pi_dash, "_probe_http_connect_rtt_ms", return_value=(True, 80.0, "OK")), \
             mock.patch.object(bot_ext, "probe_routes", return_value=[probe_items[1]]):
            res = pi_dash.run_smoke_probe()
        self.assertTrue(res["all_ok"])
        ai_row = [r for r in res["results"] if r["id"] == "route_ai"][0]
        self.assertEqual(ai_row["status"], "warn")
        self.assertEqual(ai_row["code"], "WARN")


if __name__ == "__main__":
    unittest.main()
