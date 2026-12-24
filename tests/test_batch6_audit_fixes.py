import importlib.util
import json
import os
import re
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
    spec = importlib.util.spec_from_file_location(name, os.path.join(OPT_DIR, filename))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pi_dash = _load_mod("pi_dash_batch6_mod", "pi-dash.py")
tg_bot = _load_mod("tg_bot_batch6_mod", "tg-bot.py")


def _find_bash():
    b = shutil.which("bash")
    if b:
        return b
    for cand in (r"C:\Program Files\Git\bin\bash.exe", "/bin/bash", "/usr/bin/bash"):
        if os.path.exists(cand):
            return cand
    return None


def _extract_python_heredoc(text, marker_regex):
    m = re.search(marker_regex + r"(?:[^\n]*\\\n)*[^\n]*<<'PY'[^\n]*\n(.*?)\nPY\n", text, re.S)
    if not m:
        raise AssertionError(f"Python heredoc not found for pattern: {marker_regex}")
    return m.group(1)


def _extract_manifest(text):
    m = re.search(r"MANIFEST=\((.*?)\)", text, re.S)
    if not m:
        raise AssertionError("MANIFEST=(...) not found")
    entries = re.findall(r'"([^"]+:[0-7]{3})"', m.group(1))
    entries.extend(re.findall(r'MANIFEST\+=\("([^"]+:[0-7]{3})"\)', text))
    return entries


def _vless_ob(tag, address, uid="11111111-2222-3333-4444-555555555555"):
    return {
        "tag": tag,
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": address,
                    "port": 443,
                    "users": [{"id": uid, "encryption": "none"}],
                }
            ]
        },
    }


class TestHighAuditFixes(unittest.TestCase):
    def test_h1_xray_checks_ru_zone_without_ru_ips(self):
        msgs = []
        edits = []

        def fake_ipset_has(name, _ip):
            return name == "ru_zone"

        def fake_run_out(cmd, timeout=5):
            if cmd[:3] == ["ip", "route", "get"]:
                return "77.88.8.8 via 192.168.0.1 dev eth0 src 192.168.0.2"
            return ""

        with mock.patch.object(bot_ext, "q_dns", return_value="77.88.8.8"), \
             mock.patch.object(bot_ext, "_ipset_has", side_effect=fake_ipset_has), \
             mock.patch.object(bot_ext, "xray_all_get_mode", return_value=False), \
             mock.patch.object(bot_ext, "_run_out", side_effect=fake_run_out), \
             mock.patch.object(bot_ext, "_curl_head", return_value="HTTP/2 200"):
            bot_ext.xray(
                "ya.ru",
                lambda txt, inline_kb=None: msgs.append(txt) or 1,
                edit=lambda _mid, txt, inline_kb=None: edits.append(txt),
            )

        self.assertTrue(edits)
        self.assertIn("Напрямую (РФ)", edits[-1])
        self.assertNotIn("Внутри VPN", edits[-1])

    def test_h2_ai_best_exists_and_xray_all_reject_placeholders(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_p = os.path.join(td, "config.json")
            flag_p = os.path.join(td, "xray-all.flag")
            auto_p = os.path.join(td, "xray-all-auto.flag")

            bad_cfgs = [
                {"outbounds": [_vless_ob("best", "YOUR_BEST_SERVER_IP_OR_HOST"), _vless_ob("fast", "example.com")]},
                {"outbounds": [_vless_ob("best", "203.0.113.10", uid="00000000-0000-0000-0000-000000000000")]},
                {"outbounds": [_vless_ob("best", "CHANGE_ME")]},
                {"outbounds": [{"tag": "best", "protocol": "vless", "settings": {}}]},
            ]
            for cfg in bad_cfgs:
                with open(cfg_p, "w", encoding="utf-8") as f:
                    json.dump(cfg, f)
                with mock.patch.object(bot_ext, "XRAY_CFG", cfg_p), \
                     mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag_p), \
                     mock.patch.object(bot_ext, "XRAY_ALL_AUTO_FLAG", auto_p), \
                     mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                     mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                     mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                     mock.patch.object(bot_ext.sp, "run") as m_sp:
                    self.assertFalse(bot_ext.ai_best_exists(), msg=cfg)
                    ok, msg = bot_ext.xray_all_set_mode(True)
                    self.assertFalse(ok, msg=cfg)
                    self.assertIn("не настроены", msg)
                    self.assertFalse(os.path.exists(flag_p))
                    m_sp.assert_not_called()

            # Real best + placeholder fast -> allowed, reports fallback: best
            with open(cfg_p, "w", encoding="utf-8") as f:
                json.dump({"outbounds": [_vless_ob("best", "203.0.113.10"), _vless_ob("fast", "example.com")]}, f)
            with mock.patch.object(bot_ext, "XRAY_CFG", cfg_p), \
                 mock.patch.object(bot_ext, "XRAY_ALL_FLAG", flag_p), \
                 mock.patch.object(bot_ext, "XRAY_ALL_AUTO_FLAG", auto_p), \
                 mock.patch.object(bot_ext, "ai_node_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_sync_xray_observatory_unlocked", return_value=(True, "")), \
                 mock.patch.object(bot_ext, "ai_service_active", return_value=True), \
                 mock.patch.object(bot_ext, "_fsync_dir"), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
                self.assertTrue(bot_ext.ai_best_exists())
                ok, msg = bot_ext.xray_all_set_mode(True)
                self.assertTrue(ok, msg=msg)
                self.assertIn("fallback: best", msg)

    def test_h3_disallowed_vless_ip_blocks_ipv4_compatible_ipv6(self):
        for bad_ip in ("::127.0.0.1", "::192.168.0.1", "::10.0.0.1", "::8.8.8.8", "::0.0.0.1", "::7f00:1"):
            self.assertTrue(bot_ext._is_disallowed_vless_ip(bad_ip), msg=bad_ip)
        self.assertFalse(bot_ext._is_disallowed_vless_ip("8.8.8.8"))
        self.assertFalse(bot_ext._is_disallowed_vless_ip("2001:4860:4860::8888"))

        # Xray JSON template must keep domainStrategy AsIs and must NOT add ::/96
        with open(os.path.join(REPO_ROOT, "etc", "xray", "config.example.json"), encoding="utf-8") as f:
            raw_cfg = f.read()
        self.assertIn('"domainStrategy": "AsIs"', raw_cfg)
        self.assertNotIn('"::/96"', raw_cfg)


class TestMediumAndLowAuditFixes(unittest.TestCase):
    def test_m1_sanitize_api_for_demo_hides_devices_and_dl(self):
        payload = {
            "dl": ["🟢 SecretLaptop (192.168.0.55)"],
            "devices": [
                {"name": "SecretLaptop", "ip": "192.168.0.55", "mac": "aa:bb:cc:dd:ee:01", "online": True, "bypass": True, "is_gw": False},
                {"name": "Router", "ip": "192.168.0.1", "mac": "aa:bb:cc:dd:ee:02", "online": True, "bypass": False, "is_gw": True},
                {"name": "OldPhone", "ip": "192.168.0.77", "mac": "aa:bb:cc:dd:ee:03", "online": False, "bypass": False, "is_gw": False},
            ],
            "wg_profile": "main",
            "wg_profiles": ["main", "alt"],
            "ai": {"mode": "best", "node": "SecretNode", "limited": True},
            "tg": {"mode": "xray", "nodes": ["TG1"], "limited": False},
            "fast": {"exists": True, "remark": "FastNode", "country": "NL", "limited": False, "no_yt_ads": False, "ms": 40, "mbps": 50.0},
        }
        out = pi_dash._sanitize_api_for_demo(payload)
        self.assertTrue(out["http_demo"])
        self.assertEqual(out["dl"], [])
        self.assertEqual(out["devices"], [])
        self.assertEqual(out["devices_summary"], {"online": 2, "total": 3, "bypass": 1})
        dumped = json.dumps(out, ensure_ascii=False)
        for leak in ("SecretLaptop", "OldPhone", "192.168.0.55", "192.168.0.77", "aa:bb:cc:dd:ee:01", "SecretNode", "FastNode"):
            self.assertNotIn(leak, dumped, leak)
        # Frontend handles devices_summary cleanly with zero innerHTML and valid CSP SHA-256
        self.assertIn("renderDevices(d.devices||[],d.devices_summary)", pi_dash.P)
        self.assertIn("lastApiData.devices_summary", pi_dash.P)
        self.assertNotIn("innerHTML", pi_dash.P)
        self.assertEqual(pi_dash._CSP_HEADER, pi_dash._build_csp_header(pi_dash.P))

    def test_m10_check_route_ipv6_missing_proc_if_inet6(self):
        with mock.patch("os.path.exists", side_effect=lambda p: False if p == "/proc/net/if_inet6" else os.path.exists(p)), \
             mock.patch.object(bot_ext, "_run_out") as m_run:
            res = bot_ext._check_route_ipv6("eth0", timeout=0.5)
        self.assertTrue(res["ok"])
        self.assertEqual(res["code"], "OK")
        self.assertEqual(res["detail"], "IPv6 отключён в ядре")
        m_run.assert_not_called()

    def test_l9_check_route_ru_rejects_vlan_prefix_collision(self):
        with mock.patch.object(bot_ext, "_run_out", return_value="77.88.8.8 via 192.168.10.1 dev eth0.10 src 192.168.10.2"):
            bad = bot_ext._check_route_ru("eth0")
        self.assertFalse(bad["ok"])
        with mock.patch.object(bot_ext, "_run_out", return_value="77.88.8.8 via 192.168.0.1 dev eth0 src 192.168.0.2"):
            good = bot_ext._check_route_ru("eth0")
        self.assertTrue(good["ok"])

    def test_l10_get_logs_tail_masks_secrets_on_error_and_exception(self):
        secret_pin = "Sup3rSecretPin99"
        secret_tok = "987654:XYZ_SECRET_TOKEN"
        with mock.patch.object(bot_ext, "_load_log_redact_context", return_value=({}, [secret_pin, secret_tok])):
            with mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=1, stdout="", stderr=f"boom {secret_pin} {secret_tok}")):
                ok_e, msg_e = bot_ext.get_logs_tail(lines=10)
            self.assertFalse(ok_e)
            self.assertNotIn(secret_pin, msg_e)
            self.assertNotIn(secret_tok, msg_e)

            with mock.patch.object(bot_ext.sp, "run", side_effect=RuntimeError(f"exc {secret_pin} {secret_tok}")):
                ok_x, msg_x = bot_ext.get_logs_tail(lines=10)
            self.assertFalse(ok_x)
            self.assertNotIn(secret_pin, msg_x)
            self.assertNotIn(secret_tok, msg_x)

    def test_l11_run_ai_sub_retry_uses_ai_state_lock(self):
        with open(os.path.join(OPT_DIR, "tg-bot.py"), encoding="utf-8") as f:
            src = f.read()
        m = re.search(r"def _run_ai_sub_retry\(cq_mid\):.*?(?=\ndef )", src, re.S)
        self.assertIsNotNone(m)
        self.assertIn("with bot_ext._ai_state_lock:\n                bot_ext._ai_sub_err_ts = 0.0", m.group(0))

    def test_vpn_route_p2p_xray_all_ipv6_wg0_and_iface_regex(self):
        with open(os.path.join(REPO_ROOT, "etc", "wireguard", "vpn-route.sh"), encoding="utf-8") as f:
            vr = f.read()
        self.assertIn("^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$", vr)
        self.assertIn(
            "-A PREROUTING -p tcp -m multiport --dports 6881:6889,6969,51413,1337 -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j RETURN",
            vr,
        )
        self.assertIn(
            "-A VPN_FORWARD -p tcp -m multiport --dports 6881:6889,6969,51413,1337 -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j REJECT --reject-with tcp-reset",
            vr,
        )
        self.assertIn(
            "-A VPN_FORWARD -p udp -m multiport --dports 6881:6889,6969,51413,1337 -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j REJECT --reject-with icmp-port-unreachable",
            vr,
        )
        self.assertIn("-A VPN_INPUT6 -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", vr)
        self.assertIn("-A VPN_INPUT6 -i wg0 -j DROP", vr)
        self.assertIn("-A VPN_FORWARD6 -i wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", vr)
        self.assertIn("-A VPN_FORWARD6 -i wg0 -j DROP", vr)
        self.assertIn("iptables -w 5 -A FORWARD -j ACCEPT", vr)
        # Ensure P2P RETURN is after BYPASS_MAC and before REDIRECT :12345
        self.assertLess(vr.index('-A PREROUTING -i ${LAN_IF} -j BYPASS_MAC'), vr.index("6881:6889,6969,51413,1337 -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j RETURN"))
        self.assertLess(vr.index("6881:6889,6969,51413,1337 -m set ! --match-set ru_zone dst -m set ! --match-set ru_ips dst -j RETURN"), vr.index("REDIRECT --to-ports 12345"))

    def test_manifest_backup_restore_and_permissions_parity(self):
        with open(os.path.join(REPO_ROOT, "install.sh"), encoding="utf-8") as f:
            ish = f.read()
        with open(os.path.join(REPO_ROOT, "update.sh"), encoding="utf-8") as f:
            ush = f.read()
        with open(os.path.join(REPO_ROOT, "restore.sh"), encoding="utf-8") as f:
            rsh = f.read()
        with open(os.path.join(OPT_DIR, "bot_ext.py"), encoding="utf-8") as f:
            bext = f.read()

        # Manifest parity between install.sh and update.sh
        self.assertEqual(_extract_manifest(ish), _extract_manifest(ush))
        man = _extract_manifest(ush)
        self.assertIn("etc/wireguard/vpn-route.sh:755", man)
        self.assertIn("etc/systemd/system/wg-quick@wg0.service.d/restart.conf:644", man)
        self.assertIn("etc/systemd/journald.conf.d/00-volatile.conf:644", man)

        # Backup and restore cover /etc/cron.d/vpnpi and 10-vpnpi-no-stub.conf
        self.assertIn('"/etc/cron.d/vpnpi"', bext)
        self.assertIn('"/etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf"', bext)
        self.assertIn('"etc/cron.d/vpnpi"', rsh)
        self.assertIn('"etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf"', rsh)

        # Unified permissions
        self.assertIn("chmod 755 /etc/wireguard/vpn-route.sh", rsh)
        self.assertIn("chmod 755 /etc/vpnpi", rsh)
        self.assertIn("chmod 644 /etc/vpnpi/install.env", rsh)
        self.assertIn("chmod 644 /etc/cron.d/vpnpi", rsh)
        self.assertIn("chmod 644 /etc/systemd/resolved.conf.d/10-vpnpi-no-stub.conf", rsh)

        # restore.sh hardening checks
        self.assertIn('export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"', rsh)
        for parent_dir in ("etc/systemd", "etc/systemd/resolved.conf.d", "etc/cron.d", "etc/vpnpi", "usr/local/bin", "var/lib"):
            self.assertIn(parent_dir, rsh)
        self.assertNotIn('"etc/systemd/",', rsh)
        self.assertIn('"etc/systemd/system/"', rsh)
        self.assertIn('"etc/systemd/resolved.conf.d/"', rsh)
        self.assertIn('/etc/ssh/sshd_config.d/99-no-password.conf "$ROLLBACK_DIR/etc/ssh/sshd_config.d/99-no-password.conf"', rsh)
        self.assertIn('if [ "${SERVICES_STOPPED:-0}" -eq 1 ]; then\n        rm -f /etc/vpnpi-root.crontab', rsh)
        self.assertIn("! systemctl is-active --quiet NetworkManager", rsh)
        self.assertIn("if [ -x /etc/wireguard/vpn-route.sh ] && systemctl is-active --quiet wg-quick@wg0", rsh)

        # Runtime test of restore.sh crontab dedup helper
        dedup_code = _extract_python_heredoc(rsh, r'python3 - /etc/vpnpi-root\.crontab /etc/cron\.d/vpnpi "\$filtered_cron"')
        with tempfile.TemporaryDirectory() as td:
            ct = os.path.join(td, "root.ct")
            cd = os.path.join(td, "vpnpi.cron")
            out = os.path.join(td, "filtered.ct")
            with open(cd, "w", encoding="utf-8", newline="\n") as f:
                f.write("0 4 * * * root UPDATE_RU_ZONE=1 /etc/wireguard/vpn-route.sh\n0 12 * * 0 root python3 -c \"import bot_ext; bot_ext.backup()\"\n")
            with open(ct, "w", encoding="utf-8", newline="\n") as f:
                f.write("0 4 * * * /etc/wireguard/vpn-route.sh\n0 12 * * 0 python3 -c \"import bot_ext; bot_ext.backup()\"\n")
            res_all_dup = subprocess.run([sys.executable, "-c", dedup_code, ct, cd, out], capture_output=True, text=True, timeout=10)
            self.assertEqual(res_all_dup.returncode, 10)
            self.assertIn("[WARN]", res_all_dup.stderr)

            with open(ct, "w", encoding="utf-8", newline="\n") as f:
                f.write("0 4 * * * /etc/wireguard/vpn-route.sh\n0 3 1 * * /usr/local/bin/custom-job\n")
            res_partial = subprocess.run([sys.executable, "-c", dedup_code, ct, cd, out], capture_output=True, text=True, timeout=10)
            self.assertEqual(res_partial.returncode, 0, res_partial.stderr)
            with open(out, encoding="utf-8") as f:
                filtered_txt = f.read()
            self.assertNotIn("vpn-route.sh", filtered_txt)
            self.assertIn("custom-job", filtered_txt)

    def test_update_sh_warnings_skip_inactive_strict_versions_and_tarfile(self):
        with open(os.path.join(REPO_ROOT, "update.sh"), encoding="utf-8") as f:
            ush = f.read()
        self.assertIn('sysctl --system >/dev/null || echo "[WARN] sysctl --system finished with warnings" >&2', ush)
        self.assertIn("_maybe_add_restart_svc", ush)
        self.assertIn("systemctl is-active --quiet", ush)
        self.assertIn("[SKIP]", ush)
        self.assertIn("tarfile.open", ush)
        self.assertIn("_validate_versions_env", ush)

        bash = _find_bash()
        if not bash:
            self.skipTest("bash not available")
        m_val = re.search(r"(_validate_versions_env\(\) \{.*?\n\})", ush, re.S)
        self.assertIsNotNone(m_val)
        fn_sh = m_val.group(1)

        with tempfile.TemporaryDirectory() as td:
            bad_zero = os.path.join(td, "zero.env")
            with open(bad_zero, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "ADGUARD_VERSION=v1.0.3\n"
                    "ADGUARD_SHA256_ARM64=" + ("0" * 64) + "\n"
                    "ADGUARD_SHA256_AMD64=" + ("a" * 63 + "b") + "\n"
                    "XRAY_VERSION=v26.12.22\n"
                    "XRAY_SHA256_ARM64=" + ("c" * 63 + "d") + "\n"
                    "XRAY_SHA256_AMD64=" + ("e" * 63 + "f") + "\n"
                )
            r1 = subprocess.run([bash, "-c", f"set -euo pipefail\n{fn_sh}\n_validate_versions_env \"{bad_zero.replace(chr(92), '/')}\""], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(r1.returncode, 0)

            bad_dup = os.path.join(td, "dup.env")
            with open(bad_dup, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "ADGUARD_VERSION=v1.0.3\n"
                    "ADGUARD_VERSION=v1.0.3\n"
                    "ADGUARD_SHA256_ARM64=" + ("1" * 63 + "2") + "\n"
                    "ADGUARD_SHA256_AMD64=" + ("3" * 63 + "4") + "\n"
                    "XRAY_VERSION=v26.12.22\n"
                    "XRAY_SHA256_ARM64=" + ("5" * 63 + "6") + "\n"
                    "XRAY_SHA256_AMD64=" + ("7" * 63 + "8") + "\n"
                )
            r2 = subprocess.run([bash, "-c", f"set -euo pipefail\n{fn_sh}\n_validate_versions_env \"{bad_dup.replace(chr(92), '/')}\""], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(r2.returncode, 0)

            bad_unk = os.path.join(td, "unk.env")
            with open(bad_unk, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "ADGUARD_VERSION=v1.0.3\n"
                    "EXTRA_KEY=1\n"
                    "ADGUARD_SHA256_ARM64=" + ("1" * 63 + "2") + "\n"
                    "ADGUARD_SHA256_AMD64=" + ("3" * 63 + "4") + "\n"
                    "XRAY_VERSION=v26.12.22\n"
                    "XRAY_SHA256_ARM64=" + ("5" * 63 + "6") + "\n"
                    "XRAY_SHA256_AMD64=" + ("7" * 63 + "8") + "\n"
                )
            r3 = subprocess.run([bash, "-c", f"set -euo pipefail\n{fn_sh}\n_validate_versions_env \"{bad_unk.replace(chr(92), '/')}\""], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(r3.returncode, 0)

    def test_install_sh_pin_file_comment_stub_resolv_cron_yaml_and_ssh_keys(self):
        with open(os.path.join(REPO_ROOT, "install.sh"), encoding="utf-8") as f:
            ish = f.read()

        # M-2: PIN never passed on python3 argv
        self.assertNotIn('"$PI_DASH_TMPL_SRC" "$dash_env_tmp" "$GENERATED_DASH_PIN"', ish)
        self.assertIn('"$PI_DASH_TMPL_SRC" "$dash_env_tmp" "$dash_pin_tmp"', ish)

        # L-15: neutral template comment
        self.assertIn("# Resolve template files (example or local config)", ish)
        self.assertNotIn("приватным", ish)

        # L-6: handles stub-resolv.conf symlink switch
        self.assertIn("*stub-resolv.conf)", ish)
        self.assertIn('os.symlink(target, tmp_name)', ish)
        self.assertIn('os.replace(tmp_name, link_path)', ish)

        # L-4: YAML editor strips inline comment before [] and allows 2-space list items
        agh_code = _extract_python_heredoc(ish, r'python3 - "\$AGH_TMPL_SRC" "\$agh_yaml_tmp"')
        with tempfile.TemporaryDirectory() as td:
            yin = os.path.join(td, "in.yaml")
            yout = os.path.join(td, "out.yaml")
            with open(yin, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "dns:\n"
                    "  allowed_clients: [] # open\n"
                    "  bootstrap_dns:\n"
                    "  - 192.168.0.1\n"
                    "  port: 53\n"
                )
            subprocess.run(
                [sys.executable, "-c", agh_code, yin, yout, "eth0", "10.0.0.2", "10.0.0.1", "10.0.0.0/24", os.path.join(td, "pw"), os.path.join(td, "u")],
                check=True,
                timeout=10,
            )
            with open(yout, encoding="utf-8") as f:
                ytxt = f.read()
            self.assertIn("  allowed_clients:\n", ytxt)
            self.assertIn("    - 100.64.0.0/10\n", ytxt)
            self.assertIn("  - 10.0.0.1\n", ytxt)

        # M-12: strict authorized_keys validation (fallback regex branch without ssh-keygen)
        bash = _find_bash()
        if bash:
            m_ak = re.search(r"(_has_authorized_key_file\(\) \{.*?\n\})", ish, re.S)
            self.assertIsNotNone(m_ak)
            ak_fn = m_ak.group(1)
            with tempfile.TemporaryDirectory() as td:
                bad_kf = os.path.join(td, "bad_keys")
                good_kf = os.path.join(td, "good_keys")
                with open(bad_kf, "w", encoding="utf-8", newline="\n") as f:
                    f.write("# just a comment\nnot really an ssh key\n")
                with open(good_kf, "w", encoding="utf-8", newline="\n") as f:
                    f.write("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterial1234567890 user@host\n")
                r_bad = subprocess.run(
                    [bash, "-c", f"set -euo pipefail\ncommand() {{ return 1; }}\n{ak_fn}\n_has_authorized_key_file \"{bad_kf.replace(chr(92), '/')}\""],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertNotEqual(r_bad.returncode, 0)
                r_good = subprocess.run(
                    [bash, "-c", f"set -euo pipefail\ncommand() {{ return 1; }}\n{ak_fn}\n_has_authorized_key_file \"{good_kf.replace(chr(92), '/')}\""],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(r_good.returncode, 0, r_good.stderr)


if __name__ == "__main__":
    unittest.main()
