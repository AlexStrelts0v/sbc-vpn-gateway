import copy
import io
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from _helpers import REPO_ROOT, extract_bash_fn, find_bash, to_bash_path

os.environ.setdefault("TG_BOT_TOKEN", "123456:TEST_TOKEN")
os.environ.setdefault("TG_ADMIN_ID", "99999999")
os.environ.setdefault("DASH_PIN", "test-pin-1234")

import bot_ext  # noqa: E402


def _read_repo(rel):
    with open(os.path.join(REPO_ROOT, *rel.split("/")), "r", encoding="utf-8") as f:
        return f.read()


class TestWaveAP1CoreFixes(unittest.TestCase):
    def test_ssrf_rfc2765_ctrl_chars_and_download_settings_ipv6(self):
        self.assertTrue(bot_ext._is_disallowed_vless_ip("::ffff:0:127.0.0.1"))
        self.assertTrue(bot_ext._is_disallowed_vless_ip("::ffff:0:10.0.0.1"))
        bad_uri = (
            "vless://11111111-2222-3333-4444-555555555555@[::ffff:0:127.0.0.1]:443"
            "?type=tcp&security=tls#rfc2765"
        )
        self.assertIsNone(bot_ext._parse_vless_uri(bad_uri))

        for bad_q in (
            "sni=evil%0d%0afoo",
            "host=evil%0abar",
            "alpn=h2%00x",
            "path=/ok%7fbad",
            "serviceName=svc%1b[31m",
            "authority=a%0db",
        ):
            u = f"vless://11111111-2222-3333-4444-555555555555@8.8.8.8:443?type=tcp&security=tls&{bad_q}#n"
            self.assertIsNone(bot_ext._parse_vless_uri(u), msg=bad_q)

        # _sanitize_download_settings uses AF_UNSPEC and rejects if DNS returns a private IPv6 address
        ds = {"address": "dual-v6-priv.invalid-test.org", "port": 443, "security": "tls", "network": "tcp"}
        infos = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 0, 0, 0)),
        ]
        with mock.patch.object(bot_ext.socket, "getaddrinfo", return_value=infos) as m_ga:
            self.assertIsNone(bot_ext._sanitize_download_settings(ds))
        self.assertEqual(m_ga.call_args.args[2], socket.AF_UNSPEC)

        # _fetch_sub_nodes drops nodes resolving to private IPs via _check_sub_dns_not_private and caches duplicates
        sub_body = "\n".join([
            "vless://11111111-2222-3333-4444-555555555555@bad-priv.net-test.org:443?type=tcp&security=tls#BadPriv",
            "vless://11111111-2222-3333-4444-555555555555@good-pub.net-test.org:443?type=tcp&security=tls#Good1",
            "vless://11111111-2222-3333-4444-555555555555@good-pub.net-test.org:8443?type=tcp&security=tls#Good2",
        ])
        dns_seen = []

        def _fake_sub_dns(url):
            dns_seen.append(url)
            if "bad-priv" in url:
                return False, "", "private"
            return True, "93.184.216.34", ""

        with mock.patch.object(bot_ext, "_fetch_sub_text", return_value=(True, sub_body)), \
             mock.patch.object(bot_ext, "_check_sub_dns_not_private", side_effect=_fake_sub_dns):
            ok_s, valid_s, _ = bot_ext._fetch_sub_nodes("https://sub.net-test.org/feed", {})
        self.assertTrue(ok_s)
        self.assertEqual([n["remark"] for n in valid_s], ["Good1", "Good2"])
        self.assertEqual(len(dns_seen), 2)

    def test_routing_ipset_none_keeps_ai_apply_false_rolls_back_and_tg_ipset_error(self):
        with tempfile.TemporaryDirectory() as td:
            af = os.path.join(td, "ag-ipset.txt")
            orig = "existing.example.org/vpn_ips\n"
            with open(af, "w", encoding="utf-8") as f:
                f.write(orig)

            # 1) ipset test returning None must treat keep_ai=True
            msgs = []
            with mock.patch.object(bot_ext, "AG_IPSET_FILE", af), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_resolve_ipv4s", return_value=["93.184.216.34"]), \
                 mock.patch.object(bot_ext, "_ipset_has", side_effect=lambda s, _ip: None if s == "ai_ips" else False), \
                 mock.patch.object(bot_ext, "_apply_ip_route", return_value=True) as m_apply, \
                 mock.patch.object(bot_ext, "_sync_agh_after_ag_ipset_change_unlocked", return_value=(True, "")):
                bot_ext.route_cmd("впн site.example.org", msgs.append)
            m_apply.assert_called_once_with("93.184.216.34", "впн", keep_ai=True)

            # 2) _apply_ip_route() == False rolls back ag-ipset.txt and avoids success message
            with open(af, "w", encoding="utf-8") as f:
                f.write(orig)
            msgs2 = []
            with mock.patch.object(bot_ext, "AG_IPSET_FILE", af), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_resolve_ipv4s", return_value=["93.184.216.34"]), \
                 mock.patch.object(bot_ext, "_ipset_has", return_value=False), \
                 mock.patch.object(bot_ext, "_apply_ip_route", return_value=False), \
                 mock.patch.object(bot_ext, "_sync_agh_after_ag_ipset_change_unlocked") as m_sync, \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0)):
                bot_ext.route_cmd("впн fail.example.org", msgs2.append)
            m_sync.assert_not_called()
            self.assertTrue(any("откат" in m for m in msgs2))
            with open(af, encoding="utf-8") as f:
                self.assertEqual(f.read(), orig)

            # 3) del_rule rolls back ag-ipset.txt when _apply_ip_route() == False
            with open(af, "w", encoding="utf-8") as f:
                f.write(orig)
            with mock.patch.object(bot_ext, "AG_IPSET_FILE", af), \
                 mock.patch.object(bot_ext, "agh_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_resolve_ipv4s", return_value=["93.184.216.34"]), \
                 mock.patch.object(bot_ext, "_ipset_has", return_value=True), \
                 mock.patch.object(bot_ext, "_apply_ip_route", return_value=False), \
                 mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=0)):
                self.assertFalse(bot_ext.del_rule("existing.example.org"))
            with open(af, encoding="utf-8") as f:
                self.assertEqual(f.read(), orig)

            # 4) _ensure_tg_ipset error leaves TG_WG_FLAG intact
            tg_flag = os.path.join(td, "tg-via-wg")
            with open(tg_flag, "w", encoding="utf-8") as f:
                f.write("1\n")
            with mock.patch.object(bot_ext, "TG_WG_FLAG", tg_flag), \
                 mock.patch.object(bot_ext, "vpn_route_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_ensure_tg_ipset", return_value=(False, "ipset broken")):
                ok_tg, err_tg = bot_ext.tg_set_mode("xray")
            self.assertFalse(ok_tg)
            self.assertIn("ipset broken", err_tg)
            self.assertTrue(os.path.exists(tg_flag))

    def test_wg_toctou_rollback_empty_old_cfg_and_input_validation(self):
        # 1) TOCTOU guard in wg_ok(): profile switches between pre-lock read and in-lock re-read
        with tempfile.TemporaryDirectory() as td:
            wg_p = os.path.join(td, "wg0.conf")
            k1 = "A" * 42 + "A="
            k2 = "B" * 42 + "A="
            cfg1 = f"[Peer]\nPublicKey = {k1}\nEndpoint = 1.1.1.1:51820\n"
            cfg2 = f"[Peer]\nPublicKey = {k2}\nEndpoint = 2.2.2.2:51820\n"
            with open(wg_p, "w", encoding="utf-8") as f:
                f.write(cfg1)

            def _swap_on_resolve(_ep):
                with open(wg_p, "w", encoding="utf-8") as f:
                    f.write(cfg2)
                return "1.1.1.1:51820"

            with mock.patch.object(bot_ext, "WG_CONF", wg_p), \
                 mock.patch.object(bot_ext, "_wg_probe", return_value=False), \
                 mock.patch.object(bot_ext, "_resolve_wg_endpoint_target", side_effect=_swap_on_resolve), \
                 mock.patch.object(bot_ext, "_wg_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_wg_refresh_endpoint_unlocked") as m_ref:
                self.assertFalse(bot_ext.wg_ok())
            m_ref.assert_not_called()

            # 2) rollback_wg() with no prior wg0.conf deletes broken wg0.conf and runs vpn-route.sh on restart failure
            wg_empty = os.path.join(td, "new-wg0.conf")
            bak_p = wg_empty + ".bak"
            with open(bak_p, "w", encoding="utf-8") as f:
                f.write(
                    "[Interface]\nPrivateKey = BAK\nAddress = 10.0.0.3/32\n"
                    "[Peer]\nPublicKey = P2\nEndpoint = 1.1.1.1:51820\nAllowedIPs = 0.0.0.0/0\n"
                )
            calls = []

            def _fake_run(cmd, **kw):
                calls.append((cmd, kw.get("env")))
                if cmd[:2] == ["systemctl", "restart"]:
                    return mock.Mock(returncode=1, stderr="boom")
                return mock.Mock(returncode=0, stderr="")

            def _write_tmp(p, c, **_kw):
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(c)

            with mock.patch.object(bot_ext, "WG_CONF", wg_empty), \
                 mock.patch.object(bot_ext, "_wg_file_lock", mock.MagicMock()), \
                 mock.patch.object(bot_ext, "_atomic_write", side_effect=_write_tmp), \
                 mock.patch.object(bot_ext, "_fsync_dir"), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=_fake_run):
                ok_rb, _ = bot_ext.rollback_wg()
            self.assertFalse(ok_rb)
            self.assertFalse(os.path.exists(wg_empty))
            vr_calls = [(c, e) for c, e in calls if c == ["/etc/wireguard/vpn-route.sh"]]
            self.assertTrue(vr_calls)
            self.assertEqual((vr_calls[0][1] or {}).get("SKIP_RU_DOWNLOAD"), "1")

        # 3) Option-like inputs rejected in q_dns / q_dns_all / wg_handshake_age_sec
        with mock.patch.object(bot_ext.sp, "run") as m_sp:
            self.assertEqual(bot_ext.q_dns("-h"), "")
            self.assertEqual(bot_ext.q_dns_all("+trace"), [])
            self.assertIsNone(bot_ext.wg_handshake_age_sec("--help"))
            self.assertIsNone(bot_ext.wg_handshake_age_sec("bad iface!"))
        m_sp.assert_not_called()

    def test_split_tg_chunks_oversized_tag_and_backup_double_dash(self):
        # 1) Opening HTML tag > 4096 UTF-16 is escaped and split without exceeding limit
        huge_tag = '<a href="https://example.invalid/' + ("x" * 5000) + '">link</a> tail'
        chunks = bot_ext._split_tg_chunks(huge_tag, limit=4000)
        self.assertGreaterEqual(len(chunks), 2)
        for ch in chunks:
            self.assertLessEqual(bot_ext._utf16_len(ch), 4096)
        self.assertNotIn('<a href="https://example.invalid/' + ("x" * 5000), "".join(chunks))

        # 2) backup() places "--" before target files and excludes __pycache__/*.pyc
        with tempfile.TemporaryDirectory() as td:
            core_dir = os.path.join(td, "vpnpi_core")
            pycache = os.path.join(core_dir, "__pycache__")
            os.makedirs(pycache)
            good_f = os.path.join(core_dir, "common.py")
            pyc_f = os.path.join(pycache, "common.cpython-312.pyc")
            with open(good_f, "w", encoding="utf-8") as f:
                f.write("# ok\n")
            with open(pyc_f, "wb") as f:
                f.write(b"pyc")
            tar_cmds = []

            def _fake_tar(cmd, **kw):
                if cmd and cmd[0] == "tar":
                    tar_cmds.append(list(cmd))
                    with open(cmd[2], "wb") as out:
                        out.write(b"\x1f\x8b" + b"0" * 64)
                    return mock.Mock(returncode=0, stdout="", stderr="")
                return mock.Mock(returncode=1, stdout="", stderr="")

            fake_resp = mock.Mock(status=200, read=lambda _n=-1: b'{"ok":true}')
            fake_conn = mock.Mock(getresponse=lambda: fake_resp)
            real_tmpdir = tempfile.TemporaryDirectory
            with mock.patch.object(bot_ext.glob, "glob", side_effect=lambda pat: [good_f] if "vpnpi_core" in pat else []), \
                 mock.patch("os.path.exists", side_effect=lambda p: p in (good_f, core_dir)), \
                 mock.patch("tempfile.TemporaryDirectory", side_effect=lambda prefix="", dir=None: real_tmpdir(prefix=prefix, dir=td)), \
                 mock.patch.object(bot_ext.sp, "run", side_effect=_fake_tar), \
                 mock.patch.object(bot_ext, "_open_tg_https_conn", return_value=fake_conn):
                self.assertTrue(bot_ext.backup(tok="123:ABC", adm="999"))
            self.assertEqual(len(tar_cmds), 1)
            tcmd = tar_cmds[0]
            self.assertIn("--", tcmd)
            dd_idx = tcmd.index("--")
            self.assertIn(good_f, tcmd[dd_idx + 1:])
            self.assertFalse(any("__pycache__" in a or a.endswith(".pyc") for a in tcmd))

    def test_updates_validation_lock_oversized_timeout_and_rolled_back(self):
        # 1) Double-encoded traversal rejected
        pref = "https://github.com/acme/gw/"
        self.assertEqual(bot_ext._validate_github_release_url(pref + "releases/%252e%252e/other", pref), "")
        self.assertEqual(bot_ext._validate_github_release_url(pref + "releases/%25252e%25252e/other", pref), "")

        # 2) Leading - / . rejected in repo/ref
        for bad_repo in ("-bad/repo", "owner/.git", ".hidden/repo", "owner/-repo"):
            self.assertEqual(bot_ext._validate_project_repo(bad_repo), "", msg=bad_repo)
        self.assertEqual(bot_ext._validate_project_ref("-main"), "")

        # 3) _self_update_active() does NOT pass O_CREAT and returns False on FileNotFoundError
        seen_flags = []

        def _fake_open(_path, flags, *_a):
            seen_flags.append(flags)
            raise FileNotFoundError("no lock")

        fake_fcntl = mock.Mock()
        with mock.patch.object(bot_ext, "fcntl", fake_fcntl), \
             mock.patch.object(bot_ext.sp, "run", return_value=mock.Mock(returncode=3, stdout="inactive\n")), \
             mock.patch("os.access", return_value=True), \
             mock.patch("os.open", side_effect=_fake_open):
            self.assertFalse(bot_ext._self_update_active())
        self.assertTrue(seen_flags)
        self.assertEqual(seen_flags[0] & os.O_CREAT, 0)

        # 4) _download_github_tarball reports 15 MiB limit if TimeoutExpired hits while oversized
        with tempfile.TemporaryDirectory() as td:
            dst = os.path.join(td, "pkg.tar.gz")

            class _SlowOversizedProc:
                def __init__(self, cmd):
                    self.stdin = io.BytesIO()
                    self.stdout = io.BytesIO(b"X" * 200)
                    self.stderr = io.BytesIO(b"")
                    self._waits = 0

                def kill(self):
                    pass

                def wait(self, timeout=None):
                    self._waits += 1
                    if self._waits == 1:
                        raise subprocess.TimeoutExpired("curl", timeout)
                    return -9

            with mock.patch.object(bot_ext, "_bin_update_proxy_candidates", return_value=[None]), \
                 mock.patch.object(bot_ext, "_PROJECT_TARBALL_MAX_BYTES", 64), \
                 mock.patch.object(bot_ext.sp, "Popen", side_effect=lambda cmd, **_kw: _SlowOversizedProc(cmd)):
                ok_dl, err_dl = bot_ext._download_github_tarball("https://api.github.com/repos/acme/gw/tarball/v2.1.0", dst)
            self.assertFalse(ok_dl)
            self.assertIn("15 МБ", err_dl)

            # 5) pop_self_update_result distinguishes rolled_back=False vs rolled_back=True
            res_f = os.path.join(td, "res.json")
            for rb_val, expected in (
                (False, "система не тронута"),
                (True, "сработал автооткат"),
            ):
                with open(res_f, "w", encoding="utf-8") as f:
                    json.dump({"ok": False, "rc": 1, "rolled_back": rb_val, "version": "2.1.0", "output_tail": "err"}, f)
                with mock.patch.object(bot_ext, "PROJECT_RESULT_FILE", res_f), \
                     mock.patch.object(bot_ext, "_cleanup_stale_project_update_artifacts"):
                    rep = bot_ext.pop_self_update_result()
                self.assertIn(expected, rep)


class TestWaveAP4BashAndGenFixes(unittest.TestCase):
    def test_xray_migrate_sh_inc_parity_with_python(self):
        bash = find_bash()
        if not bash:
            self.skipTest("bash not available")
        inc = _read_repo("scripts/bash_common/xray_migrate.sh.inc")
        py_match = re.search(r"<<'PY'\n(.*?)\nPY", inc, re.S)
        self.assertIsNotNone(py_match)
        ns = {}
        with tempfile.TemporaryDirectory() as td:
            src_p = os.path.join(td, "src.json")
            dst_p = os.path.join(td, "dst.json")
            cases = [
                {
                    "outbounds": [{
                        "tag": "best",
                        "protocol": "vless",
                        "settings": {
                            "address": "flat.example.org",
                            "flow": "",
                            "level": True,
                            "vnext": [{
                                "address": "legacy.example.org",
                                "port": 8443,
                                "users": [{"id": "11111111-2222-3333-4444-555555555555", "encryption": "none", "flow": "xtls-rprx-vision", "level": 0}],
                            }],
                        },
                    }]
                },
                {
                    "outbounds": [{
                        "tag": "tg1",
                        "protocol": "vless",
                        "settings": {
                            "address": "flat2.example.org",
                            "encryption": "",
                            "vnext": [{"address": "legacy2.example.org", "port": 443, "users": []}],
                        },
                    }]
                },
            ]
            for obj in cases:
                py_obj = copy.deepcopy(obj)
                self.assertTrue(bot_ext.migrate_xray_vnext_to_flat(py_obj))
                with open(src_p, "w", encoding="utf-8") as f:
                    json.dump(obj, f)
                if os.path.exists(dst_p):
                    os.unlink(dst_p)
                res = subprocess.run([sys.executable, "-c", py_match.group(1), src_p, dst_p], capture_output=True, text=True, timeout=10)
                self.assertEqual(res.returncode, 10, res.stderr)
                with open(dst_p, encoding="utf-8") as f:
                    sh_obj = json.load(f)
                self.assertEqual(sh_obj, py_obj)

    def test_gen_bash_rejects_unused_fragment_and_unclosed_marker(self):
        gen_path = os.path.join(REPO_ROOT, "scripts", "gen_bash.py")
        import importlib.util
        spec = importlib.util.spec_from_file_location("gen_bash_wave_a", gen_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        # 1) Unclosed marker
        _, _, _, errs = mod._render_target("fake.sh", "# BEGIN GENERATED: foo\necho hi\n")
        self.assertTrue(any("unclosed BEGIN GENERATED" in e for e in errs))

        # 2) Unused .sh.inc rejected under --check
        with tempfile.TemporaryDirectory() as td:
            cdir = os.path.join(td, "bash_common")
            os.makedirs(cdir)
            with open(os.path.join(cdir, "used.sh.inc"), "w", encoding="utf-8", newline="\n") as f:
                f.write("echo used\n")
            with open(os.path.join(cdir, "orphan.sh.inc"), "w", encoding="utf-8", newline="\n") as f:
                f.write("echo orphan\n")
            tgt = os.path.join(td, "t.sh")
            with open(tgt, "w", encoding="utf-8", newline="\n") as f:
                f.write("# BEGIN GENERATED: used\necho used\n# END GENERATED: used\n")
            with mock.patch.object(mod, "REPO_ROOT", mod.pathlib.Path(td)), \
                 mock.patch.object(mod, "COMMON_DIR", mod.pathlib.Path(cdir)), \
                 mock.patch.object(mod, "TARGETS", ("t.sh",)):
                rc = mod.main(["--check"])
            self.assertEqual(rc, 1)

    def test_vpn_route_ag_pause_without_lan_ip_and_ru_zone_chunked_limit(self):
        bash = find_bash()
        if not bash:
            self.skipTest("bash not available")
        vr = _read_repo("etc/wireguard/vpn-route.sh")

        with tempfile.TemporaryDirectory() as td:
            bin_dir = os.path.join(td, "bin")
            wg_dir = os.path.join(td, "wg")
            run_dir = os.path.join(td, "run")
            etc_vpnpi = os.path.join(td, "vpnpi")
            sys_net = os.path.join(td, "sys_net")
            os.makedirs(bin_dir)
            os.makedirs(wg_dir)
            os.makedirs(run_dir)
            os.makedirs(etc_vpnpi)
            os.makedirs(os.path.join(sys_net, "eth0"))
            log_file = os.path.join(td, "calls.log").replace("\\", "/")

            with open(os.path.join(wg_dir, "wg0.conf"), "w", encoding="utf-8") as f:
                f.write("[Interface]\nPrivateKey = TEST\n")
            with open(os.path.join(wg_dir, "ru.zone"), "w", encoding="utf-8") as f:
                f.write("1.2.3.0/24\n")
            with open(os.path.join(run_dir, "ag-pause.ts"), "w", encoding="utf-8") as f:
                f.write(str(int(time.time()) + 600) + "\n")
            with open(os.path.join(etc_vpnpi, "install.env"), "w", encoding="utf-8") as f:
                f.write("LAN_IF=eth0\nGW_IP=192.168.0.1\n")

            def _mk_stub(name, body):
                p = os.path.join(bin_dir, name)
                with open(p, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write("#!/bin/bash\n" + body + "\n")
                os.chmod(p, 0o755)

            _mk_stub("ip", 'if [ "${1:-}" = "-4" ] && [ "${2:-}" = "route" ]; then echo "default via 192.168.0.1 dev eth0"; fi\nexit 0')
            _mk_stub("ipset", 'if [ "${1:-}" = "restore" ]; then cat >/dev/null; fi\nexit 0')
            _mk_stub("iptables-restore", f'cat >> "{log_file}"\nexit 0')
            _mk_stub("iptables", 'for a in "$@"; do if [ "$a" = "-D" ]; then exit 1; fi; done\nexit 0')
            _mk_stub("ip6tables-restore", "cat >/dev/null\nexit 0")
            _mk_stub("ip6tables", 'for a in "$@"; do if [ "$a" = "-D" ]; then exit 1; fi; done\nexit 0')
            _mk_stub("sysctl", "exit 0")
            _mk_stub("flock", "exit 0")
            _mk_stub("logger", "exit 0")
            _mk_stub("tc", "exit 0")

            bin_posix = to_bash_path(bin_dir)
            patched = (
                vr
                .replace("/etc/wireguard", to_bash_path(wg_dir))
                .replace("/etc/vpnpi/install.env", to_bash_path(os.path.join(etc_vpnpi, "install.env")))
                .replace("/run/ag-pause.ts", to_bash_path(os.path.join(run_dir, "ag-pause.ts")))
                .replace("/run/vpn-route.lock", to_bash_path(os.path.join(run_dir, "vpn-route.lock")))
                .replace("/proc/net/if_inet6", to_bash_path(os.path.join(run_dir, "no_v6")))
                .replace("/sys/class/net/", to_bash_path(sys_net) + "/")
                .replace('export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"', f'export PATH="{bin_posix}:$PATH"')
            )
            test_sh = os.path.join(td, "vr-pause.sh")
            with open(test_sh, "w", encoding="utf-8", newline="\n") as f:
                f.write(patched)
            os.chmod(test_sh, 0o755)
            env = dict(os.environ, SKIP_RU_DOWNLOAD="1")
            res = subprocess.run([bash, to_bash_path(test_sh)], capture_output=True, text=True, timeout=15, env=env)
            self.assertEqual(res.returncode, 0, res.stderr)
            with open(log_file, encoding="utf-8") as f:
                rules = f.read()
            ru_pos = rules.index("-A PREROUTING -i eth0 -m set ! --match-set ru_zone dst")
            for proto in ("udp", "tcp"):
                rule = f"-A PREROUTING -i eth0 -p {proto} --dport 53 -j MARK --set-xmark 0x64/0xff"
                self.assertIn(rule, rules)
                self.assertLess(rules.index(rule), ru_pos)
            self.assertNotIn("-i tailscale+ -d ", rules.split("COMMIT")[0])

            # Chunked ru.zone > 5 MiB (5242881 bytes) is rejected even if curl ignores --max-filesize
            fn_dl = extract_bash_fn(vr, "_try_download_ru_zone")
            big_tmp = os.path.join(td, "ru.tmp")
            big_clean = os.path.join(td, "ru.clean")
            dl_script = (
                "set -euo pipefail\n"
                'U="https://example.invalid/ru.zone"\n'
                f'RU_TMP="{to_bash_path(big_tmp)}"\n'
                f'RU_CLEAN="{to_bash_path(big_clean)}"\n'
                'RU_READY=0; RU_COUNT=0; RU_UPDATE_ERR=""\n'
                'log_ru_zone() { echo "$1" >&2; }\n'
                'filter_valid_cidrs() { cat; }\n'
                'curl() { head -c 5242885 /dev/zero; }\n'
                + fn_dl + "\n"
                '_try_download_ru_zone "direct"\n'
            )
            res_dl = subprocess.run([bash, "-c", dl_script], capture_output=True, text=True, timeout=15)
            self.assertNotEqual(res_dl.returncode, 0)
            self.assertIn("exceeded 5 MiB limit", res_dl.stderr)


if __name__ == "__main__":
    unittest.main()
