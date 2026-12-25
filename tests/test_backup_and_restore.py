import os
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OPT_DIR = os.path.join(REPO_ROOT, "opt")
if OPT_DIR not in sys.path:
    sys.path.insert(0, OPT_DIR)

import bot_ext  # noqa: E402


class TestBackupRestoreAndAghUpstreams(unittest.TestCase):
    def test_backup_includes_tailscale_state_sysctl_98_and_00_no_password(self):
        expected_present = {
            "/etc/wireguard",
            "/etc/xray",
            "/opt/AdGuardHome/AdGuardHome.yaml",
            "/opt/AdGuardHome/data/leases.json",
            "/etc/sysctl.d/98-low-mem.conf",
            "/etc/sysctl.d/98-rpi.conf",
            "/etc/sysctl.d/99-net-tune.conf",
            "/etc/systemd/system.conf.d/10-watchdog.conf",
            "/etc/vpnpi/install.env",
            "/etc/vpnpi-installed.env",
            "/etc/systemd/system/tailscaled.service.d",
            "/etc/systemd/system/wg-quick@wg0.service.d",
            "/etc/ssh/sshd_config.d/00-no-password.conf",
            "/etc/ssl/vpnpi",
            "/var/lib/tailscale/tailscaled.state",
        }
        tar_calls = []

        def fake_sp_run(cmd, **kwargs):
            if cmd[:2] == ["crontab", "-l"]:
                return mock.Mock(returncode=1, stdout="", stderr="")
            if cmd[0] == "tar":
                tar_calls.append(cmd)
                # Touch output archive so os.chmod and open(..., "rb") succeed
                with open(cmd[2], "wb") as f:
                    f.write(b"fake-tar")
                return mock.Mock(returncode=0, stdout="", stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")

        fake_conn = mock.Mock()
        fake_conn.sock = mock.Mock()
        fake_conn.getresponse.return_value = mock.Mock(status=200, read=lambda *a: b'{"ok":true}')

        with tempfile.TemporaryDirectory() as tmpdir, \
             mock.patch("tempfile.TemporaryDirectory", return_value=mock.MagicMock(__enter__=lambda s: tmpdir, __exit__=lambda s, *a: False)), \
             mock.patch("os.path.exists", side_effect=lambda p: p in expected_present), \
             mock.patch("glob.glob", return_value=[]), \
             mock.patch.object(bot_ext.sp, "run", side_effect=fake_sp_run), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext, "IPv4HTTPSConnection", return_value=fake_conn):
            bot_ext.backup(tok="123:ABC", adm="999")

        self.assertEqual(len(tar_calls), 1)
        tar_args = tar_calls[0]
        self.assertIn("/var/lib/tailscale/tailscaled.state", tar_args)
        self.assertIn("/etc/sysctl.d/98-low-mem.conf", tar_args)
        self.assertIn("/etc/sysctl.d/98-rpi.conf", tar_args)
        self.assertIn("/etc/systemd/system.conf.d/10-watchdog.conf", tar_args)
        self.assertIn("/etc/vpnpi/install.env", tar_args)
        self.assertIn("/etc/vpnpi-installed.env", tar_args)
        self.assertIn("/etc/systemd/system/tailscaled.service.d", tar_args)
        self.assertIn("/etc/systemd/system/wg-quick@wg0.service.d", tar_args)
        self.assertIn("/etc/ssh/sshd_config.d/00-no-password.conf", tar_args)
        self.assertIn("/etc/ssl/vpnpi", tar_args)
        self.assertNotIn("/etc/ssh/sshd_config.d/99-no-password.conf", tar_args)

    def test_backup_picks_up_arbitrary_nmconnection_via_glob(self):
        custom_nm = "/etc/NetworkManager/system-connections/lan-static.nmconnection"
        tar_calls = []

        def fake_glob(pattern):
            if pattern == "/etc/NetworkManager/system-connections/*.nmconnection":
                return [custom_nm]
            return []

        def fake_sp_run(cmd, **kwargs):
            if cmd[:2] == ["crontab", "-l"]:
                return mock.Mock(returncode=1, stdout="", stderr="")
            if cmd[0] == "tar":
                tar_calls.append(cmd)
                with open(cmd[2], "wb") as f:
                    f.write(b"fake-tar")
                return mock.Mock(returncode=0, stdout="", stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")

        fake_conn = mock.Mock()
        fake_conn.sock = mock.Mock()
        fake_conn.getresponse.return_value = mock.Mock(status=200, read=lambda *a: b'{"ok":true}')

        with tempfile.TemporaryDirectory() as tmpdir, \
             mock.patch("tempfile.TemporaryDirectory", return_value=mock.MagicMock(__enter__=lambda s: tmpdir, __exit__=lambda s, *a: False)), \
             mock.patch("os.path.exists", side_effect=lambda p: p == custom_nm), \
             mock.patch("glob.glob", side_effect=fake_glob), \
             mock.patch.object(bot_ext.sp, "run", side_effect=fake_sp_run), \
             mock.patch.object(bot_ext, "tg_get_mode", return_value="wg0"), \
             mock.patch.object(bot_ext, "IPv4HTTPSConnection", return_value=fake_conn):
            bot_ext.backup(tok="123:ABC", adm="999")

        self.assertEqual(len(tar_calls), 1)
        self.assertIn(custom_nm, tar_calls[0])

    def test_restore_sh_and_agh_yaml_sync(self):
        with open(os.path.join(REPO_ROOT, "restore.sh"), encoding="utf-8") as f:
            rsh = f.read()
        self.assertNotIn("\r\n", rsh)
        self.assertIn("systemctl stop tg-bot pi-dash xray-ai AdGuardHome wg-quick@wg0 tailscaled", rsh)
        self.assertIn("for svc in tailscaled wg-quick@wg0 AdGuardHome xray-ai tg-bot pi-dash; do", rsh)
        self.assertIn('systemctl enable "$svc"', rsh)
        self.assertIn('systemctl restart "$svc"', rsh)
        self.assertIn("systemctl show -p LoadState --value", rsh)
        self.assertIn("wg0_is_configured", rsh)
        self.assertIn("tg_bot_is_configured", rsh)
        self.assertIn("xray_is_configured", rsh)
        self.assertLess(rsh.index("tailscaled wg-quick@wg0"), rsh.index("wg-quick@wg0 AdGuardHome"))
        self.assertIn("chmod 600 /etc/xray/config.json.bak", rsh)
        self.assertIn("/etc/systemd/system/tailscaled.service.d/vpn-route.conf", rsh)
        self.assertIn("/etc/systemd/system/wg-quick@wg0.service.d/restart.conf", rsh)
        self.assertIn("chmod 755 /etc/wireguard/vpn-route.sh", rsh)
        self.assertIn("/etc/wireguard/mute-new-devices", rsh)
        self.assertIn("/etc/wireguard/ru.zone", rsh)
        self.assertIn("/etc/ssh/sshd_config.d/00-no-password.conf", rsh)
        self.assertIn("sshd -t", rsh)
        self.assertIn("chmod 600 /var/lib/tailscale/tailscaled.state", rsh)
        self.assertIn("/etc/sysctl.d/98-low-mem.conf", rsh)
        self.assertIn("/etc/sysctl.d/98-rpi.conf", rsh)
        self.assertIn("/etc/systemd/system.conf.d/10-watchdog.conf", rsh)
        self.assertIn("/etc/vpnpi/install.env", rsh)
        self.assertIn('"etc/vpnpi-installed.env"', rsh)
        self.assertIn("--exclude='etc/vpnpi/install.env'", rsh)
        self.assertIn("--exclude='etc/vpnpi-installed.env'", rsh)
        self.assertIn("--exclude='etc/sysctl.d/98-low-mem.conf'", rsh)
        self.assertIn("--exclude='etc/sysctl.d/98-rpi.conf'", rsh)
        self.assertIn("--exclude='etc/systemd/journald.conf.d/00-volatile.conf'", rsh)
        self.assertIn("HOST_IS_STANDARD", rsh)
        self.assertIn("other_net_entries", rsh)
        self.assertIn("ip -4 route show default", rsh)
        self.assertIn("umask 077 && tar --no-same-owner --no-same-permissions", rsh)
        self.assertIn("trap 'cleanup_tmp' EXIT", rsh)
        self.assertIn("trap 'cleanup_tmp; exit 130' INT", rsh)
        self.assertIn("trap 'cleanup_tmp; exit 143' TERM", rsh)
        stop_idx = rsh.index("systemctl stop tg-bot pi-dash xray-ai AdGuardHome wg-quick@wg0 tailscaled")
        for staged in ("etc/wireguard/wg0.conf", "etc/xray/config.json", "opt/AdGuardHome/AdGuardHome.yaml"):
            self.assertLess(rsh.index(f'extract_staged "{staged}"'), stop_idx)
        self.assertIn("chmod 700 /etc/ssl/vpnpi", rsh)
        self.assertIn("chmod 644 /etc/ssl/vpnpi/cert.pem", rsh)
        self.assertIn("chmod 600 /etc/ssl/vpnpi/key.pem", rsh)

        with open(os.path.join(REPO_ROOT, "opt", "AdGuardHome", "AdGuardHome.example.yaml"), encoding="utf-8") as f:
            agh = f.read()
        self.assertIn("- https://dns.google/dns-query", agh)
        self.assertIn("- https://cloudflare-dns.com/dns-query", agh)
        self.assertNotIn("malw.link", agh)
        self.assertNotIn("ai-dns-bypass", rsh)


if __name__ == "__main__":
    unittest.main()
