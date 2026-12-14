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
            "/etc/sysctl.d/98-rpi.conf",
            "/etc/sysctl.d/99-net-tune.conf",
            "/etc/systemd/system/tailscaled.service.d",
            "/etc/systemd/system/wg-quick@wg0.service.d",
            "/etc/ssh/sshd_config.d/00-no-password.conf",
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
        fake_conn.getresponse.return_value = mock.Mock(status=200, read=lambda: b'{"ok":true}')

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
        self.assertIn("/etc/sysctl.d/98-rpi.conf", tar_args)
        self.assertIn("/etc/systemd/system/tailscaled.service.d", tar_args)
        self.assertIn("/etc/systemd/system/wg-quick@wg0.service.d", tar_args)
        self.assertIn("/etc/ssh/sshd_config.d/00-no-password.conf", tar_args)
        self.assertNotIn("/etc/ssh/sshd_config.d/99-no-password.conf", tar_args)

    def test_restore_sh_and_agh_yaml_sync(self):
        with open(os.path.join(REPO_ROOT, "restore.sh"), encoding="utf-8") as f:
            rsh = f.read()
        self.assertNotIn("\r\n", rsh)
        self.assertIn("systemctl stop tg-bot pi-dash xray-ai AdGuardHome wg-quick@wg0 tailscaled", rsh)
        self.assertIn("systemctl enable tailscaled wg-quick@wg0 AdGuardHome xray-ai tg-bot pi-dash", rsh)
        self.assertIn("systemctl restart tailscaled", rsh)
        self.assertIn("systemctl restart wg-quick@wg0", rsh)
        self.assertIn("systemctl restart AdGuardHome xray-ai tg-bot pi-dash", rsh)
        self.assertLess(rsh.index("systemctl restart tailscaled"), rsh.index("systemctl restart wg-quick@wg0"))
        self.assertIn("chmod 600 /etc/xray/config.json.bak", rsh)
        self.assertIn("/etc/systemd/system/tailscaled.service.d/vpn-route.conf", rsh)
        self.assertIn("/etc/systemd/system/wg-quick@wg0.service.d/restart.conf", rsh)
        self.assertIn("chmod 700 /etc/wireguard/vpn-route.sh", rsh)
        self.assertIn("/etc/wireguard/mute-new-devices", rsh)
        self.assertIn("/etc/wireguard/ru.zone", rsh)
        self.assertIn("/etc/ssh/sshd_config.d/00-no-password.conf", rsh)
        self.assertIn("sshd -t", rsh)
        self.assertIn("chmod 600 /var/lib/tailscale/tailscaled.state", rsh)
        self.assertIn("/etc/sysctl.d/98-rpi.conf", rsh)

        with open(os.path.join(REPO_ROOT, "opt", "AdGuardHome", "AdGuardHome.example.yaml"), encoding="utf-8") as f:
            agh = f.read()
        self.assertIn("- https://dns.google/dns-query", agh)
        self.assertIn("- https://cloudflare-dns.com/dns-query", agh)
        # Ensure _build_agh_ai_dns_yaml preserves both upstreams when toggling malw.link
        with mock.patch.object(bot_ext, "_get_ai_domains", return_value=["gemini.google.com"]):
            on_malw = bot_ext._build_agh_ai_dns_yaml(agh, True)
            off_malw = bot_ext._build_agh_ai_dns_yaml(on_malw, False)
        self.assertIn("dns.malw.link", on_malw)
        self.assertIn("- https://dns.google/dns-query", on_malw)
        self.assertIn("- https://cloudflare-dns.com/dns-query", on_malw)
        self.assertNotIn("dns.malw.link", off_malw)
        self.assertIn("- https://dns.google/dns-query", off_malw)
        self.assertIn("- https://cloudflare-dns.com/dns-query", off_malw)


if __name__ == "__main__":
    unittest.main()
