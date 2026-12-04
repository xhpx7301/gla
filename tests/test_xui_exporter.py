import importlib.util
import errno
import io
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import unittest
from unittest import mock


MODULE_PATH = pathlib.Path(__file__).parents[1] / "assets" / "xui_exporter.py"
SPEC = importlib.util.spec_from_file_location("xui_exporter", MODULE_PATH)
EXPORTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EXPORTER)


class ExporterTest(unittest.TestCase):
    def test_security_wecom_refreshes_rejected_token_and_reuses_new_token(self):
        with tempfile.TemporaryDirectory() as directory:
            config = pathlib.Path(directory) / "wecom.json"
            config.write_text(json.dumps({"corp_id": "test-corp", "agent_id": 1000001,
                                          "secret": "test-secret", "proxy_base": "https://proxy.example/cgi-bin/"}),
                              encoding="utf-8")
            with mock.patch.object(EXPORTER, "SECURITY_WECOM_CONFIG_FILE", config), \
                    mock.patch.object(EXPORTER, "_WECOM_TOKENS", {}), \
                    mock.patch.object(EXPORTER.urllib.request, "build_opener") as opener:
                request_open = opener.return_value.open
                response = request_open.return_value.__enter__.return_value
                response.read.side_effect = [
                    b'{"errcode":0,"access_token":"expired-token","expires_in":7200}', b'{"errcode":42001}',
                    b'{"errcode":0,"access_token":"new-token","expires_in":7200}', b'{"errcode":0}',
                    b'{"errcode":0,"invaliduser":"missing-user"}',
                ]
                text = "SSH 测试\n来源 <未知>\n" + "时间" * 500
                self.assertTrue(EXPORTER.send_security_wecom_message(text))
                self.assertFalse(EXPORTER.send_security_wecom_message("DDoS 测试"))
                self.assertEqual(request_open.call_count, 5)
                requests = [call.args[0] for call in request_open.call_args_list]
                self.assertEqual(requests[0].get_method(), "GET")
                self.assertEqual(requests[0].full_url.split("?")[0], "https://proxy.example/cgi-bin/gettoken")
                self.assertEqual(requests[3].get_method(), "POST")
                self.assertEqual(requests[3].full_url, "https://proxy.example/cgi-bin/message/send?access_token=new-token")
                payload = json.loads(requests[3].data)
                self.assertEqual((payload["agentid"], payload["touser"], payload["msgtype"]), (1000001, "@all", "text"))
                content = payload["text"]["content"]
                self.assertTrue(content.startswith("SSH 测试\n来源 <未知>\n"))
                self.assertLessEqual(len(content.encode("utf-8")), 2048)

    def test_security_alert_attempts_both_channels(self):
        for telegram_ok, icon, title in (
            (True, "🚨", "陌生 IP SSH 登录"),
            (False, "✅", "DDoS / 流量异常已恢复"),
        ):
            text = f"{icon} {title}\n\n🖥 服务器：sample-node"
            with self.subTest(telegram_ok=telegram_ok, title=title), \
                    mock.patch.object(EXPORTER, "send_security_telegram_message", return_value=telegram_ok) as telegram, \
                    mock.patch.object(EXPORTER, "send_security_wecom_message", return_value=not telegram_ok) as wecom:
                self.assertTrue(EXPORTER.send_security_alert(text))
                telegram.assert_called_once_with(text)
                wecom.assert_called_once_with(f"{icon} GLA · {title}\n\n🖥 服务器：sample-node")

    def test_connection_diagnostics_classify_errors_without_exposing_secrets(self):
        private = "https://private.example/secret-path?token=secret-token"
        cases = [(socket.gaierror(socket.EAI_NONAME, private), "DNS 解析失败"),
                 (ssl.SSLCertVerificationError(1, private), "TLS 证书校验失败"),
                 (TimeoutError(private), "连接或读取超时"),
                 (OSError(errno.ENETUNREACH, private), "网络不可达"),
                 (OSError(errno.EHOSTUNREACH, private), "网络不可达"),
                 (OSError(errno.EAFNOSUPPORT, private), "网络不可达"),
                 (ConnectionRefusedError(errno.ECONNREFUSED, private), "连接被拒绝")]
        for reason, expected in cases:
            for error in (reason, urllib.error.URLError(reason)):
                with self.subTest(error=type(error).__name__, reason=type(reason).__name__):
                    actual = EXPORTER.error_kind(error)
                    self.assertIn(expected, actual)
                    self.assertNotIn("private.example", actual)
                    self.assertNotIn("secret-token", actual)
        http_error = urllib.error.HTTPError(private, 403, private, {}, None)
        self.assertEqual(EXPORTER.error_kind(http_error), "HTTP 403")
        self.assertEqual(EXPORTER.error_kind(urllib.error.URLError(ssl.SSLError(private))), "TLS 握手失败")
        self.assertEqual(EXPORTER.error_kind(urllib.error.URLError(ConnectionResetError(private))), "连接被重置")
        self.assertEqual(EXPORTER.error_kind(urllib.error.URLError(private)), "网络错误 (str)")

    def test_ssh_login_management_cli_adds_updates_and_generates_child_command(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(EXPORTER, "SSH_LOGIN_CONFIG_FILE", str(pathlib.Path(directory) / "ssh-login.json")):
            EXPORTER.ssh_login_cli(["set-url", "--url", "https://ssh.example.com/api/ssh-login"])
            EXPORTER.ssh_login_cli(["add", "--name", "  node-a  ", "--cidrs", "192.0.2.4/32,2001:db8::/64"])
            config = json.loads(pathlib.Path(EXPORTER.SSH_LOGIN_CONFIG_FILE).read_text(encoding="utf-8"))
            key = config["servers"]["node-a"]["key"]
            self.assertRegex(key, r"^[a-f0-9]{64}$")
            self.assertEqual(config["servers"]["node-a"]["allowed_cidrs"], ["192.0.2.4/32", "2001:db8::/64"])
            output = io.StringIO()
            with mock.patch("sys.stdout", output):
                EXPORTER.ssh_login_cli(["install-command", "--name", "node-a"])
            self.assertIn("SERVER_NAME=node-a", output.getvalue())
            self.assertIn("SSH_LOGIN_URL=https://ssh.example.com/api/ssh-login", output.getvalue())
            self.assertIn(f"SSH_LOGIN_KEY={key}", output.getvalue())
            output = io.StringIO()
            with mock.patch("sys.stdout", output):
                EXPORTER.ssh_login_cli(["list", "--format", "tsv"])
            self.assertEqual(output.getvalue().splitlines(), ["node-a\tCIDR=192.0.2.4/32,2001:db8::/64"])
            output = io.StringIO()
            with mock.patch("sys.stdout", output):
                EXPORTER.ssh_login_cli(["status", "--format", "tsv"])
            self.assertEqual(output.getvalue().strip(), "1\t1")
            EXPORTER.ssh_login_cli(["set-cidrs", "--name", "node-a", "--cidrs", ""])
            config = json.loads(pathlib.Path(EXPORTER.SSH_LOGIN_CONFIG_FILE).read_text(encoding="utf-8"))
            self.assertEqual(config["servers"]["node-a"]["allowed_cidrs"], [])
            EXPORTER.ssh_login_cli(["add-group", "--name", "office", "--cidrs", "192.0.2.0/24,2001:db8::/64"])
            EXPORTER.ssh_login_cli(["set-groups", "--name", "node-a", "--groups", "office"])
            config = json.loads(pathlib.Path(EXPORTER.SSH_LOGIN_CONFIG_FILE).read_text(encoding="utf-8"))
            self.assertEqual(config["servers"]["node-a"]["allowed_ip_groups"], ["office"])
            self.assertEqual(config["servers"]["node-a"]["allowed_cidrs"], [])
            EXPORTER.ssh_login_cli(["set-group", "--name", "office", "--cidrs", "198.51.100.0/24"])
            config = json.loads(pathlib.Path(EXPORTER.SSH_LOGIN_CONFIG_FILE).read_text(encoding="utf-8"))
            self.assertEqual(config["ip_groups"]["office"], ["198.51.100.0/24"])
            EXPORTER.ssh_login_cli(["delete-group", "--name", "office"])
            config = json.loads(pathlib.Path(EXPORTER.SSH_LOGIN_CONFIG_FILE).read_text(encoding="utf-8"))
            self.assertEqual(config["servers"]["node-a"]["allowed_ip_groups"], [])
        manager = (pathlib.Path(__file__).parents[1] / "deploy-xray-grafana-loki-alloy.sh").read_text(encoding="utf-8")
        self.assertGreaterEqual(manager.count("if ! select_ssh_login_server; then"), 3)
        self.assertEqual(manager.count("read -rp '服务器名称（仅字母、数字、点、下划线、连字符）: ' name"), 1)
        self.assertNotIn("cut -d'台'", manager)
        self.assertIn("[已启用 %s 台]", manager)
        self.assertIn("select_ssh_ip_groups", manager)
        self.assertIn("configure_ssh_ip_groups", manager)
        self.assertIn("1. 设置/修改 HTTPS 接收地址\\n2. 新增服务器（生成密钥）\\n3. 生成子服务器安装命令\\n4. 为服务器选择可信来源 IP 组\\n5. 管理可信来源 IP 组\\n6. 修改服务器名称\\n7. 删除服务器\\n8. 管理 SSH 告警 Telegram Bot\\n0. 返回", manager)
        self.assertIn("XUI_SSH_TELEGRAM_CONFIG_FILE: /run/secrets/ssh-telegram-config.json", manager)
        self.assertIn("configure_ssh_telegram()", manager)
        self.assertIn('ssh_login_command rename --name "$name" --new-name "$new_name"', manager)
        self.assertIn("if ! configure_ssh_ip_groups; then", manager)
        self.assertIn("添加失败，已返回 SSH 登录告警菜单。", manager)
        self.assertEqual(manager.count("单个 IPv4 加 /32；IPv6 加 /128"), 2)
        agent = (pathlib.Path(__file__).parents[1] / "install-ssh-login-agent.sh").read_text(encoding="utf-8")
        self.assertIn("Include /etc/ssh/sshd_config.d/*.conf", agent)
        self.assertIn("sshd-include-managed", agent)
        self.assertIn("继续安装登录告警", agent)
        self.assertIn("restore_ssh_auth_config", agent)
        self.assertIn("ExposeAuthInfo yes", agent)
        self.assertIn("SSH_USER_AUTH", agent)
        self.assertIn("auth_method='密钥认证'", agent)
        self.assertIn('Accepted $method for $username from $source_ip', agent)
        self.assertIn('read -r _ source_port _ ssh_port <<<"${SSH_CONNECTION:-}"', agent)
        self.assertIn('--data-urlencode "ssh_port=$ssh_port"', agent)
        dashboard = json.loads((pathlib.Path(__file__).parents[1] / "dashboards/ssh-login.json").read_text(encoding="utf-8"))
        self.assertIn("SSH端口={{.ssh_port}}", dashboard["panels"][2]["targets"][0]["expr"])

    def test_ssh_login_cli_renames_server_without_changing_key_or_groups(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(EXPORTER, "SSH_LOGIN_CONFIG_FILE", str(pathlib.Path(directory) / "ssh-login.json")):
            EXPORTER.ssh_login_cli(["add-group", "--name", "office", "--cidrs", "192.0.2.0/24"])
            EXPORTER.ssh_login_cli(["add", "--name", "old-node", "--groups", "office"])
            config_path = pathlib.Path(EXPORTER.SSH_LOGIN_CONFIG_FILE)
            original = json.loads(config_path.read_text(encoding="utf-8"))["servers"]["old-node"]
            EXPORTER.ssh_login_cli(["rename", "--name", "old-node", "--new-name", "new-node"])
            renamed = json.loads(config_path.read_text(encoding="utf-8"))["servers"]
            self.assertNotIn("old-node", renamed)
            self.assertEqual(renamed["new-node"], original)
            self.assertEqual(renamed["new-node"]["allowed_ip_groups"], ["office"])

    def test_ssh_login_cli_reports_the_cidr_validation_error(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = pathlib.Path(directory) / "ssh-login.json"
            result = subprocess.run(
                [sys.executable, str(MODULE_PATH), "ssh-login", "add-group", "--name", "office",
                 "--cidrs", "not-an-ip"],
                env={**os.environ, "XUI_SSH_LOGIN_CONFIG_FILE": str(config_path)},
                capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not-an-ip", result.stderr)
        self.assertNotIn("ValueError", result.stderr)

    def test_ssh_login_cidr_allowlist_supports_ipv4_and_ipv6(self):
        self.assertTrue(EXPORTER.ssh_login_ip_allowed(
            EXPORTER.ipaddress.ip_address("203.0.113.9"), ["203.0.113.0/24"]))
        self.assertTrue(EXPORTER.ssh_login_ip_allowed(
            EXPORTER.ipaddress.ip_address("2001:db8::9"), ["2001:db8::/64"]))
        self.assertFalse(EXPORTER.ssh_login_ip_allowed(
            EXPORTER.ipaddress.ip_address("198.51.100.9"), ["203.0.113.0/24"]))

    def test_ssh_login_notification_has_persistent_cooldown(self):
        record = {"server": "node-a", "user": "root", "source_ip": "203.0.113.9",
                  "location": "中国广东深圳", "network": "中国电信", "ssh_port": "22",
                  "auth_method": "unknown"}
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(EXPORTER, "STATE_DIR", directory), \
                mock.patch.object(EXPORTER, "telegram_config", return_value={
                    "token": "bot-token", "allowed_user_ids": [42], "allowed_chat_ids": [],
                    "notification_cooldown_seconds": 600}) as load_config, \
                mock.patch.object(EXPORTER, "telegram_request") as send:
            EXPORTER.notify_ssh_login(record)
            EXPORTER.notify_ssh_login(record)
            self.assertEqual(send.call_count, 1)
            self.assertEqual(load_config.call_args.args[0], EXPORTER.SSH_TELEGRAM_CONFIG_FILE)
            notification = send.call_args.args[2]["text"]
            self.assertIn("203.0.113.9", notification)
            self.assertIn("SSH 端口：22", notification)
            self.assertLess(notification.index("SSH 端口：22"), notification.index("来源 IP：203.0.113.9"))

    def test_ssh_login_http_endpoint_authenticates_writes_and_notifies_by_cidr(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = pathlib.Path(directory) / "ssh-login-config.json"
            config_path.write_text(json.dumps({"servers": {
                "trusted-node": {"key": "a" * 64, "allowed_cidrs": ["192.0.2.0/24"]},
                "office-node": {"key": "c" * 64, "allowed_cidrs": [], "allowed_ip_groups": ["office"]},
                "unknown-node": {"key": "b" * 64, "allowed_cidrs": []},
            }, "ip_groups": {"office": ["203.0.113.0/24"]}}), encoding="utf-8")
            server = EXPORTER.ThreadingHTTPServer(("127.0.0.1", 0), EXPORTER.MetricsHandler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with mock.patch.object(EXPORTER, "SSH_LOGIN_CONFIG_FILE", str(config_path)), \
                        mock.patch.object(EXPORTER, "push_loki") as push, \
                        mock.patch.object(EXPORTER, "notify_ssh_login") as notify:
                    timestamp = EXPORTER.datetime.now(EXPORTER.timezone.utc).isoformat()
                    for name, key, source in (("trusted-node", "a" * 64, "192.0.2.9"),
                                              ("office-node", "c" * 64, "203.0.113.9"),
                                              ("unknown-node", "b" * 64, "198.51.100.9")):
                        body = urllib.parse.urlencode({"server": name, "user": "root",
                                                       "source_ip": source, "ssh_port": "28377",
                                                       "auth_method": "密钥认证", "event_time": timestamp}).encode()
                        request = urllib.request.Request(
                            f"http://127.0.0.1:{server.server_port}/api/ssh-login", data=body,
                            headers={"X-GLA-Key": key}, method="POST")
                        with urllib.request.urlopen(request, timeout=3) as response:
                            self.assertEqual(response.status, 204)
                    self.assertEqual(push.call_count, 3)
                    self.assertEqual(notify.call_count, 1)
                    self.assertEqual(notify.call_args.args[0]["server"], "unknown-node")
                    self.assertEqual(notify.call_args.args[0]["ssh_port"], "28377")
                    self.assertEqual(notify.call_args.args[0]["auth_method"], "密钥认证")
                    self.assertEqual(push.call_args.args[0][0]["stream"],
                                     {"job": "ssh-login", "server": "unknown-node"})

                    request = urllib.request.Request(
                        f"http://127.0.0.1:{server.server_port}/api/ssh-login", data=b"server=unknown-node",
                        headers={"X-GLA-Key": "wrong"}, method="POST")
                    with self.assertRaises(urllib.error.HTTPError) as error:
                        urllib.request.urlopen(request, timeout=3)
                    self.assertEqual(error.exception.code, 403)
                    self.assertEqual(push.call_count, 3)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)

    def test_client_groups_are_scoped_per_panel_and_escape_metric_labels(self):
        clients_a = [{"email": "alice", "group": "shared", "traffic": {"up": 1}},
                     {"email": "same-email", "group": 'A"组\\线路', "traffic": {}},
                     {"email": "ungrouped", "group": "", "traffic": {}}]
        clients_b = [{"email": "bob", "group": "shared", "traffic": {"up": 2}},
                     {"email": "same-email", "group": "B组", "traffic": {}}]
        a = EXPORTER.render_metrics("panel-a", [], ["alice"], clients_a)
        b = EXPORTER.render_metrics("panel-b", [], ["bob"], clients_b)
        self.assertIn('xui_client_online{server="panel-a",email="alice",group="shared"} 1', a)
        self.assertIn('xui_client_online{server="panel-b",email="bob",group="shared"} 1', b)
        self.assertIn('group="A\\"组\\\\线路"', "\n".join(a))
        self.assertNotIn('group="B组"', "\n".join(a))
        self.assertIn('group="未分组"', "\n".join(a))
        self.assertEqual(EXPORTER.client_group_map(clients_b)["same-email"], "B组")

    def test_inbound_client_map_reads_json_settings_and_client_stats(self):
        inbounds = [
            {"id": 1, "remark": "VLESS-main", "port": 443, "protocol": "vless",
             "settings": json.dumps({"clients": [{"email": "alice"}, {"email": "shared"}]})},
            {"id": 2, "tag": "trojan-backup", "port": 8443, "protocol": "trojan",
             "settings": {"clients": [{"email": "shared"}]},
             "clientStats": [{"email": "bob"}]},
        ]
        self.assertEqual(EXPORTER.inbound_client_map(inbounds), {
            "alice": ["VLESS-main"],
            "bob": ["trojan-backup"],
            "shared": ["VLESS-main", "trojan-backup"],
        })

    def test_worker_collects_inbounds_and_sends_online_notification(self):
        panel = EXPORTER.PanelWorker({"name": "node-a", "url": "https://panel.example.com/panel/api/inbounds/list",
                                      "token_file": "/run/secrets/xui-node-a.token", "logs": False})
        inbound = {"id": 7, "remark": "VLESS-443", "port": 443, "protocol": "vless",
                   "settings": json.dumps({"clients": [{"email": "alice"}]})}
        clients = [{"email": "alice", "group": "shared", "traffic": {}}]
        def api(url, method="GET", token=None, form=None):
            if url.endswith("/clients/list"):
                return clients
            if url.endswith("/clients/onlines"):
                return []
            return [inbound]
        with mock.patch.object(EXPORTER, "read_token", return_value="secret"), \
                mock.patch.object(EXPORTER, "request_json", side_effect=api):
            panel.poll()
        self.assertEqual(panel.inbounds_for_client("alice"), ["VLESS-443"])
        recent_time = EXPORTER.datetime.now(EXPORTER.timezone.utc).isoformat()
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as send, \
                mock.patch.object(EXPORTER.TelegramBot, "report_time", return_value="test-time"), \
                mock.patch.object(panel, "last_ip_for_client", return_value={
                    "ip": "203.0.113.1", "time": recent_time}), \
                mock.patch.object(EXPORTER, "ip_attribution", return_value=("广东深圳", "中国电信")):
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42],
                                        "notification_cooldown_seconds": 3600,
                                        "online_confirmation_min_bytes": 0}, [panel], directory)
            try:
                with bot.db:
                    bot.db.execute("INSERT INTO subscriptions VALUES (?,?)", (420, "shared"))
                bot.process_online()  # baseline is quiet
                panel.metrics = EXPORTER.render_metrics("node-a", [inbound], [], clients)
                bot.process_online()  # offline sample
                with mock.patch.object(EXPORTER.time, "time", return_value=1060):
                    panel.metrics = EXPORTER.render_metrics("node-a", [inbound], ["alice"], clients)
                bot.process_online()
                send.assert_not_called()
                with mock.patch.object(EXPORTER.time, "time", return_value=1090):
                    panel.metrics = EXPORTER.render_metrics("node-a", [inbound], ["alice"], clients)
                bot.process_online()
                send.assert_not_called()
                for timestamp in range(1120, 1631, 30):
                    with mock.patch.object(EXPORTER.time, "time", return_value=timestamp):
                        panel.metrics = EXPORTER.render_metrics("node-a", [inbound], ["alice"], clients)
                    bot.process_online()
                    if timestamp < 1630:
                        send.assert_not_called()
                message = send.call_args.args[2]["text"]
                self.assertIn("🗂️ 分组：shared\n🖥 面板：node-a\n🏷️ 客户端：alice\n🌐 最近记录 IP：", message)
                self.assertNotIn("关联入站", message)
                self.assertNotIn("VLESS-443", message)
                self.assertNotIn("端口 443", message)
                self.assertNotIn("/ vless", message)
                self.assertIn("🌐 最近记录 IP：203.0.113.1", message)
                self.assertIn("📍 归属地：广东深圳\n🏢 运营商：中国电信", message)
                self.assertIn("🕒 IP 记录时间：", message)
                payload = send.call_args.args[2]
                self.assertNotIn("reply_markup", payload)
                entity, = json.loads(payload["entities"])
                encoded = message.encode("utf-16-le")
                self.assertEqual(encoded[entity["offset"] * 2:(entity["offset"] + entity["length"]) * 2]
                                 .decode("utf-16-le"), "203.0.113.1")
                self.assertEqual(entity["type"], "code")
            finally:
                bot.db.close()

    def test_ip_log_formats_from_supported_panel_versions_are_normalized(self):
        self.assertEqual(EXPORTER.latest_ip_record(["203.0.113.1 (2026-10-14 08:30:00)"]),
                         {"ip": "203.0.113.1", "time": "2026-10-14 08:30:00（UTC+8）"})
        self.assertEqual(EXPORTER.latest_ip_record([
            {"ip": "2001:4860:4860::8888", "time": "2026-10-14T08:30:00Z", "node": "node-a"}]),
            {"ip": "2001:4860:4860::8888", "time": "2026-10-14 16:30:00（UTC+8）"})
        self.assertEqual(EXPORTER.latest_ip_record([
            {"ip": "203.0.113.2", "time": "2026-10-14T08:30:00-04:00"}]),
            {"ip": "203.0.113.2", "time": "2026-10-14 20:30:00（UTC+8）"})
        self.assertIsNone(EXPORTER.latest_ip_record(["no valid IP"] ))

    def test_ip_record_time_does_not_add_eight_hours_to_beijing_panel_time(self):
        expected = "2026-10-14 23:54:46（UTC+8）"
        seconds = int(EXPORTER.datetime(2026, 10, 14, 15, 54, 46,
                                       tzinfo=EXPORTER.timezone.utc).timestamp())
        for value in ("2026-10-14 23:54:46", "2026-10-14T23:54:46+08:00",
                      "2026-10-14T15:54:46Z", "2026-10-14T11:54:46-04:00",
                      seconds, seconds * 1000):
            with self.subTest(value=value):
                self.assertEqual(EXPORTER.format_ip_record_time(value), expected)
        self.assertEqual(EXPORTER.format_ip_record_time(""), "")
        self.assertEqual(EXPORTER.format_ip_record_time("unrecognized"), "unrecognized")

    def test_recent_ip_record_requires_a_timestamp_within_24_hours(self):
        current = EXPORTER.datetime(2026, 11, 19, 12, 0, tzinfo=EXPORTER.timezone.utc).timestamp()
        recent = {"ip": "203.0.113.1", "time": "2026-11-19 19:00:00（UTC+8）"}
        stale = {"ip": "203.0.113.2", "time": "2026-11-18 19:59:59（UTC+8）"}
        missing = {"ip": "203.0.113.3", "time": ""}
        self.assertEqual(EXPORTER.recent_ip_record(recent, now=current), recent)
        self.assertIsNone(EXPORTER.recent_ip_record(stale, now=current))
        self.assertIsNone(EXPORTER.recent_ip_record(missing, now=current))

    def test_notification_layout_and_copy_for_ipv6_and_missing_ip(self):
        worker = EXPORTER.PanelWorker({"name": "node-a"})
        item = {"server": "node-a", "email": "客户😀<&>", "group": "Aurora", "online": 1}
        address = "2001:4860:4860::8888"
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as request, \
                mock.patch.object(worker, "last_ip_for_client", return_value={"ip": address, "time": ""}) as ip_log, \
                mock.patch.object(EXPORTER, "ip_attribution", return_value=("中国深圳", "中国移动")) as attribution:
            bot = EXPORTER.TelegramBot({"token": "bot-token"}, [worker], directory)
            try:
                ip_log.return_value = {"ip": address, "time": EXPORTER.datetime.now(
                    EXPORTER.timezone.utc).isoformat()}
                for network in ("中国电信", "中国联通", "中国移动", "Example Networks"):
                    attribution.return_value = ("中国深圳", network)
                    text = bot.online_notification_text(item)
                    label = "网络组织" if network == "Example Networks" else "运营商"
                    self.assertIn(f"🏢 {label}：{network}", text)
                ip_log.return_value = {"ip": address, "time": EXPORTER.datetime.now(
                    EXPORTER.timezone.utc).isoformat()}
                worker.client_inbounds = {item["email"]: ["main", "fallback"]}
                text = bot.online_notification_text(item, test=True)
                self.assertIn(f"🗂️ 分组：Aurora\n🖥 面板：node-a\n🏷️ 客户端：{item['email']}\n"
                              "🌐 最近记录 IP：", text)
                self.assertNotIn("关联入站", text)
                self.assertNotIn("fallback", text)
                bot.send_online_notification(420, text)
                payload = request.call_args.args[2]
                entity, = json.loads(payload["entities"])
                encoded = text.encode("utf-16-le")
                self.assertEqual(encoded[entity["offset"] * 2:(entity["offset"] + entity["length"]) * 2]
                                 .decode("utf-16-le"), address)
                self.assertNotIn("reply_markup", payload)
                self.assertNotIn("parse_mode", payload)
                self.assertIn(item["email"], payload["text"])
                ip_log.return_value = None
                worker.client_inbounds = {}
                text = bot.online_notification_text(item)
                self.assertIn("🌐 最近记录 IP：暂无24小时内记录", text)
                bot.send_online_notification(420, text)
                payload = request.call_args.args[2]
                self.assertNotIn("entities", payload)
                self.assertNotIn("reply_markup", payload)
            finally:
                bot.db.close()

    def test_online_ip_attribution_matches_panel_client_and_address(self):
        workers = [EXPORTER.PanelWorker({"name": name}) for name in ("DataWave", "other-panel")]
        item = {"server": "DataWave", "email": "AuroraD-HKT-DW", "group": "Aurora Dawn"}
        record = {"ip": "10.91.0.1", "time": EXPORTER.datetime.now(EXPORTER.timezone.utc).isoformat()}
        fallback = ("归属地未知", "网络组织未知")
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(EXPORTER.PanelWorker, "last_ip_for_client", return_value=record) as ip_log, \
                mock.patch.object(EXPORTER, "ip_attribution", return_value=fallback) as attribution:
            bot = EXPORTER.TelegramBot({"token": "bot-token"}, workers, directory)
            try:
                text = bot.online_notification_text(item)
                self.assertIn("🌐 最近记录 IP：10.91.0.1\n📍 归属地：香港\n🏢 网络组织：HKT香港电讯", text)
                attribution.assert_not_called()
                for context in ({"email": "another-client"}, {"server": "other-panel"}):
                    with self.subTest(context=context):
                        self.assertIn("📍 归属地：归属地未知\n🏢 网络组织：网络组织未知",
                                      bot.online_notification_text(item | context))
                ip_log.return_value = record | {"ip": "10.91.0.2"}
                self.assertIn("📍 归属地：归属地未知\n🏢 网络组织：网络组织未知",
                              bot.online_notification_text(item))
            finally:
                bot.db.close()

    def test_notification_ip_entity_survives_message_splitting(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as request:
            bot = EXPORTER.TelegramBot({"token": "bot-token"}, [], directory)
            try:
                # Long text puts the IP in a later chunk after emoji.
                text = "🟢 客户端上线\n" + "  • 明细😀\n" * 500 + "🌐 最近记录 IP：203.0.113.1\n🕒 检测时间：test"
                bot.send_online_notification(420, text)
                payloads = [call.args[2] for call in request.call_args_list]
                self.assertGreater(len(payloads), 1)
                self.assertEqual("".join(payload["text"] for payload in payloads), text)
                tagged = [payload for payload in payloads if "entities" in payload]
                self.assertEqual(len(tagged), 1)
                entity, = json.loads(tagged[0]["entities"])
                encoded = tagged[0]["text"].encode("utf-16-le")
                self.assertEqual(encoded[entity["offset"] * 2:(entity["offset"] + entity["length"]) * 2]
                                 .decode("utf-16-le"), "203.0.113.1")
                self.assertTrue(all("reply_markup" not in payload for payload in payloads))
            finally:
                bot.db.close()

    def test_ip_attribution_correction_matches_only_the_confirmed_ipv6_address(self):
        with mock.patch.object(EXPORTER, "mmdb_record", return_value={}) as lookup:
            for address in ("2404:3881:10d:1000::6440:f22",
                            "2404:3881:010D:1000:0000:0000:6440:0F22"):
                with self.subTest(address=address):
                    self.assertEqual(EXPORTER.ip_attribution(address), ("香港", "V6VPS"))
            lookup.assert_not_called()
            self.assertEqual(EXPORTER.ip_attribution("2404:3881:10d:1000::6440:f23"),
                             ("归属地未知", "网络组织未知"))
            self.assertEqual(lookup.call_count, 2)

    def test_ip_attribution_uses_local_city_and_asn_records(self):
        def lookup(path, address):
            if path == EXPORTER.GEOIP_CITY_DB:
                return {"country": {"iso_code": "CN"}, "city": {"names": {"zh-CN": "深圳"}},
                        "subdivisions": [{"names": {"zh-CN": "广东"}}]}
            return {"autonomous_system_number": 4134, "autonomous_system_organization": "CHINANET"}
        with mock.patch.object(EXPORTER, "mmdb_record", side_effect=lookup):
            self.assertEqual(EXPORTER.ip_attribution("203.0.113.1"), ("广东深圳", "中国电信"))
        with mock.patch.object(EXPORTER, "mmdb_record", side_effect=[
                {}, {"autonomous_system_number": 4837, "autonomous_system_organization": "CHINA169"}]):
            self.assertEqual(EXPORTER.ip_attribution("203.0.113.1"), ("中国大陆", "中国联通"))
        for city_data, expected in (
                ({"country": {"iso_code": "CN"}, "city": {"names": {"zh-CN": "汕尾"}},
                  "subdivisions": [{"names": {"zh-CN": "广东省"}}]}, "广东汕尾"),
                ({"country": {"iso_code": "CN"}, "subdivisions": [{"names": {"zh-CN": "广东"}}]}, "中国广东"),
                ({"country": {"iso_code": "CN"}, "city": {"names": {"zh-CN": "汕尾"}}}, "中国大陆"),
                ({"country": {"iso_code": "HK"}, "city": {"names": {"zh-CN": "香港"}}}, "香港"),
                ({"country": {"iso_code": "MO"}, "city": {"names": {"zh-CN": "澳门"}}}, "澳门"),
                ({"country": {"iso_code": "TW"}, "city": {"names": {"zh-CN": "台北"}}}, "台湾")):
            with self.subTest(expected=expected), mock.patch.object(EXPORTER, "mmdb_record", side_effect=[
                    city_data, {"autonomous_system_organization": "Example Networks"}]):
                self.assertEqual(EXPORTER.ip_attribution("203.0.113.1")[0], expected)
        with mock.patch.object(EXPORTER, "mmdb_record", side_effect=[
                {"country": {"iso_code": "US", "names": {"en": "United States"}},
                 "city": {"names": {"en": "Los Angeles"}}},
                {"autonomous_system_organization": "Example Networks"}]):
            self.assertEqual(EXPORTER.ip_attribution("203.0.113.1"), ("美国·Los Angeles", "Example Networks"))
        for organization, expected in (
                ("LUCIDACLOUD LIMITED", "野草云"),
                ("Alibaba (US) Technology Co., Ltd.", "阿里云"),
                ("HKT Limited", "HKT香港电讯"),
                ("Oracle Corporation", "甲骨文云")):
            for iso_code, location in (("US", "美国"), ("HK", "香港"), ("CN", "中国大陆")):
                for value in (organization, f"  {organization.swapcase()}  "):
                    with self.subTest(organization=value, country=iso_code), mock.patch.object(
                            EXPORTER, "mmdb_record", side_effect=[
                                {"country": {"iso_code": iso_code}},
                                {"autonomous_system_organization": value}]) as lookup:
                        self.assertEqual(EXPORTER.ip_attribution("203.0.113.1"), (location, expected))
                        self.assertEqual(lookup.call_count, 2)

    def test_worker_fetches_latest_client_ip_from_panel_api(self):
        worker = EXPORTER.PanelWorker({"name": "node-a", "url": "https://panel.example.com/panel/api/inbounds/list",
                                       "token_file": "/run/secrets/xui-node-a.token"})
        current = EXPORTER.datetime(2026, 10, 14, 18, 30, tzinfo=EXPORTER.timezone.utc).timestamp()
        with mock.patch.object(EXPORTER.time, "time", return_value=current), \
                mock.patch.object(EXPORTER, "read_token", return_value="secret"), \
                mock.patch.object(EXPORTER, "request_json", return_value=[
                    {"ip": "198.51.100.4", "time": "2026-10-14T10:00:00Z"}]) as request:
            self.assertEqual(worker.last_ip_for_client("alice@example.com"),
                             {"ip": "198.51.100.4", "time": "2026-10-14 18:00:00（UTC+8）"})
        self.assertTrue(request.call_args.args[0].endswith("/clients/ips/alice%40example.com"))
        self.assertEqual(request.call_args.args[1], "POST")

    def test_log_groups_and_group_changes_do_not_replay_seen_records(self):
        panel = {"name": "panel-a", "url": "https://panel.example.com/panel/api/inbounds/list"}
        entry = {"DateTime": "2026-10-14T00:00:00Z", "FromAddress": "1.2.3.4:1234",
                 "ToAddress": "tcp:example.com:443", "Email": "alice"}
        self.assertEqual(EXPORTER.normalize_log(entry, "panel-a", {"alice": "shared"})[2]["group"], "shared")
        self.assertEqual(EXPORTER.normalize_log(entry, "panel-b", {"alice": "other"})[2]["group"], "other")
        self.assertEqual(EXPORTER.normalize_log(entry, "panel-a", {"alice": "未分组"})[2]["group"], "未分组")
        self.assertEqual(EXPORTER.normalize_log(dict(entry, Email=""), "panel-a", {"alice": "shared"})[2]["group"], "未识别客户端")
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "push_loki") as push:
            forwarder = EXPORTER.LogForwarder(panel, directory)
            try:
                forwarder.forward([entry], now=1791936000, client_groups={"alice": "shared"})
                self.assertEqual(push.call_args[0][0][0]["stream"]["group"], "shared")
                forwarder.forward([entry], now=1791936030, client_groups={"alice": "renamed"})
                push.assert_called_once()
            finally:
                forwarder.close()

    def test_worker_retains_panel_group_map_when_client_api_fails(self):
        panel = {"name": "node-a", "url": "https://panel.example.com/panel/api/inbounds/list",
                 "token_file": "/run/secrets/xui-node-a.token", "logs": True}
        worker = EXPORTER.PanelWorker(panel)
        forwarder = mock.Mock()
        forwarder.forward.return_value = {"window_gap": 0}
        fail_clients = False
        def request(url, method="GET", token=None, form=None):
            if url.endswith("/clients/list"):
                if fail_clients:
                    raise OSError("unavailable")
                return [{"email": "alice", "group": "shared", "traffic": {}}]
            return []
        with mock.patch.object(EXPORTER, "read_token", return_value="secret"), \
                mock.patch.object(EXPORTER, "request_json", side_effect=request):
            worker.poll(forwarder)
            self.assertIn('group="shared"', "\n".join(worker.snapshot()))
            fail_clients = True
            worker.poll(forwarder)
            forwarder.forward.assert_called_with([], client_groups={"alice": "shared"})

    def test_update_retains_unprovided_fields_token_and_list_order(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "panels.json"
            with mock.patch.object(EXPORTER, "PANELS_FILE", str(path)):
                for name in ("first", "second"):
                    with mock.patch("sys.stdin", io.StringIO(name + "-token")):
                        EXPORTER.panels_cli(["add", "--name", name, "--url",
                            "https://panel.example.com/panel/api/inbounds/list",
                            "--logs", "false", "--interval", "77", "--log-count", "4321"])
                panels = EXPORTER.load_config(path)
                panels[1]["max_log_age"] = 7200
                path.write_text(json.dumps(panels), encoding="utf-8")
                with mock.patch("sys.stdin", io.StringIO("")):
                    EXPORTER.panels_cli(["update", "--name", "second"])
                    self.assertEqual(EXPORTER.load_config(path), panels)
                    EXPORTER.panels_cli(["update", "--name", "second", "--new-name", "renamed",
                                        "--logs", "true"])
                updated = EXPORTER.load_config(path)
                self.assertEqual([p["name"] for p in updated], ["first", "renamed"])
                self.assertTrue(updated[1]["logs"])
                self.assertEqual(updated[1]["interval"], 77)
                self.assertEqual(updated[1]["max_log_age"], 7200)
                self.assertEqual((path.parent / "xui-renamed.token").read_text().strip(), "second-token")
                self.assertFalse((path.parent / "xui-second.token").exists())
                saved = path.read_bytes()
                with mock.patch("sys.stdin", io.StringIO("replacement")):
                    with self.assertRaises(ValueError):
                        EXPORTER.panels_cli(["add", "--name", "first"])
                    with self.assertRaises(ValueError):
                        EXPORTER.panels_cli(["update", "--name", "renamed", "--new-name", "first"])
                self.assertEqual(path.read_bytes(), saved)
                self.assertEqual((path.parent / "xui-first.token").read_text().strip(), "first-token")

    def test_migration_preserves_existing_panel_and_deletion_stays_deleted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "panels.json"
            args = ["migrate", "--name", "central", "--url",
                    "https://panel.example.com/panel/api/inbounds/list", "--logs", "true"]
            with mock.patch.object(EXPORTER, "PANELS_FILE", str(path)):
                with mock.patch("sys.stdin", io.StringIO("original-token")):
                    EXPORTER.panels_cli(args)
                original = path.read_text(encoding="utf-8")
                with mock.patch("sys.stdin", io.StringIO("replacement-token")):
                    EXPORTER.panels_cli(args[:-1] + ["false"])
                self.assertEqual(path.read_text(encoding="utf-8"), original)
                token = pathlib.Path(directory) / "xui-central.token"
                self.assertEqual(token.read_text().strip(), "original-token")
                EXPORTER.panels_cli(["delete", "--name", "central"])
                self.assertFalse(token.exists())
                with mock.patch.object(EXPORTER, "API_URL", args[4]), \
                        mock.patch.object(EXPORTER, "WORKERS", []), \
                        mock.patch("sys.argv", ["xui_exporter.py"]), \
                        mock.patch.object(EXPORTER, "ThreadingHTTPServer"), \
                        mock.patch.object(EXPORTER, "PanelWorker") as worker:
                    EXPORTER.main()
                    worker.assert_not_called()
                self.assertEqual(EXPORTER.load_config(path), [])

    def test_collects_inbound_client_and_online_metrics(self):
        inbounds = [{
            "id": 7,
            "remark": "HK-VLESS",
            "port": 443,
            "protocol": "vless",
            "up": 1024,
            "down": 2048,
            "clientStats": [{
                "email": 'user"one',
                "up": 100,
                "down": 200,
                "lastOnline": 1_725_000_000_000,
            }],
        }]

        def fake_request(url, method="GET"):
            return ["user\"one"] if method == "POST" else inbounds

        with mock.patch.object(EXPORTER, "API_URL", "https://panel.example.com/panel/api/inbounds/list"), \
                mock.patch.object(EXPORTER, "SERVER_NAME", "HY-248"), \
                mock.patch.object(EXPORTER, "request_json", side_effect=fake_request):
            output = EXPORTER.collect()

        self.assertIn('xui_exporter_up{server="HY-248"} 1', output)
        self.assertIn('direction="uplink"', output)
        self.assertIn('email="user\\"one"', output)
        self.assertIn("xui_client_online{", output)
        self.assertIn("} 1\n", output)
        self.assertIn("1725000000.000", output)
        metric_lines = [line for line in output.splitlines() if line.startswith("xui_")]
        self.assertTrue(metric_lines)
        self.assertTrue(all('server="HY-248"' in line for line in metric_lines))

    def test_global_client_is_counted_once_across_inbounds(self):
        inbounds = [{"id": 1, "up": 10, "down": 20}, {"id": 2, "up": 30, "down": 40}]
        clients = [{"email": "alice", "traffic": {"up": 8, "down": 12, "lastOnline": 1700000000000}}]
        output = EXPORTER.render_metrics("node-a", inbounds, ["alice"], clients)
        self.assertEqual(sum(line.startswith("xui_client_online{") for line in output), 1)
        self.assertEqual(sum(line.startswith("xui_client_traffic_bytes_total{") for line in output), 2)
        self.assertEqual(sum(line.startswith("xui_inbound_traffic_bytes_total{") for line in output), 4)

    def test_log_retry_checkpoint_and_duplicate_occurrences(self):
        panel = {"name": "node-a", "url": "https://panel.example.com/panel/api/inbounds/list", "log_count": 100,
                 "max_log_age": 3600}
        entry = {"DateTime": "2026-10-14T00:00:00.123456789Z", "FromAddress": "1.2.3.4:1234",
                 "ToAddress": "tcp:example.com:443", "Inbound": "in", "Outbound": "out", "Email": "alice"}
        now = 1791936000.0
        sent = []
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "push_loki", side_effect=lambda streams: sent.append(streams)):
            forwarder = EXPORTER.LogForwarder(panel, directory)
            forwarder.forward([entry, entry], now=now)
            self.assertEqual(len(sent), 1)
            self.assertEqual(len(sent[0][0]["values"]), 2)
            self.assertEqual(sent[0][0]["stream"]["email"], "alice")
            self.assertIn("accepted tcp:example.com:443", sent[0][0]["values"][0][1])
            forwarder.close()
            forwarder = EXPORTER.LogForwarder(panel, directory)
            forwarder.forward([entry, entry], now=now + 30)
            self.assertEqual(len(sent), 1)
            forwarder.close()

    def test_loki_failure_does_not_checkpoint(self):
        panel = {"name": "node-a", "url": "https://panel.example.com/panel/api/inbounds/list", "log_count": 100}
        entry = {"DateTime": "2026-10-14T00:00:00Z", "FromAddress": "1.2.3.4:1234", "ToAddress": "tcp:example.com:443"}
        now = 1791936000.0
        with tempfile.TemporaryDirectory() as directory:
            forwarder = EXPORTER.LogForwarder(panel, directory)
            with mock.patch.object(EXPORTER, "push_loki", side_effect=OSError("unavailable")):
                with self.assertRaises(OSError):
                    forwarder.forward([entry], now=now)
            with mock.patch.object(EXPORTER, "push_loki") as push:
                forwarder.forward([entry], now=now)
                push.assert_called_once()
            forwarder.close()

    def test_panels_config_validates_names_and_urls(self):
        panel = {"name": "node-a", "url": "https://panel.example.com/base/panel/api/inbounds/list",
                 "token_file": "/run/secrets/xui-node-a.token", "logs": True}
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "panels.json"
            path.write_text(json.dumps([panel]), encoding="utf-8")
            self.assertEqual(EXPORTER.load_config(path), [panel])
            panel["url"] = "http://panel.example.com/panel/api/inbounds/list"
            with self.assertRaises(ValueError):
                EXPORTER.validate_panel(panel)

    def test_log_failure_does_not_hide_traffic_metrics(self):
        panel = {"name": "node-a", "url": "https://panel.example.com/panel/api/inbounds/list",
                 "token_file": "/run/secrets/xui-node-a.token", "logs": True}
        worker = EXPORTER.PanelWorker(panel)
        inbounds = [{"id": 1, "up": 10, "down": 20}]
        def fake_request(url, method="GET", token=None, form=None):
            if "/server/xraylogs/" in url:
                raise OSError("unavailable")
            if url.endswith("/clients/onlines"):
                return []
            if url.endswith("/clients/list"):
                return []
            return inbounds
        with mock.patch.object(EXPORTER, "read_token", return_value="secret"), \
                mock.patch.object(EXPORTER, "request_json", side_effect=fake_request):
            worker.poll(mock.Mock())
        output = "\n".join(worker.snapshot())
        self.assertIn('xui_exporter_up{server="node-a"} 1', output)
        self.assertIn('xui_access_log_up{server="node-a"} 0', output)

    def test_telegram_bot_uses_metrics_for_queries_and_persists_group_subscriptions(self):
        panel = {"name": "node-a", "url": "https://panel.example.com/panel/api/inbounds/list"}
        worker = EXPORTER.PanelWorker(panel)
        worker.metrics = [
            EXPORTER.metric("xui_exporter_up", 1, server="node-a"),
            EXPORTER.metric("xui_client_online", 1, server="node-a", email="alice", group="shared"),
            EXPORTER.metric("xui_client_traffic_bytes_total", 1024, server="node-a", email="alice", group="shared", direction="uplink"),
            EXPORTER.metric("xui_client_traffic_bytes_total", 2048, server="node-a", email="alice", group="shared", direction="downlink"),
            EXPORTER.metric("xui_metrics_last_success_timestamp_seconds", 1000, server="node-a"),
        ]
        config = {"token": "bot-token", "allowed_user_ids": [42], "allowed_chat_ids": [],
                  "online_confirmation_min_bytes": 0}
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as request:
            bot = EXPORTER.TelegramBot(config, [worker], directory)
            try:
                bot.handle_message({"chat": {"id": 420}, "from": {"id": 42}, "text": "/groups"})
                self.assertIn("shared", request.call_args.args[2]["text"])
                bot.handle_message({"chat": {"id": 420}, "from": {"id": 42}, "text": "/traffic shared"})
                self.assertIn("⬆️ 上行：1.00 KiB", request.call_args.args[2]["text"])
                bot.handle_message({"chat": {"id": 420}, "from": {"id": 42}, "text": "/watch shared"})
                bot.process_online()  # first successful observation establishes a quiet baseline
                worker.metrics[1] = EXPORTER.metric("xui_client_online", 0, server="node-a", email="alice", group="shared")
                worker.metrics[-1] = EXPORTER.metric("xui_metrics_last_success_timestamp_seconds", 1030, server="node-a")
                bot.process_online()
                worker.metrics[1] = EXPORTER.metric("xui_client_online", 1, server="node-a", email="alice", group="shared")
                worker.metrics[-1] = EXPORTER.metric("xui_metrics_last_success_timestamp_seconds", 1060, server="node-a")
                bot.process_online()
                self.assertEqual(request.call_count, 3)
                for timestamp in range(1090, 1631, 30):
                    worker.metrics[-1] = EXPORTER.metric("xui_metrics_last_success_timestamp_seconds", timestamp,
                                                         server="node-a")
                    bot.process_online()
                    if timestamp < 1630:
                        self.assertEqual(request.call_count, 3)
                self.assertEqual(request.call_args.args[1], "sendMessage")
                self.assertEqual(request.call_args.args[2]["chat_id"], 420)
                self.assertIn("客户端上线", request.call_args.args[2]["text"])
                self.assertIn((420, "shared"), bot.db.execute("SELECT chat_id,group_name FROM subscriptions").fetchall())
                bot.handle_message({"chat": {"id": 421}, "from": {"id": 99}, "text": "/groups"})
                self.assertEqual(request.call_count, 4)
            finally:
                bot.db.close()

    def test_telegram_config_requires_a_valid_allowlist_and_token_file(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = pathlib.Path(directory) / "telegram.json"
            token_path = pathlib.Path(directory) / "telegram-token"
            token_path.write_text("123:secret\n", encoding="utf-8")
            config_path.write_text(json.dumps({"token_file": str(token_path), "allowed_user_ids": [42]}), encoding="utf-8")
            with mock.patch.object(EXPORTER, "read_token", return_value="123:secret"):
                with self.assertRaises(ValueError):
                    EXPORTER.telegram_config(config_path)
            config_path.write_text(json.dumps({"token_file": "/run/secrets/telegram-bot.token", "allowed_user_ids": [42]}), encoding="utf-8")
            with mock.patch.object(EXPORTER, "read_token", return_value="123:secret"):
                loaded = EXPORTER.telegram_config(config_path)
                self.assertEqual(loaded["allowed_user_ids"], [42])
                self.assertEqual(loaded["notification_cooldown_seconds"], 3600)
            config_path.write_text(json.dumps({"token_file": "/run/secrets/telegram-bot.token",
                                               "allowed_user_ids": [42],
                                               "notification_cooldown_seconds": 600}), encoding="utf-8")
            with mock.patch.object(EXPORTER, "read_token", return_value="123:secret"):
                self.assertEqual(EXPORTER.telegram_config(config_path)["notification_cooldown_seconds"], 3600)
            config_path.write_text(json.dumps({"token_file": "/run/secrets/telegram-bot.token",
                                               "allowed_user_ids": [42],
                                               "notification_cooldown_seconds": 1800}), encoding="utf-8")
            with mock.patch.object(EXPORTER, "read_token", return_value="123:secret"):
                self.assertEqual(EXPORTER.telegram_config(config_path)["notification_cooldown_seconds"], 3600)
            config_path.write_text(json.dumps({"token_file": "/run/secrets/telegram-bot.token",
                                               "allowed_user_ids": [42],
                                               "notification_cooldown_seconds": 1200}), encoding="utf-8")
            with mock.patch.object(EXPORTER, "read_token", return_value="123:secret"):
                self.assertEqual(EXPORTER.telegram_config(config_path)["notification_cooldown_seconds"], 1200)
            for invalid in (-1, 86401, True, "600"):
                with self.subTest(cooldown=invalid), self.assertRaises(ValueError):
                    EXPORTER.validate_notification_cooldown(invalid)

    def test_telegram_admin_update_preserves_notification_cooldown(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "telegram-config.json"
            path.write_text(json.dumps({"token_file": "/run/secrets/telegram-bot.token",
                                        "allowed_user_ids": [42],
                                        "notification_cooldown_seconds": 1200}), encoding="utf-8")
            with mock.patch.object(EXPORTER, "TELEGRAM_CONFIG_FILE", str(path)), \
                    mock.patch.object(sys, "stdin", io.StringIO("987:bot-token")):
                EXPORTER.telegram_cli(["set", "--user-ids", "77,42,77"])
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(saved["allowed_user_ids"], [42, 77])
            self.assertEqual(saved["notification_cooldown_seconds"], 1200)
            self.assertEqual((path.parent / "telegram-bot.token").read_text().strip(), "987:bot-token")

    def test_ssh_telegram_bot_has_separate_config_token_and_test_delivery(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "ssh-telegram-config.json"
            with mock.patch.object(sys, "stdin", io.StringIO("987:ssh-token")):
                EXPORTER.telegram_cli(["set", "--user-ids", "42,77,42"], path,
                                      "ssh-telegram-bot.token")
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(saved["allowed_user_ids"], [42, 77])
            self.assertEqual(saved["token_file"], "/run/secrets/ssh-telegram-bot.token")
            self.assertEqual((path.parent / "ssh-telegram-bot.token").read_text().strip(), "987:ssh-token")
            with mock.patch.object(EXPORTER, "read_token", return_value="987:ssh-token"), \
                    mock.patch.object(EXPORTER, "telegram_request") as send:
                EXPORTER.telegram_cli(["test"], path, "ssh-telegram-bot.token")
            self.assertEqual([call.args[2]["chat_id"] for call in send.call_args_list], [42, 77])
            EXPORTER.telegram_cli(["delete"], path, "ssh-telegram-bot.token")
            self.assertFalse(path.exists())
            self.assertFalse((path.parent / "ssh-telegram-bot.token").exists())

    def test_telegram_registers_native_command_menu_and_exposes_id_safely(self):
        worker = EXPORTER.PanelWorker({"name": "node-a", "url": "https://panel.example.com/panel/api/inbounds/list"})
        worker.metrics = [EXPORTER.metric("xui_exporter_up", 1, server="node-a")]
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as request:
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42]}, [worker], directory)
            try:
                bot.register_commands()
                methods = [call.args[1] for call in request.call_args_list]
                self.assertIn("setChatMenuButton", methods)
                self.assertIn("setMyCommands", methods)
                menu = request.call_args_list[methods.index("setChatMenuButton")].args[2]
                self.assertEqual(json.loads(menu["menu_button"]), {"type": "commands"})
                command_call = request.call_args_list[methods.index("setMyCommands")]
                commands = json.loads(command_call.args[2]["commands"])
                self.assertEqual(commands[0], {"command": "start", "description": "显示主菜单"})
                command_names = [command["command"] for command in commands]
                self.assertEqual(command_names.index("groups"), command_names.index("traffic_panels") + 1)
                traffic_notify_index = command_names.index("traffic_notify")
                self.assertEqual(command_names[traffic_notify_index + 1:traffic_notify_index + 5],
                                 ["help", "commands", "status", "id"])
                self.assertIn({"command": "id", "description": "显示您的 Telegram ID"}, commands)
                bot.handle_message({"chat": {"id": 999}, "from": {"id": 77}, "text": "/id"})
                self.assertIn("77", request.call_args.args[2]["text"])
                self.assertIn("999", request.call_args.args[2]["text"])
                previous_calls = request.call_count
                bot.handle_message({"chat": {"id": 999}, "from": {"id": 77}, "text": "/status"})
                self.assertEqual(request.call_count, previous_calls)
                bot.handle_message({"chat": {"id": 999}, "from": {"id": 42}, "text": "/status"})
                self.assertIn("机器人运行正常", request.call_args.args[2]["text"])
                self.assertIn("node-a：正常", request.call_args.args[2]["text"])
            finally:
                bot.db.close()

    def test_telegram_old_button_labels_execute_the_corresponding_commands(self):
        worker = EXPORTER.PanelWorker({"name": "node-a"})
        worker.metrics = EXPORTER.render_metrics("node-a", [], ["alice"], [
            {"email": "alice", "group": "Aurora 极光云瓶", "traffic": {"up": 1024, "down": 2048}}])
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as request, \
                mock.patch.object(EXPORTER.TelegramBot, "report_time", return_value="2026-10-14 18:00:00（UTC+8）"):
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42]}, [worker], directory)
            try:
                for label, command in bot.BUTTON_COMMANDS.items():
                    with self.subTest(label=label):
                        message = {"chat": {"id": 420}, "from": {"id": 42}}
                        bot.handle_message(dict(message, text=command))
                        expected = request.call_args.args[2]
                        request.reset_mock()
                        bot.handle_message(dict(message, text=label))
                        self.assertEqual(request.call_args.args[2], expected)
                        self.assertEqual(json.loads(request.call_args_list[0].args[2]["reply_markup"]),
                                         {"remove_keyboard": True})
                        self.assertIn("inline_keyboard", json.loads(request.call_args_list[1].args[2]["reply_markup"]))
                for row in bot.main_keyboard()["inline_keyboard"]:
                    for button in row:
                        with self.subTest(callback=button["callback_data"]):
                            bot.handle_callback({"id": "menu-query", "from": {"id": 42},
                                                 "message": {"chat": {"id": 420}}, "data": button["callback_data"]})
                            actual = request.call_args.args[2]
                            bot.handle_message({"chat": {"id": 420}, "from": {"id": 42},
                                                "text": bot.BUTTON_COMMANDS[button["text"]]})
                            self.assertEqual(actual, request.call_args.args[2])
            finally:
                bot.db.close()

    def test_telegram_reports_flag_unavailable_panels_and_keep_long_results_complete(self):
        workers = [EXPORTER.PanelWorker({"name": "node-a"}), EXPORTER.PanelWorker({"name": "node-b"})]
        workers[0].client_inbounds = {"alice": ["HK-443", "fallback"]}
        workers[0].metrics = EXPORTER.render_metrics("node-a", [], ["alice"], [
            {"email": "alice", "group": "Aurora", "traffic": {"up": 1024, "down": 2048}}])
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as request, \
                mock.patch.object(EXPORTER, "time") as clock:
            clock.time.return_value = 1791936000  # 2026-10-14 08:00:00 UTC+8
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42]}, workers, directory)
            try:
                bot.handle_message({"chat": {"id": 42}, "from": {"id": 42}, "text": "/online"})
                report = request.call_args.args[2]["text"]
                self.assertIn("👤 客户端：alice\n👥 分组：Aurora\n🔗 关联入站：HK-443、fallback\n🖥 面板：node-a", report)
                self.assertIn("📊 总计：3.00 KiB", report)
                self.assertIn("未计入本次结果：node-b", report)
                self.assertIn("2026-10-14 08:00:00（UTC+8）", report)
                request.reset_mock()
                content = "👤 客户端：alice\n⬆️ 上行：1.00 KiB\n\n" * 200
                bot.send(42, content, bot.main_keyboard())
                messages = [call.args[2] for call in request.call_args_list]
                self.assertGreater(len(messages), 1)
                self.assertEqual("".join(message["text"] for message in messages), content)
                self.assertTrue(all(len(message["text"].encode("utf-16-le")) // 2 <= 3500 for message in messages))
                self.assertTrue(all("reply_markup" not in message for message in messages[:-1]))
                self.assertIn("reply_markup", messages[-1])
            finally:
                bot.db.close()

    def test_telegram_start_shows_main_keyboard_and_watch_commands_offer_group_buttons(self):
        worker = EXPORTER.PanelWorker({"name": "node-a", "url": "https://panel.example.com/panel/api/inbounds/list"})
        worker.metrics = [
            EXPORTER.metric("xui_exporter_up", 1, server="node-a"),
            EXPORTER.metric("xui_client_online", 0, server="node-a", email="alice", group="Aurora 极光云瓶"),
        ]
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as request:
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42]}, [worker], directory)
            try:
                bot.handle_message({"chat": {"id": 420}, "from": {"id": 42}, "text": "/start"})
                removal = json.loads(request.call_args_list[-2].args[2]["reply_markup"])
                self.assertEqual(removal, {"remove_keyboard": True})
                keyboard = json.loads(request.call_args.args[2]["reply_markup"])
                self.assertNotIn("keyboard", keyboard)
                self.assertEqual(keyboard["inline_keyboard"][0][0]["text"], "📡 状态")
                self.assertEqual(keyboard["inline_keyboard"][0][0]["callback_data"], "menu:status")
                bot.handle_callback({"id": "menu-query", "from": {"id": 42},
                                     "message": {"chat": {"id": 420}}, "data": "menu:status"})
                self.assertIn("机器人运行正常", request.call_args.args[2]["text"])
                bot.handle_message({"chat": {"id": 420}, "from": {"id": 42}, "text": "/watch"})
                picker = json.loads(request.call_args.args[2]["reply_markup"])
                self.assertEqual(picker["inline_keyboard"][0][0]["callback_data"], "watch:0")
                bot.handle_callback({"id": "query-1", "from": {"id": 42},
                                     "message": {"chat": {"id": 420}}, "data": "watch:0"})
                self.assertIn((420, "Aurora 极光云瓶"), bot.db.execute(
                    "SELECT chat_id,group_name FROM subscriptions").fetchall())
                bot.handle_message({"chat": {"id": 420}, "from": {"id": 42}, "text": "/unwatch"})
                picker = json.loads(request.call_args.args[2]["reply_markup"])
                self.assertEqual(picker["inline_keyboard"][0][0]["callback_data"], "unwatch:0")
            finally:
                bot.db.close()

    def test_online_notification_menu_manages_groups_and_sends_non_mutating_test(self):
        worker = EXPORTER.PanelWorker({"name": "node-a"})
        worker.metrics = EXPORTER.render_metrics("node-a", [], [], [
            {"email": "alice", "group": "shared", "traffic": {"up": 1024}}])
        recent_time = EXPORTER.datetime.now(EXPORTER.timezone.utc).isoformat()
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(EXPORTER, "telegram_request") as request, \
                mock.patch.object(worker, "last_ip_for_client", return_value={
                    "ip": "203.0.113.5", "time": recent_time}):
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42]}, [worker], directory)
            try:
                message = {"chat": {"id": 420}, "from": {"id": 42}}
                bot.handle_message(dict(message, text="/online_notify"))
                settings = request.call_args.args[2]
                keyboard = json.loads(settings["reply_markup"])
                self.assertEqual(keyboard["inline_keyboard"][1][0]["callback_data"], "onlinenotify:groups")
                self.assertEqual(keyboard["inline_keyboard"][3][0]["callback_data"], "onlinenotify:test")
                self.assertEqual(keyboard["inline_keyboard"][4][0]["callback_data"], "menu:home")
                bot.handle_callback({"id": "add", "from": {"id": 42}, "message": message,
                                    "data": "onlinenotify:add"})
                picker = json.loads(request.call_args.args[2]["reply_markup"])
                self.assertEqual(picker["inline_keyboard"][0][0]["callback_data"], "onlinenotify:add:0")
                bot.handle_callback({"id": "select", "from": {"id": 42}, "message": message,
                                    "data": "onlinenotify:add:0"})
                self.assertEqual(bot.db.execute("SELECT group_name FROM subscriptions WHERE chat_id=420").fetchone(),
                                 ("shared",))
                bot.handle_callback({"id": "test", "from": {"id": 42}, "message": message,
                                    "data": "onlinenotify:test"})
                text = request.call_args.args[2]["text"]
                self.assertIn("🧪 上线通知测试", text)
                self.assertIn("客户端：alice", text)
                self.assertIn("当前状态：离线", text)
                self.assertIn("最近记录 IP：203.0.113.5", text)
                self.assertNotIn("reply_markup", request.call_args.args[2])
                self.assertEqual(bot.db.execute("SELECT COUNT(*) FROM notification_cooldowns").fetchone(), (0,))
                self.assertEqual(bot.db.execute("SELECT COUNT(*) FROM online_confirmations").fetchone(), (0,))
            finally:
                bot.db.close()

    def test_notification_settings_return_button_opens_main_menu(self):
        worker = EXPORTER.PanelWorker({"name": "node-a"})
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as request:
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42]}, [worker], directory)
            try:
                message = {"chat": {"id": 420}, "from": {"id": 42}}
                for command, callback in (("/online_notify", "onlinenotify"), ("/traffic_notify", "trafficnotify")):
                    bot.handle_message(dict(message, text=command))
                    keyboard = json.loads(request.call_args.args[2]["reply_markup"])
                    self.assertEqual(keyboard["inline_keyboard"][-1][0],
                                     {"text": "↩️ 返回主菜单", "callback_data": "menu:home"})
                    bot.handle_callback({"id": callback, "from": {"id": 42}, "message": message,
                                         "data": "menu:home"})
                    self.assertEqual(request.call_args.args[1], "sendMessage")
                    self.assertIn("请选择", request.call_args.args[2]["text"])
                    self.assertIn("inline_keyboard", json.loads(request.call_args.args[2]["reply_markup"]))
            finally:
                bot.db.close()

    def test_online_notification_toggle_persists_and_only_pauses_selected_chat(self):
        worker = EXPORTER.PanelWorker({"name": "node-a"})
        clients = [{"email": "alice", "group": "shared", "traffic": {}}]
        config = {"token": "bot-token", "allowed_user_ids": [42], "notification_cooldown_seconds": 0,
                  "online_confirmation_min_bytes": 0}
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as request:
            bot = EXPORTER.TelegramBot(config, [worker], directory)
            try:
                with bot.db:
                    bot.db.executemany("INSERT INTO subscriptions VALUES (?, 'shared')", [(420,), (421,)])
                self.assertIn("上线通知：开启", bot.online_notify_keyboard(420)[0])
                bot.handle_callback({"id": "off", "from": {"id": 42},
                                     "message": {"chat": {"id": 420}}, "data": "onlinenotify:toggle:0"})
                self.assertIn("上线通知：关闭", request.call_args.args[2]["text"])
                bot.db.close()
                bot = EXPORTER.TelegramBot(config, [worker], directory)
                self.assertIn("上线通知：关闭", bot.online_notify_keyboard(420)[0])
                self.assertEqual(bot.db.execute("SELECT group_name FROM subscriptions WHERE chat_id=420").fetchone(),
                                 ("shared",))

                def sample(timestamp, online):
                    with mock.patch.object(EXPORTER.time, "time", return_value=timestamp):
                        worker.metrics = EXPORTER.render_metrics("node-a", [], ["alice"] if online else [], clients)
                    bot.process_online()

                request.reset_mock()
                sample(1000, False)
                for timestamp in range(1030, 1601, 30):
                    sample(timestamp, True)
                self.assertEqual([call.args[2]["chat_id"] for call in request.call_args_list], [421])
                self.assertIsNone(bot.db.execute(
                    "SELECT notified_at FROM notification_cooldowns WHERE chat_id=420").fetchone())
                bot.handle_message({"chat": {"id": 420}, "from": {"id": 42}, "text": "/online_notify on"})
                request.reset_mock()
                sample(1150, True)  # Enabling does not replay an already confirmed client.
                request.assert_not_called()
                sample(1180, False)
                for timestamp in range(1210, 1781, 30):
                    sample(timestamp, True)
                self.assertEqual({call.args[2]["chat_id"] for call in request.call_args_list}, {420, 421})
            finally:
                bot.db.close()

    def test_notification_group_views_and_my_subscriptions_are_separate(self):
        config = {"token": "bot-token", "allowed_user_ids": [42], "online_confirmation_min_bytes": 0}
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as request:
            bot = EXPORTER.TelegramBot(config, [], directory)
            try:
                with bot.db:
                    bot.db.execute("INSERT INTO subscriptions VALUES (420,'online-group')")
                    bot.db.execute("INSERT INTO online_notify_settings VALUES (420,0)")
                    bot.db.execute("INSERT INTO traffic_notify_groups VALUES (420,'traffic-group')")
                    bot.db.execute("INSERT INTO traffic_notify_settings VALUES (420,1,'20:00')")
                for prefix, expected, excluded, keyboard in (
                        ("onlinenotify", "online-group", "traffic-group", bot.online_notify_keyboard(420)[1]),
                        ("trafficnotify", "traffic-group", "online-group", bot.traffic_notify_keyboard(420)[1])):
                    actions = [button["callback_data"] for row in keyboard["inline_keyboard"] for button in row]
                    self.assertLess(actions.index(prefix + ":groups"), actions.index(prefix + ":add"))
                    self.assertLess(actions.index(prefix + ":groups"), actions.index(prefix + ":remove"))
                    bot.handle_callback({"id": prefix, "from": {"id": 42},
                                         "message": {"chat": {"id": 420}}, "data": prefix + ":groups"})
                    text = request.call_args.args[2]["text"]
                    self.assertIn(expected, text)
                    self.assertNotIn(excluded, text)
                bot.handle_message({"chat": {"id": 420}, "from": {"id": 42}, "text": "/watches"})
                text = request.call_args.args[2]["text"]
                self.assertIn("上线通知：关闭\n  online-group", text)
                self.assertIn("流量通知：开启\n  traffic-group", text)
                request.reset_mock()
                bot.handle_callback({"id": "unauthorized", "from": {"id": 99},
                                     "message": {"chat": {"id": 420}}, "data": "onlinenotify:toggle:1"})
                self.assertEqual(bot.db.execute("SELECT enabled FROM online_notify_settings").fetchone(), (0,))
                self.assertEqual(request.call_args.args[1], "answerCallbackQuery")
            finally:
                bot.db.close()

    def test_telegram_scheduled_traffic_notifications_summarize_groups_and_optional_panels(self):
        workers = [EXPORTER.PanelWorker({"name": name}) for name in ("node-a", "node-b")]
        clients = [
            {"email": "alice", "group": "shared", "traffic": {"up": 1024, "down": 2048}},
            {"email": "bob", "group": "shared", "traffic": {"up": 512, "down": 512}},
            {"email": "carol", "group": "other", "traffic": {"up": 4096, "down": 4096}},
        ]
        workers[0].metrics = EXPORTER.render_metrics("node-a", [], [], clients[:2])
        workers[1].metrics = EXPORTER.render_metrics("node-b", [], [], clients[1:])
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(EXPORTER, "telegram_request") as request:
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42]}, workers, directory)
            try:
                with bot.db:
                    bot.db.execute("INSERT INTO traffic_notify_settings VALUES (420,1,'20:00')")
                    bot.db.execute("INSERT INTO traffic_notify_groups VALUES (420,'shared')")
                before_time = int(EXPORTER.datetime(2026, 10, 14, 19, 59, tzinfo=EXPORTER.timezone(
                    EXPORTER.timedelta(hours=8))).timestamp())
                bot.process_traffic_notifications(before_time)
                request.assert_not_called()

                report_time = int(EXPORTER.datetime(2026, 10, 14, 20, 0, tzinfo=EXPORTER.timezone(
                    EXPORTER.timedelta(hours=8))).timestamp())
                bot.process_traffic_notifications(report_time)
                first = request.call_args.args[2]["text"]
                self.assertNotIn("🖥 面板：", first)
                self.assertIn("👥 分组：shared\n⬆️ 上行：2.00 KiB\n⬇️ 下行：3.00 KiB\n📊 总计：5.00 KiB", first)
                self.assertIn("🆕 较上次新增：首次记录", first)
                self.assertNotIn("分组：other", first)
                request.reset_mock()
                bot.process_traffic_notifications(report_time + 300)
                request.assert_not_called()
                bot.handle_message({"chat": {"id": 420}, "from": {"id": 42},
                                    "text": "/traffic_notify panels on"})
                request.reset_mock()
                bot.process_traffic_notifications(report_time + 600)
                request.assert_not_called()  # Changing presentation does not resend today's report.

                workers[0].metrics = EXPORTER.render_metrics("node-a", [], [], [
                    {"email": "alice", "group": "shared", "traffic": {"up": 2048, "down": 3072}},
                    {"email": "bob", "group": "shared", "traffic": {"up": 512, "down": 512}},
                ])
                workers[1].metrics = EXPORTER.render_metrics("node-b", [], [], [
                    {"email": "bob", "group": "shared", "traffic": {"up": 1024, "down": 1536}},
                ])
                next_day = report_time + 86400
                bot.process_traffic_notifications(next_day)
                second = request.call_args.args[2]["text"]
                self.assertIn("👥 分组：shared\n⬆️ 上行：3.50 KiB\n⬇️ 下行：5.00 KiB\n📊 总计：8.50 KiB", second)
                self.assertIn("➕ 较上次新增：3.50 KiB（⬆️ 1.50 KiB / ⬇️ 2.00 KiB）", second)
                self.assertEqual(second.count("🖥 面板：node-a"), 1)
                self.assertEqual(second.count("🖥 面板：node-b"), 1)
                self.assertIn("➕ 较上次新增：2.00 KiB（⬆️ 1.00 KiB / ⬇️ 1.00 KiB）", second)
                self.assertIn("➕ 较上次新增：1.50 KiB（⬆️ 512 B / ⬇️ 1.00 KiB）", second)
            finally:
                bot.db.close()

    def test_changed_traffic_time_rearms_today_and_survives_restart(self):
        worker = EXPORTER.PanelWorker({"name": "node-a"})
        config = {"token": "bot-token", "allowed_user_ids": [42], "online_confirmation_min_bytes": 0}
        message = {"chat": {"id": 420}, "from": {"id": 42}}
        report_time = EXPORTER.datetime(2026, 10, 14, 20, 0, tzinfo=EXPORTER.timezone(
            EXPORTER.timedelta(hours=8))).timestamp()
        due_time = report_time + 3 * 3600 + 20 * 60
        for use_prompt in (False, True):
            with self.subTest(use_prompt=use_prompt), tempfile.TemporaryDirectory() as directory, \
                    mock.patch.object(EXPORTER, "telegram_request") as request:
                worker.metrics = EXPORTER.render_metrics("node-a", [], [], [
                    {"email": "alice", "group": "shared", "traffic": {"up": 1024, "down": 2048}}])
                bot = EXPORTER.TelegramBot(config, [worker], directory)
                try:
                    with bot.db:
                        bot.db.execute("INSERT INTO traffic_notify_settings VALUES (420,1,'20:00')")
                        bot.db.execute("INSERT INTO traffic_notify_groups VALUES (420,'shared')")
                        bot.db.execute("INSERT INTO traffic_notify_runs VALUES (421,'2026-10-14')")
                    bot.process_traffic_notifications(report_time)
                    self.assertEqual(bot.db.execute(
                        "SELECT sent_date FROM traffic_notify_runs WHERE chat_id=420").fetchone(),
                        ("2026-10-14",))
                    baseline = bot.db.execute("SELECT * FROM traffic_notify_baselines").fetchall()
                    if use_prompt:
                        bot.handle_callback({"id": "time", "from": {"id": 42},
                                             "message": {"chat": {"id": 420}},
                                             "data": "trafficnotify:time"})
                        bot.handle_message(dict(message, text="23:20"))
                    else:
                        bot.handle_message(dict(message, text="/traffic_notify time 23:20"))
                    self.assertEqual(bot.db.execute(
                        "SELECT enabled,notify_time FROM traffic_notify_settings WHERE chat_id=420").fetchone(),
                        (1, "23:20"))
                    self.assertIsNone(bot.db.execute(
                        "SELECT sent_date FROM traffic_notify_runs WHERE chat_id=420").fetchone())
                    self.assertEqual(bot.db.execute(
                        "SELECT sent_date FROM traffic_notify_runs WHERE chat_id=421").fetchone(),
                        ("2026-10-14",))
                    self.assertEqual(bot.db.execute("SELECT * FROM traffic_notify_baselines").fetchall(), baseline)
                    bot.db.close()
                    bot = EXPORTER.TelegramBot(config, [worker], directory)
                    request.reset_mock()
                    bot.process_traffic_notifications(due_time - 60)
                    request.assert_not_called()
                    worker.metrics = EXPORTER.render_metrics("node-a", [], [], [
                        {"email": "alice", "group": "shared", "traffic": {"up": 2048, "down": 3072}}])
                    request.side_effect = RuntimeError("temporary send failure")
                    with mock.patch.object(sys, "stderr", io.StringIO()):
                        bot.process_traffic_notifications(due_time)
                    self.assertIsNone(bot.db.execute(
                        "SELECT sent_date FROM traffic_notify_runs WHERE chat_id=420").fetchone())
                    self.assertEqual(bot.db.execute("SELECT * FROM traffic_notify_baselines").fetchall(), baseline)
                    request.side_effect = None
                    request.reset_mock()
                    bot.process_traffic_notifications(due_time + 20)
                    request.assert_called_once()
                    self.assertIn("2026-10-14 23:20", request.call_args.args[2]["text"])
                    self.assertIn("➕ 较上次新增：2.00 KiB", request.call_args.args[2]["text"])
                    # Re-entering the same time or an invalid time must not rearm delivery.
                    bot.handle_message(dict(message, text="/traffic_notify time 23:20"))
                    bot.handle_message(dict(message, text="/traffic_notify time 24:00"))
                    request.reset_mock()
                    bot.process_traffic_notifications(due_time + 60)
                    request.assert_not_called()
                finally:
                    bot.db.close()

    def test_telegram_traffic_notification_settings_and_time_validation(self):
        worker = EXPORTER.PanelWorker({"name": "node-a"})
        worker.metrics = EXPORTER.render_metrics("node-a", [], [], [
            {"email": "alice", "group": "shared", "traffic": {}}])
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as request:
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42]}, [worker], directory)
            message = {"chat": {"id": 420}, "from": {"id": 42}}
            try:
                bot.handle_message(dict(message, text="/traffic_notify"))
                self.assertIn("每天 20:00", request.call_args.args[2]["text"])
                keyboard = json.loads(request.call_args.args[2]["reply_markup"])
                self.assertEqual(keyboard["inline_keyboard"][0][0]["callback_data"], "trafficnotify:toggle:1")
                bot.handle_callback({"id": "toggle", "from": {"id": 42},
                                     "message": {"chat": {"id": 420}}, "data": "trafficnotify:toggle:1"})
                self.assertEqual(bot.db.execute(
                    "SELECT enabled FROM traffic_notify_settings WHERE chat_id=420").fetchone(), (1,))
                bot.handle_message(dict(message, text="/traffic_notify time 8:00"))
                self.assertEqual(bot.db.execute(
                    "SELECT notify_time FROM traffic_notify_settings WHERE chat_id=420").fetchone(), ("08:00",))
                bot.handle_message(dict(message, text="/traffic_notify time 08:15"))
                self.assertEqual(bot.db.execute(
                    "SELECT enabled,notify_time FROM traffic_notify_settings WHERE chat_id=420").fetchone(), (1, "08:15"))
                bot.handle_message(dict(message, text="/traffic_notify add shared"))
                self.assertEqual(bot.db.execute(
                    "SELECT group_name FROM traffic_notify_groups WHERE chat_id=420").fetchone(), ("shared",))
                self.assertEqual(bot.main_keyboard()["inline_keyboard"][3][0]["text"], "📊 流量通知")
            finally:
                bot.db.close()

    def test_traffic_notification_test_sends_current_data_without_changing_state(self):
        worker = EXPORTER.PanelWorker({"name": "node-a"})
        worker.metrics = EXPORTER.render_metrics("node-a", [], [], [
            {"email": "alice", "group": "shared", "traffic": {"up": 1024, "down": 2048}}])
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as request:
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42]}, [worker], directory)
            try:
                with bot.db:
                    bot.db.execute("INSERT INTO traffic_notify_settings VALUES (420,1,'20:00')")
                    bot.db.execute("INSERT INTO traffic_notify_groups VALUES (420,'shared')")
                    bot.db.execute("INSERT INTO traffic_notify_baselines VALUES (420,'shared','node-a',512,1024)")
                    bot.db.execute("INSERT INTO traffic_notify_runs VALUES (420,'2026-10-13')")
                bot.handle_message({"chat": {"id": 420}, "from": {"id": 42}, "text": "/traffic_notify test"})
                text = request.call_args.args[2]["text"]
                self.assertIn("🧪 流量通知测试", text)
                self.assertNotIn("🖥 面板：node-a", text)
                self.assertIn("📊 总计：3.00 KiB", text)
                self.assertIn("➕ 较上次新增：1.50 KiB", text)
                bot.handle_message({"chat": {"id": 420}, "from": {"id": 42},
                                    "text": "/traffic_notify panels on"})
                bot.send_traffic_notify_test(420)
                self.assertIn("🖥 面板：node-a", request.call_args.args[2]["text"])
                self.assertEqual(bot.db.execute("SELECT * FROM traffic_notify_baselines").fetchone(),
                                 (420, "shared", "node-a", 512, 1024))
                self.assertEqual(bot.db.execute("SELECT * FROM traffic_notify_runs").fetchone(),
                                 (420, "2026-10-13"))
            finally:
                bot.db.close()

    def test_traffic_panel_option_upgrades_old_database_and_persists_per_chat(self):
        config = {"token": "bot-token", "allowed_user_ids": [42], "online_confirmation_min_bytes": 0}
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as request:
            # An existing installation has no table for the new presentation option.
            with EXPORTER.sqlite3.connect(str(pathlib.Path(directory) / "telegram.sqlite")) as legacy:
                legacy.execute("CREATE TABLE traffic_notify_settings (chat_id INTEGER PRIMARY KEY, enabled INTEGER, notify_time TEXT)")
                legacy.execute("INSERT INTO traffic_notify_settings VALUES (420,1,'23:20')")
            legacy.close()
            bot = EXPORTER.TelegramBot(config, [], directory)
            try:
                self.assertFalse(bot.traffic_notify_show_panels(420))
                callback = {"id": "panels", "from": {"id": 42}, "message": {"chat": {"id": 420}}}
                bot.handle_callback(dict(callback, data="trafficnotify:panels:1"))
                self.assertTrue(bot.traffic_notify_show_panels(420))
                self.assertFalse(bot.traffic_notify_show_panels(421))
                self.assertIn("🖥 分组面板明细：开启", request.call_args.args[2]["text"])
                self.assertEqual(bot.db.execute("SELECT * FROM traffic_notify_settings").fetchone(),
                                 (420, 1, "23:20"))
                bot.db.close()
                bot = EXPORTER.TelegramBot(config, [], directory)
                self.assertTrue(bot.traffic_notify_show_panels(420))
                bot.handle_callback(dict(callback, data="trafficnotify:panels:2"))
                self.assertTrue(bot.traffic_notify_show_panels(420))
                bot.handle_callback(dict(callback, data="trafficnotify:panels:0", **{"from": {"id": 99}}))
                self.assertTrue(bot.traffic_notify_show_panels(420))
                bot.handle_callback(dict(callback, data="trafficnotify:panels:0"))
                self.assertFalse(bot.traffic_notify_show_panels(420))
            finally:
                bot.db.close()

    def test_traffic_panel_query_buttons_keep_group_filter_and_do_not_change_baselines(self):
        workers = [EXPORTER.PanelWorker({"name": name}) for name in ("node-a", "node-b", "node-c")]
        group = "Aurora 极光云瓶 " + "长分组名" * 20
        workers[0].metrics = EXPORTER.render_metrics("node-a", [], [], [
            {"email": "alice", "group": group, "traffic": {"up": 1024, "down": 2048}},
            {"email": "bob", "group": "other", "traffic": {"up": 4096, "down": 4096}}])
        workers[1].metrics = EXPORTER.render_metrics("node-b", [], [], [
            {"email": "alice", "group": group, "traffic": {"up": 512, "down": 512}}])
        workers[2].metrics = [EXPORTER.metric("xui_exporter_up", 0, server="node-c")]
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as request:
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42]}, workers, directory)
            message = {"chat": {"id": 420}, "from": {"id": 42}}
            callback = {"id": "view", "from": {"id": 42}, "message": {"chat": {"id": 420}}}
            try:
                bot.handle_message(dict(message, text="/traffic " + group))
                report = request.call_args.args[2]
                self.assertIn("📊 总计：4.00 KiB", report["text"])
                panel_button = json.loads(report["reply_markup"])["inline_keyboard"][0][0]
                self.assertLessEqual(len(panel_button["callback_data"].encode()), 64)
                bot.handle_callback(dict(callback, data=panel_button["callback_data"]))
                report = request.call_args.args[2]
                self.assertIn("🖥 面板：node-a\n⬆️ 上行：1.00 KiB\n⬇️ 下行：2.00 KiB\n📊 总计：3.00 KiB", report["text"])
                self.assertIn("🖥 面板：node-b", report["text"])
                self.assertNotIn("8.00 KiB", report["text"])
                self.assertIn("以下面板暂不可用，未计入本次结果：node-c", report["text"])
                group_button = json.loads(report["reply_markup"])["inline_keyboard"][0][0]
                bot.handle_callback(dict(callback, data=group_button["callback_data"]))
                self.assertIn("📊 总计：4.00 KiB", request.call_args.args[2]["text"])
                bot.handle_message(dict(message, text="/traffic_panels"))
                text = request.call_args.args[2]["text"]
                self.assertIn("🖥 分组面板累计流量", text)
                other, selected = text.split("👥 分组：" + group + "\n", 1)
                self.assertIn("👥 分组：other\n\n🖥 面板：node-a\n⬆️ 上行：4.00 KiB\n⬇️ 下行：4.00 KiB\n📊 总计：8.00 KiB", other)
                self.assertIn("🖥 面板：node-a\n⬆️ 上行：1.00 KiB\n⬇️ 下行：2.00 KiB\n📊 总计：3.00 KiB", selected)
                self.assertIn("🖥 面板：node-b\n⬆️ 上行：512 B\n⬇️ 下行：512 B\n📊 总计：1.00 KiB", selected)
                self.assertEqual(text.count("🖥 面板：node-a"), 2)
                self.assertNotIn("📊 总计：11.00 KiB", text)
                # The unfiltered view's button opens the same group-by-panel detail.
                bot.handle_message(dict(message, text="/traffic"))
                panel_all = json.loads(request.call_args.args[2]["reply_markup"])["inline_keyboard"][0][0]
                self.assertEqual(panel_all["text"], "🖥 查看分组面板明细")
                bot.handle_callback(dict(callback, data=panel_all["callback_data"]))
                self.assertEqual(request.call_args.args[2]["text"].split("🕒 查询时间：")[0],
                                 text.split("🕒 查询时间：")[0])
                self.assertFalse(bot.traffic_notify_show_panels(420))
                self.assertEqual(bot.db.execute("SELECT * FROM traffic_notify_baselines").fetchall(), [])
                request.reset_mock()
                bot.handle_callback(dict(callback, data=panel_button["callback_data"], **{"from": {"id": 99}}))
                request.assert_called_once()
                self.assertEqual(request.call_args.args[1], "answerCallbackQuery")
                bot.pending_traffic_views.clear()
                bot.handle_callback(dict(callback, data=panel_button["callback_data"]))
                self.assertIn("选项已过期", request.call_args.args[2]["text"])
            finally:
                bot.db.close()

    def test_group_and_panel_deltas_handle_counter_resets_new_data_and_outages(self):
        workers = [EXPORTER.PanelWorker({"name": name}) for name in ("node-a", "node-b", "node-c")]
        workers[0].metrics = EXPORTER.render_metrics("node-a", [], [], [
            {"email": "alice", "group": "shared", "traffic": {"up": 100, "down": 200}},
            {"email": "other", "group": "second", "traffic": {"up": 10, "down": 20}},
            {"email": "ignored", "group": "unsubscribed", "traffic": {"up": 9999, "down": 9999}}])
        workers[1].metrics = EXPORTER.render_metrics("node-b", [], [], [
            {"email": "bob", "group": "shared", "traffic": {"up": 1500, "down": 2500}},
            {"email": "new", "group": "second", "traffic": {"up": 50, "down": 50}}])
        workers[2].metrics = [EXPORTER.metric("xui_exporter_up", 0, server="node-c")]
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as request:
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42]}, workers, directory)
            try:
                with bot.db:
                    bot.db.execute("INSERT INTO traffic_notify_settings VALUES (420,1,'20:00')")
                    bot.db.executemany("INSERT INTO traffic_notify_groups VALUES (420,?)", [("shared",), ("second",), ("missing",)])
                    bot.db.executemany("INSERT INTO traffic_notify_baselines VALUES (420,?,?,?,?)", [
                        ("shared", "node-a", 1000, 2000), ("shared", "node-b", 1000, 2000),
                        ("shared", "node-c", 9000, 9000), ("second", "node-a", 5, 10)])
                bot.set_traffic_notify_panels(420, True)
                now = EXPORTER.datetime(2026, 10, 14, 20, 0, tzinfo=EXPORTER.timezone(
                    EXPORTER.timedelta(hours=8))).timestamp()
                bot.process_traffic_notifications(now)
                text = request.call_args.args[2]["text"]
                self.assertIn("👥 分组：shared\n⬆️ 上行：1.56 KiB\n⬇️ 下行：2.64 KiB\n📊 总计：4.20 KiB\n"
                              "➕ 较上次新增：1000 B（⬆️ 500 B / ⬇️ 500 B）", text)
                self.assertIn("👥 分组：missing\n⚠️ 当前没有可用面板的流量数据", text)
                self.assertIn("部分流量首次记录", text)
                shared, second = text.split("👥 分组：second\n", 1)
                second, _ = second.split("👥 分组：missing\n", 1)
                self.assertIn("🖥 面板：node-a\n⬆️ 上行：100 B\n⬇️ 下行：200 B\n📊 总计：300 B\n"
                              "➕ 较上次新增：0 B", shared)
                self.assertIn("🖥 面板：node-b\n⬆️ 上行：1.46 KiB\n⬇️ 下行：2.44 KiB\n📊 总计：3.91 KiB\n"
                              "➕ 较上次新增：1000 B", shared)
                self.assertIn("🖥 面板：node-a\n⬆️ 上行：10 B\n⬇️ 下行：20 B\n📊 总计：30 B\n"
                              "➕ 较上次新增：15 B", second)
                self.assertIn("🖥 面板：node-b\n⬆️ 上行：50 B\n⬇️ 下行：50 B\n📊 总计：100 B\n"
                              "🆕 较上次新增：首次记录", second)
                self.assertEqual(text.count("🖥 面板：node-a"), 2)
                self.assertNotIn("unsubscribed", text)
                self.assertEqual(bot.db.execute(
                    "SELECT up,down FROM traffic_notify_baselines WHERE server='node-c'").fetchone(), (9000, 9000))
            finally:
                bot.db.close()

    def test_telegram_time_prompt_keeps_waiting_after_invalid_input(self):
        worker = EXPORTER.PanelWorker({"name": "node-a"})
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as request:
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42]}, [worker], directory)
            try:
                bot.handle_message({"chat": {"id": 420}, "from": {"id": 42}, "text": "/traffic_notify"})
                bot.handle_callback({"id": "time", "from": {"id": 42}, "message": {"chat": {"id": 420}},
                                     "data": "trafficnotify:time"})
                bot.handle_message({"chat": {"id": 420}, "from": {"id": 42}, "text": "8:0"})
                self.assertIn(420, bot.pending_traffic_times)
                bot.handle_message({"chat": {"id": 420}, "from": {"id": 42}, "text": "08:00"})
                self.assertNotIn(420, bot.pending_traffic_times)
                self.assertEqual(bot.db.execute(
                    "SELECT notify_time FROM traffic_notify_settings WHERE chat_id=420").fetchone(), ("08:00",))
            finally:
                bot.db.close()

    def test_telegram_online_confirmation_filters_probes_and_repeated_samples(self):
        panel = EXPORTER.PanelWorker({"name": "node-a"})
        emails = [f"client-{index}" for index in range(6)]
        clients = [{"email": email, "group": "shared", "traffic": {}} for email in emails]
        config = {"token": "bot-token", "allowed_user_ids": [42], "online_confirmation_min_bytes": 0}
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(EXPORTER, "telegram_request") as request:
            bot = EXPORTER.TelegramBot(config, [panel], directory)
            try:
                with bot.db:
                    bot.db.execute("INSERT INTO subscriptions VALUES (?,?)", (420, "shared"))

                def sample(timestamp, online):
                    with mock.patch.object(EXPORTER.time, "time", return_value=timestamp):
                        panel.metrics = EXPORTER.render_metrics("node-a", [], online, clients)
                    bot.process_online()

                sample(1000, [])  # quiet baseline
                sample(1030, emails)  # six simultaneous delay probes
                for _ in range(3):
                    bot.process_online()  # same API result cannot confirm online
                request.assert_not_called()
                sample(1060, [])  # a successful offline sample resets all streaks
                sample(1090, emails)
                request.assert_not_called()

                # An unsuccessful API poll neither confirms nor clears pending online.
                panel.metrics = [EXPORTER.metric("xui_exporter_up", 0, server="node-a")]
                bot.process_online()
                request.assert_not_called()
                self.assertEqual({row[0] for row in bot.db.execute(
                    "SELECT consecutive_online FROM online_confirmations")}, {1})

                # Pending confirmation survives a restart; the cached result is still one sample.
                bot.db.close()
                bot = EXPORTER.TelegramBot(config, [panel], directory)
                sample(1090, emails)
                request.assert_not_called()
                for timestamp in range(1120, 1661, 30):
                    sample(timestamp, [emails[0]])
                    if timestamp < 1660:
                        request.assert_not_called()
                # The twentieth distinct successful online sample confirms the client.
                request.assert_called_once()
                self.assertIn(f"客户端：{emails[0]}", request.call_args.args[2]["text"])
                sample(1690, [emails[0]])  # prolonged online does not repeat notifications
                request.assert_called_once()
                self.assertEqual(bot.db.execute(
                    "SELECT consecutive_online FROM online_confirmations WHERE email=?",
                    (emails[0],)).fetchone(), (20,))
            finally:
                bot.db.close()

    def test_telegram_online_confirmation_migrates_old_online_state_quietly(self):
        panels = [EXPORTER.PanelWorker({"name": name}) for name in ("node-a", "node-b")]
        clients = [{"email": "alice", "group": "shared", "traffic": {}}]
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(EXPORTER, "telegram_request") as request:
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42],
                                        "online_confirmation_min_bytes": 0}, panels, directory)
            try:
                # Simulate upgrading a database from before online confirmation support.
                with bot.db:
                    bot.db.execute("INSERT INTO metadata VALUES ('baseline','1')")
                    bot.db.execute("INSERT INTO subscriptions VALUES (420,'shared')")
                    for panel in panels:
                        bot.db.execute("INSERT INTO state VALUES (?, 'alice', 'shared', 1)",
                                       (panel.panel["name"],))

                def sample(timestamp, online_a, online_b):
                    with mock.patch.object(EXPORTER.time, "time", return_value=timestamp):
                        for panel, online in zip(panels, (online_a, online_b)):
                            panel.metrics = EXPORTER.render_metrics(
                                panel.panel["name"], [], ["alice"] if online else [], clients)
                    bot.process_online()

                sample(1000, False, True)  # offline migration must reset node-a's old state
                for timestamp in range(1030, 1601, 30):
                    sample(timestamp, True, True)
                    if timestamp < 1600:
                        request.assert_not_called()
                request.assert_called_once()
                self.assertIn("面板：node-a", request.call_args.args[2]["text"])
            finally:
                bot.db.close()

    def test_telegram_online_notifications_have_persistent_per_client_cooldown(self):
        panel = EXPORTER.PanelWorker({"name": "node-a"})
        panel.metrics = EXPORTER.render_metrics("node-a", [], [], [
            {"email": "alice", "group": "shared", "traffic": {}},
            {"email": "bob", "group": "shared", "traffic": {}},
        ])
        config = {"token": "bot-token", "allowed_user_ids": [42], "notification_cooldown_seconds": 3600,
                  "online_confirmation_min_bytes": 0}
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(EXPORTER, "telegram_request") as request, \
                mock.patch.object(EXPORTER, "time") as clock, \
                mock.patch.object(EXPORTER.TelegramBot, "report_time", return_value="test-time"):
            now = [1000]
            clock.time.side_effect = lambda: now[0]
            bot = EXPORTER.TelegramBot(config, [panel], directory)
            try:
                for chat_id in (420, 421):
                    with bot.db:
                        bot.db.execute("INSERT INTO subscriptions VALUES (?,?)", (chat_id, "shared"))
                bot.process_online()  # baseline
                self.assertEqual(request.call_count, 0)

                sample_at = [2000]
                def set_online(alice, bob):
                    sample_at[0] += 30
                    with mock.patch.object(clock, "time", return_value=sample_at[0]):
                        panel.metrics = EXPORTER.render_metrics(
                            "node-a", [], [email for email, online in (("alice", alice), ("bob", bob)) if online],
                            [{"email": "alice", "group": "shared", "traffic": {}},
                             {"email": "bob", "group": "shared", "traffic": {}}])
                    bot.process_online()

                for _ in range(20):
                    set_online(True, False)
                self.assertEqual(request.call_count, 2)
                now[0] = 1200
                set_online(False, False)
                for _ in range(20):
                    set_online(True, False)
                # Alice is still cooling down.
                self.assertEqual(request.call_count, 2)
                for _ in range(20):
                    set_online(True, True)
                # Bob has an independent cooldown.
                self.assertEqual(request.call_count, 4)

                # Recreate the bot against the same state database.
                bot.db.close()
                bot = EXPORTER.TelegramBot(config, [panel], directory)
                now[0] = 1500
                set_online(False, False)
                for _ in range(20):
                    set_online(True, True)
                # Persisted cooldown suppresses both.
                self.assertEqual(request.call_count, 4)

                set_online(False, False)
                now[0] = 5000
                for _ in range(20):
                    set_online(True, True)
                # Cooldown expired; notify both chats.
                self.assertEqual(request.call_count, 8)
                sent_chats = [call.args[2]["chat_id"] for call in request.call_args_list]
                self.assertEqual(sent_chats, [420, 421, 420, 421, 420, 421, 420, 421])
                rows = bot.db.execute("SELECT chat_id,server,email,notified_at FROM notification_cooldowns ORDER BY chat_id,email").fetchall()
                self.assertEqual(len(rows), 4)
                self.assertEqual({row[3] for row in rows}, {5000})
            finally:
                bot.db.close()

    def test_ssh_login_agent_never_passes_secret_key_on_command_line(self):
        agent = (pathlib.Path(__file__).parents[1] / "install-ssh-login-agent.sh").read_text(encoding="utf-8")
        self.assertNotIn('-H "X-GLA-Key:', agent)
        self.assertIn("--config -", agent)
        self.assertIn('header = "X-GLA-Key:', agent)
        self.assertIn('/usr/local/sbin/gla-ssh-login --send', agent)

    def test_ssh_login_notification_prevents_concurrent_duplicate_sends(self):
        record = {"server": "node-a", "user": "root", "source_ip": "203.0.113.9",
                  "location": "广东深圳", "network": "中国电信", "ssh_port": "22",
                  "auth_method": "密钥认证"}
        entered = threading.Event()
        release = threading.Event()

        def slow_send(*_args, **_kwargs):
            entered.set()
            release.wait(timeout=5)
            return {}

        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(EXPORTER, "STATE_DIR", directory), \
                mock.patch.object(EXPORTER, "telegram_config", return_value={
                    "token": "bot-token", "allowed_user_ids": [42, 43], "allowed_chat_ids": [],
                    "notify_cooldown_seconds": 600}), \
                mock.patch.object(EXPORTER, "telegram_request", side_effect=slow_send) as send:
            first = threading.Thread(target=EXPORTER.notify_ssh_login, args=(record,))
            second = threading.Thread(target=EXPORTER.notify_ssh_login, args=(record,))
            first.start()
            self.assertTrue(entered.wait(timeout=5))
            second.start()
            second.join(timeout=5)
            release.set()
            first.join(timeout=5)
            # Only the first login sends (to 2 chats); the concurrent duplicate is suppressed.
            self.assertEqual(send.call_count, 2)

    def test_telegram_time_prompt_allows_menu_and_slash_commands_to_escape(self):
        worker = EXPORTER.PanelWorker({"name": "node-a"})
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as request:
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42]}, [worker], directory)
            try:
                bot.handle_callback({"id": "time", "from": {"id": 42}, "message": {"chat": {"id": 420}},
                                     "data": "trafficnotify:time"})
                self.assertIn(420, bot.pending_traffic_times)
                bot.handle_callback({"id": "home", "from": {"id": 42}, "message": {"chat": {"id": 420}},
                                     "data": "menu:home"})
                self.assertNotIn(420, bot.pending_traffic_times)
                sent_texts = [call.args[2].get("text", "") for call in request.call_args_list
                              if call.args[1] == "sendMessage"]
                self.assertFalse(any("时间格式无效" in text for text in sent_texts))
                self.assertTrue(any("欢迎使用 GLA" in text for text in sent_texts))
            finally:
                bot.db.close()

    def test_telegram_unwatch_and_traffic_remove_allow_deleted_groups(self):
        worker = EXPORTER.PanelWorker({"name": "node-a"})
        worker.metrics = EXPORTER.render_metrics("node-a", [], [], [
            {"email": "alice", "group": "active", "traffic": {}}])
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request"):
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42]}, [worker], directory)
            try:
                with bot.db:
                    bot.db.execute("INSERT INTO subscriptions VALUES (420, 'removed-group')")
                    bot.db.execute("INSERT INTO traffic_notify_groups VALUES (420, 'removed-group')")
                bot.handle_message({"chat": {"id": 420}, "from": {"id": 42}, "text": "/unwatch removed-group"})
                bot.handle_message({"chat": {"id": 420}, "from": {"id": 42}, "text": "/traffic_notify remove removed-group"})
                self.assertEqual(bot.db.execute("SELECT * FROM subscriptions WHERE chat_id=420").fetchall(), [])
                self.assertEqual(bot.db.execute("SELECT * FROM traffic_notify_groups WHERE chat_id=420").fetchall(), [])
            finally:
                bot.db.close()

    def test_telegram_traffic_notify_add_excludes_already_subscribed_groups(self):
        worker = EXPORTER.PanelWorker({"name": "node-a"})
        worker.metrics = EXPORTER.render_metrics("node-a", [], [], [
            {"email": "alice", "group": "alpha", "traffic": {}},
            {"email": "bob", "group": "beta", "traffic": {}},
        ])
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request") as request:
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42]}, [worker], directory)
            try:
                with bot.db:
                    bot.db.execute("INSERT INTO traffic_notify_groups VALUES (420, 'alpha')")
                bot.handle_callback({"id": "add", "from": {"id": 42}, "message": {"chat": {"id": 420}},
                                     "data": "trafficnotify:add"})
                markup = json.loads(request.call_args.args[2]["reply_markup"])
                labels = [row[0]["text"] for row in markup["inline_keyboard"]]
                self.assertEqual(labels, ["beta"])
            finally:
                bot.db.close()

    def test_log_forwarder_batched_dedup_handles_more_than_500_records(self):
        panel = {"name": "node-a", "url": "https://panel.example.com/panel/api/inbounds/list",
                 "log_count": 1000, "max_log_age": 3600}
        now = 1_760_000_000.0
        entries = [
            {"DateTime": f"2025-10-09T08:53:{index % 60:02d}.{index:06d}Z",
             "FromAddress": f"203.0.113.{index % 250}:{10000 + index}",
             "ToAddress": f"tcp:example-{index}.com:443",
             "Inbound": "in-1", "Outbound": "direct", "Email": "alice"}
            for index in range(650)
        ]
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "push_loki") as push:
            forwarder = EXPORTER.LogForwarder(panel, state_dir=directory)
            try:
                forwarder.forward(entries, now=now, client_groups={"alice": "shared"})
                self.assertEqual(push.call_count, 1)
                pushed_first = sum(len(stream["values"]) for stream in push.call_args.args[0])
                self.assertEqual(pushed_first, 650)
                push.reset_mock()
                # Replaying the exact same 650 entries must forward nothing.
                forwarder.forward(entries, now=now + 10, client_groups={"alice": "shared"})
                push.assert_not_called()
            finally:
                forwarder.close()


    def test_latest_ip_record_picks_newest_regardless_of_order(self):
        record = EXPORTER.latest_ip_record([
            {"ip": "203.0.113.1", "time": "2026-10-01 10:00:00"},
            {"ip": "203.0.113.2", "time": "2026-11-21 10:00:00"},
            {"ip": "203.0.113.3", "time": "2026-11-05 10:00:00"}])
        self.assertEqual(record["ip"], "203.0.113.2")

    def test_recent_ip_record_tolerates_small_clock_skew(self):
        current = EXPORTER.datetime(2026, 11, 19, 12, 0, tzinfo=EXPORTER.timezone.utc).timestamp()
        ahead = {"ip": "203.0.113.1", "time": "2026-11-19 20:00:02（UTC+8）"}
        far_ahead = {"ip": "203.0.113.1", "time": "2026-11-19 21:00:00（UTC+8）"}
        self.assertEqual(EXPORTER.recent_ip_record(ahead, now=current), ahead)
        self.assertIsNone(EXPORTER.recent_ip_record(far_ahead, now=current))

    def test_source_ip_from_address_variants(self):
        parse = EXPORTER.source_ip_from_address
        self.assertEqual(str(parse("1.2.3.4:5678")), "1.2.3.4")
        self.assertEqual(str(parse("tcp:1.2.3.4:5678")), "1.2.3.4")
        self.assertEqual(str(parse("[2001:db8::1]:443")), "2001:db8::1")
        self.assertEqual(str(parse("1.2.3.4")), "1.2.3.4")
        self.assertIsNone(parse("example.com:443"))

    def test_access_log_provides_latest_ip_and_inbound_before_panel_ip_log(self):
        worker = EXPORTER.PanelWorker({"name": "node-a", "url": "https://panel.example.com/panel/api/inbounds/list",
                                       "token_file": "/run/secrets/xui-node-a.token"})
        now = EXPORTER.datetime.now(EXPORTER.timezone.utc)
        def entry(offset, source, inbound="in-1", email="alice"):
            moment = (now - EXPORTER.timedelta(seconds=offset)).strftime("%Y-%m-%dT%H:%M:%SZ")
            return {"DateTime": moment, "FromAddress": source, "ToAddress": "tcp:example.com:443",
                    "Inbound": inbound, "Outbound": "direct", "Email": email}
        worker.record_access_entries([
            entry(300, "198.51.100.7:1111", "old-in"),
            entry(60, "203.0.113.9:2222", "new-in"),
            entry(10, "127.0.0.1:3333", "new-in"),      # loopback must not replace the real IP
            entry(5, "203.0.113.50:1", email="")])      # no client attribution
        with mock.patch.object(EXPORTER, "request_json") as request:
            record = worker.last_ip_for_client("alice")
            request.assert_not_called()
        self.assertEqual(record["ip"], "203.0.113.9")
        self.assertEqual(worker.last_inbound_for_client("alice"), "new-in")
        self.assertIsNone(worker.last_inbound_for_client("bob"))

    def test_worker_falls_back_to_panel_ip_log_without_access_records(self):
        worker = EXPORTER.PanelWorker({"name": "node-a", "url": "https://panel.example.com/panel/api/inbounds/list",
                                       "token_file": "/run/secrets/xui-node-a.token"})
        recent = EXPORTER.datetime.now(EXPORTER.timezone.utc).isoformat()
        worker.record_access_entries([{"DateTime": "2026-10-01T00:00:00Z", "FromAddress": "198.51.100.7:1",
                                       "Inbound": "in-1", "Email": "alice"}])  # stale: ignored
        with mock.patch.object(EXPORTER, "read_token", return_value="secret"), \
                mock.patch.object(EXPORTER, "request_json", return_value=[
                    {"ip": "198.51.100.4", "time": recent}]) as request:
            self.assertEqual(worker.last_ip_for_client("alice")["ip"], "198.51.100.4")
            request.assert_called_once()

    def test_fast_online_confirmation_requires_traffic_growth(self):
        def run(samples, delta_bytes):
            panel = EXPORTER.PanelWorker({"name": "node-a"})
            with tempfile.TemporaryDirectory() as directory, \
                    mock.patch.object(EXPORTER, "telegram_request") as request, \
                    mock.patch.object(EXPORTER.TelegramBot, "report_time", return_value="t"):
                bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42]}, [panel], directory)
                try:
                    with bot.db:
                        bot.db.execute("INSERT INTO subscriptions VALUES (420,'shared')")
                    def sample(index, online, traffic):
                        clients = [{"email": "alice", "group": "shared", "traffic": {"up": traffic, "down": 0}}]
                        with mock.patch.object(EXPORTER.time, "time", return_value=1000 + index * 30):
                            panel.metrics = EXPORTER.render_metrics(
                                "node-a", [], ["alice"] if online else [], clients)
                        bot.process_online()
                    sample(0, False, 0)   # baseline
                    sample(1, False, 0)
                    for index in range(2, 1 + samples):
                        sample(index, True, 0)
                    sample(1 + samples, True, delta_bytes)
                    return request.call_count
                finally:
                    bot.db.close()
        threshold = 10 * 1024 * 1024
        self.assertEqual(run(3, threshold), 0)
        self.assertEqual(run(6, threshold - 1), 0)
        self.assertEqual(run(6, threshold), 1)

    def test_online_notification_omits_raw_access_log_inbound_tag(self):
        worker = EXPORTER.PanelWorker({"name": "node-a"})
        item = {"server": "node-a", "email": "alice", "group": "shared", "online": 1}
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request"), \
                mock.patch.object(worker, "last_ip_for_client", return_value=None), \
                mock.patch.object(worker, "last_inbound_for_client", return_value="in-30303"):
            bot = EXPORTER.TelegramBot({"token": "bot-token"}, [worker], directory)
            try:
                self.assertNotIn("最近命中入站", bot.online_notification_text(item))
            finally:
                bot.db.close()

    def test_web_admin_cli_auth_csrf_rate_limit_and_mutations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            web_cfg = root / "web-admin.json"
            panels_cfg = root / "xui-panels.json"
            panels_cfg.write_text("[]\n", encoding="utf-8")
            ssh_cfg = root / "ssh-login-config.json"
            ssh_cfg.write_text('{"servers":{}}\n', encoding="utf-8")
            tg_cfg = root / "telegram-config.json"
            ssh_tg_cfg = root / "ssh-telegram-config.json"
            admin_html = pathlib.Path(__file__).parents[1] / "assets" / "admin.html"
            server = EXPORTER.ThreadingHTTPServer(("127.0.0.1", 0), EXPORTER.MetricsHandler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{server.server_port}"
            try:
                with mock.patch.object(EXPORTER, "WEB_ADMIN_CONFIG_FILE", str(web_cfg)), \
                        mock.patch.object(EXPORTER, "ADMIN_HTML_FILE", str(admin_html)), \
                        mock.patch.object(EXPORTER, "PANELS_FILE", str(panels_cfg)), \
                        mock.patch.object(EXPORTER, "SSH_LOGIN_CONFIG_FILE", str(ssh_cfg)), \
                        mock.patch.object(EXPORTER, "TELEGRAM_CONFIG_FILE", str(tg_cfg)), \
                        mock.patch.object(EXPORTER, "SSH_TELEGRAM_CONFIG_FILE", str(ssh_tg_cfg)), \
                        mock.patch.object(EXPORTER, "_ADMIN_LOGIN_FAILURES", {}):
                    # Enabled by default with gla / gla12345, and credentials are not leaked in admin.html
                    with urllib.request.urlopen(f"{base}/admin", timeout=3) as resp:
                        self.assertEqual(resp.status, 200)
                        html_body = resp.read().decode("utf-8")
                        self.assertNotIn("gla12345", html_body)
                    self.assertTrue(web_cfg.exists())
                    status_out = io.StringIO()
                    with mock.patch("sys.stdout", status_out):
                        EXPORTER.web_admin_cli(["status"])
                    self.assertIn("账户：gla", status_out.getvalue())
                    self.assertIn("初始密码：gla12345", status_out.getvalue())

                    # Wrong username is rejected even with default password
                    req_bad_user = urllib.request.Request(
                        f"{base}/api/admin/login",
                        data=json.dumps({"username": "admin", "password": "gla12345"}).encode(),
                        headers={"Content-Type": "application/json", "X-Real-IP": "198.51.100.1"},
                        method="POST")
                    with self.assertRaises(urllib.error.HTTPError) as err:
                        urllib.request.urlopen(req_bad_user, timeout=3)
                    self.assertEqual(err.exception.code, 401)

                    # Default account gla / gla12345 succeeds
                    req_default = urllib.request.Request(
                        f"{base}/api/admin/login",
                        data=json.dumps({"username": "gla", "password": "gla12345"}).encode(),
                        headers={"Content-Type": "application/json", "X-Real-IP": "198.51.100.1"},
                        method="POST")
                    with urllib.request.urlopen(req_default, timeout=3) as resp:
                        self.assertEqual(resp.status, 200)

                    with self.assertRaises(ValueError):
                        with mock.patch("sys.stdin", io.StringIO("short")):
                            EXPORTER.web_admin_cli(["set-password"])
                    with mock.patch("sys.stdin", io.StringIO("secret1234")):
                        EXPORTER.web_admin_cli(["set-password"])

                    # /metrics still rejects forwarded requests
                    req_metrics = urllib.request.Request(f"{base}/metrics", headers={"X-Forwarded-For": "1.2.3.4"})
                    with self.assertRaises(urllib.error.HTTPError) as err:
                        urllib.request.urlopen(req_metrics, timeout=3)
                    self.assertEqual(err.exception.code, 404)

                    # Rate limiting after 5 failed attempts
                    for _ in range(5):
                        req = urllib.request.Request(
                            f"{base}/api/admin/login",
                            data=json.dumps({"username": "gla", "password": "wrong"}).encode(),
                            headers={"Content-Type": "application/json", "X-Real-IP": "198.51.100.2"},
                            method="POST")
                        with self.assertRaises(urllib.error.HTTPError) as err:
                            urllib.request.urlopen(req, timeout=3)
                        self.assertEqual(err.exception.code, 401)
                    req_locked = urllib.request.Request(
                        f"{base}/api/admin/login",
                        data=json.dumps({"username": "gla", "password": "secret1234"}).encode(),
                        headers={"Content-Type": "application/json", "X-Real-IP": "198.51.100.2"},
                        method="POST")
                    with self.assertRaises(urllib.error.HTTPError) as err:
                        urllib.request.urlopen(req_locked, timeout=3)
                    self.assertEqual(err.exception.code, 429)

                    # Login from a clean IP succeeds
                    req_ok = urllib.request.Request(
                        f"{base}/api/admin/login",
                        data=json.dumps({"username": "gla", "password": "secret1234"}).encode(),
                        headers={"Content-Type": "application/json", "X-Real-IP": "198.51.100.3"},
                        method="POST")
                    with urllib.request.urlopen(req_ok, timeout=3) as resp:
                        self.assertEqual(resp.status, 200)
                        cookie = resp.headers.get("Set-Cookie").split(";", 1)[0]
                        csrf = json.loads(resp.read().decode())["csrf_token"]

                    # Mutation without CSRF fails
                    req_nocsrf = urllib.request.Request(
                        f"{base}/api/admin/ssh-login/groups",
                        data=json.dumps({"name": "office", "cidrs": "203.0.113.0/24"}).encode(),
                        headers={"Content-Type": "application/json", "Cookie": cookie},
                        method="POST")
                    with self.assertRaises(urllib.error.HTTPError) as err:
                        urllib.request.urlopen(req_nocsrf, timeout=3)
                    self.assertEqual(err.exception.code, 403)

                    # Valid mutations work and overview redacts secrets
                    def call(method, path, payload):
                        r = urllib.request.Request(
                            base + path,
                            data=json.dumps(payload).encode(),
                            headers={"Content-Type": "application/json", "Cookie": cookie, "X-CSRF-Token": csrf},
                            method=method)
                        with urllib.request.urlopen(r, timeout=3) as resp:
                            return json.loads(resp.read().decode())

                    call("POST", "/api/admin/panels", {
                        "operation": "add", "name": "node-a",
                        "url": "https://panel.example.com/panel/api/inbounds/list",
                        "token": "panel-secret", "logs": True, "interval": 30, "log_count": 1000})
                    call("POST", "/api/admin/ssh-login/url", {"url": "https://ssh.example.com/api/ssh-login"})
                    call("POST", "/api/admin/ssh-login/groups", {"name": "office", "cidrs": "203.0.113.0/24"})
                    call("POST", "/api/admin/ssh-login/servers", {"name": "vm-1", "cidrs": "", "groups": "office"})
                    orig_key = json.loads(ssh_cfg.read_text(encoding="utf-8"))["servers"]["vm-1"]["key"]
                    call("POST", "/api/admin/ssh-login/groups", {
                        "orig_name": "office", "name": "独享IP", "cidrs": "203.0.113.0/24,2001:db8::1/128"})
                    call("POST", "/api/admin/ssh-login/servers", {
                        "orig_name": "vm-1", "name": "vm-1-hk", "cidrs": "192.0.2.1/32", "groups": "独享IP"})
                    ssh_saved = json.loads(ssh_cfg.read_text(encoding="utf-8"))
                    self.assertNotIn("office", ssh_saved["ip_groups"])
                    self.assertEqual(ssh_saved["ip_groups"]["独享IP"], ["203.0.113.0/24", "2001:db8::1/128"])
                    self.assertEqual(ssh_saved["servers"]["vm-1-hk"]["key"], orig_key)
                    self.assertEqual(ssh_saved["servers"]["vm-1-hk"]["allowed_ip_groups"], ["独享IP"])
                    self.assertEqual(ssh_saved["servers"]["vm-1-hk"]["allowed_cidrs"], ["192.0.2.1/32"])
                    call("POST", "/api/admin/telegram", {
                        "token": "123:tg-secret", "user_ids": "42",
                        "notification_cooldown_seconds": 1200, "online_confirmation_samples": 5})

                    with urllib.request.urlopen(urllib.request.Request(
                            f"{base}/api/admin/overview", headers={"Cookie": cookie}), timeout=3) as resp:
                        overview = json.loads(resp.read().decode())
                    raw = json.dumps(overview)
                    self.assertNotIn("panel-secret", raw)
                    self.assertNotIn("tg-secret", raw)
                    self.assertNotIn("key", overview["ssh_login"]["servers"]["vm-1-hk"])
                    self.assertEqual(overview["ssh_login"]["servers"]["vm-1-hk"]["last_event_at"], 0.0)
                    with mock.patch.object(EXPORTER, "STATE_DIR", str(root)):
                        EXPORTER.record_ssh_login_server_status({
                            "server": "vm-1-hk", "user": "root", "source_ip": "203.0.113.9"}, True)
                        with urllib.request.urlopen(urllib.request.Request(
                                f"{base}/api/admin/overview", headers={"Cookie": cookie}), timeout=3) as resp:
                            overview2 = json.loads(resp.read().decode())
                    self.assertGreater(overview2["ssh_login"]["servers"]["vm-1-hk"]["last_event_at"], 0)
                    self.assertEqual(overview2["ssh_login"]["servers"]["vm-1-hk"]["last_user"], "root")
                    self.assertEqual(overview["telegram"]["online_confirmation_samples"], 5)
                    self.assertEqual(len(overview["panels"]), 1)

                    EXPORTER.web_admin_cli(["disable"])
                    with self.assertRaises(urllib.error.HTTPError) as err:
                        urllib.request.urlopen(f"{base}/admin", timeout=3)
                    self.assertEqual(err.exception.code, 404)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)

    def test_web_admin_ip_group_notes_and_ordering(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            ssh_cfg = root / "ssh-login.json"
            admin_cfg = root / "web-admin.json"
            with mock.patch.object(EXPORTER, "SSH_LOGIN_CONFIG_FILE", str(ssh_cfg)), \
                    mock.patch.object(EXPORTER, "WEB_ADMIN_CONFIG_FILE", str(admin_cfg)), \
                    mock.patch.object(EXPORTER, "ADMIN_HTML_FILE",
                                      str(pathlib.Path(__file__).parents[1] / "assets" / "admin.html")):
                with mock.patch("sys.stdin", io.StringIO("secret1234")):
                    EXPORTER.web_admin_cli(["set-password"])
                cfg = EXPORTER.web_admin_config()

                # Create group with per-IP notes and explicit order
                EXPORTER.apply_admin_action("POST", "/api/admin/ssh-login/groups", {
                    "name": "独享IP",
                    "items": [
                        {"cidr": "89.185.26.58/32", "note": "公司出口"},
                        {"cidr": "23.236.75.192/32", "note": ""},
                        {"cidr": "2602:f656:5::61/128", "note": "家里 IPv6"},
                    ],
                }, cfg)
                saved = json.loads(ssh_cfg.read_text(encoding="utf-8"))
                self.assertEqual(saved["ip_groups"]["独享IP"], [
                    "89.185.26.58/32", "23.236.75.192/32", "2602:f656:5::61/128"])
                self.assertEqual(saved["ip_group_notes"]["独享IP"], {
                    "89.185.26.58/32": "公司出口",
                    "2602:f656:5::61/128": "家里 IPv6",
                })

                # Reorder items, edit/clear notes, and remove an IP
                EXPORTER.apply_admin_action("POST", "/api/admin/ssh-login/groups", {
                    "orig_name": "独享IP",
                    "name": "独享IP",
                    "items": [
                        {"cidr": "2602:f656:5::61/128", "note": "家里宽带"},
                        {"cidr": "89.185.26.58/32", "note": ""},
                    ],
                }, cfg)
                saved = json.loads(ssh_cfg.read_text(encoding="utf-8"))
                self.assertEqual(saved["ip_groups"]["独享IP"], [
                    "2602:f656:5::61/128", "89.185.26.58/32"])
                self.assertEqual(saved["ip_group_notes"]["独享IP"], {
                    "2602:f656:5::61/128": "家里宽带",
                })

                # Overview exposes both ordered CIDRs and notes
                overview = EXPORTER.admin_overview_payload(cfg)
                self.assertEqual(overview["ssh_login"]["ip_groups"]["独享IP"], [
                    "2602:f656:5::61/128", "89.185.26.58/32"])
                self.assertEqual(overview["ssh_login"]["ip_group_notes"]["独享IP"], {
                    "2602:f656:5::61/128": "家里宽带",
                })

                # CLI set-group / rename-group preserves retained notes and prunes removed ones
                EXPORTER.ssh_login_cli(["set-group", "--name", "独享IP",
                                        "--cidrs", "198.51.100.1/32,2602:f656:5::61/128"])
                EXPORTER.ssh_login_cli(["rename-group", "--name", "独享IP", "--new-name", "vip",
                                        "--cidrs", "2602:f656:5::61/128,198.51.100.1/32"])
                saved = json.loads(ssh_cfg.read_text(encoding="utf-8"))
                self.assertEqual(saved["ip_groups"]["vip"], ["2602:f656:5::61/128", "198.51.100.1/32"])
                self.assertEqual(saved["ip_group_notes"], {"vip": {"2602:f656:5::61/128": "家里宽带"}})

                # Overlong note is rejected
                with self.assertRaises(ValueError):
                    EXPORTER.apply_admin_action("POST", "/api/admin/ssh-login/groups", {
                        "orig_name": "vip",
                        "name": "vip",
                        "items": [{"cidr": "2602:f656:5::61/128", "note": "x" * 201}],
                    }, cfg)

                # Deleting group removes its notes too
                EXPORTER.apply_admin_action("DELETE", "/api/admin/ssh-login/groups", {"name": "vip"}, cfg)
                saved = json.loads(ssh_cfg.read_text(encoding="utf-8"))
                self.assertNotIn("vip", saved["ip_groups"])
                self.assertNotIn("ip_group_notes", saved)

                # Admin HTML contains per-IP note & manual reorder controls
                admin_html = (pathlib.Path(__file__).parents[1] / "assets" / "admin.html").read_text(encoding="utf-8")
                self.assertIn("ip-single-note", admin_html)
                self.assertIn("ip-note-input", admin_html)
                self.assertIn("moveGroupIp", admin_html)
                self.assertIn("parseBatchIpItems", admin_html)
                self.assertIn("ip_group_notes", admin_html)

    def test_access_log_real_target_without_traffic_growth_does_not_fast_confirm(self):
        panel = EXPORTER.PanelWorker({"name": "node-a"})
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(EXPORTER, "telegram_request") as request, \
                mock.patch.object(EXPORTER.TelegramBot, "report_time", return_value="t"):
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42]}, [panel], directory)
            try:
                with bot.db:
                    bot.db.execute("INSERT INTO subscriptions VALUES (420,'shared')")
                def sample(ts, online):
                    with mock.patch.object(EXPORTER.time, "time", return_value=ts):
                        panel.metrics = EXPORTER.render_metrics(
                            "node-a", [], ["alice"] if online else [],
                            [{"email": "alice", "group": "shared", "traffic": {}}])
                    bot.process_online()
                sample(1000, False)
                sample(1030, False)
                moment = EXPORTER.datetime.fromtimestamp(1065, EXPORTER.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                with mock.patch.object(EXPORTER.time, "time", return_value=1065):
                    panel.record_access_entries([{
                        "DateTime": moment, "FromAddress": "127.0.0.1:40000",
                        "ToAddress": "tcp:api.github.com:443", "Inbound": "in-1", "Email": "alice",
                    }])
                for idx in range(6):
                    sample(1060 + idx * 30, True)
                self.assertEqual(request.call_count, 0)
            finally:
                bot.db.close()

    def test_local_source_only_shows_distinct_ip_placeholder(self):
        worker = EXPORTER.PanelWorker({"name": "node-a"})
        moment = EXPORTER.datetime.now(EXPORTER.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        worker.record_access_entries([{
            "DateTime": moment, "FromAddress": "127.0.0.1:46632",
            "ToAddress": "tcp:example.com:443", "Inbound": "in-30303", "Email": "alice",
        }])
        item = {"server": "node-a", "email": "alice", "group": "shared", "online": 1}
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(EXPORTER, "telegram_request"):
            bot = EXPORTER.TelegramBot({"token": "bot-token"}, [worker], directory)
            try:
                text = bot.online_notification_text(item)
                self.assertIn("暂无24小时内公网记录（来源为本机/内网转发）", text)
                self.assertNotIn("最近命中入站", text)
            finally:
                bot.db.close()

    def test_cross_panel_cooldown_suppresses_second_panel_for_same_client(self):
        panels = [EXPORTER.PanelWorker({"name": name}) for name in ("node-a", "node-b")]
        clients = [{"email": "alice", "group": "shared", "traffic": {"up": 1024, "down": 2048}}]
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(EXPORTER, "telegram_request") as request, \
                mock.patch.object(EXPORTER.TelegramBot, "report_time", return_value="t"):
            bot = EXPORTER.TelegramBot({
                "token": "bot-token", "allowed_user_ids": [42],
                "notification_cooldown_seconds": 3600, "cross_panel_cooldown": True,
                "online_confirmation_min_bytes": 0,
            }, panels, directory)
            try:
                with bot.db:
                    bot.db.execute("INSERT INTO subscriptions VALUES (420,'shared')")
                def set_online(ts, online_a, online_b):
                    with mock.patch.object(EXPORTER.time, "time", return_value=ts):
                        for panel, on in zip(panels, (online_a, online_b)):
                            panel.metrics = EXPORTER.render_metrics(
                                panel.panel["name"], [], ["alice"] if on else [], clients)
                    bot.process_online()
                set_online(1000, False, False)
                set_online(1030, False, False)
                for idx in range(20):
                    set_online(1060 + idx * 30, True, False)
                self.assertEqual(request.call_count, 1)
                self.assertNotIn("reply_markup", request.call_args.args[2])
                # Second panel coming online for same client is suppressed by cross-panel cooldown
                for idx in range(20):
                    set_online(2000 + idx * 30, False, True)
                self.assertEqual(request.call_count, 1)
            finally:
                bot.db.close()

    def test_fallback_confirmation_requires_minimum_traffic_and_shows_zero_bytes(self):
        panel = EXPORTER.PanelWorker({"name": "node-a"})
        threshold = 10 * 1024 * 1024
        initial_bytes = 4 * 1024
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(EXPORTER, "telegram_request") as request, \
                mock.patch.object(EXPORTER.TelegramBot, "report_time", return_value="t"):
            bot = EXPORTER.TelegramBot({"token": "bot-token", "allowed_user_ids": [42],
                                        "fast_confirmation_min_bytes": threshold + 1}, [panel], directory)
            try:
                with bot.db:
                    bot.db.execute("INSERT INTO subscriptions VALUES (420,'shared')")
                def sample(idx, online, traffic):
                    with mock.patch.object(EXPORTER.time, "time", return_value=1000 + idx * 30):
                        panel.metrics = EXPORTER.render_metrics(
                            "node-a", [], ["alice"] if online else [],
                            [{"email": "alice", "group": "shared", "traffic": {"up": traffic, "down": 0}}])
                    bot.process_online()
                sample(0, False, 0)
                sample(1, False, 0)
                # The first online sample establishes the traffic baseline.
                for idx in range(2, 27):
                    sample(idx, True, initial_bytes)
                sample(27, True, initial_bytes + threshold - 1)
                self.assertEqual(request.call_count, 0)
                sample(28, True, initial_bytes + threshold)
                self.assertEqual(request.call_count, 1)
                self.assertIn("确认期流量：10.00 MiB", request.call_args.args[2]["text"])
                # Zero-byte delta line is shown explicitly when min_bytes=0
                text_zero = bot.online_notification_text({
                    "server": "node-a", "email": "alice", "group": "shared",
                    "first_seen_at": 1000, "delta_bytes": 0})
                self.assertIn("确认期流量：0 B", text_zero)
            finally:
                bot.db.close()

    def test_ddos_monitor_confirms_alerts_cools_down_recovers_and_uses_ssh_bot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            ssh_tg_cfg = root / "ssh-telegram-config.json"
            with mock.patch.object(sys, "stdin", io.StringIO("987:ssh-token")):
                EXPORTER.telegram_cli(["set", "--user-ids", "42"], ssh_tg_cfg, "ssh-telegram-bot.token")
            cfg = EXPORTER.normalize_ddos_config({
                "enabled": True,
                "cooldown_seconds": 600,
                "confirm_samples": 2,
                "notify_recovery": True,
                "defaults": {
                    "rx_mbps_threshold": 300,
                    "rx_pps_threshold": 20000,
                    "softirq_pct_threshold": 50,
                    "ufw_denied_mbps_threshold": 20,
                    "offline_seconds_threshold": 180,
                },
            })
            monitor = EXPORTER.DdosMonitor(cfg, root, vm_url="http://vm.local:8428")
            monitor.started_at = 900.0
            with mock.patch.object(EXPORTER, "SSH_TELEGRAM_CONFIG_FILE", str(ssh_tg_cfg)), \
                    mock.patch.object(EXPORTER, "read_token", return_value="987:ssh-token"), \
                    mock.patch.object(EXPORTER, "telegram_request") as send:
                # 1. Normal baseline
                with mock.patch.object(monitor, "_fetch_metrics", return_value=(
                    {"node-low": 1000.0}, {"node-low": 12.0}, {"node-low": 1500.0}, {"node-low": 3.0}, {"node-low": 0.1}
                )):
                    monitor.evaluate_once(now=1005.0)
                self.assertEqual(send.call_count, 0)

                # 2. First spike sample -> pending (confirm_samples=2)
                with mock.patch.object(monitor, "_fetch_metrics", return_value=(
                    {"node-low": 1030.0}, {"node-low": 40.0}, {"node-low": 45000.0}, {"node-low": 72.5}, {"node-low": 25.0}
                )):
                    monitor.evaluate_once(now=1035.0)
                self.assertEqual(send.call_count, 0)
                self.assertEqual(monitor.snapshot()["servers"][0]["state"], "pending")

                # 3. Second spike sample -> triggers alert via shared SSH Bot
                with mock.patch.object(monitor, "_fetch_metrics", return_value=(
                    {"node-low": 1060.0}, {"node-low": 42.0}, {"node-low": 50000.0}, {"node-low": 78.0}, {"node-low": 28.0}
                )):
                    monitor.evaluate_once(now=1065.0)
                self.assertEqual(send.call_count, 1)
                self.assertEqual(send.call_args.args[0], "987:ssh-token")
                alert_text = send.call_args.args[2]["text"]
                self.assertIn("DDoS / 流量异常告警", alert_text)
                self.assertIn("node-low", alert_text)
                self.assertIn("入站包速率(PPS)", alert_text)
                self.assertIn("平均包长", alert_text)

                # 4. Third spike within cooldown -> suppressed
                with mock.patch.object(monitor, "_fetch_metrics", return_value=(
                    {"node-low": 1090.0}, {"node-low": 45.0}, {"node-low": 55000.0}, {"node-low": 80.0}, {"node-low": 30.0}
                )):
                    monitor.evaluate_once(now=1095.0)
                self.assertEqual(send.call_count, 1)

                # 5. Return to normal -> recovery message with peak stats
                with mock.patch.object(monitor, "_fetch_metrics", return_value=(
                    {"node-low": 1120.0}, {"node-low": 8.0}, {"node-low": 900.0}, {"node-low": 2.0}, {"node-low": 0.0}
                )):
                    monitor.evaluate_once(now=1125.0)
                self.assertEqual(send.call_count, 2)
                rec_text = send.call_args.args[2]["text"]
                self.assertIn("DDoS / 流量异常已恢复", rec_text)
                self.assertIn("55,000 PPS", rec_text)
                snap = monitor.snapshot()
                self.assertEqual(snap["servers"][0]["state"], "normal")
                self.assertEqual([h["kind"] for h in snap["history"]], ["attack_recovered", "attack"])

    def test_ddos_monitor_detects_offline_blackhole_and_skips_when_vm_down(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            ssh_tg_cfg = root / "ssh-telegram-config.json"
            with mock.patch.object(sys, "stdin", io.StringIO("987:ssh-token")):
                EXPORTER.telegram_cli(["set", "--user-ids", "42"], ssh_tg_cfg, "ssh-telegram-bot.token")
            cfg = EXPORTER.normalize_ddos_config({
                "enabled": True,
                "cooldown_seconds": 600,
                "confirm_samples": 1,
                "notify_recovery": True,
                "defaults": {"rx_mbps_threshold": 300, "offline_seconds_threshold": 180},
                "servers": {
                    "oracle-sjc": {"enabled": True, "rx_mbps_threshold": 900},
                },
            })
            monitor = EXPORTER.DdosMonitor(cfg, root, vm_url="http://vm.local:8428")
            monitor.started_at = 800.0
            with mock.patch.object(EXPORTER, "SSH_TELEGRAM_CONFIG_FILE", str(ssh_tg_cfg)), \
                    mock.patch.object(EXPORTER, "read_token", return_value="987:ssh-token"), \
                    mock.patch.object(EXPORTER, "telegram_request") as send:
                # Both servers report normally at t=1000; oracle-sjc at 400 Mbps is below its 900 Mbps override
                with mock.patch.object(monitor, "_fetch_metrics", return_value=(
                    {"node-low": 1000.0, "oracle-sjc": 1000.0},
                    {"node-low": 10.0, "oracle-sjc": 400.0},
                    {}, {}, {},
                )):
                    monitor.evaluate_once(now=1005.0)
                self.assertEqual(send.call_count, 0)

                # If VictoriaMetrics itself errors out, no false offline alerts fire
                with mock.patch.object(monitor, "_fetch_metrics", side_effect=urllib.error.URLError("down")):
                    monitor.evaluate_once(now=1300.0)
                self.assertEqual(send.call_count, 0)
                self.assertFalse(monitor.snapshot()["vm_ok"])

                # VM recovers, oracle-sjc reports at t=1310, node-low is missing (stale 315s >= 180s)
                with mock.patch.object(monitor, "_fetch_metrics", return_value=(
                    {"oracle-sjc": 1310.0},
                    {"oracle-sjc": 15.0},
                    {}, {}, {},
                )):
                    monitor.evaluate_once(now=1315.0)
                self.assertEqual(send.call_count, 1)
                self.assertIn("节点失联 / 疑似被黑洞", send.call_args.args[2]["text"])
                self.assertIn("node-low", send.call_args.args[2]["text"])

                # node-low comes back online -> recovery notice
                with mock.patch.object(monitor, "_fetch_metrics", return_value=(
                    {"oracle-sjc": 1340.0, "node-low": 1340.0},
                    {"oracle-sjc": 15.0, "node-low": 5.0},
                    {}, {}, {},
                )):
                    monitor.evaluate_once(now=1345.0)
                self.assertEqual(send.call_count, 2)
                self.assertIn("节点已恢复上报", send.call_args.args[2]["text"])

    def test_ddos_admin_api_cli_and_html_integration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            web_cfg = root / "web-admin.json"
            panels_cfg = root / "xui-panels.json"
            panels_cfg.write_text("[]\n", encoding="utf-8")
            ssh_cfg = root / "ssh-login-config.json"
            ssh_cfg.write_text('{"servers":{}}\n', encoding="utf-8")
            tg_cfg = root / "telegram-config.json"
            ssh_tg_cfg = root / "ssh-telegram-config.json"
            ddos_cfg = root / "ddos-alert-config.json"
            admin_html = pathlib.Path(__file__).parents[1] / "assets" / "admin.html"
            html_text = admin_html.read_text(encoding="utf-8")
            for marker in ('data-tab="ddos"', "ddos-config-form", "ddos-servers-tbody", "modal-ddos-server", "auto-refresh-btn"):
                self.assertIn(marker, html_text)

            server = EXPORTER.ThreadingHTTPServer(("127.0.0.1", 0), EXPORTER.MetricsHandler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{server.server_port}"
            try:
                with mock.patch.object(EXPORTER, "WEB_ADMIN_CONFIG_FILE", str(web_cfg)), \
                        mock.patch.object(EXPORTER, "ADMIN_HTML_FILE", str(admin_html)), \
                        mock.patch.object(EXPORTER, "PANELS_FILE", str(panels_cfg)), \
                        mock.patch.object(EXPORTER, "SSH_LOGIN_CONFIG_FILE", str(ssh_cfg)), \
                        mock.patch.object(EXPORTER, "TELEGRAM_CONFIG_FILE", str(tg_cfg)), \
                        mock.patch.object(EXPORTER, "SSH_TELEGRAM_CONFIG_FILE", str(ssh_tg_cfg)), \
                        mock.patch.object(EXPORTER, "DDOS_ALERT_CONFIG_FILE", str(ddos_cfg)), \
                        mock.patch.object(EXPORTER, "STATE_DIR", str(root)), \
                        mock.patch.object(EXPORTER, "_ADMIN_LOGIN_FAILURES", {}):
                    with mock.patch.object(sys, "stdin", io.StringIO("987:ssh-token")):
                        EXPORTER.telegram_cli(["set", "--user-ids", "42"], ssh_tg_cfg, "ssh-telegram-bot.token")
                    req_login = urllib.request.Request(
                        f"{base}/api/admin/login",
                        data=json.dumps({"username": "gla", "password": "gla12345"}).encode(),
                        headers={"Content-Type": "application/json", "X-Real-IP": "198.51.100.9"},
                        method="POST")
                    with urllib.request.urlopen(req_login, timeout=3) as resp:
                        cookie = resp.headers.get("Set-Cookie").split(";", 1)[0]
                        csrf = json.loads(resp.read().decode())["csrf_token"]

                    def call(method, path, payload):
                        r = urllib.request.Request(
                            base + path,
                            data=json.dumps(payload).encode(),
                            headers={"Content-Type": "application/json", "Cookie": cookie, "X-CSRF-Token": csrf},
                            method=method)
                        with urllib.request.urlopen(r, timeout=3) as resp:
                            return json.loads(resp.read().decode())

                    call("POST", "/api/admin/ddos", {
                        "enabled": True,
                        "check_interval_seconds": 20,
                        "cooldown_seconds": 300,
                        "confirm_samples": 3,
                        "notify_recovery": True,
                        "defaults": {
                            "rx_mbps_threshold": 200,
                            "rx_pps_threshold": 15000,
                            "softirq_pct_threshold": 40,
                            "ufw_denied_mbps_threshold": 10,
                            "offline_seconds_threshold": 120,
                        },
                    })
                    call("POST", "/api/admin/ddos/servers", {
                        "name": "oracle-sjc",
                        "enabled": True,
                        "note": "中心节点",
                        "rx_mbps_threshold": 1000,
                    })
                    with urllib.request.urlopen(urllib.request.Request(
                            f"{base}/api/admin/overview", headers={"Cookie": cookie}), timeout=3) as resp:
                        overview = json.loads(resp.read().decode())
                    self.assertTrue(overview["ddos"]["enabled"])
                    self.assertEqual(overview["ddos"]["defaults"]["rx_pps_threshold"], 15000.0)
                    self.assertEqual(overview["ddos"]["server_overrides"]["oracle-sjc"]["rx_mbps_threshold"], 1000.0)

                    with mock.patch.object(EXPORTER, "read_token", return_value="987:ssh-token"), \
                            mock.patch.object(EXPORTER, "telegram_request") as send:
                        call("POST", "/api/admin/ddos/test", {})
                    self.assertEqual(send.call_count, 1)
                    self.assertIn("DDoS 告警测试消息", send.call_args.args[2]["text"])

                    call("DELETE", "/api/admin/ddos/servers", {"name": "oracle-sjc", "forget": True})
                    saved = EXPORTER.load_ddos_config()
                    self.assertEqual(saved["servers"], {})

                    EXPORTER.ddos_alert_cli(["disable"])
                    self.assertFalse(EXPORTER.load_ddos_config()["enabled"])
                    EXPORTER.ddos_alert_cli(["enable"])
                    self.assertTrue(EXPORTER.load_ddos_config()["enabled"])

                    # Lightweight host metrics install command & /api/host-metrics endpoint
                    call("POST", "/api/admin/ssh-login/url", {"url": "https://ssh.example.com/api/ssh-login"})
                    call("POST", "/api/admin/ssh-login/servers", {"name": "mini-hk", "cidrs": "", "groups": ""})
                    cmd_res = call("POST", "/api/admin/ddos/install-command", {"name": "mini-hk"})
                    self.assertIn("HOST_METRICS_URL=https://ssh.example.com/api/host-metrics", cmd_res["command"])
                    self.assertIn("install-host-metrics-agent.sh", cmd_res["command"])
                    mini_key = json.loads(ssh_cfg.read_text(encoding="utf-8"))["servers"]["mini-hk"]["key"]

                    bad_req = urllib.request.Request(
                        f"{base}/api/host-metrics",
                        data=urllib.parse.urlencode({
                            "server": "mini-hk", "rx_bytes": "100", "rx_packets": "1",
                            "tx_bytes": "50", "tx_packets": "1",
                            "cpu_idle_seconds": "10.5", "cpu_softirq_seconds": "0.2",
                            "mem_total_bytes": "536870912", "mem_available_bytes": "268435456",
                        }).encode(),
                        headers={"X-GLA-Key": "wrong-key"},
                        method="POST")
                    with self.assertRaises(urllib.error.HTTPError) as err:
                        urllib.request.urlopen(bad_req, timeout=3)
                    self.assertEqual(err.exception.code, 403)

                    pushed_lines = []
                    def fake_push(lines, base_url=None, timeout=5):
                        pushed_lines.extend(lines)

                    good_req = urllib.request.Request(
                        f"{base}/api/host-metrics",
                        data=urllib.parse.urlencode({
                            "server": "mini-hk", "rx_bytes": "123456", "rx_packets": "789",
                            "tx_bytes": "654321", "tx_packets": "321",
                            "cpu_idle_seconds": "100.5", "cpu_softirq_seconds": "1.25",
                            "mem_total_bytes": "536870912", "mem_available_bytes": "268435456",
                            "ufw_denied_bytes": "4096",
                        }).encode(),
                        headers={"X-GLA-Key": mini_key},
                        method="POST")
                    with mock.patch.object(EXPORTER, "push_victoriametrics_prometheus", side_effect=fake_push):
                        with urllib.request.urlopen(good_req, timeout=3) as resp:
                            self.assertEqual(resp.status, 204)
                    joined = "\n".join(pushed_lines)
                    for metric_name in (
                        'node_time_seconds{server="mini-hk"}',
                        'node_network_receive_bytes_total{server="mini-hk",device="eth_total"} 123456',
                        'node_network_receive_packets_total{server="mini-hk",device="eth_total"} 789',
                        'node_cpu_seconds_total{server="mini-hk",cpu="0",mode="softirq"} 1.250000',
                        'node_memory_MemAvailable_bytes{server="mini-hk"} 268435456',
                        'gla_ufw_default_denied_bytes_total{server="mini-hk",family="ipv4"} 4096',
                    ):
                        self.assertIn(metric_name, joined)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
