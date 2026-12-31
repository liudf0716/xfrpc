#!/usr/bin/env python3
"""Regression tests using official frps/frpc binaries supplied through the environment."""

import os
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
XFRPC = Path(os.environ.get("XFRPC_BIN", ROOT / "build" / "xfrpc"))
FRPS = Path(os.environ["FRPS_BIN"])
FRPC = Path(os.environ["FRPC_BIN"])


def unused_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_until(predicate, processes, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        if any(proc.poll() is not None for proc in processes):
            raise AssertionError("a test process exited unexpectedly")
        time.sleep(0.05)
    raise AssertionError("timed out waiting for test condition")


class RegressionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="xfrpc-regression-")
        self.directory = Path(self.tmp.name)
        self.processes = []
        self.files = []
        self.stop_echo = threading.Event()
        self.sockets = []
        self.threads = []

    def tearDown(self):
        self.stop_echo.set()
        for proc in reversed(self.processes):
            if proc.poll() is None:
                proc.terminate()
        for proc in reversed(self.processes):
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        for sock in self.sockets:
            sock.close()
        for thread in self.threads:
            thread.join(timeout=2)
        for file in self.files:
            file.close()
        self.tmp.cleanup()

    def launch(self, name, binary, config, *args):
        config_path = self.directory / f"{name}.toml"
        config_path.write_text(config)
        log_path = self.directory / f"{name}.log"
        log_file = log_path.open("w")
        self.files.append(log_file)
        proc = subprocess.Popen(
            [str(binary), *args, "-c", str(config_path)],
            stdout=log_file, stderr=subprocess.STDOUT,
        )
        self.processes.append(proc)
        return proc, log_path

    def wait_log(self, path, text, processes):
        try:
            wait_until(lambda: text in path.read_text(errors="replace"), processes)
        except AssertionError as error:
            logs = "\n".join(
                f"--- {p.name} ---\n{p.read_text(errors='replace')[-12000:]}"
                for p in self.directory.glob("*.log")
            )
            raise AssertionError(f"{error}: {text}\n{logs}") from error

    def echo_server(self, kind):
        sock = socket.socket(socket.AF_INET, kind)
        sock.bind(("127.0.0.1", 0))
        if kind == socket.SOCK_STREAM:
            sock.listen(16)
        sock.settimeout(0.2)
        self.sockets.append(sock)

        def serve():
            while not self.stop_echo.is_set():
                try:
                    if kind == socket.SOCK_STREAM:
                        conn, _ = sock.accept()
                        with conn:
                            conn.settimeout(2)
                            data = conn.recv(65536)
                            if data:
                                conn.sendall(data)
                    else:
                        data, addr = sock.recvfrom(65536)
                        sock.sendto(data, addr)
                except socket.timeout:
                    continue
                except OSError:
                    break

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.threads.append(thread)
        return sock.getsockname()[1]

    def test_v1_without_mux_tcp_and_udp(self):
        self.check_without_mux("v1")

    def test_v2_without_mux_tcp_and_udp(self):
        self.check_without_mux("v2")

    def test_v2_without_mux_tls(self):
        self.check_without_mux("v2", tls=True)

    def check_without_mux(self, wire, tls=False):
        server_port, tcp_port = unused_port(), unused_port()
        udp_port = unused_port(socket.SOCK_DGRAM)
        tcp_echo, udp_echo = self.echo_server(socket.SOCK_STREAM), self.echo_server(socket.SOCK_DGRAM)
        certs = ROOT / "test" / "e2e" / "certs"
        server, server_log = self.launch("frps", FRPS, f"""
bindAddr = "127.0.0.1"
bindPort = {server_port}
transport.tcpMux = false
transport.tls.certFile = "{certs / 'server.crt'}"
transport.tls.keyFile = "{certs / 'server.key'}"
auth.token = "test-token"
""")
        self.wait_log(server_log, "frps started successfully", [server])
        client, client_log = self.launch("xfrpc", XFRPC, f"""
serverAddr = "127.0.0.1"
serverPort = {server_port}
auth.token = "test-token"
transport.tcpMux = false
transport.wireProtocol = "{wire}"
transport.tls.enable = {str(tls).lower()}
transport.tls.trustedCaFile = "{certs / 'ca.crt'}"
transport.poolCount = 2
[[proxies]]
name = "tcp-test"
type = "tcp"
localIP = "127.0.0.1"
localPort = {tcp_echo}
remotePort = {tcp_port}
[[proxies]]
name = "udp-test"
type = "udp"
localIP = "127.0.0.1"
localPort = {udp_echo}
remotePort = {udp_port}
""", "-f", "-d", "7")
        self.wait_log(server_log, "new proxy [udp-test] type [udp] success", [server, client])
        for payload in (b"first-work-connection", b"second-work-connection"):
            with socket.create_connection(("127.0.0.1", tcp_port), timeout=5) as conn:
                conn.settimeout(5)
                conn.sendall(payload)
                self.assertEqual(conn.recv(1024), payload, client_log.read_text())
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(5)
            sock.sendto(b"udp-work-connection", ("127.0.0.1", udp_port))
            self.assertEqual(sock.recv(1024), b"udp-work-connection")

    def test_xtcp_target_name_and_permissions(self):
        server_port = unused_port()
        server, server_log = self.launch("frps", FRPS, f"""
bindAddr = "127.0.0.1"
bindPort = {server_port}
auth.token = "test-token"
""")
        self.wait_log(server_log, "frps started successfully", [server])
        owner, owner_log = self.launch("owner", FRPC, f"""
serverAddr = "127.0.0.1"
serverPort = {server_port}
auth.token = "test-token"
user = "owner"
[[proxies]]
name = "service"
type = "xtcp"
localIP = "127.0.0.1"
localPort = 1
secretKey = "test-secret"
allowUsers = ["owner", "guest"]
[[proxies]]
name = "owner.service"
type = "xtcp"
localIP = "127.0.0.1"
localPort = 1
secretKey = "test-secret"
allowUsers = ["guest"]
""")
        self.wait_log(server_log, "new proxy [owner.owner.service] type [xtcp] success", [server, owner])
        bare_owner, _ = self.launch("bare_owner", FRPC, f"""
serverAddr = "127.0.0.1"
serverPort = {server_port}
auth.token = "test-token"
[[proxies]]
name = "bare"
type = "xtcp"
localIP = "127.0.0.1"
localPort = 1
secretKey = "test-secret"
allowUsers = ["*"]
""")
        self.wait_log(server_log, "new proxy [bare] type [xtcp] success", [server, bare_owner])
        direct_port = unused_port()
        direct_server, direct_log = self.launch("direct_frps", FRPS, f"""
bindAddr = "127.0.0.1"
bindPort = {direct_port}
auth.token = "test-token"
transport.tcpMux = false
""")
        self.wait_log(direct_log, "frps started successfully", [direct_server])
        direct_owner, _ = self.launch("direct_owner", FRPC, f"""
serverAddr = "127.0.0.1"
serverPort = {direct_port}
auth.token = "test-token"
transport.tcpMux = false
user = "owner"
[[proxies]]
name = "service"
type = "xtcp"
localIP = "127.0.0.1"
localPort = 1
secretKey = "test-secret"
allowUsers = ["guest"]
""")
        self.wait_log(direct_log, "new proxy [owner.service] type [xtcp] success",
                      [direct_server, direct_owner])
        cases = [
            ("same_user", "owner", "", "service", "v1", True, "PreCheck OK"),
            ("explicit_owner", "guest", 'serverUser = "owner"', "service", "v1", True, "PreCheck OK"),
            ("double_prefix", "guest", 'serverUser = "owner"', "owner.service", "v1", True, "PreCheck OK"),
            ("denied_user", "blocked", 'serverUser = "owner"', "service", "v1", True, "not allowed"),
            ("wrong_owner", "guest", 'serverUser = "missing"', "service", "v1", True, "doesn't exist"),
            ("bare_name", "", "", "bare", "v1", True, "PreCheck OK"),
            ("v2_explicit_owner", "guest", 'serverUser = "owner"', "service", "v2", True, "PreCheck OK"),
            ("v2_nomux_owner", "guest", 'serverUser = "owner"', "service", "v2", False, "PreCheck OK"),
            ("v2_nomux_denied", "blocked", 'serverUser = "owner"', "service", "v2", False, "not allowed"),
        ]
        for name, user, server_user, server_name, wire, mux, expected in cases:
            with self.subTest(case=name):
                visitor_port = unused_port()
                visitor, log = self.launch(name, XFRPC, f"""
serverAddr = "127.0.0.1"
serverPort = {server_port if mux else direct_port}
auth.token = "test-token"
user = "{user}"
natHoleSTUNServer = "127.0.0.1:1"
transport.wireProtocol = "{wire}"
transport.tcpMux = {str(mux).lower()}
[[visitors]]
name = "{name}"
type = "xtcp"
serverName = "{server_name}"
{server_user}
secretKey = "test-secret"
bindAddr = "127.0.0.1"
bindPort = {visitor_port}
""", "-f", "-d", "7")
                try:
                    self.wait_log(log, f"listening on 127.0.0.1:{visitor_port}", [server, owner, visitor])
                    with socket.create_connection(("127.0.0.1", visitor_port), timeout=3):
                        self.wait_log(log, expected, [server, owner, visitor])
                finally:
                    if visitor.poll() is None:
                        visitor.terminate()
                    visitor.wait(timeout=3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
