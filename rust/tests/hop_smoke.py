#!/usr/bin/env python3
"""Verify Hysteria2 keeps one session while the destination port hops."""

import ctypes
import http.client
import os
import select
import socket
import subprocess
import sys
import threading
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
LIB = os.path.join(ROOT, "target", "debug", "libmihomo_harmony.so")
GO = "/tmp/mihomo-go"
HOP_PORTS = (18450, 18451, 18452)
SERVER = ("127.0.0.1", 18444)


def wait_port(port, timeout=8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        sock = socket.socket()
        sock.settimeout(0.2)
        try:
            sock.connect(("127.0.0.1", port))
            sock.close()
            return
        except OSError:
            time.sleep(0.1)
        finally:
            sock.close()
    raise RuntimeError(f"port {port} did not open")


def http_via_mixed(mixed_port, target_port):
    conn = http.client.HTTPConnection("127.0.0.1", mixed_port, timeout=8)
    conn.set_tunnel("127.0.0.1", target_port)
    conn.request("GET", "/ping")
    response = conn.getresponse()
    body = response.read()
    conn.close()
    if response.status != 200 or body != b"pong":
        raise RuntimeError(f"unexpected proxy response {response.status} {body!r}")


class HopForwarder:
    def __init__(self):
        self.seen = set()
        self.stop = threading.Event()
        self.threads = []
        self.sockets = []

    def start(self):
        for port in HOP_PORTS:
            thread = threading.Thread(target=self._serve, args=(port,), daemon=True)
            thread.start()
            self.threads.append(thread)

    def close(self):
        self.stop.set()
        for sock in self.sockets:
            sock.close()

    def _serve(self, port):
        front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        front.bind(("127.0.0.1", port))
        front.settimeout(0.2)
        upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        upstream.bind(("127.0.0.1", 0))
        upstream.settimeout(0.2)
        self.sockets.extend((front, upstream))
        client = None
        while not self.stop.is_set():
            try:
                ready, _, _ = select.select([front, upstream], [], [], 0.2)
            except (OSError, ValueError):
                break
            if front in ready:
                try:
                    data, addr = front.recvfrom(65535)
                except OSError:
                    break
                client = addr
                self.seen.add(port)
                upstream.sendto(data, SERVER)
            if upstream in ready:
                try:
                    data, _ = upstream.recvfrom(65535)
                except OSError:
                    break
                if client is not None:
                    front.sendto(data, client)


def main():
    if not os.path.exists(LIB):
        raise SystemExit("missing libmihomo_harmony.so")
    if not os.path.exists(GO):
        raise SystemExit("missing /tmp/mihomo-go")

    httpd = subprocess.Popen(
        [sys.executable, "-c", """
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Length', '4')
        self.end_headers()
        self.wfile.write(b'pong')
    def log_message(self, *args):
        pass
HTTPServer(('127.0.0.1', 18080), H).serve_forever()
"""]
    )
    os.makedirs("/tmp/mihomo-go-home", exist_ok=True)
    os.system("cp /tmp/hy2.crt /tmp/hy2.key /tmp/mihomo-go-home/")
    go_cfg = "/tmp/mihomo-go-hop.yaml"
    with open(go_cfg, "w", encoding="utf-8") as fh:
        fh.write(
            """
listeners:
  - name: hy2-in
    type: hysteria2
    listen: 127.0.0.1
    port: 18444
    users:
      test: secret
    certificate: hy2.crt
    private-key: hy2.key
rules:
  - MATCH,DIRECT
"""
        )
    go = subprocess.Popen([GO, "-f", go_cfg, "-d", "/tmp/mihomo-go-home"])
    forwarder = HopForwarder()
    rust = None
    try:
        wait_port(18080)
        time.sleep(0.4)
        forwarder.start()
        rust_cfg = "/tmp/mihomo-rust-hop.yaml"
        with open(rust_cfg, "w", encoding="utf-8") as fh:
            fh.write(
                """
mixed-port: 17893
mode: rule
proxies:
  - name: hy2-node
    type: hysteria2
    server: 127.0.0.1
    ports: 18450-18452
    password: secret
    sni: localhost
    skip-cert-verify: true
    hop-interval: 5
rules:
  - MATCH,hy2-node
"""
            )
        rust = subprocess.Popen(
            [
                sys.executable,
                "-c",
                f"""
import ctypes, time
lib = ctypes.CDLL({LIB!r})
lib.mihomo_init.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
lib.mihomo_load_config.argtypes = [ctypes.c_char_p]
lib.mihomo_last_error.restype = ctypes.c_void_p
lib.mihomo_string_free.argtypes = [ctypes.c_void_p]
def check(code, step):
    if code != 0:
        err = lib.mihomo_last_error()
        text = ctypes.cast(err, ctypes.c_char_p).value
        lib.mihomo_string_free(err)
        raise SystemExit(f'{{step}} failed: {{text}}')
check(lib.mihomo_init(b'/tmp/mihomo-rust-hop-home', None), 'init')
yaml = open({rust_cfg!r}, 'rb').read()
check(lib.mihomo_load_config(yaml), 'load')
check(lib.mihomo_start(), 'start')
time.sleep(40)
lib.mihomo_stop()
""",
            ]
        )
        wait_port(17893)
        http_via_mixed(17893, 18080)
        time.sleep(6)
        http_via_mixed(17893, 18080)
        if len(forwarder.seen) < 2:
            raise SystemExit(f"port hop did not switch, seen={sorted(forwarder.seen)}")
        print(f"hysteria2 hop ok, ports={sorted(forwarder.seen)}")
    finally:
        if rust is not None:
            rust.terminate()
        forwarder.close()
        go.terminate()
        httpd.terminate()


if __name__ == "__main__":
    main()
