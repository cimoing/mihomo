#!/usr/bin/env python3
import http.client
import os
import socket
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
LIB = os.path.join(ROOT, "target", "debug", "libmihomo_harmony.so")
GO = "/tmp/mihomo-go"
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"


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
"""],
    )
    os.makedirs("/tmp/mihomo-go-home", exist_ok=True)
    os.system("cp /tmp/hy2.crt /tmp/hy2.key /tmp/mihomo-go-home/")
    go_cfg = "/tmp/mihomo-go-interop.yaml"
    with open(go_cfg, "w", encoding="utf-8") as fh:
        fh.write(
            f"""
listeners:
  - name: vmess-in
    type: vmess
    listen: 127.0.0.1
    port: 18443
    users:
      - username: test
        uuid: {UUID}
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
    rust = None
    try:
        wait_port(18080)
        wait_port(18443)
        time.sleep(0.4)
        rust_cfg = "/tmp/mihomo-rust-interop.yaml"
        with open(rust_cfg, "w", encoding="utf-8") as fh:
            fh.write(
                f"""
mixed-port: 17891
mode: rule
proxies:
  - name: vmess-node
    type: vmess
    server: 127.0.0.1
    port: 18443
    uuid: {UUID}
    cipher: aes-128-gcm
  - name: hy2-node
    type: hysteria2
    server: 127.0.0.1
    port: 18444
    password: secret
    sni: localhost
    skip-cert-verify: true
proxy-groups:
  - name: PROXY
    type: select
    proxies: [vmess-node, hy2-node, DIRECT]
rules:
  - MATCH,PROXY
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
check(lib.mihomo_init(b'/tmp/mihomo-rust-home', None), 'init')
yaml = open({rust_cfg!r}, 'rb').read()
check(lib.mihomo_load_config(yaml), 'load')
check(lib.mihomo_select_proxy(b'PROXY', b'vmess-node'), 'select vmess')
check(lib.mihomo_start(), 'start')
time.sleep(30)
lib.mihomo_stop()
""",
            ]
        )
        wait_port(17891)
        http_via_mixed(17891, 18080)
        print("vmess proxy ok")

        import ctypes
        # switch outbound by restarting with hy2 rule
        rust.terminate()
        rust.wait(timeout=5)
        with open(rust_cfg, "w", encoding="utf-8") as fh:
            fh.write(
                """
mixed-port: 17892
mode: rule
proxies:
  - name: hy2-node
    type: hysteria2
    server: 127.0.0.1
    port: 18444
    password: secret
    sni: localhost
    skip-cert-verify: true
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
check(lib.mihomo_init(b'/tmp/mihomo-rust-home', None), 'init')
yaml = open({rust_cfg!r}, 'rb').read()
check(lib.mihomo_load_config(yaml), 'load')
check(lib.mihomo_start(), 'start')
time.sleep(30)
lib.mihomo_stop()
""",
            ]
        )
        wait_port(17892)
        http_via_mixed(17892, 18080)
        print("hysteria2 proxy ok")
    finally:
        if rust is not None:
            rust.terminate()
        go.terminate()
        httpd.terminate()


if __name__ == "__main__":
    main()
