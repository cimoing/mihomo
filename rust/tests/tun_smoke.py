#!/usr/bin/env python3
import ctypes
import os
import socket
import struct
import subprocess
import sys
import time

LIB = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "target", "debug", "libmihomo_harmony.so"))
IFACE = "mihomo0"


def run(cmd):
    subprocess.check_call(cmd)


def dns_query(name):
    packet = bytearray(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00")
    for label in name.split("."):
        packet.append(len(label))
        packet.extend(label.encode())
    packet.append(0)
    packet.extend(b"\x00\x01\x00\x01")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3)
    sock.bind(("10.8.0.2", 0))
    sock.sendto(packet, ("10.8.0.1", 53))
    data, _ = sock.recvfrom(512)
    sock.close()
    if len(data) < 16 or data[-4:] == b"":
        raise RuntimeError("short dns response")
    return socket.inet_ntoa(data[-4:])


def main():
    if os.geteuid() != 0:
        raise SystemExit("tun smoke needs root")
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
HTTPServer(('127.0.0.1', 18081), H).serve_forever()
"""]
    )
    echo = subprocess.Popen(
        [sys.executable, "-c", """
import socket
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(('127.0.0.1', 18082))
while True:
    data, addr = sock.recvfrom(2048)
    sock.sendto(data, addr)
"""]
    )
    subprocess.call(["ip", "link", "del", IFACE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    run(["ip", "tuntap", "add", "dev", IFACE, "mode", "tun"])
    run(["ip", "addr", "add", "10.8.0.2/24", "dev", IFACE])
    run(["ip", "link", "set", IFACE, "up"])
    run(["ip", "route", "replace", "10.8.0.1/32", "dev", IFACE])
    run(["ip", "route", "replace", "198.18.0.0/16", "dev", IFACE])

    tun = os.open(f"/dev/net/tun", os.O_RDWR)
    import fcntl
    ifr = struct.pack("16sH", IFACE.encode(), 0x0001 | 0x1000)
    fcntl.ioctl(tun, 0x400454CA, ifr)

    lib = ctypes.CDLL(LIB)
    lib.mihomo_init.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
    lib.mihomo_load_config.argtypes = [ctypes.c_char_p]
    lib.mihomo_start_tun.argtypes = [ctypes.c_int, ctypes.c_int]
    lib.mihomo_last_error.restype = ctypes.c_void_p
    lib.mihomo_string_free.argtypes = [ctypes.c_void_p]

    def check(code, step):
        if code != 0:
            err = lib.mihomo_last_error()
            text = ctypes.cast(err, ctypes.c_char_p).value
            lib.mihomo_string_free(err)
            raise SystemExit(f"{step} failed: {text}")

    yaml = b"""
mixed-port: 0
mode: rule
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
rules:
  - MATCH,DIRECT
"""
    try:
        check(lib.mihomo_init(b"/tmp/mihomo-tun-home", None), "init")
        check(lib.mihomo_load_config(yaml), "load")
        check(lib.mihomo_start(), "start")
        check(lib.mihomo_start_tun(tun, 1500), "start tun")
        time.sleep(0.3)
        fake = dns_query("localhost")
        if not fake.startswith("198.18."):
            raise SystemExit(f"unexpected fake ip {fake}")
        conn = socket.create_connection((fake, 18081), timeout=5)
        conn.sendall(b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        data = b""
        while True:
            chunk = conn.recv(1024)
            if not chunk:
                break
            data += chunk
        conn.close()
        if b"pong" not in data:
            raise SystemExit(f"tun tcp failed: {data!r}")
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.settimeout(3)
        udp.bind(("10.8.0.2", 0))
        udp.sendto(b"ping-udp", (fake, 18082))
        echoed, _ = udp.recvfrom(2048)
        udp.close()
        if echoed != b"ping-udp":
            raise SystemExit(f"tun udp failed: {echoed!r}")
        print(f"tun smoke ok, fake-ip={fake}")
    finally:
        lib.mihomo_stop_tun()
        lib.mihomo_stop()
        os.close(tun)
        httpd.terminate()
        echo.terminate()
        subprocess.call(["ip", "link", "del", IFACE], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
