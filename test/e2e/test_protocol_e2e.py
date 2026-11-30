#!/usr/bin/env python3
"""
Loopback Mock-frps E2E test suite for xfrpc transport, protocol, and plugin security.
Runs the ASan+LSan-instrumented xfrpc binary strictly on 127.0.0.1 / ::1
using ephemeral ports in 21000-21999.
"""

import base64
import ctypes
import ctypes.util
import hashlib
import hmac
import http.server
import json
import os
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

XFRPC_BIN = Path(os.environ.get("XFRPC_BIN", "/tmp/build-xfrpc/xfrpc"))
CERTS_DIR = Path(__file__).resolve().parent / "certs"

WIRE_V2_MAGIC = b"FRP\x00\x02\r\n"
WIRE_V2_FRAME_CLIENT_HELLO = 1
WIRE_V2_FRAME_SERVER_HELLO = 2
WIRE_V2_FRAME_MESSAGE = 16

V2_IDS = {
    "o": 1, "1": 2, "p": 3, "2": 4, "c": 5, "w": 6, "r": 7, "s": 8,
    "v": 9, "3": 10, "h": 11, "4": 12, "u": 13, "i": 14, "n": 15, "m": 16,
    "d": 17, "5": 18, "6": 19,
}
V2_TYPES = {
    1: "o", 2: "1", 3: "p", 4: "2", 5: "c", 6: "w", 7: "r", 8: "s",
    9: "v", 10: "3", 11: "h", 12: "4", 13: "u", 14: "i", 15: "n", 16: "m",
    17: "d", 18: "5", 19: "6",
}

_PORT_CURSOR = 21000


def alloc_port(family=socket.AF_INET):
    global _PORT_CURSOR
    for _ in range(1000):
        p = _PORT_CURSOR
        _PORT_CURSOR += 1
        if _PORT_CURSOR > 21999:
            _PORT_CURSOR = 21000
        s = socket.socket(family, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            addr = ("127.0.0.1", p) if family == socket.AF_INET else ("::1", p)
            s.bind(addr)
            return p
        except OSError:
            pass
        finally:
            s.close()
    raise RuntimeError("No ephemeral port available in 21000-21999")


def alloc_udp_port():
    global _PORT_CURSOR
    for _ in range(1000):
        p = _PORT_CURSOR
        _PORT_CURSOR += 1
        if _PORT_CURSOR > 21999:
            _PORT_CURSOR = 21000
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            pass
        finally:
            s.close()
    raise RuntimeError("No ephemeral UDP port available")


def wait_port(host, port, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.2)
        try:
            s.connect((host, port))
            s.close()
            return True
        except OSError:
            s.close()
            time.sleep(0.05)
    return False


# ---- Minimal OpenSSL libcrypto ctypes wrapper for AES-128-CFB & AES-256-GCM ----
_libcrypto_path = ctypes.util.find_library("crypto") or "libcrypto.so.3"
_libcrypto = ctypes.CDLL(_libcrypto_path)
_libcrypto.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
_libcrypto.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
_libcrypto.EVP_aes_128_cfb128.restype = ctypes.c_void_p
_libcrypto.EVP_aes_256_gcm.restype = ctypes.c_void_p
_libcrypto.EVP_EncryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
_libcrypto.EVP_EncryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
_libcrypto.EVP_EncryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]
_libcrypto.EVP_DecryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
_libcrypto.EVP_DecryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
_libcrypto.EVP_DecryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]
_libcrypto.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]

EVP_CTRL_GCM_SET_IVLEN = 0x9
EVP_CTRL_GCM_GET_TAG = 0x10
EVP_CTRL_GCM_SET_TAG = 0x11


def derive_frp_v1_key(token: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha1", token.encode("utf-8"), b"frp", 64, 16)


class CFBStream:
    def __init__(self, key: bytes, iv: bytes, encrypt: bool):
        self.ctx = _libcrypto.EVP_CIPHER_CTX_new()
        self.encrypt = encrypt
        if encrypt:
            assert _libcrypto.EVP_EncryptInit_ex(self.ctx, _libcrypto.EVP_aes_128_cfb128(), None, key, iv) == 1
        else:
            assert _libcrypto.EVP_DecryptInit_ex(self.ctx, _libcrypto.EVP_aes_128_cfb128(), None, key, iv) == 1

    def update(self, data: bytes) -> bytes:
        out = ctypes.create_string_buffer(len(data) + 16)
        outlen = ctypes.c_int(0)
        if self.encrypt:
            assert _libcrypto.EVP_EncryptUpdate(self.ctx, out, ctypes.byref(outlen), data, len(data)) == 1
        else:
            assert _libcrypto.EVP_DecryptUpdate(self.ctx, out, ctypes.byref(outlen), data, len(data)) == 1
        return out.raw[:outlen.value]

    def close(self):
        if self.ctx:
            _libcrypto.EVP_CIPHER_CTX_free(self.ctx)
            self.ctx = None


def gcm_seal(key: bytes, nonce: bytes, aad: bytes, pt: bytes) -> bytes:
    ctx = _libcrypto.EVP_CIPHER_CTX_new()
    try:
        assert _libcrypto.EVP_EncryptInit_ex(ctx, _libcrypto.EVP_aes_256_gcm(), None, None, None) == 1
        assert _libcrypto.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, None) == 1
        assert _libcrypto.EVP_EncryptInit_ex(ctx, None, None, key, nonce) == 1
        outlen = ctypes.c_int(0)
        if aad:
            assert _libcrypto.EVP_EncryptUpdate(ctx, None, ctypes.byref(outlen), aad, len(aad)) == 1
        out = ctypes.create_string_buffer(len(pt) + 32)
        total = 0
        if pt:
            assert _libcrypto.EVP_EncryptUpdate(ctx, out, ctypes.byref(outlen), pt, len(pt)) == 1
            total += outlen.value
        tail = ctypes.create_string_buffer(16)
        assert _libcrypto.EVP_EncryptFinal_ex(ctx, tail, ctypes.byref(outlen)) == 1
        tag = ctypes.create_string_buffer(16)
        assert _libcrypto.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1
        return out.raw[:total] + tail.raw[:outlen.value] + tag.raw[:16]
    finally:
        _libcrypto.EVP_CIPHER_CTX_free(ctx)


def gcm_open(key: bytes, nonce: bytes, aad: bytes, ct_tag: bytes) -> bytes:
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    ctx = _libcrypto.EVP_CIPHER_CTX_new()
    try:
        assert _libcrypto.EVP_DecryptInit_ex(ctx, _libcrypto.EVP_aes_256_gcm(), None, None, None) == 1
        assert _libcrypto.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, None) == 1
        assert _libcrypto.EVP_DecryptInit_ex(ctx, None, None, key, nonce) == 1
        outlen = ctypes.c_int(0)
        if aad:
            assert _libcrypto.EVP_DecryptUpdate(ctx, None, ctypes.byref(outlen), aad, len(aad)) == 1
        out = ctypes.create_string_buffer(len(ct) + 16)
        total = 0
        if ct:
            assert _libcrypto.EVP_DecryptUpdate(ctx, out, ctypes.byref(outlen), ct, len(ct)) == 1
            total += outlen.value
        tag_buf = ctypes.create_string_buffer(tag, 16)
        assert _libcrypto.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag_buf) == 1
        tail = ctypes.create_string_buffer(16)
        assert _libcrypto.EVP_DecryptFinal_ex(ctx, tail, ctypes.byref(outlen)) == 1
        return out.raw[:total] + tail.raw[:outlen.value]
    finally:
        _libcrypto.EVP_CIPHER_CTX_free(ctx)


def inc_nonce(n: bytearray):
    for i in range(len(n) - 1, -1, -1):
        n[i] = (n[i] + 1) & 0xFF
        if n[i] != 0:
            break


def v2_transcript_hash(ch: bytes, sh: bytes) -> bytes:
    h = hashlib.sha256()
    h.update(b"frp wire v2 crypto transcript")
    for label, payload in ((b"client hello", ch), (b"server hello", sh)):
        h.update(b"\x00" + label + b"\x00" + struct.pack(">Q", len(payload)) + payload)
    return h.digest()


def hkdf_sha256_32(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def recvall(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"Expected {n} bytes, got {len(buf)}")
        buf.extend(chunk)
    return bytes(buf)


def encode_v1_msg(mtype: str, obj: dict) -> bytes:
    j = json.dumps(obj).encode("utf-8")
    return mtype.encode("ascii") + struct.pack(">Q", len(j)) + j


def read_v1_msg(sock_or_buf_fn):
    hdr = sock_or_buf_fn(9)
    mtype = chr(hdr[0])
    mlen = struct.unpack(">Q", hdr[1:9])[0]
    payload = sock_or_buf_fn(mlen) if mlen else b""
    return mtype, json.loads(payload.decode("utf-8"))


def encode_v2_frame(ftype: int, payload: bytes) -> bytes:
    return struct.pack(">B3sI", ftype & 0xFF if False else 0, b"", 0) if False else struct.pack(">HHI", ftype, 0, len(payload)) + payload


def encode_v2_msg(mtype: str, obj: dict) -> bytes:
    j = json.dumps(obj).encode("utf-8")
    payload = struct.pack(">H", V2_IDS[mtype]) + j
    return encode_v2_frame(WIRE_V2_FRAME_MESSAGE, payload)


def encode_tmux(mtype: int, flags: int, sid: int, data: bytes = b"") -> bytes:
    return struct.pack(">BBHII", 0, mtype, flags, sid, len(data)) + data


def read_tmux(sock):
    hdr = recvall(sock, 12)
    ver, mtype, flags, sid, length = struct.unpack(">BBHII", hdr)
    data = recvall(sock, length) if (mtype == 0 and length > 0) else b""
    return ver, mtype, flags, sid, length, data


def make_test_certs(dest_dir: Path):
    ca_key = dest_dir / "ca.key"
    ca_crt = dest_dir / "ca.crt"
    srv_key = dest_dir / "srv.key"
    srv_csr = dest_dir / "srv.csr"
    srv_crt = dest_dir / "srv.crt"
    ext_cnf = dest_dir / "ext.cnf"
    ext_cnf.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        "subjectAltName=IP:127.0.0.1,IP:::1,DNS:localhost\n"
    )
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        "-keyout", str(ca_key), "-out", str(ca_crt), "-subj", "/CN=TestTestCA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash",
        "-addext", "authorityKeyIdentifier=keyid:always,issuer",
    ], check=True, stderr=subprocess.DEVNULL)
    subprocess.run([
        "openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(srv_key), "-out", str(srv_csr), "-subj", "/CN=localhost",
    ], check=True, stderr=subprocess.DEVNULL)
    subprocess.run([
        "openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt),
        "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(srv_crt),
        "-days", "2", "-extfile", str(ext_cnf),
    ], check=True, stderr=subprocess.DEVNULL)
    return ca_crt, srv_crt, srv_key


def run_xfrpc(conf_path: str, env=None, cwd=None):
    merged_env = os.environ.copy()
    merged_env.setdefault("ASAN_OPTIONS", "detect_leaks=1")
    if env:
        merged_env.update(env)
    return subprocess.Popen(
        [str(XFRPC_BIN), "-c", conf_path, "-f", "-d", "4"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=merged_env,
        cwd=cwd,
        text=True,
    )


def stop_xfrpc_clean(proc, timeout=5.0):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        out, _ = proc.communicate(timeout=timeout)
    else:
        out, _ = proc.communicate(timeout=timeout)
    assert proc.returncode in (0, -signal.SIGTERM), f"xfrpc unexpected exit ({proc.returncode}):\n{out}"
    assert "LeakSanitizer" not in out and "AddressSanitizer" not in out, f"Sanitizer error:\n{out}"
    return out


# ============================================================================
# E2E 1: Wire v2 + AEAD + TCPMux + StartWorkConn data_tail + static_file & http_proxy
#        Covers , /, # ============================================================================
def test_e2e_v2_std_plugins_tail_and_tcpmux():
    port = alloc_port()
    token = "test-v2-token"
    with tempfile.TemporaryDirectory(prefix="xfrpc_e2e_v2_") as tmpdir:
        pub = Path(tmpdir) / "pub"
        pub_evil = Path(tmpdir) / "pub_evil"
        pub.mkdir()
        pub_evil.mkdir()
        (pub / "hello.txt").write_text("hello-from-v2-tail")
        (pub / "<img src=x onerror=alert(1)>.txt").write_text("xss")
        (pub_evil / "secret.txt").write_text("TOP_SECRET_LEAK")

        # HTTP backend for http_proxy test
        http_be_port = alloc_port()
        class OkHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "11")
                self.end_headers()
                self.wfile.write(b"httpproxyok")
            def log_message(self, *args):
                pass
        http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", http_be_port), OkHandler)
        threading.Thread(target=http_srv.serve_forever, daemon=True).start()

        conf = Path(tmpdir) / "xfrpc.toml"
        conf.write_text(
            f'serverAddr = "127.0.0.1"\n'
            f'serverPort = {port}\n'
            f'auth.token = "{token}"\n'
            f'transport.protocol = "tcp"\n'
            f'transport.wireProtocol = "v2"\n'
            f'transport.tcpMux = true\n\n'
            f'[[proxies]]\nname = "sf"\ntype = "tcp"\n'
            f'plugin.type = "static_file"\nplugin.localPath = "{pub}"\n'
            f'plugin.stripPrefix = "/files"\n\n'
            f'[[proxies]]\nname = "hp"\ntype = "tcp"\n'
            f'plugin.type = "http_proxy"\nplugin.httpUser = "u1"\n'
            f'plugin.httpPassword = "p1"\n'
        )

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", port))
        srv.listen(4)
        srv.settimeout(8.0)

        results = {}

        def mock_frps():
            c, _ = srv.accept()
            c.settimeout(8.0)
            # Read yamux SYN for control stream (sid=1), which carries WIRE_V2_MAGIC + ClientHello + Login
            ver, mtype, flags, sid, length, data = read_tmux(c)
            assert flags & 1  # SYN
            if length == 0:
                _, mtype, flags, sid, length, data = read_tmux(c)
            assert data.startswith(WIRE_V2_MAGIC), f"got {data[:16]!r}"
            plain_rx = bytearray(data[len(WIRE_V2_MAGIC):])

            stream_rx = {}
            stream_done = {}
            work_sids = []

            def pump_mux():
                _, mt, fl, s_id, l, d = read_tmux(c)
                if mt == 2:  # PING -> reply PONG
                    c.sendall(encode_tmux(2, 2, l, b""))
                    return None
                if s_id != sid and (fl & 1) and s_id not in stream_rx:
                    stream_rx[s_id] = bytearray()
                    work_sids.append(s_id)
                if mt == 0:
                    buf = stream_rx.setdefault(s_id, bytearray())
                    if l > 0:
                        buf.extend(d)
                if fl & 12:  # FIN (4) or RST (8) on DATA or WINDOW_UPDATE
                    stream_done[s_id] = fl
                return s_id

            def recv_mux_bytes(target_sid=None):
                target = sid if target_sid is None else target_sid
                while True:
                    buf = stream_rx.get(target)
                    if buf:
                        out = bytes(buf)
                        buf.clear()
                        return out
                    pump_mux()

            def read_plain_v2_frame():
                while len(plain_rx) < 8:
                    plain_rx.extend(recv_mux_bytes(sid))
                ft, _, flen = struct.unpack(">HHI", plain_rx[:8])
                while len(plain_rx) < 8 + flen:
                    plain_rx.extend(recv_mux_bytes(sid))
                payload = bytes(plain_rx[8:8+flen])
                del plain_rx[:8+flen]
                return ft, payload

            ft, ch_json = read_plain_v2_frame()
            assert ft == WIRE_V2_FRAME_CLIENT_HELLO

            sh_obj = {"version": "2", "selected": {"crypto": {"algorithm": "aes-256-gcm"}}}
            sh_json = json.dumps(sh_obj).encode("utf-8")
            sh_frame = encode_v2_frame(WIRE_V2_FRAME_SERVER_HELLO, sh_json)
            c.sendall(encode_tmux(0, 2, sid, sh_frame))  # ACK + ServerHello (plaintext)

            tr = v2_transcript_hash(ch_json, sh_json)
            c2s = hkdf_sha256_32(token.encode(), tr, b"frp wire v2 control aead aes-256-gcm client-to-server")
            s2c = hkdf_sha256_32(token.encode(), tr, b"frp wire v2 control aead aes-256-gcm server-to-client")

            # Login was sent in plaintext alongside ClientHello before ServerHello
            ft_login, login_pl = read_plain_v2_frame()
            assert ft_login == WIRE_V2_FRAME_MESSAGE
            tid_login = struct.unpack(">H", login_pl[:2])[0]
            assert V2_TYPES[tid_login] == "o"
            # LoginResp is also consumed before xfrpc flips v2_aead_ready = 1
            c.sendall(encode_tmux(0, 0, sid, encode_v2_msg("1", {"version": "0.72.0", "run_id": "v2run", "error": ""})))

            rx_buf = bytearray(plain_rx)
            rx_nonce = None
            rx_stream_nonce = None
            tx_nonce = bytearray(os.urandom(12))
            tx_stream_nonce = bytes(tx_nonce)
            tx_hdr_sent = False

            def read_v2_ctrl_msg():
                nonlocal rx_nonce, rx_stream_nonce
                while True:
                    if rx_nonce is None:
                        while len(rx_buf) < 12:
                            rx_buf.extend(recv_mux_bytes(sid))
                        rx_stream_nonce = bytes(rx_buf[:12])
                        rx_nonce = bytearray(rx_stream_nonce)
                        del rx_buf[:12]
                    if len(rx_buf) >= 4:
                        clen = struct.unpack(">I", rx_buf[:4])[0]
                        if len(rx_buf) >= 4 + clen:
                            aad = rx_stream_nonce + bytes(rx_buf[:4])
                            pt = gcm_open(c2s, bytes(rx_nonce), aad, bytes(rx_buf[4:4+clen]))
                            del rx_buf[:4+clen]
                            inc_nonce(rx_nonce)
                            # parse v2 frame inside pt
                            ft2, _, plen2 = struct.unpack(">HHI", pt[:8])
                            tid = struct.unpack(">H", pt[8:10])[0]
                            j = json.loads(pt[10:8+plen2].decode("utf-8"))
                            return V2_TYPES[tid], j
                    rx_buf.extend(recv_mux_bytes(sid))

            def send_v2_ctrl_msg(mtype, obj):
                nonlocal tx_hdr_sent
                plain = encode_v2_msg(mtype, obj)
                prefix = b"" if tx_hdr_sent else tx_stream_nonce
                tx_hdr_sent = True
                hdr = struct.pack(">I", len(plain) + 16)
                ct = gcm_seal(s2c, bytes(tx_nonce), tx_stream_nonce + hdr, plain)
                inc_nonce(tx_nonce)
                c.sendall(encode_tmux(0, 0, sid, prefix + hdr + ct))

            # Trigger start_proxy_services() and initial work stream via ReqWorkConn
            send_v2_ctrl_msg("r", {})

            # 2. NewProxy x2 (sf and hp)
            proxies_seen = []
            for _ in range(2):
                mt, pr = read_v2_ctrl_msg()
                assert mt == "p"
                proxies_seen.append(pr["proxy_name"])
                send_v2_ctrl_msg("2", {"run_id": "v2run", "proxy_name": pr["proxy_name"], "error": "", "remote_port": 0})
            results["proxies"] = sorted(proxies_seen)

            def acquire_work_stream():
                if not work_sids:
                    send_v2_ctrl_msg("r", {})
                while not work_sids:
                    pump_mux()
                wsid = work_sids.pop(0)
                wbuf = stream_rx[wsid]
                # Consume client's initial WIRE_V2_MAGIC + NewWorkConn frame
                need_magic = len(WIRE_V2_MAGIC)
                while len(wbuf) < need_magic + 8:
                    pump_mux()
                if bytes(wbuf[:need_magic]) == WIRE_V2_MAGIC:
                    del wbuf[:need_magic]
                while len(wbuf) < 8:
                    pump_mux()
                ft_w, _, plen_w = struct.unpack(">HHI", wbuf[:8])
                while len(wbuf) < 8 + plen_w:
                    pump_mux()
                assert ft_w == WIRE_V2_FRAME_MESSAGE
                tid_w = struct.unpack(">H", wbuf[8:10])[0]
                assert V2_TYPES[tid_w] == "w"
                del wbuf[:8+plen_w]
                return wsid

            def open_work(proxy_name: str, tail_bytes: bytes = b""):
                wsid = acquire_work_stream()
                swc = encode_v2_msg("s", {"proxy_name": proxy_name, "src_addr": "127.0.0.1", "dst_addr": "127.0.0.1", "src_port": 11111, "dst_port": 80, "error": ""})
                c.sendall(encode_tmux(0, 2, wsid, WIRE_V2_MAGIC + swc + tail_bytes))
                resp = bytearray()
                while True:
                    if stream_rx.get(wsid):
                        resp.extend(stream_rx[wsid])
                        stream_rx[wsid].clear()
                    if stream_done.get(wsid):
                        if stream_rx.get(wsid):
                            resp.extend(stream_rx[wsid])
                            stream_rx[wsid].clear()
                        break
                    pump_mux()
                return bytes(resp)

            # Test StartWorkConn + GET packed as data_tail!
            results["sf_tail"] = open_work("sf", b"GET /files/hello.txt HTTP/1.1\r\nHost: localhost\r\n\r\n")
            # Test sibling directory traversal (/files/../pub_evil/secret.txt -> 403/404, never secret!)
            results["sf_trav"] = open_work("sf", b"GET /files/../pub_evil/secret.txt HTTP/1.1\r\nHost: localhost\r\n\r\n")
            # Test HTML escaping on directory listing
            results["sf_dir"] = open_work("sf", b"GET /files/ HTTP/1.1\r\nHost: localhost\r\n\r\n")
            # Test http_proxy 407 auth failure closes pair without leak
            results["hp_407"] = open_work("hp", b"GET http://127.0.0.1:%d/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n" % http_be_port)
            # Test http_proxy authenticated GET
            cred = base64.b64encode(b"u1:p1").decode()
            results["hp_ok"] = open_work("hp", f"GET http://127.0.0.1:{http_be_port}/ HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Authorization: Basic {cred}\r\n\r\n".encode())
            results["done"] = True
            time.sleep(0.2)
            c.close()

        t = threading.Thread(target=mock_frps, daemon=True)
        t.start()
        proc = run_xfrpc(str(conf))
        try:
            t.join(timeout=12.0)
        finally:
            stop_xfrpc_clean(proc)
            srv.close()
            http_srv.shutdown()

        assert results.get("done") is True
        assert results["proxies"] == ["hp", "sf"]
        assert b"hello-from-v2-tail" in results["sf_tail"]
        assert b"TOP_SECRET_LEAK" not in results["sf_trav"]
        assert b"403" in results["sf_trav"] or b"404" in results["sf_trav"]
        assert b"<img src=x" not in results["sf_dir"] and b"&lt;img" in results["sf_dir"]
        assert b"407" in results["hp_407"]
        assert b"httpproxyok" in results["hp_ok"]
    print("PASS: test_e2e_v2_std_plugins_tail_and_tcpmux")


# ============================================================================
# E2E 2: v1 UDP StartWorkConn tail + non-mux Visitor + SUDP + WebSocket EOF
#        Covers , , # ============================================================================
def test_e2e_v1_udp_tail_and_visitor_and_ws():
    # A. UDP proxy StartWorkConn + immediate TypeUDPPacket tail ()
    frps_port = alloc_port()
    udp_be_port = alloc_udp_port()
    udp_be = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_be.bind(("127.0.0.1", udp_be_port))
    udp_be.settimeout(5.0)
    udp_received = []

    def udp_backend():
        try:
            data, addr = udp_be.recvfrom(4096)
            udp_received.append(data)
            udp_be.sendto(b"pong:" + data, addr)
        except Exception:
            pass

    threading.Thread(target=udp_backend, daemon=True).start()

    with tempfile.TemporaryDirectory(prefix="xfrpc_e2e_v1_") as tmpdir:
        token = "v1-test-token"
        key = derive_frp_v1_key(token)
        conf = Path(tmpdir) / "xfrpc.ini"
        conf.write_text(
            f"[common]\nserver_addr = 127.0.0.1\nserver_port = {frps_port}\n"
            f"token = {token}\ntcp_mux = false\n"
            f"[u_tail]\ntype = udp\nlocal_ip = 127.0.0.1\nlocal_port = {udp_be_port}\nremote_port = {alloc_port()}\n"
        )
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", frps_port))
        srv.listen(4)
        srv.settimeout(8.0)

        echo_reply = []

        def mock_frps_v1():
            ctl, _ = srv.accept()
            ctl.settimeout(8.0)
            mt, login = read_v1_msg(lambda n: recvall(ctl, n))
            assert mt == "o"
            ctl.sendall(encode_v1_msg("1", {"version": "0.72.0", "run_id": "v1run", "error": ""}))

            # Send server IV + TypeReqWorkConn first so xfrpc starts proxies & opens work conn
            s_iv = os.urandom(16)
            enc = CFBStream(key, s_iv, encrypt=True)
            ctl.sendall(s_iv + enc.update(encode_v1_msg("r", {})))

            c_iv = recvall(ctl, 16)
            dec = CFBStream(key, c_iv, encrypt=False)

            mt, npr = read_v1_msg(lambda n: dec.update(recvall(ctl, n)))
            assert mt == "p" and npr["proxy_name"] == "u_tail"
            ctl.sendall(enc.update(encode_v1_msg("2", {"run_id": "v1run", "proxy_name": "u_tail", "error": "", "remote_port": npr["remote_port"]})))

            work, _ = srv.accept()
            work.settimeout(8.0)
            wmt, wmsg = read_v1_msg(lambda n: recvall(work, n))
            assert wmt == "w"

            # Send StartWorkConn + TypeUDPPacket IMMEDIATELY in ONE send (testing UDP tail!)
            swc = encode_v1_msg("s", {"proxy_name": "u_tail", "src_addr": "127.0.0.1", "dst_addr": "127.0.0.1", "src_port": 21222, "dst_port": npr["remote_port"], "error": ""})
            udp_pkt = encode_v1_msg("u", {
                "c": base64.b64encode(b"udp-tail-payload").decode(),
                "l": {"addr": "127.0.0.1", "port": npr["remote_port"], "zone": ""},
                "r": {"addr": "127.0.0.1", "port": 21222, "zone": ""},
            })
            work.sendall(swc + udp_pkt)
            rmt, rpkt = read_v1_msg(lambda n: recvall(work, n))
            assert rmt == "u"
            echo_reply.append(base64.b64decode(rpkt["c"]))
            dec.close()
            enc.close()
            work.close()
            ctl.close()

        t = threading.Thread(target=mock_frps_v1, daemon=True)
        t.start()
        proc = run_xfrpc(str(conf))
        try:
            t.join(timeout=10.0)
        finally:
            stop_xfrpc_clean(proc)
            srv.close()
            udp_be.close()

        assert udp_received == [b"udp-tail-payload"]
        assert echo_reply == [b"pong:udp-tail-payload"]
    print("PASS: test_e2e_v1_udp_tail_and_visitor_and_ws (v1 UDP tail)")


def snappy_crc32c_masked(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if (crc & 1) else 0)
    crc ^= 0xFFFFFFFF
    return (((crc >> 15) | ((crc & 0xFFFFFFFF) << 17)) + 0xA282EAD8) & 0xFFFFFFFF


def snappy_block_decompress(src: bytes) -> bytes:
    i = 0
    shift = 0
    u_len = 0
    while True:
        b = src[i]
        i += 1
        u_len |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    out = bytearray()
    while i < len(src):
        tag = src[i]
        i += 1
        kind = tag & 0x03
        if kind == 0:
            n = (tag >> 2)
            if n < 60:
                lit_len = n + 1
            else:
                cnt = n - 59
                lit_len = int.from_bytes(src[i:i+cnt], "little") + 1
                i += cnt
            out.extend(src[i:i+lit_len])
            i += lit_len
        elif kind == 1:
            clen = 4 + ((tag >> 2) & 0x07)
            off = ((tag & 0xE0) << 3) | src[i]
            i += 1
            for _ in range(clen):
                out.append(out[-off])
        elif kind == 2:
            clen = 1 + (tag >> 2)
            off = int.from_bytes(src[i:i+2], "little")
            i += 2
            for _ in range(clen):
                out.append(out[-off])
        else:
            clen = 1 + (tag >> 2)
            off = int.from_bytes(src[i:i+4], "little")
            i += 4
            for _ in range(clen):
                out.append(out[-off])
    assert len(out) == u_len
    return bytes(out)


def snappy_frame_decode(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    while i < len(data):
        ctype = data[i]
        plen = data[i+1] | (data[i+2] << 8) | (data[i+3] << 16)
        chunk = data[i+4:i+4+plen]
        i += 4 + plen
        if ctype == 0xFF:
            assert chunk == b"sNaPpY"
        elif ctype == 0x01:
            out.extend(chunk[4:])
        elif ctype == 0x00:
            out.extend(snappy_block_decompress(chunk[4:]))
        else:
            raise AssertionError(f"Unexpected snappy chunk type {ctype:#x}")
    return bytes(out)


def snappy_frame_encode_uncomp(raw: bytes, send_header: bool = True) -> bytes:
    buf = bytearray()
    if send_header:
        buf.extend(b"\xff\x06\x00\x00sNaPpY")
    mcrc = snappy_crc32c_masked(raw)
    plen = 4 + len(raw)
    buf.extend(bytes([0x01, plen & 0xFF, (plen >> 8) & 0xFF, (plen >> 16) & 0xFF]))
    buf.extend(struct.pack("<I", mcrc))
    buf.extend(raw)
    return bytes(buf)


def test_e2e_nonmux_visitor_and_sudp():
    frps_port = alloc_port()
    stcp_port = alloc_port()
    sudp_port = alloc_udp_port()
    token = "vis-test-tok"
    key = derive_frp_v1_key(token)

    with tempfile.TemporaryDirectory(prefix="xfrpc_e2e_vis_") as tmpdir:
        conf = Path(tmpdir) / "xfrpc.ini"
        conf.write_text(
            f"[common]\nserver_addr = 127.0.0.1\nserver_port = {frps_port}\n"
            f"token = {token}\ntcp_mux = false\n\n"
            f"[stcp_visitor:stcp_v]\ntype = stcp\nserver_name = peer_stcp\n"
            f"sk = sec123\nbind_addr = 127.0.0.1\nbind_port = {stcp_port}\n\n"
            f"[sudp_visitor:sudp_v]\ntype = sudp\nserver_name = peer_sudp\n"
            f"sk = sec123\nbind_addr = 127.0.0.1\nbind_port = {sudp_port}\n"
            f"use_encryption = true\nuse_compression = true\n"
        )

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", frps_port))
        srv.listen(8)
        srv.settimeout(8.0)

        results = {}
        listeners_ready = threading.Event()

        def mock_frps_vis():
            # 1. Control connection
            ctl, _ = srv.accept()
            ctl.settimeout(8.0)
            mt, _ = read_v1_msg(lambda n: recvall(ctl, n))
            assert mt == "o"
            ctl.sendall(encode_v1_msg("1", {"version": "0.72.0", "run_id": "visrun", "error": ""}))

            s_iv = os.urandom(16)
            enc = CFBStream(key, s_iv, encrypt=True)
            ctl.sendall(s_iv + enc.update(encode_v1_msg("r", {})))
            c_iv = recvall(ctl, 16)
            dec = CFBStream(key, c_iv, encrypt=False)

            # Pooled work connection from ReqWorkConn (unrelated to visitors)
            work_pool, _ = srv.accept()
            work_pool.settimeout(8.0)
            wmt, _ = read_v1_msg(lambda n: recvall(work_pool, n))
            assert wmt == "w"
            listeners_ready.set()

            # 2. STCP Visitor attempt #1: oversized NewVisitorConnResp (>65536) rejected safely ()
            v1, _ = srv.accept()
            v1.settimeout(6.0)
            vmt1, nvc1 = read_v1_msg(lambda n: recvall(v1, n))
            assert vmt1 == "v" and nvc1["proxy_name"] == "peer_stcp"
            oversized = encode_v1_msg("3", {"run_id": "visrun", "proxy_name": "peer_stcp", "error": "", "pad": "x" * 65540})
            assert len(oversized) > 65536
            try:
                v1.sendall(oversized)
            except OSError:
                pass
            v1.close()

            # 3. STCP Visitor attempt #2: valid relay + clean EOF (del_proxy_client_by_stream_id)
            v2, _ = srv.accept()
            v2.settimeout(6.0)
            vmt2, nvc2 = read_v1_msg(lambda n: recvall(v2, n))
            assert vmt2 == "v" and nvc2["proxy_name"] == "peer_stcp"
            v2.sendall(encode_v1_msg("3", {"run_id": "visrun", "proxy_name": "peer_stcp", "error": ""}))
            got_stcp = recvall(v2, len(b"ping-stcp"))
            results["stcp_in"] = got_stcp
            v2.sendall(b"pong-stcp")
            v2.close()

            # 4. SUDP Visitor encrypted + compressed (, , , )
            vsudp, _ = srv.accept()
            vsudp.settimeout(6.0)
            vmt3, nvc3 = read_v1_msg(lambda n: recvall(vsudp, n))
            assert vmt3 == "v" and nvc3["proxy_name"] == "peer_sudp"
            vsudp.sendall(encode_v1_msg("3", {"run_id": "visrun", "proxy_name": "peer_sudp", "error": ""}))

            vc_iv = recvall(vsudp, 16)
            vdec = CFBStream(key, vc_iv, encrypt=False)
            # Read compressed TypeUDPPacket frame in chunks until header+json parses
            plain_snappy = bytearray()
            udp_msg = None
            while True:
                chunk = vsudp.recv(4096)
                if not chunk:
                    break
                plain_snappy.extend(vdec.update(chunk))
                try:
                    raw_msg = snappy_frame_decode(bytes(plain_snappy))
                    if len(raw_msg) >= 9:
                        ml = struct.unpack(">Q", raw_msg[1:9])[0]
                        if len(raw_msg) >= 9 + ml:
                            assert chr(raw_msg[0]) == "u"
                            udp_msg = json.loads(raw_msg[9:9+ml].decode("utf-8"))
                            break
                except Exception:
                    pass
            assert udp_msg is not None
            results["sudp_in"] = base64.b64decode(udp_msg["c"])

            # Reply with AES-128-CFB + Snappy encoded TypeUDPPacket
            reply_udp = encode_v1_msg("u", {
                "c": base64.b64encode(b"sudp-pong").decode(),
                "l": udp_msg.get("r", {"addr": "127.0.0.1", "port": 0, "zone": ""}),
                "r": udp_msg.get("l", {"addr": "127.0.0.1", "port": 0, "zone": ""}),
            })
            vs_iv = os.urandom(16)
            venc = CFBStream(key, vs_iv, encrypt=True)
            vsudp.sendall(vs_iv + venc.update(snappy_frame_encode_uncomp(reply_udp, send_header=True)))

            time.sleep(0.2)
            vdec.close()
            venc.close()
            vsudp.close()
            work_pool.close()
            dec.close()
            enc.close()
            ctl.close()

        def connect_with_retry(host, port, timeout=4.0):
            deadline = time.monotonic() + timeout
            while True:
                try:
                    s = socket.create_connection((host, port), timeout=timeout)
                    s.settimeout(timeout)
                    return s
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.05)

        t = threading.Thread(target=mock_frps_vis, daemon=True)
        t.start()
        proc = run_xfrpc(str(conf))
        try:
            assert listeners_ready.wait(timeout=6.0)

            # STCP attempt #1: oversized response closes client cleanly (no dummy wait_port probe!)
            c1 = connect_with_retry("127.0.0.1", stcp_port, timeout=4.0)
            assert c1.recv(64) == b""
            c1.close()

            # STCP attempt #2: normal relay + EOF
            c2 = socket.create_connection(("127.0.0.1", stcp_port), timeout=4.0)
            c2.settimeout(4.0)
            c2.sendall(b"ping-stcp")
            assert recvall(c2, len(b"pong-stcp")) == b"pong-stcp"
            c2.close()

            # SUDP test
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.settimeout(5.0)
            u.sendto(b"sudp-ping", ("127.0.0.1", sudp_port))
            data_u, _ = u.recvfrom(4096)
            u.close()
            results["sudp_out"] = data_u

            t.join(timeout=8.0)
        finally:
            stop_xfrpc_clean(proc)
            srv.close()

        assert results.get("stcp_in") == b"ping-stcp"
        assert results.get("sudp_in") == b"sudp-ping"
        assert results.get("sudp_out") == b"sudp-pong"
    print("PASS: test_e2e_nonmux_visitor_and_sudp")


def ws_recv_frame(sock) -> tuple:
    hdr = recvall(sock, 2)
    opcode = hdr[0] & 0x0F
    masked = (hdr[1] & 0x80) != 0
    plen = hdr[1] & 0x7F
    if plen == 126:
        plen = struct.unpack(">H", recvall(sock, 2))[0]
    elif plen == 127:
        plen = struct.unpack(">Q", recvall(sock, 8))[0]
    mask = recvall(sock, 4) if masked else b"\x00\x00\x00\x00"
    payload = bytearray(recvall(sock, plen))
    if masked:
        for i in range(plen):
            payload[i] ^= mask[i & 3]
    return opcode, bytes(payload)


def ws_send_server_frame(sock, opcode: int, payload: bytes):
    hdr = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        hdr.append(n)
    elif n <= 0xFFFF:
        hdr.append(126)
        hdr.extend(struct.pack(">H", n))
    else:
        hdr.append(127)
        hdr.extend(struct.pack(">Q", n))
    sock.sendall(bytes(hdr) + payload)


def test_e2e_ws_real_client():
    ws_port = alloc_port()
    token = "ws-test-tok"
    key = derive_frp_v1_key(token)

    with tempfile.TemporaryDirectory(prefix="xfrpc_e2e_ws_") as tmpdir:
        conf = Path(tmpdir) / "xfrpc.toml"
        conf.write_text(
            f'serverAddr = "127.0.0.1"\nserverPort = {ws_port}\n'
            f'auth.token = "{token}"\n'
            f'transport.protocol = "websocket"\n'
            f'transport.tcpMux = false\n\n'
            f'[[proxies]]\nname = "ws_echo"\ntype = "tcp"\n'
            f'localIP = "127.0.0.1"\nlocalPort = {alloc_port()}\nremotePort = {alloc_port()}\n'
        )
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", ws_port))
        srv.listen(4)
        srv.settimeout(8.0)

        results = {}

        def mock_ws_frps():
            # Accept WS control connection
            c, _ = srv.accept()
            c.settimeout(8.0)
            req = b""
            while b"\r\n\r\n" not in req:
                req += c.recv(4096)
            assert b"GET /~!frp " in req
            ws_key = None
            for line in req.decode("latin1").split("\r\n"):
                if line.lower().startswith("sec-websocket-key:"):
                    ws_key = line.split(":", 1)[1].strip()
                    break
            assert ws_key
            accept = base64.b64encode(
                hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            ).decode()
            c.sendall(
                f"HTTP/1.1 101 Switching Protocols\r\n"
                f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n".encode("ascii")
            )

            # Read client TypeLogin over WS binary frame(s)
            ws_rx = bytearray()
            def ws_read_bytes(n):
                while len(ws_rx) < n:
                    op, pl = ws_recv_frame(c)
                    assert op == 0x2
                    ws_rx.extend(pl)
                out = bytes(ws_rx[:n])
                del ws_rx[:n]
                return out

            mt, login = read_v1_msg(ws_read_bytes)
            assert mt == "o"
            ws_send_server_frame(c, 0x2, encode_v1_msg("1", {"version": "0.72.0", "run_id": "wsrun", "error": ""}))

            s_iv = os.urandom(16)
            enc = CFBStream(key, s_iv, encrypt=True)
            ws_send_server_frame(c, 0x2, s_iv + enc.update(encode_v1_msg("r", {})))

            c_iv = ws_read_bytes(16)
            dec = CFBStream(key, c_iv, encrypt=False)
            mt2, npr = read_v1_msg(lambda n: dec.update(ws_read_bytes(n)))
            assert mt2 == "p" and npr["proxy_name"] == "ws_echo"
            results["ws_proxy"] = npr["proxy_name"]

            # Send oversized WS frame header (>16 MiB) + close -> triggers ws_ctx_cleanup cleanly
            bad_hdr = bytes([0x82, 0x7F]) + struct.pack(">Q", 17 * 1024 * 1024)
            c.sendall(bad_hdr)
            c.close()
            dec.close()
            enc.close()

            # Accept reconnect attempt and close immediately (EOF during WS_HANDSHAKE tests )
            try:
                c2, _ = srv.accept()
                c2.recv(512)
                c2.close()
            except Exception:
                pass
            results["done"] = True

        t = threading.Thread(target=mock_ws_frps, daemon=True)
        t.start()
        proc = run_xfrpc(str(conf))
        try:
            t.join(timeout=8.0)
            time.sleep(0.2)
        finally:
            stop_xfrpc_clean(proc)
            srv.close()

        assert results.get("ws_proxy") == "ws_echo"
        assert results.get("done") is True
    print("PASS: test_e2e_ws_real_client")


# ============================================================================
# E2E 3: instaloader hardening + https2http Host/Connection/TLS + TOML
#        Covers , , , # ============================================================================
def test_e2e_instaloader_and_https2http_and_toml():
    with tempfile.TemporaryDirectory(prefix="xfrpc_e2e_plug_") as tmpdir:
        # Mock instaloader CLI script recording argv
        bin_dir = Path(tmpdir) / "bin"
        bin_dir.mkdir()
        argv_log = Path(tmpdir) / "insta_argv.txt"
        mock_insta = bin_dir / "instaloader"
        mock_insta.write_text(
            f"#!/bin/sh\n"
            f"printf '%s\\n' \"$@\" > {argv_log}\n"
            f"exit 0\n"
        )
        mock_insta.chmod(0o755)

        # Bad explicit crtPath TOML MUST exit non-zero
        bad_toml = Path(tmpdir) / "bad_cert.toml"
        bad_toml.write_text(
            'serverAddr = "127.0.0.1"\nserverPort = 21000\n\n'
            '[[proxies]]\nname = "bad_h2h"\ntype = "tcp"\n'
            'plugin.type = "https2http"\nplugin.localAddr = "127.0.0.1:21080"\n'
            'plugin.crtPath = "/tmp/nonexistent_e2e_cert_12345.crt"\n'
            'plugin.keyPath = "/tmp/nonexistent_e2e_key_12345.key"\n'
        )
        bad_proc = subprocess.run([str(XFRPC_BIN), "-c", str(bad_toml), "-f"],
                                  capture_output=True, text=True, timeout=5)
        assert bad_proc.returncode != 0

        # HTTP backend to verify https2http rewrites Host + forces Connection: close
        http_be_port = alloc_port()
        be_reqs = []

        class H2HHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                be_reqs.append((self.path, self.headers.get("Host"), self.headers.get("Connection")))
                self.send_response(200)
                self.send_header("Content-Length", "7")
                self.end_headers()
                self.wfile.write(b"h2h-200")
            def log_message(self, *args):
                pass

        be_srv = http.server.ThreadingHTTPServer(("127.0.0.1", http_be_port), H2HHandler)
        threading.Thread(target=be_srv.serve_forever, daemon=True).start()

        frps_port = alloc_port()
        insta_port = alloc_port()
        token = "plug-token"
        key = derive_frp_v1_key(token)

        ca_crt, srv_crt, srv_key = make_test_certs(Path(tmpdir))

        conf = Path(tmpdir) / "xfrpc.toml"
        conf.write_text(
            f'serverAddr = "127.0.0.1"\nserverPort = {frps_port}\n'
            f'auth.token = "{token}"\ntransport.tcpMux = true\n\n'
            f'[[proxies]]\nname = "insta"\ntype = "tcp"\n'
            f'localPort = {insta_port}\nremotePort = {alloc_port()}\n'
            f'plugin.type = "instaloader"\n\n'
            f'[[proxies]]\nname = "h2h"\ntype = "tcp"\n'
            f'plugin.type = "https2http"\n'
            f'plugin.localAddr = "127.0.0.1:{http_be_port}"\n'
            f'plugin.hostHeaderRewrite = "backend.internal"\n'
            f'plugin.crtPath = "{srv_crt}"\n'
            f'plugin.keyPath = "{srv_key}"\n'
        )

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", frps_port))
        srv.listen(4)
        srv.settimeout(8.0)

        h2h_tls_body = []

        def mock_frps_mux():
            c, _ = srv.accept()
            c.settimeout(8.0)
            # Login in stream 1? No, v1 tcp_mux connects TCP, sends SYN on stream 1 then Login plaintext!
            ver, mt, fl, sid, l, d = read_tmux(c)
            assert (fl & 1) and sid == 1
            if l == 0:
                _, mt, fl, sid, l, d = read_tmux(c)
            # Parse Login msg (9B hdr + json)
            assert chr(d[0]) == "o"
            # ACK + LoginResp
            c.sendall(encode_tmux(0, 2, sid, encode_v1_msg("1", {"version": "0.72.0", "run_id": "plgrun", "error": ""})))

            s_iv = os.urandom(16)
            enc = CFBStream(key, s_iv, encrypt=True)
            c.sendall(encode_tmux(0, 0, sid, s_iv + enc.update(encode_v1_msg("r", {}))))

            stream_rx = {}
            work_sids = []

            def pump_one():
                _, m_t, m_fl, m_sid, m_l, m_d = read_tmux(c)
                if m_t == 2:
                    c.sendall(encode_tmux(2, 2, m_l, b""))
                else:
                    if m_sid != sid and (m_fl & 1) and m_sid not in stream_rx:
                        stream_rx[m_sid] = bytearray()
                        work_sids.append(m_sid)
                    if m_t == 0 and m_l > 0:
                        stream_rx.setdefault(m_sid, bytearray()).extend(m_d)

            buf = stream_rx.setdefault(sid, bytearray())
            def read_mux_bytes(n):
                while len(buf) < n:
                    pump_one()
                res = bytes(buf[:n])
                del buf[:n]
                return res

            c_iv = read_mux_bytes(16)
            dec = CFBStream(key, c_iv, encrypt=False)

            for _ in range(2):
                mtype, pr = read_v1_msg(lambda n: dec.update(read_mux_bytes(n)))
                assert mtype == "p"
                c.sendall(encode_tmux(0, 0, sid, enc.update(encode_v1_msg("2", {"run_id": "plgrun", "proxy_name": pr["proxy_name"], "error": "", "remote_port": pr.get("remote_port", 0)}))))

            # Wait for client's work stream (wsid=3) and consume its NewWorkConn header
            while not work_sids:
                pump_one()
            wsid = work_sids.pop(0)
            wbuf = stream_rx[wsid]
            def read_ws_bytes(n):
                while len(wbuf) < n:
                    pump_one()
                out = bytes(wbuf[:n])
                del wbuf[:n]
                return out
            wmt, _ = read_v1_msg(read_ws_bytes)
            assert wmt == "w"

            swc = encode_v1_msg("s", {"proxy_name": "h2h", "src_addr": "127.0.0.1", "dst_addr": "127.0.0.1", "src_port": 33333, "dst_port": 443, "error": ""})
            c.sendall(encode_tmux(0, 2, wsid, swc))

            sp_a, sp_b = socket.socketpair()
            sp_a.settimeout(8.0)

            def pump_mux_to_sp():
                try:
                    if wbuf:
                        sp_a.sendall(bytes(wbuf))
                        wbuf.clear()
                    while True:
                        _, m_t, m_fl, m_sid, m_l, m_d = read_tmux(c)
                        if m_t == 2:
                            c.sendall(encode_tmux(2, 2, m_l, b""))
                        elif m_sid == wsid and m_t == 0:
                            if m_l > 0:
                                sp_a.sendall(m_d)
                            if m_fl & 12:
                                sp_a.shutdown(socket.SHUT_WR)
                                break
                        elif m_sid == wsid and (m_fl & 12):
                            sp_a.shutdown(socket.SHUT_WR)
                            break
                except Exception:
                    pass

            pt = threading.Thread(target=pump_mux_to_sp, daemon=True)
            pt.start()

            def pump_sp_to_mux():
                try:
                    while True:
                        chunk = sp_a.recv(4096)
                        if not chunk:
                            break
                        c.sendall(encode_tmux(0, 0, wsid, chunk))
                except Exception:
                    pass

            st = threading.Thread(target=pump_sp_to_mux, daemon=True)
            st.start()

            ssl_ctx = ssl.create_default_context(cafile=str(ca_crt))
            tls_sock = ssl_ctx.wrap_socket(sp_b, server_hostname="127.0.0.1")
            tls_sock.settimeout(8.0)
            tls_sock.sendall(
                b"GET /verify HTTP/1.1\r\n"
                b"Host: evil.attacker.example\r\n"
                b"Connection: keep-alive\r\n\r\n"
            )
            resp = bytearray()
            while True:
                try:
                    ch = tls_sock.recv(4096)
                    if not ch:
                        break
                    resp.extend(ch)
                except ssl.SSLZeroReturnError:
                    break
            h2h_tls_body.append(bytes(resp))
            tls_sock.close()
            pt.join(timeout=3.0)
            dec.close()
            enc.close()
            c.close()

        mt = threading.Thread(target=mock_frps_mux, daemon=True)
        mt.start()
        env = {"PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"}
        proc = run_xfrpc(str(conf), env=env, cwd=tmpdir)
        try:
            assert wait_port("127.0.0.1", insta_port, timeout=6.0)
            def post_insta(payload: dict) -> str:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{insta_port}/",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=3.0) as r:
                    assert r.status == 200
                    return r.read().decode("utf-8")

            # Test instaloader security & argv="--" & /stop resilience
            for bad_prof in ("-badflag", "foo&id", "a;id"):
                resp_txt = post_insta({"action": "download", "profile": bad_prof})
                assert "failed" in resp_txt
                assert not argv_log.exists()

            assert "ok" in post_insta({"action": "download", "profile": "gooduser"})
            deadline = time.monotonic() + 3.0
            while not argv_log.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert argv_log.read_text().splitlines() == [
                "--no-captions",
                "--no-metadata-json",
                "--no-compress-json",
                "--no-pictures",
                "--",
                "gooduser",
            ]

            # action="stop" must NOT terminate xfrpc!
            assert "ok" in post_insta({"action": "stop"})
            time.sleep(0.1)
            assert proc.poll() is None

            mt.join(timeout=10.0)
        finally:
            stop_xfrpc_clean(proc)
            srv.close()
            be_srv.shutdown()

        assert len(h2h_tls_body) == 1 and b"h2h-200" in h2h_tls_body[0]
        assert be_reqs == [("/verify", "backend.internal", "close")]
    print("PASS: test_e2e_instaloader_and_https2http_and_toml")


# ============================================================================
# E2E 4: SIGHUP config reload of httpd + tcp_redir () + WS/TLS+OIDC IPv6 (, )
# ============================================================================
def test_e2e_sighup_reload_and_oidc_ipv6_tls():
    with tempfile.TemporaryDirectory(prefix="xfrpc_e2e_rel_") as tmpdir:
        d1 = Path(tmpdir) / "d1"
        d2 = Path(tmpdir) / "d2"
        d1.mkdir()
        d2.mkdir()
        (d1 / "ver.txt").write_text("docroot-v1")
        (d2 / "ver.txt").write_text("docroot-v2")

        hport1 = alloc_port()
        hport2 = alloc_port()
        rport1 = alloc_port()
        rport2 = alloc_port()
        be_port1 = alloc_port()
        be_port2 = alloc_port()
        frps_port = alloc_port()
        oidc_port = alloc_port(socket.AF_INET6)

        # Generate IPv6 + IPv4 SAN cert for OIDC & frps TLS servers
        ca_crt, srv_crt, srv_key = make_test_certs(Path(tmpdir))

        # Two echo backends (loop to ignore wait_port probes with 0 bytes)
        stop_echo = threading.Event()
        def start_echo(port, tag):
            ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ls.bind(("127.0.0.1", port))
            ls.listen(8)
            ls.settimeout(0.2)
            def run():
                try:
                    while not stop_echo.is_set():
                        try:
                            c, _ = ls.accept()
                        except socket.timeout:
                            continue
                        d = c.recv(128)
                        if d:
                            c.sendall(tag + d)
                            time.sleep(0.05)
                        c.close()
                except Exception:
                    pass
                finally:
                    ls.close()
            threading.Thread(target=run, daemon=True).start()

        start_echo(be_port1, b"be1:")
        start_echo(be_port2, b"be2:")

        # Mock OIDC server on [::1]:oidc_port
        oidc_sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        oidc_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        oidc_sock.bind(("::1", oidc_port))
        oidc_sock.listen(4)
        oidc_sock.settimeout(8.0)
        oidc_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        oidc_ctx.load_cert_chain(str(srv_crt), str(srv_key))
        oidc_sni = []

        def oidc_accept():
            for _ in range(2):
                try:
                    raw, _ = oidc_sock.accept()
                    def sni_cb(ssock, sname, sctx):
                        if sname:
                            oidc_sni.append(sname)
                    oidc_ctx.sni_callback = sni_cb
                    ts = oidc_ctx.wrap_socket(raw, server_side=True)
                    ts.recv(2048)
                    body = b'{"access_token":"oidc-e2e-tok"}'
                    ts.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
                    ts.close()
                except Exception:
                    pass

        threading.Thread(target=oidc_accept, daemon=True).start()

        # Mock TLS frps (skipping SNI on IPv4 127.0.0.1)
        frps_raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        frps_raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        frps_raw.bind(("127.0.0.1", frps_port))
        frps_raw.listen(4)
        frps_raw.settimeout(8.0)
        frps_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        frps_ctx.load_cert_chain(str(srv_crt), str(srv_key))
        frps_sni = []
        frps_ctx.sni_callback = lambda s, n, c: frps_sni.append(n) if n else None
        logged_in = []
        logged_in_ev = threading.Event()

        def frps_tls_srv():
            while True:
                try:
                    raw, _ = frps_raw.accept()
                except Exception:
                    break
                try:
                    ts = frps_ctx.wrap_socket(raw, server_side=True)
                    ts.settimeout(6.0)
                    mt, msg = read_v1_msg(lambda n: recvall(ts, n))
                    if mt == "o":
                        logged_in.append(msg.get("privilege_key") or msg.get("metas"))
                        logged_in_ev.set()
                        ts.sendall(encode_v1_msg("1", {"version": "0.72.0", "run_id": "tlsrun", "error": ""}))
                        time.sleep(1.0)
                    ts.close()
                except Exception:
                    pass

        threading.Thread(target=frps_tls_srv, daemon=True).start()

        conf = Path(tmpdir) / "xfrpc.toml"
        def write_cfg(hp, dr, rp, bp):
            conf.write_text(
                f'serverAddr = "127.0.0.1"\nserverPort = {frps_port}\n'
                f'transport.tcpMux = false\n'
                f'transport.tls.enable = true\n'
                f'transport.tls.trustedCaFile = "{ca_crt}"\n'
                f'auth.method = "oidc"\n'
                f'auth.oidc.clientID = "cid"\n'
                f'auth.oidc.clientSecret = "csec"\n'
                f'auth.oidc.tokenEndpointURL = "https://[::1]:{oidc_port}/token"\n'
                f'auth.oidc.trustedCaFile = "{ca_crt}"\n\n'
                f'[[proxies]]\nname = "web"\ntype = "tcp"\n'
                f'localPort = {hp}\n'
                f'plugin.type = "httpd"\nplugin.localPath = "{dr}"\n\n'
                f'[[proxies]]\nname = "redir"\ntype = "tcp"\n'
                f'localIP = "127.0.0.1"\nlocalPort = {rp}\nremotePort = {bp}\n'
                f'plugin.type = "instaloader_redir"\n'
            )

        write_cfg(hport1, d1, rport1, be_port1)
        proc = run_xfrpc(str(conf))
        try:
            assert wait_port("127.0.0.1", hport1, timeout=6.0)
            with urllib.request.urlopen(f"http://127.0.0.1:{hport1}/ver.txt", timeout=3.0) as r:
                assert r.read() == b"docroot-v1"

            # Verify tcp_redir v1 forwarding works
            assert wait_port("127.0.0.1", rport1, timeout=4.0)
            cs = socket.create_connection(("127.0.0.1", rport1), timeout=3.0)
            cs.sendall(b"hi")
            assert cs.recv(32) == b"be1:hi"
            cs.close()

            # Mutate config and send SIGHUP!
            write_cfg(hport2, d2, rport2, be_port2)
            proc.send_signal(signal.SIGHUP)
            assert wait_port("127.0.0.1", hport2, timeout=6.0)
            with urllib.request.urlopen(f"http://127.0.0.1:{hport2}/ver.txt", timeout=3.0) as r:
                assert r.read() == b"docroot-v2"

            assert wait_port("127.0.0.1", rport2, timeout=4.0)
            cs = socket.create_connection(("127.0.0.1", rport2), timeout=3.0)
            cs.sendall(b"hi")
            assert cs.recv(32) == b"be2:hi"
            cs.close()
            assert logged_in_ev.wait(timeout=4.0)
        finally:
            stop_echo.set()
            stop_xfrpc_clean(proc)
            frps_raw.close()
            oidc_sock.close()

        assert oidc_sni == []  # SNI skipped on IPv6 ::1
        assert frps_sni == []  # SNI skipped on IPv4 127.0.0.1
        assert len(logged_in) >= 1 and "oidc-e2e-tok" in str(logged_in)
    print("PASS: test_e2e_sighup_reload_and_oidc_ipv6_tls")


def main():
    assert XFRPC_BIN.exists(), f"Missing {XFRPC_BIN}"
    test_e2e_v2_std_plugins_tail_and_tcpmux()
    test_e2e_v1_udp_tail_and_visitor_and_ws()
    test_e2e_nonmux_visitor_and_sudp()
    test_e2e_ws_real_client()
    test_e2e_instaloader_and_https2http_and_toml()
    test_e2e_sighup_reload_and_oidc_ipv6_tls()
    print("ALL MOCK-FRPS E2E TESTS PASSED!")


if __name__ == "__main__":
    main()
