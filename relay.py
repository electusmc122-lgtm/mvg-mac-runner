# language: Python, file: relay.py, target: macOS 14 (Python 3.12)
# Self-signed HTTPS relay for the mVG gateway. Captures every request (method,
# path, headers, body) to capture-<seq>.bin + capture.jsonl and, unless --dry-run
# is given, forwards the exact request to the real Riot gateway and returns its
# response (resp-<seq>.bin).
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ARGS = None
LOCK = threading.Lock()
SEQ = 0


def slog(msg: str) -> None:
    line = f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}"
    print("[relay] " + msg, flush=True)
    try:
        with open(ARGS.log, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *a):
        pass

    def _read_body(self) -> bytes:
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            chunks = []
            while True:
                line = self.rfile.readline().strip()
                if not line:
                    break
                n = int(line.split(b";")[0], 16)
                if n == 0:
                    self.rfile.readline()
                    break
                chunks.append(self.rfile.read(n))
                self.rfile.readline()
            return b"".join(chunks)
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = 0
        return self.rfile.read(n) if n > 0 else b""

    def _handle(self) -> None:
        global SEQ
        t0 = time.time()
        method = self.command
        body = self._read_body()
        with LOCK:
            SEQ += 1
            seq = SEQ
        req_hdrs = [[k, v] for k, v in self.headers.items()]
        body_file = f"capture-{seq}.bin"
        with open(body_file, "wb") as f:
            f.write(body)
        slog(f"REQ #{seq} {method} {self.path} from {self.client_address[0]} "
             f"hdr={len(req_hdrs)} body={len(body)}B")

        up_status, up_hdrs, up_body, up_err = None, [], b"", None
        if not ARGS.dry_run:
            fwd_headers = {}
            for k, v in self.headers.items():
                kl = k.lower()
                if kl in ("host", "content-length", "connection", "accept-encoding",
                          "transfer-encoding", "expect"):
                    continue
                fwd_headers[k] = v
            try:
                ctx = ssl.create_default_context()
                tgt_host, _, tgt_port = ARGS.target.partition(":")
                conn = http.client.HTTPSConnection(tgt_host, int(tgt_port or "443"),
                                                   context=ctx, timeout=25)
                hdrs = dict(fwd_headers)
                if method in ("POST", "PUT"):
                    hdrs["Content-Length"] = str(len(body))
                hdrs["Connection"] = "close"
                conn.request(method, self.path, body=body if body else None, headers=hdrs)
                r = conn.getresponse()
                up_status = r.status
                up_hdrs = [[k, v] for k, v in r.getheaders()]
                up_body = r.read()
                conn.close()
            except Exception as e:
                up_err = f"{type(e).__name__}: {e}"

        with open(f"resp-{seq}.bin", "wb") as f:
            f.write(up_body)
        rec = {
            "seq": seq, "ts": time.time(), "dt": round(time.time() - t0, 3),
            "method": method, "path": self.path, "req_headers": req_hdrs,
            "req_len": len(body), "req_sha256": hashlib.sha256(body).hexdigest(),
            "req_file": body_file, "dry_run": bool(ARGS.dry_run),
            "upstream_status": up_status, "upstream_headers": up_hdrs,
            "upstream_len": len(up_body), "upstream_file": f"resp-{seq}.bin",
            "upstream_err": up_err,
        }
        with open("capture.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        slog(f"DONE #{seq} {method} {self.path} req={len(body)}B "
             f"upstream={up_status} resp={len(up_body)}B err={up_err}")

        if ARGS.dry_run:
            if ARGS.dry_hold > 0:
                slog(f"HOLD #{seq} sleeping {ARGS.dry_hold}s before dry response")
                time.sleep(ARGS.dry_hold)
            self.send_response(200)
            self.send_header("Content-Type", "application/x-protobuf")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            return
        if up_err is not None:
            msg = up_err.encode()
            self.send_response(502)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(msg)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(msg)
            return
        self.send_response(up_status)
        for k, v in up_hdrs:
            if k.lower() in ("transfer-encoding", "connection", "content-length"):
                continue
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(up_body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(up_body)

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_HEAD = _handle


class TLSServer(ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):
        # HTTPServer.server_bind calls socket.getfqdn() on the bind address,
        # which does a reverse-DNS lookup that stalls on locked-down runners.
        import socketserver
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = port

    def handle_error(self, request, client_address):
        import traceback
        slog(f"server error from {client_address}: {traceback.format_exc().splitlines()[-1]}")


def main():
    global ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:8443")
    ap.add_argument("--target", default="eu2.vg.ac.pvp.net:443")
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--dump", default="capture")
    ap.add_argument("--log", default="relay.log")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--dry-hold", type=float, default=0.0,
                    help="seconds to hold the HTTP response open in --dry-run (gives the in-process memory scanner time)")
    ap.add_argument("--verbose", action="store_true")
    ARGS = ap.parse_args()
    host, _, port = ARGS.listen.partition(":")
    srv = TLSServer((host, int(port)), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(ARGS.cert, ARGS.key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    slog(f"listening https://{ARGS.listen} -> https://{ARGS.target}/vanguard/v1/gateway dry_run={ARGS.dry_run}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
