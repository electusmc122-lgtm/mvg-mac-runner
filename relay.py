# language: Python, file: relay.py, target: macOS 14 (Python 3.12)
# Self-signed HTTPS relay for the mVG gateway: logs the client's auth envelope,
# forwards the exact POST to the real Riot gateway and returns its response.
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


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *a):
        if ARGS and ARGS.verbose:
            print("[relay] " + (fmt % a), flush=True)

    def do_POST(self):
        global SEQ
        t0 = time.time()
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = 0
        body = self.rfile.read(n) if n > 0 else b""
        with LOCK:
            SEQ += 1
            seq = SEQ
        req_hdrs = [[k, v] for k, v in self.headers.items()]
        body_file = f"capture-{seq}.bin"
        with open(body_file, "wb") as f:
            f.write(body)

        up_status, up_hdrs, up_body, up_err = None, [], b"", None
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
            conn = http.client.HTTPSConnection(tgt_host, int(tgt_port or "443"), context=ctx, timeout=25)
            hdrs = dict(fwd_headers)
            hdrs["Content-Length"] = str(len(body))
            hdrs["Connection"] = "close"
            conn.request("POST", self.path, body=body, headers=hdrs)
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
            "path": self.path, "req_headers": req_hdrs, "req_len": len(body),
            "req_sha256": hashlib.sha256(body).hexdigest(), "req_file": body_file,
            "upstream_status": up_status, "upstream_headers": up_hdrs,
            "upstream_len": len(up_body), "upstream_file": f"resp-{seq}.bin",
            "upstream_err": up_err,
        }
        with open("capture.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        print(f"[relay] #{seq} {self.path} req={len(body)}B -> upstream status={up_status} "
              f"resp={len(up_body)}B err={up_err}", flush=True)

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


def main():
    global ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:8443")
    ap.add_argument("--target", default="eu2.vg.ac.pvp.net:443")
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--dump", default="capture")
    ap.add_argument("--log", default="relay.log")
    ap.add_argument("--verbose", action="store_true")
    ARGS = ap.parse_args()
    host, _, port = ARGS.listen.partition(":")
    srv = ThreadingHTTPServer((host, int(port)), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(ARGS.cert, ARGS.key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(f"[relay] listening https://{ARGS.listen} -> https://{ARGS.target}/vanguard/v1/gateway", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
