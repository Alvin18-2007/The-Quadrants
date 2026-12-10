
#Srerver py
"""Ghost Paper - local API + web server (standard library only, no installs needed).

Run:   python server.py              -> release time T = now
       python server.py 600          -> release time T = 10 minutes from now
Open:  http://127.0.0.1:8000
Trustee files and centre credentials are written to ./output on every start.
"""
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ghost_paper_system import (
    ACCESS_WINDOW_SECONDS, APPROVAL_THRESHOLD, AccessDenied, GhostPaperGenerator,
    ReleaseController, TimeService, audit_papers, export_all, generate_question_bank, provision,
)

HERE = os.path.dirname(os.path.abspath(__file__))
RELEASE_IN = int(sys.argv[1]) if len(sys.argv) > 1 else 0

print("Generating 500 papers...")
bank = generate_question_bank()
papers = GhostPaperGenerator(bank).generate_all_papers()
audit_papers(papers, bank)
time_service = TimeService(time.time() + RELEASE_IN)
prov = provision(papers, time_service)
export_all(papers, prov, os.path.join(HERE, "output"))
controller = ReleaseController(papers, prov, time_service)
TEXT = {q.q_id: q.text for q in bank}
PUBLIC_PAPERS = [{"center_id": p.center_id, "paper_id": p.paper_id, "paper_hash": p.paper_hash}
                 for p in sorted(papers, key=lambda p: p.center_id)]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, payload, ctype="application/json"):
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                self._send(200, f.read(), "text/html; charset=utf-8")
        elif self.path == "/api/status":
            self._send(200, {"status": controller.status(), "threshold": APPROVAL_THRESHOLD,
                             "papers": len(PUBLIC_PAPERS), "manifest_hash": controller.manifest_hash,
                             "release_time": time_service.release_time,
                             "window_minutes": ACCESS_WINDOW_SECONDS // 60})
        elif self.path == "/api/papers":
            self._send(200, {"papers": PUBLIC_PAPERS})
        elif self.path == "/api/log":
            self._send(200, {"intact": controller.verify_log(),
                             "events": controller.log[-12:][::-1]})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        try:
            data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            if self.path == "/api/approve":
                shares = {int(c): (int(x), int(y, 16)) for c, (x, y) in data["shares"].items()}
                result = controller.submit_approval(
                    int(data["trustee_id"]), str(data["token"]), shares, str(data["manifest"]))
                self._send(200, result)
            elif self.path == "/api/access":
                r = controller.access_paper(int(data["center_id"]), str(data["credential"]))
                r["questions"] = [{"id": q, "text": TEXT[q]} for q in r["questions"]]
                self._send(200, r)
            else:
                self._send(404, {"error": "not found"})
        except AccessDenied as e:
            self._send(403, {"error": str(e)})
        except (KeyError, ValueError, TypeError):
            self._send(400, {"error": "invalid request"})
        except Exception:
            self._send(500, {"error": "server error"})


if __name__ == "__main__":
    print("Ready:  http://127.0.0.1:8000   (trustee files + centre credentials are in ./output)")
    ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()