// Ghost Paper - Node.js server (no npm install needed).
// Serves index.html, exposes /api/* and starts the Python backend (ghost_paper_system.py) itself.
//
//   node server.js          -> release time T = now
//   node server.js 600      -> release time T = 10 minutes from now
//   Open http://127.0.0.1:8000
//server in js
const http = require("http");
const fs = require("fs");
const path = require("path");
const readline = require("readline");
const { spawn } = require("child_process");

const PORT = 8000;
const releaseIn = process.argv[2] || "0";
const python =
  process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");

// ---- start the Python backend as a child process and talk to it over stdin/stdout
console.log("Starting backend and generating 500 papers...");
const backend = spawn(
  python,
  [path.join(__dirname, "ghost_paper_system.py"), "--worker", releaseIn],
  { stdio: ["pipe", "pipe", "inherit"] },
);
backend.on("error", () => {
  console.error(
    "Could not start Python. Set PYTHON=<path to python> and retry.",
  );
  process.exit(1);
});
backend.on("exit", () => {
  console.error("Backend stopped.");
  process.exit(1);
});
process.on("exit", () => backend.kill());

let nextId = 1;
const pending = new Map();
let markReady;
const ready = new Promise((r) => (markReady = r));

readline.createInterface({ input: backend.stdout }).on("line", (line) => {
  let msg;
  try {
    msg = JSON.parse(line);
  } catch (e) {
    return;
  }
  if (msg.ready) {
    markReady();
    console.log(
      `Ready: http://127.0.0.1:${PORT}  (trustee files + centre credentials are in ./output)`,
    );
    return;
  }
  const done = pending.get(msg.id);
  if (done) {
    pending.delete(msg.id);
    done(msg);
  }
});

async function call(op, data) {
  await ready;
  return new Promise((resolve) => {
    const id = nextId++;
    pending.set(id, resolve);
    backend.stdin.write(JSON.stringify({ id, op, data }) + "\n");
  });
}

// ---- HTTP
function send(res, code, body, type = "application/json") {
  res.writeHead(code, { "Content-Type": type, "Cache-Control": "no-store" });
  res.end(
    typeof body === "string" || Buffer.isBuffer(body)
      ? body
      : JSON.stringify(body),
  );
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > 5e6) {
        reject(new Error("too large"));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString() || "{}"));
    req.on("error", reject);
  });
}

const GET = {
  "/api/status": "status",
  "/api/papers": "papers",
  "/api/log": "log",
};
const POST = { "/api/approve": "approve", "/api/access": "access" };

http
  .createServer(async (req, res) => {
    try {
      if (
        req.method === "GET" &&
        (req.url === "/" || req.url === "/index.html")
      ) {
        return send(
          res,
          200,
          fs.readFileSync(path.join(__dirname, "index.html")),
          "text/html; charset=utf-8",
        );
      }
      let op,
        data = {};
      if (req.method === "GET") op = GET[req.url];
      else if (req.method === "POST") {
        op = POST[req.url];
        if (op) {
          try {
            data = JSON.parse(await readBody(req));
          } catch (e) {
            return send(res, 400, { error: "invalid request" });
          }
        }
      }
      if (!op) return send(res, 404, { error: "not found" });
      const r = await call(op, data);
      send(res, r.code, r.code === 200 ? r.data : { error: r.error });
    } catch (e) {
      send(res, 500, { error: "server error" });
    }
  })
  .listen(PORT, "127.0.0.1");
