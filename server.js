// Ghost Paper - Node.js server (no npm install needed).
//   node server.js          -> release time T = now
//   node server.js 20       -> release time T = 20 seconds from now
//   Control Portal: http://127.0.0.1:8000
//   Student Portal: http://127.0.0.1:8000/student
const http = require("http");
const fs = require("fs");
const path = require("path");
const readline = require("readline");
const { spawn } = require("child_process");

const PORT = 8000;
const releaseIn = process.argv[2] || "0";
const python =
  process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");

console.log("Starting backend and generating 500 papers (400 online, 100 offline)...");
const backend = spawn(
  python,
  [path.join(__dirname, "ghost_paper_system.py"), "--worker", releaseIn],
  { stdio: ["pipe", "pipe", "inherit"] }
);

backend.on("error", () => {
  console.error("Could not start Python. Set PYTHON=<path to python> and retry.");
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
    console.log(`Control Portal : http://127.0.0.1:${PORT}`);
    console.log(`Student Portal : http://127.0.0.1:${PORT}/student`);
    console.log(`Files written  : ./output`);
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

function send(res, code, body, type = "application/json") {
  res.writeHead(code, { "Content-Type": type, "Cache-Control": "no-store" });
  res.end(
    typeof body === "string" || Buffer.isBuffer(body)
      ? body
      : JSON.stringify(body)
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

const POST = {
  "/api/approve": "approve",
  "/api/go-live": "go_live",
  "/api/access": "access",
  "/api/student/access": "student_access",
  "/api/offline/approve": "offline_approve",
  "/api/offline/dispatch": "offline_dispatch",
};

http
  .createServer(async (req, res) => {
    try {
      const pathname = new URL(req.url, `http://127.0.0.1:${PORT}`).pathname;

      if (req.method === "GET" && (pathname === "/" || pathname === "/index.html")) {
        return send(
          res,
          200,
          fs.readFileSync(path.join(__dirname, "index.html")),
          "text/html; charset=utf-8"
        );
      }
      if (req.method === "GET" && (pathname === "/student" || pathname === "/student.html")) {
        return send(
          res,
          200,
          fs.readFileSync(path.join(__dirname, "student.html")),
          "text/html; charset=utf-8"
        );
      }

      let op,
        data = {};
      if (req.method === "GET") op = GET[pathname];
      else if (req.method === "POST") {
        op = POST[pathname];
        if (op) {
          try {
            data = JSON.parse(await readBody(req));
          } catch (e) {
            return send(res, 400, { error: "invalid JSON request" });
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