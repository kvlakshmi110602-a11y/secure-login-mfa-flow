// Zero-dependency Node.js REST API for the Secure Login & MFA sample.
const http = require("http");
const fs = require("fs");
const path = require("path");
const auth = require("../lib/auth");

const store = auth.createStore();
const PORT = process.env.PORT || 3016;

function send(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = "";
    req.on("data", (c) => (data += c));
    req.on("end", () => {
      if (!data) return resolve({});
      try { resolve(JSON.parse(data)); } catch { reject(new Error("bad-json")); }
    });
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  try {
    if (req.method === "GET" && url.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html" });
      return res.end(fs.readFileSync(path.join(__dirname, "../public/index.html")));
    }
    if (req.method === "GET" && url.pathname === "/api/health") return send(res, 200, { ok: true });
    if (req.method === "GET" && url.pathname === "/api/summary") return send(res, 200, auth.summary(store));
    if (req.method === "GET" && url.pathname === "/api/audit") return send(res, 200, { events: store.audit });
    if (req.method === "POST" && url.pathname === "/api/password-policy") {
      const b = await readBody(req);
      return send(res, 200, auth.validatePasswordPolicy(b.password, b.email));
    }
    if (req.method === "POST" && url.pathname === "/api/login") {
      const r = auth.startLogin(store, await readBody(req));
      return send(res, r.ok ? 200 : r.status, r);
    }
    if (req.method === "POST" && url.pathname === "/api/login/mfa") {
      const r = auth.verifyMfa(store, await readBody(req));
      return send(res, r.ok ? 200 : r.status, r);
    }
    if (req.method === "POST" && url.pathname === "/api/login/mfa/resend") {
      const r = auth.resendMfa(store, await readBody(req));
      return send(res, r.ok ? 200 : r.status, r);
    }
    if (req.method === "GET" && url.pathname.startsWith("/api/session/")) {
      const r = auth.checkSession(store, decodeURIComponent(url.pathname.slice(13)));
      return send(res, r.ok ? 200 : r.status, r);
    }
    return send(res, 404, { error: "Not found." });
  } catch (e) {
    if (e.message === "bad-json") return send(res, 400, { error: "Request body must be valid JSON." });
    return send(res, 500, { error: "Unexpected server error." });
  }
});
if (require.main === module) server.listen(PORT, () => console.log(`Secure Login & MFA demo at http://localhost:${PORT}`));
module.exports = server;
