const http = require("http");
const fs = require("fs");
const path = require("path");
const handler = require("./api/index.js");

const FILES = {
  "/": ["index.html", "text/html; charset=utf-8"],
  "/index.html": ["index.html", "text/html; charset=utf-8"],
  "/logo.jpg": ["logo.jpg", "image/jpeg"],
  "/loader.lua": ["loader.lua", "text/plain; charset=utf-8"],
};

const server = http.createServer((req, res) => {
  const u = new URL(req.url, "http://x");
  if (u.pathname === "/ping") { res.writeHead(200, { "Content-Type": "application/json" }); return res.end('{"ok":true}'); }
  if (u.pathname.startsWith("/api/")) {
    u.searchParams.set("p", u.pathname.slice(5));
    req.url = "/api/index" + u.search;
    return handler(req, res);
  }
  const f = FILES[u.pathname];
  if (f) {
    try {
      const body = fs.readFileSync(path.join(__dirname, f[0]));
      res.writeHead(200, { "Content-Type": f[1], "Cache-Control": "no-cache" });
      return res.end(body);
    } catch {}
  }
  res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
  res.end("not found");
});

server.listen(process.env.PORT || 3000, () => console.log("Kai Hub running on port " + (process.env.PORT || 3000)));
