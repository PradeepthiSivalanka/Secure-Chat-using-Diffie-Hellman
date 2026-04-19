// ============================================================
//  Secure Chat Server — Diffie-Hellman + Digital Signatures
//  Run: node server.js
//  Then open index.html in TWO browser tabs
// ============================================================

const http = require("http");
const WebSocket = require("ws");
const path = require("path");
const fs = require("fs");

// ── HTTP server (serves index.html) ──────────────────────────
const httpServer = http.createServer((req, res) => {
  const filePath = path.join(__dirname, "index.html");
  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404);
      res.end("index.html not found");
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(data);
  });
});

// ── WebSocket server ──────────────────────────────────────────
const wss = new WebSocket.Server({ server: httpServer });

const clients = {};   // { systemId: ws }

wss.on("connection", (ws) => {
  let myId = null;

  ws.on("message", (raw) => {
    let msg;
    try { msg = JSON.parse(raw); }
    catch { return; }

    // ── Register system (A or B) ──────────────────────────
    if (msg.type === "register") {
      myId = msg.id;           // "A" or "B"
      clients[myId] = ws;
      console.log(`[Server] System ${myId} connected`);

      // Tell them if the other side is already online
      const otherId = myId === "A" ? "B" : "A";
      if (clients[otherId]) {
        ws.send(JSON.stringify({ type: "peer_ready", from: otherId }));
        clients[otherId].send(JSON.stringify({ type: "peer_ready", from: myId }));
      }
      return;
    }

    // ── Relay every other message to the other system ─────
    const target = msg.to;
    if (target && clients[target] && clients[target].readyState === WebSocket.OPEN) {
      clients[target].send(JSON.stringify(msg));
    }
  });

  ws.on("close", () => {
    if (myId) {
      delete clients[myId];
      console.log(`[Server] System ${myId} disconnected`);
      const otherId = myId === "A" ? "B" : "A";
      if (clients[otherId]) {
        clients[otherId].send(JSON.stringify({ type: "peer_left", from: myId }));
      }
    }
  });
});

const PORT = 3000;
httpServer.listen(PORT, () => {
  console.log(`\n✅  Server running at http://localhost:${PORT}`);
  console.log(`   Open index.html in TWO browser tabs\n`);
});