const ws = new WebSocket("ws://localhost:8080");

// --- 1. DH Setup ---
const p = 23;
const g = 5;

const user = prompt("Who are you? (A or B):").toUpperCase();
const privateKey = (user === "A") ? 6 : 15;

// ─────────────────────────────────────────────────────────────────
// BUG FIX: RSA key pairs must satisfy: mySignPriv × otherSignPub ≡ 1 (mod φ(p))
// φ(23) = 22
//
// OLD (WRONG):
//   A: priv=7, B verifies with 17  →  7 × 17 = 119 mod 22 = 9  ≠ 1  ❌
//   B: priv=11, A verifies with 19 → 11 × 19 = 209 mod 22 = 11 ≠ 1  ❌
//
// NEW (CORRECT):
//   A: priv=7, verified with 19    →  7 × 19 = 133 mod 22 = 1  ✓
//   B: priv=3, verified with 15    →  3 × 15 =  45 mod 22 = 1  ✓
// ─────────────────────────────────────────────────────────────────
let mySignPriv, otherSignPub;
if (user === "A") {
    mySignPriv  = 7;   // A signs with private key 7
    otherSignPub = 15; // A verifies B's messages using B's public key (15)
} else {
    mySignPriv  = 3;   // B signs with private key 3
    otherSignPub = 19; // B verifies A's messages using A's public key (19)
}

let sharedKey = null;
let keyGenerated = false;

// --- 2. Helper functions ---
function modExp(base, exp, mod) {
    let res = 1;
    base %= mod;
    while (exp > 0) {
        if (exp % 2 === 1) res = (res * base) % mod;
        base = (base * base) % mod;
        exp = Math.floor(exp / 2);
    }
    return res;
}

const encrypt = (msg, key) => msg.split("").map(c => String.fromCharCode(c.charCodeAt(0) + key)).join("");
const decrypt = (msg, key) => msg.split("").map(c => String.fromCharCode(c.charCodeAt(0) - key)).join("");

const getHash = (msg) => {
    let h = 0;
    for (let i = 0; i < msg.length; i++) h = (h + msg.charCodeAt(i)) % p;
    return (h === 0) ? 1 : h;
};

// BUG FIX: Safe message insert — prevents XSS via innerHTML injection
function addMessage(label, text, className, extraStyle = "") {
    const chatBox = document.getElementById("chat-box");
    const div = document.createElement("div");
    div.className = "msg " + className;
    if (extraStyle) div.style.cssText = extraStyle;
    const b = document.createElement("b");
    b.textContent = label;
    div.appendChild(b);
    div.appendChild(document.createTextNode(" " + text));
    chatBox.appendChild(div);
    chatBox.scrollTop = chatBox.scrollHeight;
}

// --- 3. WebSocket logic ---
ws.onopen = () => {
    document.getElementById("status-log").innerText = `System ${user}: Connecting...`;
    sendDH();
};

// Retry DH until both sides have exchanged keys
const sync = setInterval(() => {
    if (!keyGenerated && ws.readyState === WebSocket.OPEN) sendDH();
    else if (keyGenerated) clearInterval(sync);
}, 2000);

function sendDH() {
    ws.send(JSON.stringify({ type: "dh", sender: user, dhValue: modExp(g, privateKey, p) }));
}

ws.onmessage = async (event) => {
    let raw = (event.data instanceof Blob) ? await event.data.text() : event.data;
    const data = JSON.parse(raw);

    // Key exchange
    if (data.type === "dh" && data.sender !== user) {
        sharedKey = modExp(data.dhValue, privateKey, p);
        keyGenerated = true;
        document.getElementById("status-log").innerText =
            `✅ Secure channel established  |  Shared Key: ${sharedKey}  |  System: ${user}`;
        document.getElementById("message-input").disabled = false;
        document.getElementById("send-btn").disabled = false;
    }

    // Receive encrypted + signed message
    if (data.type === "msg" && data.sender !== user && keyGenerated) {
        const decrypted  = decrypt(data.text, sharedKey);
        const msgHash    = getHash(decrypted);
        const verifiedHash = modExp(data.signature, otherSignPub, p);

        if (msgHash === verifiedHash) {
            addMessage("Other:", decrypted, "other");
        } else {
            addMessage("⚠️ MITM Alert:", "Signature verification FAILED! Message may be tampered.", "other", "color:red");
        }
    }
};

// --- 4. Send message ---
const sendMsg = () => {
    const input = document.getElementById("message-input");
    const msg   = input.value.trim();
    if (!msg || !keyGenerated) return;

    const cipher = encrypt(msg, sharedKey);
    const sig    = modExp(getHash(msg), mySignPriv, p);

    ws.send(JSON.stringify({ type: "msg", sender: user, text: cipher, signature: sig }));
    addMessage("You:", msg, "me");
    input.value = "";
};

document.getElementById("send-btn").onclick = sendMsg;
document.getElementById("message-input").onkeypress = (e) => { if (e.key === "Enter") sendMsg(); };