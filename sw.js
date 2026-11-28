// Decrypts the page's files inside the browser. Every request for a file of the site (app.html, data/…, sc/…, guides/…)
// is answered with the encrypted copy in e/<name>.bin, opened with the keys that index.html saved after the password.
// Without those keys nothing is served: the visitor is sent to index.html, which asks for the password.
const PUBLIC = new Set(["", "index.html", "404.html", "sw.js", "vault.json", ".nojekyll"]);
const TYPES = { html: "text/html; charset=utf-8", js: "text/javascript; charset=utf-8", json: "application/json", txt: "text/plain; charset=utf-8",
  jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", svg: "image/svg+xml", webp: "image/webp", css: "text/css; charset=utf-8" };
const SCOPE = new URL(self.registration.scope).pathname;
let KEYS = null;

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
// index.html tells the worker when the keys change (unlocked, or locked again)
self.addEventListener("message", e => { if (e.data === "keys-changed") KEYS = null; });

function idb() {
  return new Promise((res, rej) => { const r = indexedDB.open("anth-vault", 1); r.onupgradeneeded = () => r.result.createObjectStore("k"); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function getKeys() {
  if (KEYS) return KEYS;
  const db = await idb();
  KEYS = await new Promise(res => { const q = db.transaction("k").objectStore("k").get("keys"); q.onsuccess = () => res(q.result || null); q.onerror = () => res(null); });
  db.close();
  return KEYS;
}
async function nameOf(k, rel) {
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", k.mac, new TextEncoder().encode("anth:" + rel)));
  return [...h].map(b => b.toString(16).padStart(2, "0")).join("").slice(0, 32);
}

self.addEventListener("fetch", e => {
  const req = e.request, u = new URL(req.url);
  if (req.method !== "GET" || u.origin !== location.origin || !u.pathname.startsWith(SCOPE)) return;
  const rel = decodeURIComponent(u.pathname.slice(SCOPE.length));
  if (PUBLIC.has(rel) || rel.startsWith("e/")) return;
  e.respondWith(serve(rel, req, u));
});

async function serve(rel, req, u) {
  const k = await getKeys();
  // bad=1: the saved keys don't open the files (the password was changed), so index.html forgets them
  const toLogin = bad => Response.redirect(SCOPE + "index.html?next=" + encodeURIComponent(rel + u.search) + (bad ? "&bad=1" : "") + u.hash, 302);
  if (!k) return req.mode === "navigate" ? toLogin() : new Response("locked", { status: 403 });
  // a ?query (the page adds ?t=… for data that must be fresh) only skips the browser's copy
  const r = await fetch(SCOPE + "e/" + await nameOf(k, rel) + ".bin", { cache: u.search ? "no-cache" : "default" });
  if (!r.ok) return new Response("not found", { status: 404 });
  let body;
  try { const b = new Uint8Array(await r.arrayBuffer()); body = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b.slice(0, 12) }, k.enc, b.slice(12)); }
  catch { return req.mode === "navigate" ? toLogin(true) : new Response("wrong key", { status: 403 }); }
  const ext = rel.split(".").pop().toLowerCase();
  return new Response(body, { headers: { "Content-Type": TYPES[ext] || "application/octet-stream", "Cache-Control": "no-store" } });
}
