/**
 * AaruCycloAppStore — 100% Server-Side Payment & Premium Vault Worker (Cloudflare Workers)
 *
 * Environment Variables (set in Cloudflare Dashboard -> Worker -> Settings -> Variables & Secrets):
 * - ADMIN_EMAIL        : "premiumappsfree1@gmail.com"
 * - ADMIN_PASSWORD     : Your Firebase Admin account password (secret!)
 * - FIREBASE_API_KEY   : "AIzaSyDklPQcjXfwKIaOoBHQiJbAIq4PrqR2cxs"
 * - FIREBASE_DB_URL    : "https://premiumappsfree-ac666-default-rtdb.firebaseio.com"
 * - SIGNING_SECRET     : Long random secret string (e.g. 64 hex chars)
 * - ALLOWED_APK_SHA256 : (Optional) Comma-separated lowercase SHA-256 hex of your official APK signing cert
 * - GITHUB_TOKEN       : (Optional) GitHub PAT if your premium link3 APKs live in a PRIVATE GitHub repo
 */

const DEFAULT_DB = "https://premiumappsfree-ac666-default-rtdb.firebaseio.com";
const DEFAULT_API_KEY = "AIzaSyDklPQcjXfwKIaOoBHQiJbAIq4PrqR2cxs";
const DEFAULT_EMAIL = "premiumappsfree1@gmail.com";

let cachedAuth = { idToken: "", expMs: 0 };

function jsonRes(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, X-Apk-Sig"
    }
  });
}

async function getAdminIdToken(env) {
  const now = Date.now();
  if (cachedAuth.idToken && now < cachedAuth.expMs - 120_000) {
    return cachedAuth.idToken;
  }
  const apiKey = env.FIREBASE_API_KEY || DEFAULT_API_KEY;
  const email = env.ADMIN_EMAIL || DEFAULT_EMAIL;
  const password = env.ADMIN_PASSWORD || "";
  if (!password) {
    throw new Error("Server misconfigured: ADMIN_PASSWORD secret not set");
  }
  const res = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${encodeURIComponent(apiKey)}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password, returnSecureToken: true })
    }
  );
  const data = await res.json();
  if (!res.ok || !data.idToken) {
    throw new Error(data?.error?.message || "Firebase admin sign-in failed");
  }
  const expiresInSec = parseInt(data.expiresIn || "3600", 10);
  cachedAuth = {
    idToken: data.idToken,
    expMs: now + expiresInSec * 1000
  };
  return cachedAuth.idToken;
}

async function fbGet(env, path) {
  const db = (env.FIREBASE_DB_URL || DEFAULT_DB).replace(/\/+$/, "");
  const tok = await getAdminIdToken(env);
  const cleanPath = path.replace(/^\/+/, "");
  const res = await fetch(`${db}/${cleanPath}.json?auth=${encodeURIComponent(tok)}`);
  if (!res.ok) throw new Error(`Firebase read failed (${res.status})`);
  return res.json();
}

async function fbWrite(env, method, path, payload) {
  const db = (env.FIREBASE_DB_URL || DEFAULT_DB).replace(/\/+$/, "");
  const tok = await getAdminIdToken(env);
  const cleanPath = path.replace(/^\/+/, "");
  const res = await fetch(`${db}/${cleanPath}.json?auth=${encodeURIComponent(tok)}`, {
    method,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  if (!res.ok) throw new Error(`Firebase write failed (${res.status})`);
  return res.json();
}

function cleanDevId(id) {
  return String(id || "").trim().replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 80);
}

function cleanTxn(txn) {
  return String(txn || "").trim().toUpperCase().replace(/[^A-Z0-9_-]/g, "").slice(0, 80);
}

function cleanCode(code) {
  return String(code || "").trim().toUpperCase().replace(/[^A-Z0-9_-]/g, "").slice(0, 64);
}

async function hmacHex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return Array.from(new Uint8Array(sig)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(raw) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function toBase64Url(str) {
  return btoa(unescape(encodeURIComponent(str)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function fromBase64Url(b64u) {
  const pad = "=".repeat((4 - (b64u.length % 4)) % 4);
  const b64 = (b64u + pad).replace(/-/g, "+").replace(/_/g, "/");
  return decodeURIComponent(escape(atob(b64)));
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function checkApkSig(env, req, body) {
  const allowedRaw = String(env.ALLOWED_APK_SHA256 || "").trim();
  if (!allowedRaw) return true;
  const sig = String(body?.apkSig || req.headers.get("X-Apk-Sig") || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-f0-9]/g, "");
  if (!sig) return false;
  const allowed = allowedRaw.split(",").map((s) => s.trim().toLowerCase().replace(/[^a-f0-9]/g, ""));
  return allowed.includes(sig);
}

async function verifyDeviceSubscription(env, deviceId, tokenCode) {
  const now = Date.now();
  const code = cleanCode(tokenCode);
  if (code) {
    const tokData = await fbGet(env, `tokens/${code}`);
    if (tokData && tokData.devices && tokData.devices[deviceId]) {
      const exp = Number(tokData.devices[deviceId].expiresAt || 0);
      if (exp > now) {
        return { active: true, expiresAt: exp, plan: String(tokData.plan || "Premium"), token: code };
      }
    }
  }
  // Check server-stored restore record for this deviceId (handles Clear Data / Reinstall automatically)
  const restoreKey = `restore_${cleanDevId(deviceId)}`;
  const restore = await fbGet(env, `paymentRequests/${restoreKey}`);
  if (restore && String(restore.status || "").toLowerCase() === "approved" && restore.token) {
    const rCode = cleanCode(restore.token);
    const tokData = rCode ? await fbGet(env, `tokens/${rCode}`) : null;
    if (tokData && tokData.devices && tokData.devices[deviceId]) {
      const exp = Number(tokData.devices[deviceId].expiresAt || 0);
      if (exp > now) {
        return { active: true, expiresAt: exp, plan: String(tokData.plan || restore.plan || "Premium"), token: rCode, restored: true };
      }
    }
  }
  return { active: false, expiresAt: 0, plan: "", token: "" };
}

async function handleStatus(env, body) {
  const deviceId = cleanDevId(body.deviceId);
  if (!deviceId) return jsonRes({ active: false, error: "missing deviceId" }, 400);
  const sub = await verifyDeviceSubscription(env, deviceId, body.token);
  return jsonRes({
    ok: true,
    active: sub.active,
    expiresAt: sub.expiresAt,
    plan: sub.plan,
    token: sub.token,
    restored: Boolean(sub.restored),
    serverNow: Date.now()
  });
}

async function fetchWithRedirectCleanAuth(targetUrl, githubToken, rangeHdr) {
  let currentUrl = targetUrl;
  for (let hop = 0; hop < 5; hop++) {
    const headers = new Headers({ "User-Agent": "AaruCyclo-Server-Proxy/1.0" });
    if (rangeHdr) headers.set("Range", rangeHdr);
    const isGitHubHost = /^https:\/\/(github\.com|api\.github\.com|raw\.githubusercontent\.com)(\/|$)/i.test(currentUrl);
    if (githubToken && isGitHubHost) {
      headers.set("Authorization", `Bearer ${githubToken}`);
      if (currentUrl.includes("api.github.com")) headers.set("Accept", "application/octet-stream");
    }
    const res = await fetch(currentUrl, { method: "GET", headers, redirect: "manual" });
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const next = res.headers.get("Location");
      if (!next) return res;
      currentUrl = new URL(next, currentUrl).toString();
      continue;
    }
    return res;
  }
  return new Response("Too many redirects", { status: 502 });
}

function resolveVaultUrl(vaultEntry) {
  if (!vaultEntry) return "";
  if (typeof vaultEntry === "string") return vaultEntry.trim();
  return String(vaultEntry.link3 || "").trim();
}

async function handleActivate(env, body) {
  const deviceId = cleanDevId(body.deviceId);
  const code = cleanCode(body.code);
  const oldCode = cleanCode(body.oldCode);
  if (!deviceId || !code) return jsonRes({ ok: false, reason: "INVALID_TOKEN" }, 400);

  const tokData = await fbGet(env, `tokens/${code}`);
  if (!tokData) return jsonRes({ ok: false, reason: "INVALID_TOKEN" });

  const now = Date.now();
  const plan = String(tokData.plan || "Premium").slice(0, 60);
  const validityDays = Math.max(1, Number(tokData.validityDays || 30));
  const maxDevices = Math.max(1, Number(tokData.maxDevices || 1));
  const devices = tokData.devices || {};

  // Stack remaining days ONLY from verified server record when upgrading from an active prior token
  let extraMs = 0;
  if (oldCode && oldCode !== code && tokData.stackedFrom !== oldCode) {
    const oldSub = await verifyDeviceSubscription(env, deviceId, oldCode);
    if (oldSub.active && oldSub.expiresAt > now) {
      extraMs = oldSub.expiresAt - now;
    }
  }

  if (devices[deviceId]) {
    let exp = Number(devices[deviceId].expiresAt || 0);
    if (exp <= now) return jsonRes({ ok: false, reason: "EXPIRED" });
    if (extraMs > 0 && !tokData.stackedFrom) {
      exp += extraMs;
      await fbWrite(env, "PATCH", `tokens/${code}/devices/${deviceId}`, { expiresAt: exp });
      await fbWrite(env, "PATCH", `tokens/${code}`, { stackedFrom: oldCode });
    }
    return jsonRes({ ok: true, active: true, expiresAt: exp, plan, token: code });
  }

  if (Object.keys(devices).length >= maxDevices) {
    return jsonRes({ ok: false, reason: "DEVICE_LIMIT" });
  }

  const expiresAt = now + validityDays * 86_400_000 + extraMs;
  await fbWrite(env, "PUT", `tokens/${code}/devices/${deviceId}`, {
    activatedAt: now,
    expiresAt
  });
  await fbWrite(env, "PATCH", `tokens/${code}`, {
    lastDeviceId: deviceId,
    ...(extraMs > 0 ? { stackedFrom: oldCode } : {})
  });

  const sig = await sha256Hex(`AaruCyclo#PaySeal!2026|${deviceId}|${code}|${plan}|${validityDays}`);
  await fbWrite(env, "PUT", `paymentRequests/restore_${deviceId}`, {
    deviceId,
    plan,
    validityDays,
    amount: "Verified",
    method: "Server Activation",
    txnId: code,
    status: "approved",
    token: code,
    approvalSig: sig,
    approvedAt: now
  });

  return jsonRes({ ok: true, active: true, expiresAt, plan, token: code, validityDays });
}

async function handleSubmitPayment(env, body) {
  const deviceId = cleanDevId(body.deviceId);
  const plan = String(body.plan || "Premium").trim().slice(0, 60);
  const validityDays = Math.max(1, Number(body.validityDays || 30));
  const amount = String(body.amount || "").trim().slice(0, 60);
  const method = String(body.method || "UPI / Direct Pay").trim().slice(0, 50);
  const txnId = String(body.txnId || "").trim().slice(0, 180);
  const screenshotThumb = String(body.screenshotThumb || "").slice(0, 60_000);
  if (!deviceId || !amount) return jsonRes({ ok: false, error: "Invalid request" }, 400);

  const txnKey = cleanTxn(txnId);
  if (txnKey.length >= 6 && !txnKey.startsWith("AARU")) {
    const used = await fbGet(env, `usedTxnIds/${txnKey}`);
    if (used) return jsonRes({ ok: false, duplicateTxn: true, error: "Transaction ID already used" }, 409);
  }

  const now = Date.now();
  const reqId = `req_${deviceId.slice(-8)}_${now}`;
  const payObj = {
    deviceId,
    plan,
    validityDays,
    amount,
    method,
    txnId,
    screenshotThumb,
    status: "pending",
    createdAt: now
  };
  if (body.deviceName) payObj.deviceName = String(body.deviceName).trim().slice(0, 80);
  if (body.brand) payObj.brand = String(body.brand).trim().slice(0, 50);
  if (body.country) payObj.country = String(body.country).trim().slice(0, 8);
  if (body.countryName) payObj.countryName = String(body.countryName).trim().slice(0, 80);
  if (body.state) payObj.state = String(body.state).trim().slice(0, 80);
  if (body.androidVersion) payObj.androidVersion = String(body.androidVersion).trim().slice(0, 20);
  if (body.appVersion) payObj.appVersion = String(body.appVersion).trim().slice(0, 20);
  if (body.payStartedAt) payObj.payStartedAt = Number(body.payStartedAt) || 0;

  await fbWrite(env, "PUT", `paymentRequests/${reqId}`, payObj);

  if (txnKey.length >= 6 && !txnKey.startsWith("AARU")) {
    await fbWrite(env, "PUT", `usedTxnIds/${txnKey}`, {
      deviceId,
      requestId: reqId,
      createdAt: now
    });
  }
  return jsonRes({ ok: true, requestId: reqId });
}

async function handlePollPayment(env, body) {
  const deviceId = cleanDevId(body.deviceId);
  const requestId = cleanDevId(body.requestId);
  if (!deviceId) return jsonRes({ ok: false }, 400);

  const oldCode = cleanCode(body.oldCode);
  let req = null;
  if (requestId) {
    req = await fbGet(env, `paymentRequests/${requestId}`);
    if (req) {
      const reqStatus = String(req.status || "pending").toLowerCase();
      if (reqStatus === "rejected" || reqStatus === "revoked") {
        return jsonRes({ ok: true, status: "rejected" });
      }
      if (reqStatus !== "approved") {
        return jsonRes({ ok: true, status: "pending" });
      }
    }
  }
  if (!req || String(req.status || "").toLowerCase() !== "approved") {
    const rest = await fbGet(env, `paymentRequests/restore_${deviceId}`);
    if (rest && String(rest.status || "").toLowerCase() === "approved" && (!oldCode || cleanCode(rest.token) !== oldCode)) {
      req = rest;
    }
  }
  if (!req) return jsonRes({ ok: true, status: "pending" });

  const status = String(req.status || "pending").toLowerCase();
  if (status === "rejected" || status === "revoked") return jsonRes({ ok: true, status: "rejected" });
  if (status !== "approved" || !req.token) return jsonRes({ ok: true, status: "pending" });

  const code = cleanCode(req.token);
  const actRes = await handleActivate(env, { deviceId, code, oldCode });
  const actData = await actRes.json();
  if (!actData.ok) return jsonRes({ ok: true, status: "pending" });

  return jsonRes({
    ok: true,
    status: "approved",
    active: true,
    token: code,
    expiresAt: actData.expiresAt,
    plan: actData.plan,
    amount: req.amount || "",
    method: req.method || "UPI / Direct Pay",
    txnId: req.txnId || code,
    validityDays: Number(req.validityDays || 30),
    approvedAt: Number(req.approvedAt || Date.now())
  });
}

async function handleGetDownloadTicket(env, req, body, origin) {
  if (!checkApkSig(env, req, body)) {
    return jsonRes({ ok: false, error: "Untrusted APK signature" }, 403);
  }
  const deviceId = cleanDevId(body.deviceId);
  const appId = String(body.appId || "").trim().replace(/[^a-zA-Z0-9_-]/g, "");
  if (!deviceId || !appId) {
    return jsonRes({ ok: false, error: "Missing deviceId or appId" }, 400);
  }

  // Strictly verify subscription LIVE on Firebase (ignores client prefs & booleans!)
  const sub = await verifyDeviceSubscription(env, deviceId, body.token);
  if (!sub.active) {
    return jsonRes({ ok: false, active: false, error: "No active server subscription" }, 403);
  }

  const vaultEntry = await fbGet(env, `premiumLinks/${appId}`);
  const rawUrl = resolveVaultUrl(vaultEntry);
  if (!rawUrl || rawUrl === "#") {
    return jsonRes({ ok: false, active: true, comingSoon: true, error: "Link coming soon" }, 404);
  }

  const secret = env.SIGNING_SECRET;
  if (!secret || secret.length < 16) {
    throw new Error("Server misconfigured: SIGNING_SECRET not set");
  }

  const payloadObj = {
    a: appId,
    d: deviceId,
    t: sub.token,
    e: Date.now() + 5 * 60_000
  };
  const payloadB64 = toBase64Url(JSON.stringify(payloadObj));
  const sig = await hmacHex(secret, payloadB64);
  const ticket = `${payloadB64}.${sig}`;

  return jsonRes({
    ok: true,
    active: true,
    expiresAt: sub.expiresAt,
    downloadUrl: `${origin}/api/download?t=${encodeURIComponent(ticket)}`
  });
}

async function handleDownloadStream(env, req, url) {
  const ticket = url.searchParams.get("t") || "";
  const parts = ticket.split(".");
  if (parts.length !== 2) return new Response("Invalid ticket", { status: 403 });

  const secret = env.SIGNING_SECRET || "";
  const expectedSig = await hmacHex(secret, parts[0]);
  if (!timingSafeEqual(expectedSig, parts[1])) {
    return new Response("Invalid ticket signature", { status: 403 });
  }

  let claims;
  try {
    claims = JSON.parse(fromBase64Url(parts[0]));
  } catch {
    return new Response("Malformed ticket", { status: 403 });
  }
  if (!claims || Date.now() > Number(claims.e || 0)) {
    return new Response("Download ticket expired", { status: 403 });
  }

  // Re-verify subscription on server at download start!
  const sub = await verifyDeviceSubscription(env, claims.d, claims.t);
  if (!sub.active) {
    return new Response("Subscription inactive or expired", { status: 403 });
  }

  const vaultEntry = await fbGet(env, `premiumLinks/${claims.a}`);
  let targetUrl = resolveVaultUrl(vaultEntry);
  if (targetUrl.includes("github.com") && targetUrl.includes("/blob/")) {
    targetUrl = targetUrl.replace("github.com", "raw.githubusercontent.com").replace("/blob/", "/");
  }
  if (!targetUrl) return new Response("File not found", { status: 404 });

  const rangeHdr = req.headers.get("Range");
  const upstreamRes = await fetchWithRedirectCleanAuth(targetUrl, env.GITHUB_TOKEN || "", rangeHdr);

  if (!upstreamRes.ok && upstreamRes.status !== 206) {
    return new Response(`Upstream error ${upstreamRes.status}`, { status: 502 });
  }

  const outHeaders = new Headers();
  ["content-type", "content-length", "content-range", "accept-ranges", "content-disposition"].forEach((h) => {
    const val = upstreamRes.headers.get(h);
    if (val) outHeaders.set(h, val);
  });
  outHeaders.set("Cache-Control", "private, no-store");
  return new Response(upstreamRes.body, { status: upstreamRes.status, headers: outHeaders });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return jsonRes({ ok: true }, 204);
    }
    try {
      if (url.pathname === "/health" || url.pathname === "/") {
        return jsonRes({ ok: true, service: "AaruCyclo Server Vault", ts: Date.now() });
      }
      if (url.pathname === "/api/download" && request.method === "GET") {
        return await handleDownloadStream(env, request, url);
      }
      if (request.method !== "POST") {
        return jsonRes({ error: "Method not allowed" }, 405);
      }
      const body = await request.json().catch(() => ({}));
      if (url.pathname === "/api/status") return await handleStatus(env, body);
      if (url.pathname === "/api/activate") return await handleActivate(env, body);
      if (url.pathname === "/api/submit-payment") return await handleSubmitPayment(env, body);
      if (url.pathname === "/api/poll-payment") return await handlePollPayment(env, body);
      if (url.pathname === "/api/get-download-ticket") {
        return await handleGetDownloadTicket(env, request, body, url.origin);
      }
      return jsonRes({ error: "Not found" }, 404);
    } catch (err) {
      return jsonRes({ ok: false, error: err?.message || "Server error" }, 500);
    }
  }
};
