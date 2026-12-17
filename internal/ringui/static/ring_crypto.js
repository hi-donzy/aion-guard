// Pure zero-dependency WebCrypto Ed25519 + IndexedDB + WebAuthn module for Edge Ring.
const DB_NAME = "aion_guard_ring_keystore_v1";
const STORE_NAME = "keys";
const KEY_RECORD_ID = "edge_ring_ed25519";
const WEBAUTHN_CRED_STORAGE_KEY = "aion_guard_webauthn_cred_id_v1";
const DEFAULT_POLICY_VERSION = "policy-v3.1";

function toHex(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function fromBase64Url(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function toBase64Url(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return toHex(digest);
}

function openKeyDB() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("Failed to open IndexedDB keystore"));
  });
}

async function dbGet(key) {
  const db = await openKeyDB();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readonly");
      const req = tx.objectStore(STORE_NAME).get(key);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error || new Error("IndexedDB read failed"));
    });
  } finally {
    db.close();
  }
}

async function dbPut(key, val) {
  const db = await openKeyDB();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readwrite");
      const req = tx.objectStore(STORE_NAME).put(val, key);
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error || new Error("IndexedDB write failed"));
    });
  } finally {
    db.close();
  }
}

export async function getOrCreateRingKeypair(deviceLabel = "Browser Edge Ring") {
  let rec = await dbGet(KEY_RECORD_ID);
  if (!rec) {
    const kp = await crypto.subtle.generateKey(
      { name: "Ed25519" },
      false,
      ["sign", "verify"]
    );
    const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
    const pubHash = await sha256Hex(rawPub);
    const ringId = "ring-" + pubHash.slice(0, 12);
    rec = {
      ring_id: ringId,
      device_label: deviceLabel,
      public_key_hex: toHex(rawPub),
      privateKey: kp.privateKey,
      publicKey: kp.publicKey,
    };
    await dbPut(KEY_RECORD_ID, rec);
  }
  return rec;
}

export async function getRingIdentity() {
  const rec = await dbGet(KEY_RECORD_ID);
  if (!rec) return null;
  return {
    ring_id: rec.ring_id,
    device_label: rec.device_label,
    public_key_hex: rec.public_key_hex,
  };
}

export function canonicalRenderedView(brief) {
  const b = brief || {};
  const policyVer = b.policy_version || DEFAULT_POLICY_VERSION;
  const rev = b.revision || "r0";
  const files = Array.isArray(b.files_changed) ? b.files_changed : [];
  const drafts = Array.isArray(b.draft_previews) ? b.draft_previews : [];
  let out = `policy=${policyVer}\nrevision=${rev}\nbase=${b.base || ""}\ntaint=${b.taint_level ?? 0}\nrule=${b.rule_id || ""}\nresidual=${b.residual_count ?? 0}\n`;
  out += `files=${files.length}\n`;
  for (const f of files) {
    out += `f:${f}\n`;
  }
  out += `outbox=${drafts.length}\n`;
  for (const d of drafts) {
    out += `d:${d}\n`;
  }
  return out;
}

export async function computeDisplayDigest(brief) {
  const encoded = new TextEncoder().encode(canonicalRenderedView(brief));
  return sha256Hex(encoded);
}

export async function signRingSeal({
  identity,
  proof,
  approvalId = "",
  ttlSeconds = 300,
}) {
  const rec = await dbGet(KEY_RECORD_ID);
  if (!rec || !rec.privateKey) {
    throw new Error("Edge Ring keypair not initialized; pair Edge Ring first");
  }
  const activeIdentity = identity || {
    ring_id: rec.ring_id,
    device_label: rec.device_label,
    public_key_hex: rec.public_key_hex,
  };
  const brief = (proof && proof.brief) || {};
  const rev = proof.revision || brief.revision || "r0";
  const policyVer = brief.policy_version || DEFAULT_POLICY_VERSION;
  const displayDigest = await computeDisplayDigest({ ...brief, revision: rev });
  const summaryDigest = brief.summary_digest || "";
  const nowSec = Math.floor(Date.now() / 1000);
  const expiresSec = nowSec + Math.max(30, Number(ttlSeconds) || 300);
  const rnd = crypto.getRandomValues(new Uint8Array(8));
  const apv = approvalId || ("apv-" + toHex(rnd));
  const expiresIso = new Date(expiresSec * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const sealedIso = new Date(nowSec * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

  const wireString = `aios-ring-seal-v3|${activeIdentity.ring_id}|${rev}|${proof.base}|${proof.proposal_digest}|${proof.signature_hex}|${policyVer}|${displayDigest}|${apv}|${expiresSec}`;
  const wireBytes = new TextEncoder().encode(wireString);
  const sigBuf = await crypto.subtle.sign("Ed25519", rec.privateKey, wireBytes);

  return {
    ring_id: activeIdentity.ring_id,
    revision: String(rev),
    base: proof.base,
    proposal_digest: proof.proposal_digest,
    proof_sig_hex: proof.signature_hex,
    policy_version: policyVer,
    display_digest: displayDigest,
    summary_digest: summaryDigest,
    approval_id: apv,
    expires_at: expiresIso,
    signature_hex: toHex(sigBuf),
    sealed_at: sealedIso,
  };
}

export function getWebAuthnStatus() {
  const supported = typeof window !== "undefined" && typeof window.PublicKeyCredential !== "undefined";
  const credId = supported ? localStorage.getItem(WEBAUTHN_CRED_STORAGE_KEY) : null;
  return {
    supported,
    registered: Boolean(credId),
    credentialId: credId || null,
  };
}

export async function registerWebAuthnGuard(ringId = "edge-ring") {
  if (typeof window.PublicKeyCredential === "undefined") {
    throw new Error("WebAuthn is not supported in this browser");
  }
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const userId = new TextEncoder().encode(ringId);
  const cred = await navigator.credentials.create({
    publicKey: {
      challenge,
      rp: { name: "aion-guard Edge Ring", id: window.location.hostname },
      user: {
        id: userId,
        name: ringId,
        displayName: "Edge Ring Operator",
      },
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -257 },
      ],
      authenticatorSelection: {
        userVerification: "preferred",
      },
      timeout: 60000,
    },
  });
  if (!cred) {
    throw new Error("WebAuthn registration cancelled");
  }
  const credId = toBase64Url(cred.rawId);
  localStorage.setItem(WEBAUTHN_CRED_STORAGE_KEY, credId);
  return credId;
}

export async function verifyWebAuthnPresence() {
  const status = getWebAuthnStatus();
  if (!status.supported || !status.registered) {
    throw new Error("WebAuthn guard is not registered");
  }
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge,
      allowCredentials: [
        {
          type: "public-key",
          id: fromBase64Url(status.credentialId),
        },
      ],
      userVerification: "preferred",
      timeout: 60000,
    },
  });
  if (!assertion) {
    throw new Error("WebAuthn verification failed");
  }
  return true;
}
