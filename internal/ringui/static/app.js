import {
  getOrCreateRingKeypair,
  getRingIdentity,
  signRingSeal,
  getWebAuthnStatus,
  registerWebAuthnGuard,
  verifyWebAuthnPresence,
} from "/ring_crypto.js";

const state = {
  repoDir: "",
  ringIdentity: null,
  enrolledRings: [],
  sinceSeq: 0,
  events: [],
  streaming: true,
  webAuthnEnabled: false,
};

const el = {
  connDot: document.getElementById("conn-dot"),
  connMeta: document.getElementById("conn-meta"),
  repoDirInput: document.getElementById("repo-dir-input"),
  ringBadge: document.getElementById("ring-badge"),
  pairRingBtn: document.getElementById("pair-ring-btn"),
  webauthnToggle: document.getElementById("webauthn-toggle"),
  banner: document.getElementById("banner"),
  approvalsCount: document.getElementById("approvals-count"),
  approvalsList: document.getElementById("approvals-list"),
  refreshApprovalsBtn: document.getElementById("refresh-approvals-btn"),
  pendingCount: document.getElementById("pending-count"),
  pendingList: document.getElementById("pending-list"),
  outboxCount: document.getElementById("outbox-count"),
  outboxList: document.getElementById("outbox-list"),
  refreshPointaBtn: document.getElementById("refresh-pointa-btn"),
  eventsSeq: document.getElementById("events-seq"),
  eventsBoxFilter: document.getElementById("events-box-filter"),
  toggleStreamBtn: document.getElementById("toggle-stream-btn"),
  eventsTbody: document.getElementById("events-tbody"),
};

function showBanner(msg, kind = "ok") {
  el.banner.textContent = msg;
  el.banner.className = `banner ${kind}`;
}

function clearBanner() {
  el.banner.className = "banner hidden";
  el.banner.textContent = "";
}

async function apiFetch(path, opts = {}) {
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return data;
}

const ALLOWED_OUTBOX_STATUSES = new Set([
  "draft",
  "pending",
  "attempted",
  "unknown",
  "acked",
  "cancelled",
]);

const ALLOWED_EVENT_DECISIONS = new Set([
  "ALLOW",
  "PHANTOM_INJECT",
  "TAINT_BLOCK",
  "HOST_DENY",
  "APPROVAL_HOLD",
]);

function outboxStatusClass(status) {
  const s = String(status || "").toLowerCase();
  return ALLOWED_OUTBOX_STATUSES.has(s) ? `tag-${s}` : "tag-unknown";
}

function eventDecisionClass(decision) {
  const d = String(decision || "");
  return ALLOWED_EVENT_DECISIONS.has(d) ? `dec-${d}` : "";
}

function makeEl(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function truncateDigest(hex) {
  const s = String(hex || "").trim();
  if (!s) return "";
  return s.length > 16 ? `${s.slice(0, 16)}\u2026` : s;
}

function updateRingBadge() {
  if (!state.ringIdentity) {
    el.ringBadge.textContent = "Ring: unpaired (local key absent)";
    el.ringBadge.className = "badge";
    return;
  }
  const paired = state.enrolledRings.some((r) => r.ring_id === state.ringIdentity.ring_id);
  el.ringBadge.textContent = paired
    ? `Ring: ${state.ringIdentity.ring_id} (enrolled)`
    : `Ring: ${state.ringIdentity.ring_id} (not enrolled)`;
  el.ringBadge.className = paired ? "badge ok" : "badge";
}

async function refreshStatus() {
  try {
    const status = await apiFetch("/api/status");
    el.connDot.className = "brand-dot ok";
    const arch = status.architecture || {};
    el.connMeta.textContent = `${status.remote} | judge=${arch.judgeMode || "?"} | tls=1.3`;
    state.enrolledRings = Array.isArray(status.rings) ? status.rings : [];
    if (!state.repoDir && status.default_repo_dir) {
      state.repoDir = status.default_repo_dir;
      el.repoDirInput.value = state.repoDir;
    }
    state.ringIdentity = await getRingIdentity();
    updateRingBadge();
  } catch (err) {
    el.connDot.className = "brand-dot err";
    el.connMeta.textContent = `Disconnected: ${err.message}`;
  }
}

async function pairEdgeRing() {
  clearBanner();
  try {
    const rec = await getOrCreateRingKeypair("Browser Edge Ring");
    const identity = {
      ring_id: rec.ring_id,
      device_label: rec.device_label,
      public_key_hex: rec.public_key_hex,
    };
    await apiFetch("/api/rings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(identity),
    });
    state.ringIdentity = identity;
    await refreshStatus();
    showBanner(`Enrolled Edge Ring ${identity.ring_id}`, "ok");
  } catch (err) {
    showBanner(`Pair Edge Ring failed: ${err.message}`, "err");
  }
}

async function refreshApprovals() {
  try {
    const list = await apiFetch("/api/approvals");
    const items = Array.isArray(list) ? list : [];
    el.approvalsCount.textContent = String(items.length);
    el.approvalsList.replaceChildren();
    if (items.length === 0) {
      el.approvalsList.appendChild(makeEl("div", "empty", "No active egress holds."));
      return;
    }
    for (const item of items) {
      const card = makeEl("div", "card");
      const head = makeEl("div", "card-head");
      head.appendChild(makeEl("span", "mono", `${item.method} ${item.targetHost}${item.targetPath || ""}`));
      head.appendChild(makeEl("span", "mono", item.id));
      card.appendChild(head);

      const meta = makeEl("div", "meta-row");
      meta.appendChild(makeEl("span", "", `session: ${item.sessionID || "-"}`));
      meta.appendChild(makeEl("span", "", `reason: ${item.reason || "-"}`));
      card.appendChild(meta);

      const actions = makeEl("div", "card-actions");
      const approveBtn = makeEl("button", "btn btn-approve", "Approve");
      approveBtn.type = "button";
      approveBtn.addEventListener("click", () => decideApproval(item.id, true));

      const denyBtn = makeEl("button", "btn btn-deny", "Deny");
      denyBtn.type = "button";
      denyBtn.addEventListener("click", () => decideApproval(item.id, false));

      actions.appendChild(approveBtn);
      actions.appendChild(denyBtn);
      card.appendChild(actions);
      el.approvalsList.appendChild(card);
    }
  } catch (err) {
    el.approvalsList.replaceChildren(
      makeEl("div", "empty", err.status === 403 ? "Admin token required for /approvals." : `Error: ${err.message}`)
    );
  }
}

async function decideApproval(id, allow) {
  clearBanner();
  const action = allow ? "approve" : "deny";
  try {
    await apiFetch(`/api/approvals/${encodeURIComponent(id)}/${action}`, { method: "POST" });
    showBanner(`Approval ${id} ${allow ? "approved" : "denied"}.`, "ok");
    await refreshApprovals();
  } catch (err) {
    showBanner(`Failed to ${action} ${id}: ${err.message}`, "err");
  }
}

async function refreshPointA() {
  const repoParam = state.repoDir ? `?repoDir=${encodeURIComponent(state.repoDir)}` : "";
  await Promise.all([refreshPending(repoParam), refreshOutbox(repoParam)]);
}

async function refreshPending(repoParam) {
  try {
    const data = await apiFetch(`/api/pending${repoParam}`);
    const candidates = Array.isArray(data.candidates) ? data.candidates : [];
    el.pendingCount.textContent = String(candidates.length);
    el.pendingList.replaceChildren();
    if (candidates.length === 0) {
      el.pendingList.appendChild(makeEl("div", "empty", "No verified candidates awaiting Ring Seal."));
      return;
    }
    for (const cand of candidates) {
      const proof = cand.proof || {};
      const brief = proof.brief || {};
      const card = makeEl("div", "card");

      const head = makeEl("div", "card-head");
      head.appendChild(makeEl("span", "mono", `branch=${cand.branch_id} goal=${cand.goal_id}`));
      head.appendChild(makeEl("span", "status-tag tag-draft", `taint=${brief.taint_level ?? 0}`));
      card.appendChild(head);

      const meta = makeEl("div", "meta-row");
      meta.appendChild(makeEl("span", "mono", `files: ${(brief.files_changed || []).join(", ") || "none"}`));
      meta.appendChild(makeEl("span", "mono", `display_digest: ${brief.display_digest || "-"}`));
      if (proof.goal_id) {
        meta.appendChild(makeEl("span", "mono", `proof.goal_id: ${proof.goal_id}`));
      }
      if (proof.goal_digest) {
        meta.appendChild(makeEl("span", "mono", `goal_digest: ${truncateDigest(proof.goal_digest)}`));
      }
      if (proof.rule_suite_digest) {
        meta.appendChild(makeEl("span", "mono", `rule_suite_digest: ${truncateDigest(proof.rule_suite_digest)}`));
      }
      card.appendChild(meta);

      const previews = Array.isArray(brief.draft_previews) ? brief.draft_previews : [];
      if (previews.length > 0) {
        card.appendChild(makeEl("pre", "preview", previews.join("\n---\n")));
      }

      const actions = makeEl("div", "card-actions");
      const sealBtn = makeEl("button", "btn btn-seal", "Sign & Release across Point-A (Ring Seal)");
      sealBtn.type = "button";
      sealBtn.addEventListener("click", () => sealAndCollapse(cand));
      actions.appendChild(sealBtn);
      card.appendChild(actions);
      el.pendingList.appendChild(card);
    }
  } catch (err) {
    el.pendingList.replaceChildren(makeEl("div", "empty", `Pending unavailable: ${err.message}`));
  }
}

async function sealAndCollapse(cand) {
  clearBanner();
  try {
    if (!state.ringIdentity) {
      throw new Error("Pair Edge Ring before signing a Ring Seal");
    }
    if (state.webAuthnEnabled) {
      await verifyWebAuthnPresence();
    }
    const seal = await signRingSeal({
      identity: state.ringIdentity,
      proof: cand.proof,
    });
    const res = await apiFetch("/api/collapse", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        repo_dir: state.repoDir,
        branch_id: cand.branch_id,
        seal,
      }),
    });
    showBanner(`Collapsed ${cand.branch_id}: tx=${res.tx_id} rev=${res.new_revision}`, "ok");
    await refreshPointA();
  } catch (err) {
    showBanner(`Ring Seal collapse failed: ${err.message}`, "err");
  }
}

async function refreshOutbox(repoParam) {
  if (!state.repoDir) {
    el.outboxCount.textContent = "0";
    el.outboxList.replaceChildren(makeEl("div", "empty", "Set RepoDir above to inspect outbox."));
    return;
  }
  try {
    const data = await apiFetch(`/api/outbox${repoParam}`);
    const items = Array.isArray(data.items) ? data.items : [];
    const proxyStaged = Array.isArray(data.proxy_staged) ? data.proxy_staged : [];
    el.outboxCount.textContent = String(items.length + proxyStaged.length);
    el.outboxList.replaceChildren();

    if (items.length === 0 && proxyStaged.length === 0) {
      el.outboxList.appendChild(makeEl("div", "empty", "Outbox is empty."));
      return;
    }

    for (const it of items) {
      const status = String(it.status || "").toLowerCase();
      const card = makeEl("div", "card");
      const head = makeEl("div", "card-head");
      head.appendChild(makeEl("span", "mono", `[${it.connector}] ${it.operation} -> ${it.target}`));
      head.appendChild(makeEl("span", `status-tag ${outboxStatusClass(status)}`, status || "unknown"));
      card.appendChild(head);

      const meta = makeEl("div", "meta-row");
      meta.appendChild(makeEl("span", "mono", `id=${it.id}`));
      meta.appendChild(makeEl("span", "mono", `box=${it.box_id}`));
      meta.appendChild(makeEl("span", "mono", `sha256=${it.payload_sha256}`));
      if (it.tx_id) meta.appendChild(makeEl("span", "mono", `tx=${it.tx_id}`));
      card.appendChild(meta);

      if (it.preview) {
        card.appendChild(makeEl("pre", "preview", it.preview));
      }

      if (status === "unknown") {
        card.appendChild(
          makeEl("div", "fail-closed-note", "FAIL-CLOSED (Manual Audit Required) — automatic retry disabled.")
        );
      } else if (status === "draft" || status === "pending") {
        const actions = makeEl("div", "card-actions");
        if (status === "draft") {
          const cancelBtn = makeEl("button", "btn btn-deny", "Cancel");
          cancelBtn.type = "button";
          cancelBtn.addEventListener("click", () => cancelOutboxItem(it.id));
          actions.appendChild(cancelBtn);
        }
        if (status === "pending") {
          const retryBtn = makeEl("button", "btn btn-primary", "Retry Dispatch");
          retryBtn.type = "button";
          retryBtn.addEventListener("click", () => dispatchOutboxItem(it));
          actions.appendChild(retryBtn);
        }
        card.appendChild(actions);
      }
      el.outboxList.appendChild(card);
    }

    for (const ps of proxyStaged) {
      const card = makeEl("div", "card");
      const head = makeEl("div", "card-head");
      head.appendChild(
        makeEl("span", "mono", `[proxy:${ps.driver || "box"}] ${ps.method} ${ps.target_host}${ps.target_path || ""}`)
      );
      head.appendChild(makeEl("span", "status-tag tag-draft", "proxy_staged"));
      card.appendChild(head);

      const meta = makeEl("div", "meta-row");
      meta.appendChild(makeEl("span", "mono", `id=${ps.id}`));
      meta.appendChild(makeEl("span", "mono", `box=${ps.box_id}`));
      meta.appendChild(makeEl("span", "mono", `sha256=${ps.payload_sha256}`));
      card.appendChild(meta);

      const actions = makeEl("div", "card-actions");
      const cancelBtn = makeEl("button", "btn btn-deny", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", () => cancelOutboxItem(ps.id));
      actions.appendChild(cancelBtn);
      card.appendChild(actions);

      el.outboxList.appendChild(card);
    }
  } catch (err) {
    el.outboxList.replaceChildren(makeEl("div", "empty", `Outbox error: ${err.message}`));
  }
}

async function cancelOutboxItem(actionId) {
  clearBanner();
  try {
    await apiFetch("/api/outbox/cancel", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ repo_dir: state.repoDir, action_id: actionId }),
    });
    showBanner(`Cancelled outbox action ${actionId}.`, "ok");
    await refreshPointA();
  } catch (err) {
    showBanner(`Cancel failed: ${err.message}`, "err");
  }
}

async function dispatchOutboxItem(item) {
  clearBanner();
  try {
    const res = await apiFetch("/api/outbox/dispatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        repo_dir: state.repoDir,
        tx_id: item.tx_id || "",
        action_id: item.id,
      }),
    });
    showBanner(`Dispatched ${item.id}: rev=${res.new_revision}`, "ok");
    await refreshPointA();
  } catch (err) {
    showBanner(`Dispatch failed: ${err.message}`, "err");
  }
}

async function pollEvents() {
  if (!state.streaming) return;
  try {
    const boxId = el.eventsBoxFilter.value.trim();
    const params = new URLSearchParams();
    params.set("limit", "100");
    if (state.sinceSeq > 0) params.set("since_seq", String(state.sinceSeq));
    if (boxId) params.set("box_id", boxId);

    const data = await apiFetch(`/api/events?${params.toString()}`);
    if (typeof data.next_seq === "number" && data.next_seq > state.sinceSeq) {
      state.sinceSeq = data.next_seq;
      el.eventsSeq.textContent = `seq ${state.sinceSeq}`;
    }
    const newEvts = Array.isArray(data.events) ? data.events : [];
    if (newEvts.length > 0) {
      state.events = [...newEvts.reverse(), ...state.events].slice(0, 200);
      renderEvents();
    }
  } catch (err) {
    if (err.status === 403) {
      el.eventsTbody.replaceChildren();
      const tr = makeEl("tr");
      const td = makeEl("td", "empty", "Admin token required for /v2/gate/events.");
      td.colSpan = 8;
      tr.appendChild(td);
      el.eventsTbody.appendChild(tr);
    }
  }
}

function renderEvents() {
  el.eventsTbody.replaceChildren();
  if (state.events.length === 0) {
    const tr = makeEl("tr");
    const td = makeEl("td", "empty", "No gate events yet.");
    td.colSpan = 8;
    tr.appendChild(td);
    el.eventsTbody.appendChild(tr);
    return;
  }
  for (const ev of state.events) {
    const tr = makeEl("tr");
    tr.appendChild(makeEl("td", "mono", ev.seq));
    tr.appendChild(makeEl("td", "mono", ev.timestamp));
    tr.appendChild(makeEl("td", "mono", ev.box_id));
    tr.appendChild(makeEl("td", "mono", ev.method));
    tr.appendChild(makeEl("td", "mono", ev.host));
    tr.appendChild(makeEl("td", "mono", ev.taint_level));
    const decTd = makeEl("td");
    decTd.appendChild(makeEl("span", `status-tag ${eventDecisionClass(ev.decision)}`.trim(), ev.decision));
    tr.appendChild(decTd);
    tr.appendChild(makeEl("td", "", ev.reason));
    el.eventsTbody.appendChild(tr);
  }
}

function initWebAuthnToggle() {
  const status = getWebAuthnStatus();
  if (!status.supported) {
    el.webauthnToggle.disabled = true;
    return;
  }
  el.webauthnToggle.checked = status.registered;
  state.webAuthnEnabled = status.registered;
  el.webauthnToggle.addEventListener("change", async () => {
    if (el.webauthnToggle.checked) {
      try {
        const ringId = state.ringIdentity ? state.ringIdentity.ring_id : "edge-ring";
        await registerWebAuthnGuard(ringId);
        state.webAuthnEnabled = true;
        showBanner("WebAuthn user-presence gate enabled for Ring Seals.", "ok");
      } catch (err) {
        el.webauthnToggle.checked = false;
        state.webAuthnEnabled = false;
        showBanner(`WebAuthn setup failed: ${err.message}`, "err");
      }
    } else {
      state.webAuthnEnabled = false;
    }
  });
}

el.pairRingBtn.addEventListener("click", pairEdgeRing);
el.refreshApprovalsBtn.addEventListener("click", refreshApprovals);
el.refreshPointaBtn.addEventListener("click", refreshPointA);
el.repoDirInput.addEventListener("change", () => {
  state.repoDir = el.repoDirInput.value.trim();
  refreshPointA();
});
el.eventsBoxFilter.addEventListener("change", () => {
  state.sinceSeq = 0;
  state.events = [];
  pollEvents();
});
el.toggleStreamBtn.addEventListener("click", () => {
  state.streaming = !state.streaming;
  el.toggleStreamBtn.textContent = state.streaming ? "Pause Stream" : "Resume Stream";
  if (state.streaming) pollEvents();
});

async function boot() {
  initWebAuthnToggle();
  await refreshStatus();
  await Promise.all([refreshApprovals(), refreshPointA(), pollEvents()]);
  setInterval(refreshApprovals, 2500);
  setInterval(pollEvents, 2000);
  setInterval(refreshPointA, 5000);
}

boot();
