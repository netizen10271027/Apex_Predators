"use strict";

/* ══════════ تنظیمات ══════════
   INVITE_CODE : کد دعوت گروه (فقط با این کد می‌شود ثبت‌نام کرد). حتماً عوضش کن.
   FIREBASE_URL: آدرس Realtime Database فایربیس، مثلاً
                 "https://apex-predators-default-rtdb.firebaseio.com"
                 اگر خالی بماند، داده‌ها فقط روی همین مرورگر ذخیره می‌شوند (حالت آزمایشی). */
const CONFIG = {
  INVITE_CODE: "APEX2026",
  FIREBASE_URL: "",
};

/* ══════════ ابزارها ══════════ */
const $ = (s, el = document) => el.querySelector(s);
const esc = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const faTime = (ts) => new Date(ts).toLocaleTimeString("fa-IR", { hour: "2-digit", minute: "2-digit" });
const faDay = (ts) => new Date(ts).toLocaleDateString("fa-IR", { month: "long", day: "numeric" });
const sameDay = (a, b) => new Date(a).toDateString() === new Date(b).toDateString();
const COLORS = ["#C4B5FD", "#F0ABFC", "#A5B4FC", "#FBCFE8", "#D8B4FE", "#93C5FD"];
const colorFor = (s) => COLORS[[...s].reduce((a, c) => a + c.charCodeAt(0), 0) % COLORS.length];
const toArr = (v) => (Array.isArray(v) ? v.filter(Boolean) : v ? Object.values(v) : []);

/* ══════════ پایگاه داده ══════════ */
const LOCAL_KEY = "apex_db_v1";
const localDB = {
  read() {
    try { return JSON.parse(localStorage.getItem(LOCAL_KEY)) || {}; } catch (e) { return {}; }
  },
  async get(path) {
    let n = this.read();
    for (const p of path.split("/")) {
      if (n == null || typeof n !== "object") return null;
      n = n[p];
    }
    return n === undefined ? null : n;
  },
  async set(path, val) {
    const root = this.read();
    const parts = path.split("/");
    let n = root;
    parts.slice(0, -1).forEach((p) => {
      if (typeof n[p] !== "object" || n[p] === null) n[p] = {};
      n = n[p];
    });
    n[parts[parts.length - 1]] = val;
    localStorage.setItem(LOCAL_KEY, JSON.stringify(root));
    return true;
  },
};

const remoteDB = {
  base: (CONFIG.FIREBASE_URL || "").replace(/\/+$/, ""),
  async get(path, query = "") {
    const r = await fetch(`${this.base}/${path}.json${query}`);
    if (!r.ok) throw new Error("خطای شبکه " + r.status);
    return r.json();
  },
  async set(path, val) {
    const r = await fetch(`${this.base}/${path}.json`, { method: "PUT", body: JSON.stringify(val) });
    if (!r.ok) throw new Error("خطای شبکه " + r.status);
    return true;
  },
};

const DB = CONFIG.FIREBASE_URL ? remoteDB : localDB;
const MSG_QUERY = CONFIG.FIREBASE_URL ? '?orderBy="$key"&limitToLast=150' : "";

/* ══════════ رمزنگاری ══════════ */
async function hashPw(pw, salt) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode(salt), iterations: 100000, hash: "SHA-256" }, key, 256);
  return [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
const randSalt = () => [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");

/* ══════════ وضعیت ══════════ */
const ALL = "g_all";
const state = {
  me: null, users: {}, groups: {}, last: {},
  active: null, msgs: [], pending: {}, lastRead: {}, search: "",
};
const dmId = (a, b) => "d_" + [a, b].sort().join("~");

/* ══════════ ورود / ثبت‌نام ══════════ */
let mode = "login";
function setMode(m) {
  mode = m;
  $("#tab-login").classList.toggle("on", m === "login");
  $("#tab-signup").classList.toggle("on", m === "signup");
  $("#row-name").hidden = m !== "signup";
  $("#row-code").hidden = m !== "signup";
  $("#auth-btn").textContent = m === "login" ? "ورود" : "ساخت حساب";
  $("#f-pass").autocomplete = m === "login" ? "current-password" : "new-password";
  $("#auth-err").textContent = "";
}

async function submitAuth() {
  const err = (t) => ($("#auth-err").textContent = t);
  err("");
  if (!window.crypto || !crypto.subtle) return err("این مرورگر یا آدرس صفحه رمزنگاری را پشتیبانی نمی‌کند. سایت باید روی https باز شود.");
  const u = $("#f-user").value.trim().toLowerCase();
  const pw = $("#f-pass").value;
  if (!/^[a-z0-9_]{3,20}$/.test(u)) return err("نام کاربری باید ۳ تا ۲۰ حرف انگلیسی، عدد یا _ باشد.");
  if (pw.length < 6) return err("رمز عبور باید حداقل ۶ کاراکتر باشد.");

  const btn = $("#auth-btn");
  btn.disabled = true;
  try {
    if (mode === "signup") {
      if ($("#f-code").value.trim() !== CONFIG.INVITE_CODE) return err("کد دعوت اشتباه است.");
      const name = $("#f-name").value.trim();
      if (!name) return err("نام نمایشی را وارد کن.");
      if (await DB.get("users/" + u)) return err("این نام کاربری قبلاً گرفته شده.");
      const salt = randSalt();
      await DB.set("creds/" + u, { salt, hash: await hashPw(pw, salt) });
      await DB.set("users/" + u, { username: u, name, created: Date.now() });
      enter(u);
    } else {
      const cred = await DB.get("creds/" + u);
      if (!cred || (await hashPw(pw, cred.salt)) !== cred.hash) return err("نام کاربری یا رمز عبور اشتباه است.");
      enter(u);
    }
  } catch (e) {
    err("ارتباط با سرور برقرار نشد: " + e.message);
  } finally {
    btn.disabled = false;
  }
}

/* ══════════ ورود به برنامه ══════════ */
let timer = null;
function enter(u) {
  state.me = u;
  localStorage.setItem("apex_session", u);
  try { state.lastRead = JSON.parse(localStorage.getItem("apex_read_" + u)) || {}; } catch (e) { state.lastRead = {}; }
  $("#auth").hidden = true;
  $("#app").hidden = false;
  $("#f-pass").value = "";
  poll();
  clearInterval(timer);
  timer = setInterval(poll, 3000);
}

function logout() {
  clearInterval(timer);
  localStorage.removeItem("apex_session");
  Object.assign(state, { me: null, active: null, msgs: [], pending: {} });
  $("#app").hidden = true;
  $("#auth").hidden = false;
  $("#app").classList.remove("chat-open");
}

/* ══════════ همگام‌سازی ══════════ */
async function poll() {
  if (!state.me) return;
  try {
    const [u, g, l] = await Promise.all([DB.get("users"), DB.get("groups"), DB.get("last")]);
    state.users = u || {};
    state.groups = g || {};
    state.last = l || {};
    if (state.active) setMsgs(await DB.get("msgs/" + state.active, MSG_QUERY));
    renderSide();
    renderHeader();
    markRead();
  } catch (e) { /* خطای موقت شبکه؛ دور بعد دوباره تلاش می‌شود */ }
}

function myGroups() {
  return Object.values(state.groups).filter((g) => toArr(g.members).includes(state.me));
}

function chatInfo(id) {
  if (id === ALL) return { title: "لانه", sub: `${Object.keys(state.users).length} عضو · همه‌ی اعضا`, group: true, members: Object.keys(state.users) };
  if (id.startsWith("g_")) {
    const g = state.groups[id.slice(2)];
    if (!g) return { title: "گروه", sub: "", group: true, members: [] };
    const members = toArr(g.members);
    return { title: g.name, sub: `${members.length} عضو`, group: true, meta: g, members };
  }
  const other = id.slice(2).split("~").find((x) => x !== state.me) || state.me;
  const p = state.users[other];
  return { title: p ? p.name : other, sub: "@" + other, uid: other };
}

/* ══════════ نمایش ══════════ */
function avatarHTML(c, cls = "") {
  if (c.group) return `<div class="avatar group ${cls}"><img src="wolf.svg" alt=""></div>`;
  return `<div class="avatar ${cls}" style="background:${colorFor(c.uid)}">${esc((c.title || "?").trim().charAt(0))}</div>`;
}

function hasNew(id) {
  const l = state.last[id];
  return !!(l && l.from !== state.me && l.ts > (state.lastRead[id] || 0) && state.active !== id);
}

function rowHTML(c) {
  const l = state.last[c.id];
  return `<button type="button" class="row ${state.active === c.id ? "on" : ""}" data-chat="${esc(c.id)}">
    ${avatarHTML(c)}
    <div class="row-main">
      <div class="row-top"><span class="row-title">${esc(c.title)}</span>${l ? `<span class="row-time">${faTime(l.ts)}</span>` : ""}</div>
      <div class="row-sub"><span>${esc(c.sub)}</span>${hasNew(c.id) ? '<span class="badge">جدید</span>' : ""}</div>
    </div></button>`;
}

function renderSide() {
  const q = state.search.trim().toLowerCase();
  const ts = (id) => (state.last[id] ? state.last[id].ts : 0);
  const groups = [{ id: ALL, title: "لانه", sub: "همه‌ی اعضا", group: true }]
    .concat(myGroups().map((g) => ({ id: "g_" + g.id, title: g.name, sub: `${toArr(g.members).length} عضو`, group: true })))
    .filter((c) => !q || c.title.toLowerCase().includes(q))
    .sort((a, b) => (a.id === ALL ? -1 : b.id === ALL ? 1 : ts(b.id) - ts(a.id)));
  const people = Object.keys(state.users)
    .filter((u) => u !== state.me)
    .map((u) => ({ id: dmId(state.me, u), uid: u, title: state.users[u].name, sub: "@" + u }))
    .filter((c) => !q || c.title.toLowerCase().includes(q) || c.uid.includes(q))
    .sort((a, b) => ts(b.id) - ts(a.id));

  $("#list").innerHTML =
    `<div class="sec">گروه‌ها</div>` + groups.map(rowHTML).join("") +
    `<div class="sec">اعضا</div>` +
    (people.length ? people.map(rowHTML).join("") : `<div class="empty-s">هنوز عضو دیگری ثبت‌نام نکرده. کد دعوت را برای بقیه بفرست.</div>`);

  const meP = state.users[state.me];
  const name = meP ? meP.name : state.me;
  $("#me-name").textContent = name;
  $("#me-user").textContent = "@" + state.me;
  $("#me-av").style.background = colorFor(state.me);
  $("#me-av").textContent = name.trim().charAt(0);
}

function renderHeader() {
  if (!state.active) return;
  const c = chatInfo(state.active);
  $("#ch-title").textContent = c.title;
  $("#ch-sub").textContent = c.sub;
  $("#btn-members").hidden = !c.group;
  const av = $("#ch-av");
  av.className = "avatar" + (c.group ? " group" : "");
  av.style.background = c.group ? "" : colorFor(c.uid);
  av.innerHTML = c.group ? '<img src="wolf.svg" alt="">' : esc(c.title.trim().charAt(0));
}

let lastSig = "";
function setMsgs(obj) {
  const server = Object.entries(obj || {}).map(([k, v]) => ({ ...v, k })).sort((a, b) => (a.k < b.k ? -1 : 1));
  const have = new Set(server.map((m) => m.k));
  Object.keys(state.pending).forEach((k) => have.has(k) && delete state.pending[k]);
  state.msgs = server.concat(Object.values(state.pending)).sort((a, b) => (a.k < b.k ? -1 : 1));
  renderMsgs();
}

function renderMsgs(forceScroll = false) {
  const box = $("#msgs");
  const sig = state.active + "|" + state.msgs.length + "|" + (state.msgs.length ? state.msgs[state.msgs.length - 1].k : "");
  if (sig === lastSig && !forceScroll) return;
  const newChat = !lastSig.startsWith(state.active + "|");
  lastSig = sig;
  const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 120;
  const isGroup = chatInfo(state.active).group;

  if (!state.msgs.length) {
    box.innerHTML = '<div class="empty-c">هنوز پیامی نیست. اولین پیام را تو بفرست.</div>';
    return;
  }
  box.innerHTML = state.msgs.map((m, i) => {
    const mine = m.from === state.me;
    const prev = state.msgs[i - 1];
    const newDay = !prev || !sameDay(prev.ts, m.ts);
    const showName = isGroup && !mine && (!prev || prev.from !== m.from || newDay);
    const sender = state.users[m.from] ? state.users[m.from].name : m.from;
    return (newDay ? `<div class="day"><span>${faDay(m.ts)}</span></div>` : "") +
      `<div class="bub-row ${mine ? "mine" : "theirs"}"><div class="bub">` +
      (showName ? `<div class="bub-name">${esc(sender)}</div>` : "") +
      `<div class="bub-text">${esc(m.text)}</div><div class="bub-time">${faTime(m.ts)}</div></div></div>`;
  }).join("");
  if (nearBottom || newChat || forceScroll) box.scrollTop = box.scrollHeight;
}

function markRead() {
  const id = state.active;
  const l = id && state.last[id];
  if (l && l.ts > (state.lastRead[id] || 0)) {
    state.lastRead[id] = l.ts;
    localStorage.setItem("apex_read_" + state.me, JSON.stringify(state.lastRead));
  }
}

/* ══════════ گفتگو ══════════ */
function openChat(id) {
  state.active = id;
  state.msgs = [];
  state.pending = {};
  lastSig = "";
  $("#welcome").hidden = true;
  $("#chat-view").hidden = false;
  $("#app").classList.add("chat-open");
  renderHeader();
  renderSide();
  $("#msgs").innerHTML = "";
  DB.get("msgs/" + id, MSG_QUERY).then((m) => { if (state.active === id) { setMsgs(m); markRead(); renderSide(); } }).catch(() => {});
}

function closeChat() {
  state.active = null;
  $("#chat-view").hidden = true;
  $("#welcome").hidden = false;
  $("#app").classList.remove("chat-open");
  renderSide();
}

async function sendMsg() {
  const input = $("#input");
  const text = input.value.trim();
  if (!text || !state.active) return;
  input.value = "";
  $("#btn-send").disabled = true;
  input.style.height = "auto";

  const chat = state.active;
  const ts = Date.now();
  const k = String(ts).padStart(13, "0") + "-" + Math.random().toString(36).slice(2, 6);
  const msg = { k, from: state.me, text, ts };
  state.pending[k] = msg;
  state.msgs.push(msg);
  renderMsgs(true);
  try {
    await DB.set(`msgs/${chat}/${k}`, { from: state.me, text, ts });
    await DB.set(`last/${chat}`, { ts, from: state.me });
    state.last[chat] = { ts, from: state.me };
    state.lastRead[chat] = ts;
    renderSide();
  } catch (e) {
    delete state.pending[k];
    state.msgs = state.msgs.filter((m) => m.k !== k);
    renderMsgs(true);
    alert("ارسال پیام ناموفق بود. اتصال اینترنت را بررسی کن.");
  }
}

/* ══════════ مودال‌ها ══════════ */
function openModal(html) {
  $("#modal").innerHTML = html;
  $("#overlay").hidden = false;
}
function closeModal() {
  $("#overlay").hidden = true;
  $("#modal").innerHTML = "";
}

function pickRow(u, extra = "") {
  const p = state.users[u] || { name: u };
  return `<button type="button" class="pick-row" data-u="${esc(u)}">
    <div class="avatar" style="background:${colorFor(u)}">${esc(p.name.trim().charAt(0))}</div>
    <span class="nm">${esc(p.name)}</span>${extra}</button>`;
}

function newGroupModal() {
  const others = Object.keys(state.users).filter((u) => u !== state.me);
  openModal(`<h3>گروه جدید</h3>
    <label for="g-name">نام گروه</label><input id="g-name" maxlength="40">
    <label>اعضا</label>
    <div class="pick" id="g-pick">${others.length ? others.map((u) => pickRow(u, '<span class="check"></span>')).join("") : '<div class="empty-s">عضو دیگری وجود ندارد.</div>'}</div>
    <div class="modal-actions"><button type="button" class="text-btn" data-close>انصراف</button>
    <button type="button" class="primary sm" id="g-create" disabled>ساخت گروه</button></div>`);

  const sel = new Set();
  const update = () => ($("#g-create").disabled = !$("#g-name").value.trim() || sel.size === 0);
  $("#g-name").addEventListener("input", update);
  $("#g-name").focus();
  $("#g-pick").addEventListener("click", (e) => {
    const row = e.target.closest(".pick-row");
    if (!row) return;
    const u = row.dataset.u;
    sel.has(u) ? sel.delete(u) : sel.add(u);
    row.classList.toggle("on", sel.has(u));
    $(".check", row).textContent = sel.has(u) ? "✓" : "";
    update();
  });
  $("#g-create").addEventListener("click", async () => {
    const id = Math.random().toString(36).slice(2, 8) + Date.now().toString(36).slice(-3);
    const meta = { id, name: $("#g-name").value.trim(), owner: state.me, members: [state.me, ...sel], created: Date.now() };
    try {
      await DB.set("groups/" + id, meta);
      state.groups[id] = meta;
      closeModal();
      openChat("g_" + id);
    } catch (e) {
      alert("ساخت گروه ناموفق بود.");
    }
  });
}

function membersModal() {
  const c = chatInfo(state.active);
  const isOwner = c.meta && c.meta.owner === state.me;
  const addable = isOwner ? Object.keys(state.users).filter((u) => !c.members.includes(u)) : [];
  openModal(`<h3>${esc(c.title)}</h3>
    <label>اعضا (${c.members.length.toLocaleString("fa-IR")})</label>
    <div class="pick">${c.members.map((u) => pickRow(u, c.meta && c.meta.owner === u ? '<span class="tag">سازنده</span>' : "").replace("pick-row", "pick-row static")).join("")}</div>
    ${addable.length ? `<label>افزودن عضو</label><div class="pick" id="m-add">${addable.map((u) => pickRow(u, '<span class="check">+</span>')).join("")}</div>` : ""}
    <div class="modal-actions"><button type="button" class="primary sm" data-close>بستن</button></div>`);
  const add = $("#m-add");
  if (add) add.addEventListener("click", async (e) => {
    const row = e.target.closest(".pick-row");
    if (!row) return;
    const g = c.meta;
    const next = { ...g, members: [...c.members, row.dataset.u] };
    try {
      await DB.set("groups/" + g.id, next);
      state.groups[g.id] = next;
      renderHeader();
      membersModal();
    } catch (err) { alert("افزودن عضو ناموفق بود."); }
  });
}

/* ══════════ رویدادها ══════════ */
$("#tab-login").onclick = () => setMode("login");
$("#tab-signup").onclick = () => setMode("signup");
$("#auth-btn").onclick = submitAuth;
["f-user", "f-name", "f-pass", "f-code"].forEach((id) =>
  $("#" + id).addEventListener("keydown", (e) => e.key === "Enter" && submitAuth()));

$("#btn-logout").onclick = logout;
$("#btn-new").onclick = newGroupModal;
$("#btn-back").onclick = closeChat;
$("#btn-members").onclick = membersModal;
$("#btn-send").onclick = sendMsg;
$("#search").addEventListener("input", (e) => { state.search = e.target.value; renderSide(); });
$("#list").addEventListener("click", (e) => {
  const row = e.target.closest("[data-chat]");
  if (row) openChat(row.dataset.chat);
});
$("#overlay").addEventListener("click", (e) => {
  if (e.target.id === "overlay" || e.target.closest("[data-close]")) closeModal();
});
document.addEventListener("keydown", (e) => e.key === "Escape" && closeModal());

const input = $("#input");
input.addEventListener("input", () => {
  $("#btn-send").disabled = !input.value.trim();
  input.style.height = "auto";
  input.style.height = Math.min(input.scrollHeight, 120) + "px";
});
input.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey && window.innerWidth > 760) {
    e.preventDefault();
    sendMsg();
  }
});

/* ══════════ شروع ══════════ */
(function init() {
  if (!CONFIG.FIREBASE_URL) {
    const b = $("#mode-banner");
    b.hidden = false;
    b.textContent = "نسخه‌ی آزمایشی: داده‌ها فقط روی همین مرورگر ذخیره می‌شوند و بین افراد مشترک نیستند.";
    document.body.style.paddingTop = "30px";
  }
  setMode("login");
  const s = localStorage.getItem("apex_session");
  if (s) DB.get("users/" + s).then((p) => p && enter(s)).catch(() => {});
})();
