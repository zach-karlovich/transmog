// transmog page. No framework: one state object, one render function per
// region, live updates from /api/events.
"use strict";

(function () {
  const boot = JSON.parse(document.getElementById("boot").textContent);

  // Headings per check category, from the server (checks.SectionTitles),
  // so the page and the terminal group the same way.
  const SECTIONS = boot.sections || {};
  const RANK = { skip: 0, pass: 1, warn: 2, fail: 3 };
  const ABOUT = boot.about || {};
  // Plain names per check (checks.Names); the ID stays in the detail.
  const NAMES = boot.names || {};
  const nameOf = (id) => NAMES[id] || (/^svc-/.test(id) ? "Service: " + id.slice(4) : id);
  const MARKS = { pass: "✓", warn: "!", fail: "✗", skip: "–" };
  // What each glyph means, for screen readers.
  const MARK_WORDS = { pass: "passed", warn: "needs a look", fail: "failed", skip: "skipped", pending: "checking" };
  const STRIP_RUNS = 96; // slots per strip, newest at the right
  const TICK_W = 3;
  const STRIP_H = 14;
  const INTERVAL_S = boot.interval_s || 900;
  const WINDOW_MS = STRIP_RUNS * INTERVAL_S * 1000; // a strip spans this much time
  const SPEED_MARKS = boot.speed_marks || {};

  // The checks that best sum up each section when it is folded, in order,
  // by check category (headings are copy and may change).
  const KEY_CHECKS = {
    connection: ["captive-portal", "clock"],
    network: ["on-router"],
    tunnel: ["client-tunnel"],
    egress: ["lan-leak", "egress-ipv4", "fail-closed"],
    dns: ["dns-sinkhole", "dns-resolver"],
    tailnet: ["plex-identity", "acl-blocked"],
    router: ["wan-exposure", "wan-identity"],
  };

  const state = {
    latest: boot.latest,          // newest stored report
    history: boot.history || [],  // summaries, oldest first
    speed: boot.speed_history || [], // speed tests, oldest first
    live: boot.state,             // run in flight
    intent: boot.intent || null,  // what the router is set to do now (router only)
    selected: null,               // run id being inspected, null = latest
    selectedReport: null,
    open: new Set(),              // check ids whose detail is toggled by hand
    openGroups: new Set(),        // section titles expanded by hand
    journal: boot.journal || [],  // recent changes, oldest first
    journalAll: false,
    configured: null,             // anything set beyond the defaults; null until known
    message: "",
    error: false,
  };

  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
  const SVG = "http://www.w3.org/2000/svg";
  const svg = (tag, attrs) => {
    const e = document.createElementNS(SVG, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    return e;
  };
  const titled = (node, text) => {
    const t = svg("title", {});
    t.textContent = text;
    node.appendChild(t);
    return node;
  };
  const reducedMotion = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
  // A status glyph, with its meaning in words for screen readers.
  function markEl(status) {
    const m = el("span", "mark");
    if (!MARKS[status] && status !== "pending") return m;
    m.appendChild(el("span", null, status === "pending" ? "·" : MARKS[status])).setAttribute("aria-hidden", "true");
    m.appendChild(el("span", "vh", MARK_WORDS[status]));
    return m;
  }
  // A text button for a row: no chrome, keyboard and screen reader ready.
  function rowButton(onClick, expanded) {
    const b = el("button", "rowbtn");
    b.type = "button";
    if (expanded !== undefined) b.setAttribute("aria-expanded", expanded ? "true" : "false");
    b.addEventListener("click", (e) => { e.stopPropagation(); onClick(); });
    return b;
  }

  // ---- time -------------------------------------------------------------

  function ago(iso) {
    const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
    if (s < 45) return "just now";
    if (s < 90) return "a minute ago";
    if (s < 3600) return Math.round(s / 60) + " min ago";
    if (s < 5400) return "an hour ago";
    if (s < 86400) return Math.round(s / 3600) + " h ago";
    return dayClock(iso);
  }
  // A span for people, to the two largest units: "1 d 14 h", "6 h 12 min".
  function duration(secs) {
    const d = Math.floor(secs / 86400), h = Math.floor(secs / 3600) % 24, m = Math.floor(secs / 60) % 60;
    if (d) return d + " d " + h + " h";
    if (h) return h + " h " + m + " min";
    return m + " min";
  }
  const clock = (iso) => new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  const dayClock = (iso) => new Date(iso).toLocaleString([], {
    weekday: "short", hour: "2-digit", minute: "2-digit",
  });
  const day = (iso) => new Date(iso).toLocaleDateString([], { weekday: "short" });
  const secs = (ms) => (ms < 10000 ? (ms / 1000).toFixed(1) : Math.round(ms / 1000)) + " s";

  // ---- what to show -----------------------------------------------------

  // The report the page describes: a selected past run, otherwise the
  // newest one with any live results laid over it.
  function shownReport() {
    if (state.selected && state.selectedReport) return state.selectedReport;
    return state.latest;
  }

  function running() {
    return state.live && state.live.running ? state.live : null;
  }

  function shownResults() {
    const base = shownReport();
    const byId = new Map((base ? base.results : []).map((r) => [r.id, r]));
    const live = running() && !state.selected ? state.live : null;
    if (!live || !live.ids || !live.ids.length) {
      return (base ? base.results : []).map((r) => ({ ...r, pending: false }));
    }
    const done = new Map((live.done || []).map((r) => [r.id, r]));
    return live.ids.map((id) => {
      if (done.has(id)) return { ...done.get(id), pending: false };
      const prev = byId.get(id);
      return prev ? { ...prev, pending: true } : { id, category: "", status: "skip", value: "", pending: true };
    });
  }

  const resultOf = (report, id) => report && report.results.find((r) => r.id === id);

  // ---- verdict ----------------------------------------------------------

  // The verdict and the router's security posture are decided in Go
  // (Report.Verdict) and arrive with each report, so the page and the
  // terminal never disagree. The page only renders them. A report without
  // them (from an older version) gets a neutral line, never a guess.
  const isHealth = (r) => r.impact === "health";
  const verdictOf = (report) => (report && report.verdict && report.verdict.title ? report.verdict : null);
  const postureOf = (report) => (report && report.posture && report.posture.title ? report.posture : null);
  const trimDot = (s) => String(s || "").replace(/\.$/, "");

  // Health problems (a service down, slow DNS) have their own block and
  // never reach the headline.
  function healthIds(report) {
    if (report.verdict && Array.isArray(report.verdict.health)) return report.verdict.health;
    return report.results.filter((r) => r.id !== "speed" && isHealth(r) && (r.status === "warn" || r.status === "fail")).map((r) => r.id);
  }

  // A link piece for a check: its plain name, colored like its status.
  function linkPiece(report, id) {
    const r = resultOf(report, id);
    return { id, status: r ? r.status : "", text: nameOf(id) };
  }

  // linked renders a sentence from the server, turning the checks it names
  // (by ID or by plain name) into links to their rows. Checks in ids that
  // it does not name are listed after it, unless shown elsewhere (skip).
  // The scan is plain code, not a RegExp lookbehind, which Safari before
  // 16.4 cannot parse.
  function linked(report, text, ids, skip) {
    const out = [];
    const want = (ids || []).filter((id) => resultOf(report, id));
    const words = [];
    for (const id of want) {
      words.push([id, id]);
      if (NAMES[id]) words.push([NAMES[id], id]);
    }
    words.sort((a, b) => b[0].length - a[0].length);
    const named = new Set();
    if (text && words.length) {
      let last = 0, i = 0;
      while (i < text.length) {
        const w = wordBoundary(text, i - 1) ? words.find(([word]) => text.startsWith(word, i) && wordBoundary(text, i + word.length)) : null;
        if (!w) { i++; continue; }
        if (i > last) out.push(text.slice(last, i));
        out.push(linkPiece(report, w[1]));
        named.add(w[1]);
        i = last = i + w[0].length;
      }
      out.push(text.slice(last));
    } else if (text) out.push(text);
    const rest = want.filter((id) => !named.has(id) && !(skip && skip.has(id)));
    if (rest.length) out.push((text ? " " : "") + "Needs a look: ", ...listed(rest.map((id) => linkPiece(report, id))), ".");
    return out;
  }

  // wordBoundary reports whether text[i] does not continue a check ID or
  // name: outside the text, or not a letter, digit, underscore or dash.
  function wordBoundary(text, i) {
    return i < 0 || i >= text.length || !/[\w-]/.test(text[i]);
  }

  // listed separates link pieces with commas.
  function listed(links) {
    const out = [];
    links.forEach((l, i) => { if (i) out.push(", "); out.push(l); });
    return out;
  }

  // A sentence is text and {id, status, text} pieces; ids become links to
  // their rows, colored like their status.
  function sentenceNodes(pieces) {
    const nodes = [];
    for (const p of typeof pieces === "string" ? [pieces] : pieces) {
      if (typeof p === "string") { nodes.push(document.createTextNode(p)); continue; }
      if (!p.id) { nodes.push(el("span", p.status, p.text)); continue; }
      const a = el("a", p.status, p.text);
      a.href = "#" + (p.id === "speed" ? "perf-head" : "check-" + p.id);
      a.addEventListener("click", (e) => { e.preventDefault(); goTo(p.id); });
      nodes.push(a);
    }
    return nodes;
  }

  // goTo scrolls a check's row (or the speed block) into view, outlines it
  // for a moment and moves keyboard focus to it. Problem rows are shown even
  // in a folded section; the section opens only if the row is not there.
  function goTo(id) {
    let target = id === "speed" ? $("perf-head") : $("check-" + id);
    if (!target && id !== "speed") {
      const r = resultOf(shownReport(), id);
      if (r) { state.openGroups.add(SECTIONS[r.category] || "Other"); renderChecks(); }
      target = $("check-" + id);
    }
    if (!target) return;
    target.scrollIntoView({ block: "center", behavior: reducedMotion ? "auto" : "smooth" });
    const b = target.querySelector("button");
    if (b) b.focus({ preventScroll: true });
    target.classList.add("flash");
    setTimeout(() => target.classList.remove("flash"), 1600);
  }

  // 20 July 1969: the one day a year the headline gets a footnote.
  function moonDay() {
    const d = new Date();
    return d.getMonth() === 6 && d.getDate() === 20;
  }

  // What the router is set to do now (router only, from the intent watcher):
  // {profile, moving, how}, or null when unknown. A switch that just moved
  // counts before GL has applied it, so a flip toward the dot reads as
  // unprotected at once.
  function intentNow() {
    const i = state.intent;
    if (!i || !i.profile) return null;
    const profile = i.moving || i.profile;
    return { profile, moving: !!i.moving, how: i.switch === profile ? "switch" : "setting" };
  }

  // headline decides what the top of the page claims: {status, title,
  // sentence, settled}. A past run is shown as it was. Otherwise it claims
  // only what a finished run proved for the router's current setting: when
  // the setting changed since that run, its verdict no longer applies
  // (direct is never protected; home is not protected until a run proves
  // it), and while a run is in flight the last verdict is history.
  function headline() {
    const report = shownReport();
    if (state.selected) return report ? settled(report) : waiting(false);
    const live = running(), want = intentNow();
    const stale = !!(want && (want.moving || !report || report.expected_egress !== want.profile));
    const soon = live ? " Checking now." : " Checks start shortly.";
    if (want && want.profile === "direct" && (stale || live)) {
      const back = want.how === "switch" ? " Move the side switch away from the dot to send it home." : "";
      return { status: "warn", title: "Not protected: direct mode", sentence: "The router is set to send traffic out directly, without the tunnel." + back + soon };
    }
    if (stale) {
      return {
        status: "pending", title: "Checking protection…",
        sentence: "The router is now set to send traffic home. The page says Protected once a run proves it." + soon,
      };
    }
    if (!report) return waiting(!!live);
    if (live) {
      const failing = (live.done || []).filter((r) => r.id !== "speed" && !isHealth(r) && r.status === "fail");
      if (failing.length) {
        return {
          status: "fail", title: "Problem found, still checking…",
          sentence: ["Failing so far: ", ...listed(failing.map((r) => ({ id: r.id, status: "fail", text: nameOf(r.id) }))), "."],
        };
      }
      const last = verdictOf(report);
      const before = last ? [": ", { status: last.status, text: trimDot(last.title) }, "."] : ["."];
      return {
        status: "pending", title: "Checking…",
        sentence: ["Last run, " + ago(report.started_at), ...before, " The headline updates when this run finishes."],
      };
    }
    return settled(report);
  }

  function settled(report) {
    const v = verdictOf(report);
    if (!v) {
      return { status: "pending", title: "No summary for this run", sentence: "Each check's result is below." };
    }
    const posture = postureOf(report);
    const onPosture = new Set(posture ? posture.ids || [] : []);
    let sentence;
    try {
      sentence = linked(report, v.sentence || "", v.ids, onPosture);
    } catch (e) {
      sentence = v.sentence || ""; // plain text beats a blank headline
    }
    return { status: v.status, title: trimDot(v.title), sentence, settled: true };
  }

  function waiting(live) {
    if (live) return { status: "pending", title: "Checking…", sentence: "The first run is under way. Each result appears below as it finishes." };
    const every = boot.interval_s ? " and every " + Math.round(boot.interval_s / 60) + " min" : "";
    return { status: "pending", title: "Waiting for the first run", sentence: "Checks run when the service starts" + every + ". Run checks starts one now." };
  }

  function renderVerdict() {
    const report = shownReport();
    const title = $("verdict-title"), sentence = $("verdict-sentence"), when = $("verdict-when");
    const h = headline();
    title.textContent = h.title;
    title.className = h.status === "pass" ? "" : h.status;
    if (h.status === "pass" && h.settled && !state.selected && moonDay()) {
      const fn = el("sup", "footnote", "*");
      fn.title = "The Eagle has landed. 20 July 1969.";
      title.appendChild(fn);
    }
    try {
      sentence.replaceChildren(...sentenceNodes(h.sentence));
    } catch (e) {
      sentence.textContent = typeof h.sentence === "string" ? h.sentence : "";
    }
    renderPosture(report, h);
    renderNotes(report);
    renderConfigErrors();
    if (!report) {
      when.textContent = "";
      $("vitals").replaceChildren();
      return;
    }

    const bits = [];
    if (state.selected) bits.push("Run from " + dayClock(report.started_at));
    else bits.push((h.settled ? "Checked " : "Last checked ") + ago(report.started_at));
    if (report.duration_ms) bits.push("took " + secs(report.duration_ms));
    if (!state.selected && boot.interval_s && !running()) {
      const next = new Date(report.started_at).getTime() + boot.interval_s * 1000 - Date.now();
      if (next > 0) bits.push("next in " + Math.ceil(next / 60000) + " min");
    }
    when.textContent = bits.join(" · ");
    renderVitals(report);
  }

  // The router's own security settings, whatever the tunnel does: one line
  // under the headline, naming each setting that needs a look. Hidden while
  // the headline is about a setting that just changed or a run in flight.
  function renderPosture(report, h) {
    const p = $("posture");
    const posture = postureOf(report);
    if (!posture || posture.status === "skip" || !h.settled) {
      p.hidden = true;
      return;
    }
    p.hidden = false;
    p.className = "posture " + posture.status;
    const ids = (posture.ids || []).filter((id) => resultOf(report, id));
    const nodes = [el("span", "posture-title", trimDot(posture.title))];
    if (ids.length) nodes.push(document.createTextNode(": "), ...sentenceNodes(listed(ids.map((id) => linkPiece(report, id)))));
    p.replaceChildren(...nodes);
  }

  // Quiet notes under the headline: tunnel checks that are not set up yet,
  // settings that loaded but cannot do what they look like (config_notes),
  // and a first-run hint. The checks they affect carry any color.
  function renderNotes(report) {
    const box = $("notes");
    box.replaceChildren();
    if (report && report.expected_egress === "none" && report.tunnel === "other") {
      box.appendChild(el("p", null, "Tunnel checks: they cover a Tailscale exit node, not the VPN this router uses (" +
        (report.tunnel_interface || "unknown") + ")."));
    } else if (report && report.expected_egress === "none") {
      const p = el("p", null, "Tunnel checks: not configured, and optional. To send traffic home, turn on a WireGuard client in the router's own settings, or set up a Tailscale exit node in ");
      p.append(settingsLink("Settings", "expected_egress"), document.createTextNode("."));
      box.appendChild(p);
    }
    for (const n of (report && report.config_notes) || []) {
      const p = el("p", null, "Settings note: " + n + ". ");
      p.append(settingsLink("Settings"));
      box.appendChild(p);
    }
    const errs = (state.latest && state.latest.config_errors) || boot.config_errors || [];
    if (!state.selected && report && state.configured === false && !errs.length) {
      const p = el("p", null, "Nothing configured yet. Every check below still ran; configure the rest in ");
      p.append(settingsLink("Settings"), document.createTextNode("."));
      box.appendChild(p);
    }
    box.hidden = !box.childElementCount;
  }

  // Settings problems: the service runs on defaults until they are fixed.
  function renderConfigErrors() {
    const box = $("config-errors");
    const report = state.latest;
    const errs = (report && report.config_errors) || boot.config_errors || [];
    box.hidden = !errs.length;
    box.replaceChildren();
    if (!errs.length) return;
    const head = el("p", null, errs.length === 1
      ? "A setting could not be used, so transmog runs with its default. "
      : "Some settings could not be used, so transmog runs with their defaults. ");
    head.append(settingsLink("Open Settings"), document.createTextNode(" to fix them."));
    const ul = el("ul");
    for (const e of errs) ul.appendChild(el("li", null, e));
    box.append(head, ul);
  }

  function settingsLink(text, focus) {
    const a = el("a", null, text);
    a.href = "#settings";
    if (focus) a.addEventListener("click", () => { settingsFocus = focus; });
    return a;
  }

  // Whether anything differs from the defaults, from the public config
  // view (the same one Settings reads). null until known.
  async function loadConfigured() {
    if (typeof boot.configured === "boolean") { state.configured = boot.configured; return; }
    try {
      const res = await fetch("/api/config");
      if (!res.ok) return;
      const v = await res.json();
      state.configured = Object.keys(changed(v.config, v.defaults)).length > 0;
      renderVerdict();
    } catch (e) { /* the hint is optional */ }
  }

  // changed keeps what differs from the defaults (as Settings saves it).
  function changed(v, d) {
    if (Array.isArray(v) || v === null || typeof v !== "object") return v;
    const out = {};
    for (const k of Object.keys(v)) {
      const dv = d ? d[k] : undefined;
      if (JSON.stringify(v[k]) === JSON.stringify(dv)) continue;
      if (Array.isArray(v[k]) && !v[k].length && (dv === null || dv === undefined)) continue;
      if (v[k] === "" && dv === undefined) continue;
      const m = changed(v[k], dv);
      if (m && typeof m === "object" && !Array.isArray(m) && !Object.keys(m).length) continue;
      out[k] = m;
    }
    return out;
  }

  // ---- vitals: the handful of numbers worth reading at a glance ------------

  // The traffic mode in plain words: home (through the tunnel), direct
  // (tunnel set up, exit node off), no tunnel, or not set.
  const MODE = { home: "home", direct: "direct", none: "no tunnel", unset: "not set", "": "not set" };
  const modeName = (p) => (p in MODE ? MODE[p] : p);

  // The note says who chose the mode, in the same words as the live intent
  // (intentNow): the side switch when its position matches, else the
  // router's setting, else tailscaled ("auto").
  function expectation(report) {
    const src = report.expected_source || "", p = report.expected_egress;
    const sw = src.match(/switch (on|off)/);
    const bySwitch = sw && ((sw[1] === "on" && p === "home") || (sw[1] === "off" && p === "direct"));
    const how = bySwitch ? "switch" : /^router/.test(src) ? "router" : /^(auto|tailscale)/.test(src) ? "auto" : "";
    return { value: modeName(p), note: how };
  }

  function uplinkParts(u) {
    if (!u) return null;
    if (u.kind === "wifi" && u.ssid) {
      const note = [u.band, u.signal_dbm ? u.signal_dbm + " dBm" : ""].filter(Boolean).join(", ");
      return { value: u.ssid.trim(), note };
    }
    return { value: u.interface, note: u.kind === "ethernet" ? "ethernet" : "" };
  }

  function renderVitals(report) {
    const dl = $("vitals");
    dl.replaceChildren();
    const add = (label, value, note, cls) => {
      if (!value) return;
      const box = el("div", "vital" + (cls ? " " + cls : ""));
      const dd = el("dd");
      dd.append(el("span", "v", value));
      if (note) dd.append(el("span", "note", note));
      box.append(el("dt", null, label), dd);
      dl.appendChild(box);
    };
    const val = (id) => {
      const r = resultOf(report, id);
      return r && r.status !== "skip" ? r : null;
    };
    // The current setting, not the one this report ran under, unless a past
    // run is being inspected.
    const want = !state.selected && intentNow();
    const e = want
      ? { value: modeName(want.profile), note: want.moving ? "switching" : want.how === "switch" ? "switch" : "router" }
      : expectation(report);
    // A VPN the checks do not cover: neither "no tunnel" nor "direct" says it.
    const mode = want ? want.profile : report.expected_egress;
    if (report.tunnel === "other" && report.expected_egress === mode && (mode === "none" || mode === "direct")) {
      e.value = "other VPN";
      e.note = "not checked";
    }
    // Home through the router's WireGuard client, not Tailscale's exit node.
    if (report.tunnel === "wireguard" && report.expected_egress === mode && mode === "home" && !(want && want.moving)) e.note = "WireGuard";
    add("Mode", e.value, e.note);
    const up = uplinkParts(report.uplink);
    if (up) add("Uplink", up.value, up.note);
    const eg = val("egress-ipv4");
    if (eg) add("Public IP", eg.value, "", eg.status === "pass" ? "" : eg.status);
    const res = val("dns-resolver");
    if (res) {
      const m = res.value.match(/^(\S+)(?: \((.*)\))?$/);
      const host = m && m[2] ? m[2].split(".").slice(-2).join(".") : "";
      add("Resolver", m ? m[1] : res.value, host, res.status === "pass" ? "" : res.status);
    }
    const ping = val("nas-ping");
    if (ping) {
      const m = ping.value.match(/^([\d.]+)\s*ms/);
      add("Home", m ? m[1] + " ms" : ping.value, "", ping.status === "pass" ? "" : ping.status);
    }
    // What a tunnel drop does to the LAN, as fail-closed read it from the
    // routing rules; "(setting)" when it could not tell. Only under home,
    // and not once the router has been switched away from home.
    const ks = report.kill_switch;
    if (ks && report.expected_egress === "home" && (!want || want.profile === "home")) {
      const fc = resultOf(report, "fail-closed");
      const cls = fc && (fc.status === "fail" || fc.status === "warn") ? fc.status : "";
      const setting = / \(setting\)$/.test(ks);
      const on = ks.startsWith("on");
      let note = on ? "" : "leaks if the tunnel drops";
      // "fail-open" is fail-closed's word for a kill switch that is set but
      // whose rules are missing; older runs have no such distinction.
      if (!on && !setting && fc && String(fc.value || "").startsWith("fail-open")) note = "set on, rules missing";
      // The rule is IPv4 only; fail-closed says so when the router routes IPv6.
      if (on && fc && String(fc.value || "").endsWith("IPv4 only")) note = "IPv4 only";
      if (setting) note = "setting" + (note ? ", " + note : ", not verified");
      add("Kill switch", on ? "on" : "off", note, cls);
    }
    const sp = state.speed.length ? state.speed[state.speed.length - 1] : null;
    if (sp && sp.metrics && isNum(sp.metrics.down_mbps)) {
      const k4 = SPEED_MARKS.min_4k_mbps || 0, k1080 = SPEED_MARKS.min_1080p_mbps || 0;
      const m = sp.metrics, down = m.down_mbps, up = m.up_mbps;
      // Every cause of the color, not only download: a fast link whose
      // latency jumps under load stutters as well.
      const why = [];
      if (down === 0) why.push("download failed");
      else if (k4 && down < k4) why.push(down >= k1080 ? "below 4K" : "below 1080p");
      if (up === 0 && down > 0) why.push("upload failed");
      if (isNum(m.idle_ms) && isNum(m.loaded_ms) && m.loaded_ms - m.idle_ms > (SPEED_MARKS.stutter_ms || 100)) why.push("stutters under load");
      add("Speed", fmt(down, 0) + " down · " + fmt(up, 0) + " up", ["Mbps", ...why].join(", "), sp.status === "pass" ? "" : sp.status);
    }
  }

  // ---- controls ---------------------------------------------------------

  function renderControls() {
    const live = running();
    $("run").disabled = !!live || held();
    $("speed").disabled = !!live || held();
    const status = $("status");
    status.className = "status" + (state.error ? " error" : "");
    const bar = $("progress");
    if (live) {
      const total = (live.ids || []).length, done = (live.done || []).length;
      let msg = (live.speed ? "Speed test" : "Transmogrifying");
      if (total) msg += " · " + done + " of " + total;
      const waiting = (live.ids || []).filter((id) => !(live.done || []).some((r) => r.id === id));
      if (live.phase && waiting.includes("speed")) msg += " · " + live.phase.replace(/^speed · /, "");
      else if (waiting.length && waiting.length <= 3) msg += " · waiting on " + waiting.map(nameOf).join(", ");
      status.textContent = msg;
      bar.hidden = false;
      bar.firstElementChild.style.width = (total ? Math.round((100 * done) / total) : 0) + "%";
    } else {
      status.textContent = state.message;
      if (state.message && state.messageLink) {
        const a = el("a", null, state.messageLink.text);
        a.href = state.messageLink.href;
        status.append(" ", a);
      }
      bar.hidden = true;
    }
    chrono();
  }

  // ---- chronograph: a subdial that sweeps while a run is live ---------------

  let chronoTimer = 0;
  function buildChrono() {
    const s = svg("svg", { class: "chrono", width: 22, height: 22, viewBox: "-11 -11 22 22", role: "img", "aria-hidden": "true" });
    titled(s, "Run chronograph. Hesalite: it may scratch, but it will not shatter.");
    s.appendChild(svg("circle", { class: "chrono-face", r: 10 }));
    for (let i = 0; i < 12; i++) {
      const a = (i * Math.PI) / 6, long = i % 3 === 0;
      const r1 = long ? 6.8 : 8.2;
      s.appendChild(svg("line", {
        class: "chrono-tick", x1: (r1 * Math.sin(a)).toFixed(2), y1: (-r1 * Math.cos(a)).toFixed(2),
        x2: (9.3 * Math.sin(a)).toFixed(2), y2: (-9.3 * Math.cos(a)).toFixed(2),
      }));
    }
    s.appendChild(svg("line", { class: "chrono-hand", id: "chrono-hand", x1: 0, y1: 2.5, x2: 0, y2: -8.6 }));
    s.appendChild(svg("circle", { class: "chrono-hub", r: 1.3 }));
    $("chrono").appendChild(s);
  }

  // The hand shows elapsed seconds of the live run, and rests at twelve.
  function chrono() {
    const hand = $("chrono-hand");
    if (!hand) return;
    const live = running();
    const box = $("chrono");
    box.classList.toggle("live", !!live);
    const start = live && live.started_at ? new Date(live.started_at).getTime() : 0;
    const draw = () => {
      const s = start ? (Date.now() - start) / 1000 : 0;
      const deg = ((reducedMotion ? Math.floor(s) : s) % 60) * 6;
      hand.setAttribute("transform", "rotate(" + deg.toFixed(1) + ")");
    };
    draw();
    if (live && !chronoTimer) {
      chronoTimer = setInterval(draw, reducedMotion ? 1000 : 100);
    } else if (!live && chronoTimer) {
      clearInterval(chronoTimer);
      chronoTimer = 0;
      draw();
    }
  }

  // After a 429, the run buttons rest until the cooldown is over.
  let holdUntil = 0;
  function holdRun(secs) {
    holdUntil = Date.now() + secs * 1000;
    setTimeout(() => { if (Date.now() >= holdUntil) { state.message = ""; renderControls(); } }, secs * 1000 + 50);
  }
  const held = () => Date.now() < holdUntil;
  const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);

  async function start(speed) {
    state.message = "";
    state.messageLink = null;
    state.error = false;
    try {
      const res = await fetch("/api/run", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Transmog": "1" },
        body: JSON.stringify({ speed }),
      });
      const body = await res.json().catch(() => ({}));
      if (res.ok) {
        // The event stream usually gets here first with more detail; only
        // fill in when it has not.
        if (!running()) state.live = body;
        state.selected = null;
      } else if (res.status === 429) {
        // A cooldown between runs: not an error, just a wait.
        const wait = parseInt(body.retry_s || res.headers.get("Retry-After") || "", 10);
        state.message = body.error ? cap(body.error) : "The checks just ran.";
        if (wait > 0 && !/\d+ ?s\b/.test(state.message)) state.message = trimDot(state.message) + ". Try again in " + wait + " s.";
        if (wait > 0) holdRun(wait);
      } else if (res.status === 401 && speed) {
        // The speed test spends the uplink's data, so it asks for the admin.
        state.message = body.error ? cap(body.error) : "Sign in to run the speed test.";
        state.messageLink = { text: "Sign in", href: "#settings" };
      } else if (res.status === 403 && speed) {
        // A router with no admin password has no one to sign in: a setup
        // step, not an error.
        state.message = body.error ? cap(body.error) : "Set a router admin password to enable the speed test.";
      } else {
        state.message = body.error || "Request failed (" + res.status + ")";
        state.error = true;
      }
    } catch (e) {
      state.message = "Houston, we've had a problem: cannot reach the service. Is the router on, and is this device on its Wi-Fi? Then try again.";
      state.error = true;
    }
    renderAll();
  }

  // ---- history strips on a true time axis -----------------------------------

  function statusAt(summary, id) {
    return summary && summary.checks ? summary.checks[id] : undefined;
  }

  // Checks that only apply elsewhere (client or router) say nothing here.
  const outOfScope = (r) => r.status === "skip" && /^valid on /.test(r.detail || "");

  // The worst status among ids in one run summary, or undefined.
  function worstAt(run, ids) {
    let w;
    for (const id of ids) {
      const st = statusAt(run, id);
      if (st && (w === undefined || RANK[st] > RANK[w])) w = st;
    }
    return w;
  }

  // Runs placed by when they happened: slot i covers a fixed stretch of the
  // window ending now. Runs sharing a slot (a burst of manual runs) show as
  // one tick with the worst status; clicking it opens the newest of them.
  function slots(ids) {
    const now = Date.now(), from = now - WINDOW_MS, width = WINDOW_MS / STRIP_RUNS;
    const out = new Map();
    for (const run of state.history) {
      const t = new Date(run.started_at).getTime();
      if (t < from) continue;
      const i = Math.min(STRIP_RUNS - 1, Math.floor((t - from) / width));
      const st = worstAt(run, ids);
      if (!st) continue;
      const s = out.get(i) || { st, runs: [] };
      if (RANK[st] > RANK[s.st]) s.st = st;
      s.runs.push(run);
      out.set(i, s);
    }
    return out;
  }

  function strip(ids, label) {
    const width = STRIP_RUNS * TICK_W;
    const s = svg("svg", {
      class: "strip", width, height: STRIP_H, viewBox: "0 0 " + width + " " + STRIP_H,
      preserveAspectRatio: "none", role: "img",
      "aria-label": label + " history, " + state.history.length + " runs",
    });
    for (const [i, slot] of slots(ids)) {
      const st = slot.st, x = i * TICK_W;
      const h = st === "fail" ? STRIP_H : st === "warn" ? STRIP_H * 0.7 : st === "skip" ? 2 : STRIP_H * 0.45;
      s.appendChild(svg("rect", { class: "t-" + st, x, y: STRIP_H - h, width: TICK_W - 1, height: h }));
      const newest = slot.runs[slot.runs.length - 1];
      if (slot.runs.some((r) => r.id === state.selected)) {
        s.appendChild(svg("rect", { class: "t-sel", x: x - 0.5, y: -1.5, width: TICK_W, height: STRIP_H + 3 }));
      }
      const hit = svg("rect", { class: "tick-hit", x, y: 0, width: TICK_W, height: STRIP_H });
      const n = slot.runs.length;
      titled(hit, dayClock(newest.started_at) + " · " + st + (n > 1 ? " · " + n + " runs" : ""));
      hit.addEventListener("click", (e) => { e.stopPropagation(); select(newest.id); });
      s.appendChild(hit);
    }
    return s;
  }

  // The column heads, once above the table: what the count and the strip
  // mean. The same row serves the Health block.
  // Column heads for a strip table: what the name and value columns hold,
  // and the time span the strips cover. The speed strips are per test, not
  // per hour, so their span is "older tests to the latest".
  function axis(name, value, span) {
    const a = el("div", "axis");
    a.append(el("span"), el("span", null, name), el("span", null, value));
    const time = el("span");
    if (span) time.append(el("span", null, span[0]), el("span", null, span[1]));
    else {
      const hours = WINDOW_MS / 3600000;
      time.append(el("span", null, "← " + (hours >= 1 ? Math.round(hours) + " h" : Math.round(hours * 60) + " min")), el("span", null, "now"));
    }
    a.appendChild(time);
    return a;
  }

  // ---- checks table: one row per section ----------------------------------

  function groupsOf(results) {
    const groups = [];
    for (const r of results) {
      if (r.id === "speed" || outOfScope(r)) continue;
      const title = SECTIONS[r.category] || "Other";
      let g = groups.find((x) => x.title === title);
      if (!g) groups.push((g = { title, rows: [] }));
      g.rows.push(r);
    }
    return groups;
  }

  function renderChecks() {
    renderHealth();
    const root = $("checks");
    // Re-rendering replaces the rows; keep keyboard focus on the same one.
    const focused = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.focus : "";
    root.replaceChildren(axis("check · passed/checked", "found"));
    for (const g of groupsOf(shownResults())) {
      const problems = g.rows.filter((r) => !r.pending && (r.status === "warn" || r.status === "fail"));
      const open = state.openGroups.has(g.title);
      const box = el("div", "group" + (open ? " open" : ""));
      box.appendChild(sectionRow(g, problems, open));
      const shown = open ? g.rows : problems;
      for (const r of shown) box.appendChild(row(r));
      root.appendChild(box);
    }
    if (focused) {
      const again = root.querySelector('[data-focus="' + CSS.escape(focused) + '"]');
      if (again) again.focus({ preventScroll: true });
    }
  }

  function toggleGroup(title) {
    state.openGroups.has(title) ? state.openGroups.delete(title) : state.openGroups.add(title);
    renderChecks();
  }

  // Tunnel checks skip with this reason when no tunnel is set up: a choice,
  // not a problem, so their section says so plainly.
  const notConfigured = (r) => r.status === "skip" && /no tunnel configured|not configured/.test(r.detail || "");

  // The section's own line: its worst status, how many passed, the values
  // that sum it up, and the history of all its checks together. The whole
  // line folds and unfolds on click; its name is the button for keyboards.
  // A health problem (a service down, slow DNS) does not color the row it
  // sits in: color marks what weakens protection, and the Health block
  // shows the problem in color once.
  const healthProblem = (r) => !r.pending && isHealth(r) && (r.status === "warn" || r.status === "fail");

  function sectionRow(g, problems, open) {
    const pending = g.rows.filter((r) => r.pending).length;
    const counted = g.rows.filter((r) => !r.pending && r.status !== "skip");
    const passed = counted.filter((r) => r.status === "pass").length;
    let worst = "pass";
    for (const r of g.rows) if (!r.pending && !healthProblem(r) && RANK[r.status] > RANK[worst]) worst = r.status;
    if (!counted.length && !pending) worst = "skip";

    const div = el("div", "row section " + (pending ? "pending" : worst));
    const toggle = () => toggleGroup(g.title);
    const btn = rowButton(toggle, open);
    btn.dataset.focus = "group:" + g.title;
    btn.title = (open ? "Fold " : "Show every check in ") + g.title;
    // Nothing counted (every check skipped): no "0/0".
    const count = pending ? (g.rows.length - pending) + "/" + g.rows.length : counted.length ? passed + "/" + counted.length : "";
    const spoken = pending ? (g.rows.length - pending) + " of " + g.rows.length + " done"
      : counted.length ? passed + " of " + counted.length + " passed" : "skipped";
    const countEl = el("span", "count", count);
    countEl.setAttribute("aria-hidden", "true");
    countEl.title = spoken;
    btn.append(el("span", "name", g.title), countEl, el("span", "vh", ", " + spoken));
    const name = el("span", "id");
    name.appendChild(btn);
    let summary;
    if (pending) summary = "checking…";
    else if (problems.length) summary = problems.map((r) => nameOf(r.id) + (healthProblem(r) ? " (health)" : "")).join(", ");
    else if (!counted.length && g.rows.some(notConfigured)) summary = "not configured (optional)";
    else summary = keyValues(g).join(" · ");
    div.append(markEl(pending ? "pending" : worst), name, el("span", "value", summary));
    const st = el("span", "strip");
    st.appendChild(strip(g.rows.map((r) => r.id), g.title));
    div.appendChild(st);
    div.addEventListener("click", toggle);
    return div;
  }

  function keyValues(g) {
    const ids = [];
    for (const r of g.rows) for (const id of KEY_CHECKS[r.category] || []) if (!ids.includes(id)) ids.push(id);
    const out = [];
    for (const id of ids) {
      const r = g.rows.find((x) => x.id === id);
      if (r && r.status === "pass" && r.value) out.push(r.value);
    }
    if (!out.length) {
      const r = g.rows.find((x) => x.status === "pass" && x.value);
      if (r) out.push(r.value);
    }
    return out;
  }

  function row(r) {
    const health = healthProblem(r);
    const cls = "row check " + (r.pending ? "pending" : health ? "health" : r.status);
    const div = el("div", cls);
    div.id = "check-" + r.id;
    const open = state.open.has(r.id) ? !autoOpen(r) : autoOpen(r);
    const hasDetail = !!(r.detail || r.expected || ABOUT[r.id]);
    const toggle = () => {
      state.open.has(r.id) ? state.open.delete(r.id) : state.open.add(r.id);
      renderChecks();
    };
    const name = el("span", "id");
    const btn = rowButton(toggle, hasDetail ? open : undefined);
    btn.dataset.focus = "check:" + r.id;
    btn.textContent = nameOf(r.id);
    btn.title = r.id;
    name.appendChild(btn);
    if (health) {
      const tag = el("span", "tag", "health");
      tag.title = "Does not affect protection; listed under Health";
      name.appendChild(tag);
    }
    div.append(
      markEl(r.pending ? "pending" : r.status),
      name,
      el("span", "value", r.status === "skip" ? (notConfigured(r) ? "not configured" : "skipped") : r.value || "–"),
    );
    const s = el("span", "strip");
    s.appendChild(strip([r.id], nameOf(r.id)));
    div.appendChild(s);
    if (open && hasDetail) div.appendChild(detail(r));
    return div;
  }

  const autoOpen = (r) => !r.pending && (r.status === "warn" || r.status === "fail");

  // What a check saw leads, then what a pass needs, then what the check
  // does: a labelled list, one clause per line, each a sentence. The check
  // ID comes last: it is what the terminal and the docs call the check.
  function detail(r) {
    const d = el("dl", "detail");
    const add = (label, lines, cls) => {
      if (!lines.length) return;
      const dd = el("dd", cls || null);
      for (const line of lines) dd.appendChild(el("p", null, sentenceCase(line)));
      d.append(el("dt", null, label), dd);
    };
    add("Found", splitDetail(r.detail));
    if (r.expected && r.status !== "pass") add("Expected", [r.expected], "expected");
    if (ABOUT[r.id]) add("About", [ABOUT[r.id]], "about");
    if (r.fix && r.status !== "pass") {
      const dd = el("dd");
      dd.appendChild(settingsLink("Update " + r.fix.key + " in Settings", r.fix.key));
      d.append(el("dt", null, "Fix"), dd);
    }
    const idd = el("dd", "cid");
    idd.appendChild(el("code", null, r.id));
    d.append(el("dt", null, "Check ID"), idd);
    return d;
  }

  // Checks write clauses in lower case to join them; on their own line they
  // start with a capital, unless they start with a name that is lower case
  // (tailscaled, udp/68, an address).
  const LOWER = new Set(["transmog", "tailscaled", "udhcpc", "odhcp6c", "dnsmasq", "tcp", "udp", "icmp", "esp", "ok"]);
  function sentenceCase(line) {
    const m = /^([a-z]+)(?=[\s:,]|$)/.exec(line);
    if (!m || LOWER.has(m[1]) || /^[a-z]+:\/\//.test(line)) return line; // a URL stays as written
    return line[0].toUpperCase() + line.slice(1);
  }

  // Detail clauses are joined with "; " by the checks; show one per line,
  // but keep parenthesised lists together (as the terminal output does).
  function splitDetail(text) {
    if (!text) return [];
    const out = [];
    let depth = 0, cur = "";
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (c === "(") depth++;
      if (c === ")") depth = Math.max(0, depth - 1);
      if (c === ";" && text[i + 1] === " " && depth === 0) {
        out.push(cur.trim()); cur = ""; i++;
        continue;
      }
      cur += c;
    }
    if (cur.trim()) out.push(cur.trim());
    return out;
  }

  // ---- help ---------------------------------------------------------------

  // What each check here does, grouped like the page. Built once from the
  // latest report, so it lists exactly the checks that run on this device.
  function renderHelp() {
    const root = $("help-checks");
    const report = state.latest;
    if (!report || root.childElementCount) return;
    let section = null, list = null;
    for (const r of report.results) {
      if (outOfScope(r) || !ABOUT[r.id]) continue;
      const title = SECTIONS[r.category] || "Other";
      if (title !== section) {
        section = title;
        root.appendChild(el("h3", null, title));
        list = el("dl");
        root.appendChild(list);
      }
      const dt = el("dt", null, nameOf(r.id));
      dt.append(" ", el("code", "cid", r.id));
      list.append(dt, el("dd", null, ABOUT[r.id]));
    }
  }

  // Open the help panel for the header link and for #help in the URL.
  function openHelp(scroll) {
    const d = $("help");
    d.open = true;
    if (scroll) d.scrollIntoView({ behavior: reducedMotion ? "auto" : "smooth", block: "start" });
  }

  // ---- tab icon and title ------------------------------------------------

  // The tab shows the verdict: the icon's dot takes the headline's color,
  // and the title carries the headline, so a glance at the tab is enough.
  const DOT = { warn: ["#dca81c", "#eebc4a"], fail: ["#ba2b28", "#ec5b57"] }; // light, dark
  function renderTab() {
    if (location.hash === "#settings") return;
    const v = state.selected ? null : headline();
    document.title = v ? "transmog · " + v.title.replace(/\.$/, "") : "transmog";
    const link = $("icon");
    if (!link.dataset.base) link.dataset.base = link.href;
    const color = v && DOT[v.status];
    if (!color) {
      link.href = link.dataset.base;
      return;
    }
    const icon = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><style>.a{fill:none;stroke:#1a3265;stroke-width:3.4;stroke-linecap:round}.d{fill:' + color[0] + '}@media (prefers-color-scheme:dark){.a{stroke:#ebe8df}.d{fill:' + color[1] + '}}</style>' +
      '<path class="a" d="M6 28V15a10 10 0 0 1 20 0v13"/><circle class="d" cx="16" cy="21" r="5"/></svg>';
    link.href = "data:image/svg+xml," + encodeURIComponent(icon);
  }

  // ---- recent changes ---------------------------------------------------

  // Transitions only (tunnel, uplink, switch, verdict), newest first. The
  // weekday is printed only where the day changes.
  function renderJournal() {
    const section = $("journal"), list = $("journal-rows"), more = $("journal-more");
    list.replaceChildren();
    section.hidden = !state.journal.length;
    const limit = state.journalAll ? 8 : 5;
    const rows = state.journal.slice(-8).reverse();
    let lastDay = "";
    for (const e of rows.slice(0, limit)) {
      const li = el("li", "entry k-" + e.kind); // prefixed: "verdict" is also the headline's class
      const d = day(e.at);
      const at = el("span", "at");
      at.append(el("span", "day", d === lastDay ? "" : d), el("span", null, clock(e.at)));
      lastDay = d;
      li.append(el("span", "dot"), at, el("span", "text", e.text));
      list.appendChild(li);
    }
    more.hidden = rows.length <= 5;
    more.textContent = state.journalAll ? "fewer" : "all " + rows.length;
  }

  // ---- speed: bullet bars against what streaming needs ----------------------

  const fmt = (x, d) => (typeof x === "number" ? x.toFixed(d) : "–");

  // A round top for a Mbps scale: 60, 80, 100, 150, 200, 300, 500, 1000...
  function niceMax(v) {
    const steps = [20, 40, 60, 80, 100, 150, 200, 300, 500, 750, 1000, 1500, 2000, 5000, 10000];
    for (const s of steps) if (v <= s) return s;
    return Math.ceil(v / 1000) * 1000;
  }

  function uplinkLabel(u) {
    const p = uplinkParts(u);
    if (!p) return "";
    return "on " + p.value + (p.note ? " (" + p.note + ")" : "");
  }

  // Health: problems that do not make the network insecure (a service
  // down, the NAS asleep, slow DNS). Marked by scanning, like Speed, and
  // kept out of the headline.
  function renderHealth() {
    const section = $("health"), rows = $("health-rows");
    const report = running() ? null : shownReport();
    const ids = report ? healthIds(report).filter((id) => resultOf(report, id)) : [];
    section.hidden = !ids.length;
    rows.replaceChildren();
    if (!ids.length) return;
    let worst = "warn";
    for (const id of ids) {
      const r = resultOf(report, id);
      if (r.status === "fail") worst = "fail";
      const div = el("div", "row check " + r.status);
      const name = el("span", "id");
      const btn = rowButton(() => goTo(r.id));
      btn.textContent = nameOf(r.id);
      btn.title = "Show " + nameOf(r.id) + " in its section";
      name.appendChild(btn);
      div.append(markEl(r.status), name, el("span", "value", r.value || "–"));
      const s = el("span", "strip");
      s.appendChild(strip([r.id], nameOf(r.id)));
      div.appendChild(s);
      rows.appendChild(div);
    }
    $("health-head").className = worst;
    $("health-mark").replaceChildren(...markEl(worst).childNodes);
    $("health-meta").textContent = "does not affect protection";
  }

  function renderPerf() {
    const section = $("perf"), rows = $("perf-rows"), meta = $("perf-meta");
    markFit.disconnect(); // the bars are rebuilt below: stop watching the old ones
    rows.replaceChildren();
    const live = running() && running().speed ? running() : null;
    const hist = state.speed;
    const last = hist.length ? hist[hist.length - 1] : null;
    if (!last && !live) {
      section.hidden = true;
      return;
    }
    section.hidden = false;
    rows.appendChild(axis("reading", "this test · scale", hist.length > 1 ? ["← " + hist.length + " tests", "latest"] : ["", hist.length ? "this test" : ""]));

    // While a test runs, the phase line ("download 2.1s · 21 Mbps") drives
    // the matching bar so the test is visibly alive.
    // Each bar keeps its latest reading for the rest of the test, so the
    // download result stays up while upload is measured.
    let liveMbps = 0;
    if (!live) state.liveSpeed = {};
    else if (live.phase) {
      const m = live.phase.match(/(download|upload)[^·]*·\s*([\d.]+)\s*Mbps/);
      if (m) { state.liveSpeed = state.liveSpeed || {}; state.liveSpeed[m[1]] = parseFloat(m[2]); liveMbps = parseFloat(m[2]); }
    }
    const ls = state.liveSpeed || {};

    const m = last ? last.metrics : {};
    const bits = [];
    if (live) bits.push(live.phase ? live.phase.replace(/^speed · /, "") : "starting");
    else if (last) {
      if (last.uplink) bits.push(uplinkLabel(last.uplink));
      if (last.expected_egress && MODE[last.expected_egress] !== "not set") bits.push(last.expected_egress === "home" ? "through home" : modeName(last.expected_egress));
      bits.push(ago(last.started_at));
    }
    meta.replaceChildren(document.createTextNode(bits.join(" · ")));
    // The block's own status, marked like a check row so a slow link is
    // found by scanning. Not while a test runs: that result is not in yet.
    const st = !live && last && (last.status === "warn" || last.status === "fail") ? last.status : "";
    $("perf-head").className = st;
    const mark = $("perf-mark");
    mark.replaceChildren(...(st ? markEl(st).childNodes : []));
    if (!live && last && last.grade) {
      meta.append(document.createTextNode(" · "), el("span", "grade " + last.status, last.grade.split(";")[0]));
    }

    const series = (key) => hist.map((p) => (p.metrics ? p.metrics[key] : undefined));
    const k4 = SPEED_MARKS.min_4k_mbps || 0, k1080 = SPEED_MARKS.min_1080p_mbps || 0;
    const down = live ? ls.download : m.down_mbps;
    const up = live ? ls.upload : m.up_mbps;
    // The bar is about this test: its scale fits this result and the 4K
    // mark. History gets its own scale, so a fast link at home does not
    // shrink a hotel result to a sliver (and a result past the router's
    // rating just gets a longer scale, never a clipped bar).
    const top = niceMax(Math.max(k4 * 1.5, isNum(down) ? down : 0, isNum(up) ? up : 0, liveMbps, 1));
    const histTop = niceMax(Math.max(k4 * 1.2, ...series("down_mbps").filter(isNum), ...series("up_mbps").filter(isNum), 1));
    const downCls = !isNum(down) ? "" : down >= k4 ? "good" : down >= k1080 ? "warn" : "fail";
    rows.appendChild(perfRow("download", down, "Mbps", bullet(down, top, downCls, [[k1080, "1080p"], [k4, "4K"]], true), speedHistory(series("down_mbps"), { top: histTop, ref: k4, refLabel: "4K", lowIsBad: true }), live ? "" : downCls));
    rows.appendChild(perfRow("upload", up, "Mbps", bullet(up, top, "plain", [], false), speedHistory(series("up_mbps"), { top: histTop, lowIsBad: true })));

    if (!live && isNum(m.idle_ms)) {
      const idle = m.idle_ms, loaded = Math.max(m.loaded_ms || idle, idle), added = loaded - idle;
      const stutter = SPEED_MARKS.stutter_ms || 100;
      const scale = niceMax(Math.max(idle + stutter * 1.4, loaded * 1.1));
      const num = el("span", "value");
      num.append(el("span", "num", fmt(idle, 0)), document.createTextNode(" "), el("span", "unit", "ms"));
      if (added >= 1) num.append(el("span", "added" + (added > stutter ? " warn" : ""), "+" + fmt(added, 0) + " loaded"));
      const bar = latencyBar(idle, loaded, scale, idle + stutter, added > stutter);
      const lat = series("loaded_ms").map((v, i) => (isNum(v) && isNum(series("idle_ms")[i]) ? v - series("idle_ms")[i] : undefined));
      const latTop = niceMax(Math.max(stutter * 1.4, ...lat.filter(isNum).map((v) => v * 1.1)));
      rows.appendChild(perfRowNode("latency", num, bar, speedHistory(lat, { top: latTop, ref: stutter, refLabel: "stutter", lowIsBad: false, unit: " ms", prefix: "+" }), added > stutter ? "warn" : ""));
    }
    if (hist.length) {
      const foot = el("div", "prow foot");
      foot.append(el("span"), el("span"), el("span", "unit", hist.length + " test" + (hist.length === 1 ? "" : "s") + " kept, oldest " + dayClock(hist[0].started_at)));
      rows.appendChild(foot);
    }
  }

  const isNum = (x) => typeof x === "number" && isFinite(x);

  function perfRow(label, value, unit, bar, spark, status) {
    const num = el("span", "value");
    num.append(el("span", "num", fmt(value, 0)), document.createTextNode(" "), el("span", "unit", unit));
    return perfRowNode(label, num, bar, spark, status);
  }

  // status is "warn" or "fail" for the reading that needs a look.
  function perfRowNode(label, num, bar, spark, status) {
    const bad = status === "warn" || status === "fail";
    const r = el("div", "prow" + (bad ? " " + status : ""));
    const mid = el("span", "measure");
    mid.append(num, bar);
    const s = el("span", "strip");
    s.appendChild(spark);
    r.append(el("span", "mark", bad ? MARKS[status] : ""), el("span", "id", label), mid, s);
    return r;
  }

  // A bullet bar: the measured value as a bar on a zero-based scale, with
  // the thresholds as marks. The fine scale underneath follows the
  // tachymeter bezel: units per stretch, read against a fixed ring.
  function bullet(v, top, cls, marks, tachy) {
    const b = el("span", "bullet" + (tachy ? " tachy" : ""));
    b.title = tachy ? "Scale after the tachymeter bezel: read the rate straight off the ring." : "";
    const fill = el("span", "fill " + cls);
    fill.style.width = isNum(v) ? Math.min(100, (100 * v) / top).toFixed(1) + "%" : "0";
    b.appendChild(fill);
    const shown = marks.filter(([at]) => at && at <= top);
    for (const [at, label] of shown) {
      const mk = el("span", "mk");
      mk.style.left = ((100 * at) / top).toFixed(1) + "%";
      mk.appendChild(el("span", "mk-label", label));
      mk.title = label + ": " + at + " Mbps";
      b.appendChild(mk);
    }
    b.appendChild(el("span", "top", String(top)));
    if (shown.length > 1) markFit.observe(b);
    return b;
  }

  // Labels are centered under their marks, so two marks close together
  // would print one label over the other. How close is too close depends
  // on the bar's width on screen, which follows the window: measure it,
  // and where two labels would touch keep the higher mark's. The mark
  // itself stays, with its value in the tooltip.
  function fitMarkLabels(b) {
    let left = Infinity; // left edge of the nearest label kept so far
    for (const l of [...b.querySelectorAll(".mk-label")].reverse()) {
      const r = l.getBoundingClientRect();
      const fits = r.right + 2 <= left;
      l.style.visibility = fits ? "" : "hidden";
      if (fits) left = r.left;
    }
  }
  // Runs when a bar is first laid out and whenever its width changes.
  const markFit = new ResizeObserver((entries) => entries.forEach((e) => fitMarkLabels(e.target)));

  // Latency: solid to idle, hatched for what load adds, a mark where video
  // starts to stutter.
  function latencyBar(idle, loaded, top, stutterAt, bad) {
    const b = el("span", "bullet latency");
    const f = el("span", "fill plain");
    f.style.width = Math.min(100, (100 * idle) / top).toFixed(1) + "%";
    const add = el("span", "added-fill" + (bad ? " warn" : ""));
    add.style.left = f.style.width;
    add.style.width = Math.max(0, Math.min(100, (100 * loaded) / top) - (100 * idle) / top).toFixed(1) + "%";
    const mk = el("span", "mk");
    mk.style.left = Math.min(100, (100 * stutterAt) / top).toFixed(1) + "%";
    mk.appendChild(el("span", "mk-label", "stutter"));
    mk.title = "Video stutters when load adds more than " + (SPEED_MARKS.stutter_ms || 100) + " ms";
    b.append(f, add, mk, el("span", "top", top + " ms"));
    return b;
  }

  // Speed history: one dot per kept test, oldest at the left, on the same
  // zero-based scale as the bar, so a dot's height reads like the bar. A
  // faint line marks what matters (4K, or where video stutters). Tests are
  // joined only within one network, and each network's stretch is labeled,
  // so a home result next to a hotel one reads as two places, not a drop.
  // The newest value is printed; hover any dot for when and where.
  function speedHistory(series, o) {
    const width = STRIP_RUNS * TICK_W, h = 30, padTop = 9, padBot = 3;
    const s = svg("svg", { class: "strip hist", width, height: h, viewBox: "0 0 " + width + " " + h, preserveAspectRatio: "xMinYMid meet" });
    const n = state.speed.length;
    const pts = series.map((v, i) => ({ v, i, p: state.speed[i] })).filter((d) => isNum(d.v));
    if (!pts.length) return s;
    const labelW = 30; // room for the newest value at the right
    const step = n > 1 ? (width - labelW - 4) / (n - 1) : 0;
    const x = (i) => (n > 1 ? 4 + i * step : (width - labelW) / 2);
    const top = o.top || Math.max(...pts.map((d) => d.v)) || 1;
    const y = (v) => padTop + (h - padTop - padBot) * (1 - Math.min(v, top) / top);

    if (o.ref && o.ref < top) {
      const ry = y(o.ref);
      s.appendChild(svg("line", { class: "hist-ref", x1: 0, x2: width - labelW, y1: ry, y2: ry }));
    }
    // Networks: split into stretches, label each at its start.
    let segStart = 0;
    const segments = [];
    for (let i = 1; i <= n; i++) {
      if (i === n || netKey(state.speed[i]) !== netKey(state.speed[i - 1])) {
        segments.push([segStart, i - 1]);
        segStart = i;
      }
    }
    segments.forEach(([a, b], k) => {
      if (k > 0) {
        const xm = (x(a) + x(a - 1)) / 2;
        s.appendChild(svg("line", { class: "spark-net", x1: xm, y1: 0, x2: xm, y2: h }));
      }
      const name = netName(state.speed[a]);
      if (name) {
        const t = svg("text", { class: "hist-net", x: x(a) + (k > 0 || a > 0 ? 3 : 0), y: 7 });
        t.textContent = name;
        s.appendChild(t);
      }
      const seg = pts.filter((q) => q.i >= a && q.i <= b);
      if (seg.length > 1) {
        const d = seg.map((q, j) => (j ? "L" : "M") + x(q.i).toFixed(1) + " " + y(q.v).toFixed(1)).join("");
        s.appendChild(svg("path", { class: "spark-line", d }));
      }
    });
    let worst = pts[0];
    for (const q of pts) if (o.lowIsBad ? q.v < worst.v : q.v > worst.v) worst = q;
    const last = pts[pts.length - 1];
    for (const q of pts) {
      const cls = q === last ? "spark-dot" : q === worst && pts.length > 2 ? "spark-min" : "hist-dot";
      s.appendChild(svg("circle", { class: cls, cx: x(q.i), cy: y(q.v), r: q === last ? 2.2 : 1.8 }));
    }
    const lab = svg("text", { class: "hist-val", x: width - labelW + 6, y: Math.max(padTop + 3, Math.min(h - 1, y(last.v) + 3.5)) });
    lab.textContent = (o.prefix || "") + fmt(last.v, 0);
    s.appendChild(lab);
    for (const q of pts) {
      const where = uplinkLabel(q.p.uplink);
      s.appendChild(titled(svg("circle", { class: "spark-hit", cx: x(q.i), cy: y(q.v), r: 6 }),
        (o.prefix || "") + fmt(q.v, 0) + (o.unit || "") + " · " + dayClock(q.p.started_at) + (where ? " · " + where : "") +
        (q.p.expected_egress === "direct" || q.p.expected_egress === "none" ? " · " + modeName(q.p.expected_egress) : "")));
    }
    return s;
  }

  // Short network name for the history labels.
  function netName(p) {
    if (!p || !p.uplink) return "";
    const u = p.uplink;
    const n = u.kind === "wifi" && u.ssid ? u.ssid.trim() : u.interface || "";
    return n.length > 14 ? n.slice(0, 13) + "…" : n;
  }

  const netKey = (p) => (p && p.uplink ? (p.uplink.ssid || p.uplink.interface || "") : "");

  // ---- history navigation ------------------------------------------------

  async function select(id) {
    const newest = state.history.length ? state.history[state.history.length - 1].id : null;
    if (!id || id === newest) {
      state.selected = null;
      state.selectedReport = null;
      renderAll();
      return;
    }
    state.selected = id;
    try {
      const res = await fetch("/api/runs/" + encodeURIComponent(id));
      if (!res.ok) throw new Error(res.status);
      state.selectedReport = await res.json();
    } catch (e) {
      state.selected = null;
      state.message = "That run is no longer kept.";
      state.error = true;
    }
    renderAll();
  }

  function step(delta) {
    const ids = state.history.map((h) => h.id);
    if (!ids.length) return;
    const cur = state.selected ? ids.indexOf(state.selected) : ids.length - 1;
    const next = Math.min(ids.length - 1, Math.max(0, cur + delta));
    select(ids[next]);
  }

  // Looking at a past run: the cardboard box doubles as a time machine.
  function renderViewing() {
    const p = $("viewing");
    if (!state.selected || !state.selectedReport) {
      p.hidden = true;
      return;
    }
    p.hidden = false;
    p.replaceChildren(document.createTextNode("Time machine set to " + dayClock(state.selectedReport.started_at) + ". "));
    const back = el("a", null, "Back to now");
    back.href = "#";
    back.addEventListener("click", (e) => { e.preventDefault(); select(null); });
    p.append(back, document.createTextNode(" (← → step, Esc returns)"));
  }

  // ---- chrome -----------------------------------------------------------

  function renderMeta() {
    const report = shownReport();
    const bits = [boot.scope === "router" ? "on " + (boot.model || "the router") : "on this device"];
    if (report && report.uptime_s) {
      // The latest run's uptime is carried forward to now; a past run shows
      // the uptime it saw, so a reboot stands out in the time machine.
      const at = state.selected ? 0 : Math.max(0, (Date.now() - new Date(report.started_at).getTime()) / 1000);
      bits.push("up " + duration(report.uptime_s + at));
    }
    if (report && report.version) bits.push(report.version);
    $("meta").textContent = bits.join(" · ");
    $("meta").title = report && report.uptime_s ? "Router uptime" + (state.selected ? " at this run" : "") : "";
    const f = $("footer");
    f.replaceChildren(
      el("span", null, "Viewing from " + boot.viewer.addr + " (" + boot.viewer.via + ")"),
      // What the page holds, not what the router keeps: the boot data is
      // capped (500 summaries) and live updates keep a strip's worth.
      el("span", null, state.history.length > 1 ? "last " + state.history.length + " runs shown" : state.history.length ? "1 run shown" : ""),
      el("span", null, boot.interval_s ? "runs every " + Math.round(boot.interval_s / 60) + " min" : ""),
      repoLink(),
    );
  }

  // The router's LAN address for the help commands: what the server
  // detected, else the address this page was opened on, else GL's default.
  function routerAddr() {
    if (boot.router_addr) return boot.router_addr;
    const h = location.hostname;
    if (boot.scope === "router" && /^\d{1,3}(\.\d{1,3}){3}$/.test(h) && !/^127\./.test(h)) return h;
    return "192.168.8.1";
  }
  function renderRouterAddr() {
    for (const n of document.querySelectorAll(".router-addr")) n.textContent = routerAddr();
  }

  const REPO = "https://github.com/zach-karlovich/transmog";
  function repoLink() {
    const a = el("a", "repo", "transmog on GitHub");
    a.href = REPO;
    a.target = "_blank";
    a.rel = "noopener";
    return a;
  }

  function renderAll() {
    window.transmogLatest = state.latest; // Settings shows each service's last result
    renderVerdict();
    renderControls();
    renderViewing();
    renderChecks();
    renderPerf();
    renderJournal();
    renderHelp();
    renderTab();
    renderMeta();
  }

  // ---- live updates -----------------------------------------------------

  function connect() {
    const es = new EventSource("/api/events");
    const on = (name, fn) => es.addEventListener(name, (e) => { fn(JSON.parse(e.data)); });
    on("state", (s) => { state.live = s; renderVerdict(); renderControls(); renderChecks(); renderPerf(); renderTab(); });
    on("run-started", (s) => { state.live = s; state.message = ""; state.error = false; renderControls(); renderPerf(); renderTab(); renderVerdict(); });
    on("progress", (s) => { state.live = s; renderControls(); renderChecks(); });
    on("check-done", (r) => {
      if (!state.live) return;
      // A recheck replaces the first attempt.
      state.live.done = (state.live.done || []).filter((x) => x.id !== r.id).concat([r]);
      renderControls();
      renderChecks();
      renderVerdict();
      renderTab();
    });
    on("intent", (i) => { state.intent = i; renderVerdict(); renderTab(); });
    on("journal", (e) => { state.journal = state.journal.concat([e]).slice(-50); renderJournal(); });
    on("phase", (p) => { if (state.live) { state.live.phase = p; renderControls(); if (state.live.speed) renderPerf(); } });
    on("run-done", (d) => {
      state.live = { running: false };
      state.latest = d.report;
      state.history = state.history.concat([d.summary]).slice(-STRIP_RUNS);
      if (d.speed) state.speed = state.speed.concat([d.speed]).slice(-48);
      renderAll();
    });
    es.onerror = () => {
      // The browser reconnects on its own, a few seconds apart.
      state.message = "Houston, we've had a problem: the live feed dropped. Is the router on, and is this device on its Wi-Fi? Reconnecting…";
      renderControls();
    };
    es.onopen = () => {
      if (/Reconnecting/.test(state.message)) { state.message = ""; renderControls(); }
    };
  }

  // ---- start ------------------------------------------------------------

  // ---- views: status, or Settings (its script loads on first visit) ------------

  let settingsLoading = null;
  let settingsFocus = ""; // a setting to scroll to when Settings opens
  const takeFocus = () => { const f = settingsFocus; settingsFocus = ""; return f; };
  function route() {
    const settings = location.hash === "#settings";
    $("status-view").hidden = settings;
    $("settings-view").hidden = !settings;
    $("nav-status").classList.toggle("here", !settings);
    $("nav-settings").classList.toggle("here", settings);
    if (settings) {
      document.title = "transmog · Settings";
      if (window.transmogSettings) window.transmogSettings.mount($("settings-view"), takeFocus());
      else if (!settingsLoading && boot.assets && boot.assets.settings) {
        settingsLoading = new Promise((resolve, reject) => {
          const sc = document.createElement("script");
          sc.src = boot.assets.settings;
          sc.onload = resolve;
          sc.onerror = reject;
          document.head.appendChild(sc);
        }).then(() => window.transmogSettings.mount($("settings-view"), takeFocus()))
          .catch(() => { $("settings-view").textContent = "Could not load Settings."; settingsLoading = null; });
      }
    } else {
      renderTab();
      if (location.hash === "#help") openHelp(true);
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    buildChrono();
    $("run").addEventListener("click", () => start(false));
    $("speed").addEventListener("click", () => start(true));
    $("help-link").addEventListener("click", (e) => {
      e.preventDefault();
      if (location.hash === "#settings") history.pushState(null, "", "#help");
      route();
      openHelp(true);
    });
    $("nav-status").addEventListener("click", (e) => {
      e.preventDefault();
      history.pushState(null, "", location.pathname);
      route();
      window.scrollTo(0, 0);
    });
    window.addEventListener("hashchange", route);
    window.addEventListener("popstate", route);
    $("journal-more").addEventListener("click", () => { state.journalAll = !state.journalAll; renderJournal(); });
    document.addEventListener("keydown", (e) => {
      if (location.hash === "#settings") return;
      if (e.target.closest && e.target.closest("input, textarea, select")) return;
      if (e.key === "ArrowLeft") step(-1);
      if (e.key === "ArrowRight") step(1);
      if (e.key === "Escape") select(null);
    });
    renderRouterAddr();
    renderAll();
    route();
    connect();
    loadConfigured();
    // Ages and the strips' time axis move with the clock.
    setInterval(() => { renderVerdict(); renderMeta(); if (!running()) renderChecks(); }, 60000);
  });
})();
