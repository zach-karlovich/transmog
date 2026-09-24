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
  const MARKS = { pass: "✓", warn: "!", fail: "✗", skip: "–" };
  const STRIP_RUNS = 96; // ticks drawn per strip, newest at the right
  const TICK_W = 3;
  const STRIP_H = 14;

  const state = {
    latest: boot.latest,          // newest stored report
    history: boot.history || [],  // summaries, oldest first
    live: boot.state,             // run in flight
    selected: null,               // run id being inspected, null = latest
    selectedReport: null,
    open: new Set(),              // check ids whose detail is expanded by hand
    openGroups: new Set(),        // section titles expanded by hand
    journal: boot.journal || [],  // recent changes, oldest first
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

  // ---- time -------------------------------------------------------------

  function ago(iso) {
    const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
    if (s < 45) return "just now";
    if (s < 90) return "a minute ago";
    if (s < 3600) return Math.round(s / 60) + " minutes ago";
    if (s < 5400) return "an hour ago";
    if (s < 86400) return Math.round(s / 3600) + " hours ago";
    return new Date(iso).toLocaleString();
  }
  const clock = (iso) => new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  const dayClock = (iso) => new Date(iso).toLocaleString([], {
    weekday: "short", hour: "2-digit", minute: "2-digit",
  });

  // ---- what to show -----------------------------------------------------

  // The report the page describes: a selected past run, otherwise the
  // newest one with any live results laid over it.
  function shownReport() {
    if (state.selected && state.selectedReport) return state.selectedReport;
    return state.latest;
  }

  function shownResults() {
    const base = shownReport();
    const byId = new Map((base ? base.results : []).map((r) => [r.id, r]));
    const live = state.live && state.live.running && !state.selected ? state.live : null;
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

  // ---- verdict ----------------------------------------------------------

  function verdictOf(report) {
    const failed = [], warned = [];
    for (const r of report.results) {
      if (r.status === "fail") failed.push(r.id);
      if (r.status === "warn") warned.push(r.id);
    }
    const leak = report.results.find((r) => r.id === "lan-leak");
    if (leak && leak.status === "fail") return { status: "fail", title: "Leak: traffic is leaving outside the tunnel.", ids: failed };
    const portal = report.results.find((r) => r.id === "captive-portal");
    if (portal && portal.value === "portal: log in") return { status: "warn", title: "Not protected yet: captive portal.", ids: ["captive-portal"], portal: true };
    if (portal && portal.value === "no internet") return { status: "warn", title: "No internet on the uplink.", ids: ["captive-portal"], portal: true };
    if (failed.length) return { status: "fail", title: "Not fully protected.", ids: failed };
    if (report.off_beryl) return { status: "warn", title: "Not on the travel router.", ids: warned };
    if (warned.length) return { status: "warn", title: "Protected, with warnings.", ids: warned };
    return { status: "pass", title: "Protected.", ids: [] };
  }

  // One sentence, built from what actually passed, in plain words.
  function sentenceOf(report, v) {
    const r = Object.fromEntries(report.results.map((x) => [x.id, x]));
    const ok = (id) => r[id] && r[id].status === "pass";
    if (v.portal && r["captive-portal"].value === "portal: log in") {
      return "The hotel network wants a login. Flip the switch toward the dot, open any http:// page on a device to get the login screen, then flip it back. Checks resume on their own.";
    }
    if (v.portal) return "Nothing answers through the router's uplink. Checks that need the internet are paused until it does.";
    if (v.status === "fail") {
      return "Failing: " + v.ids.map((id) => id + (r[id].value ? " (" + r[id].value + ")" : "")).join(", ") + ".";
    }
    if (report.off_beryl) {
      return "This device's gateway is another router, so these results describe that network, not the travel setup.";
    }
    const parts = [];
    if (ok("egress-ipv4")) parts.push("traffic exits at " + r["egress-ipv4"].value);
    if (ok("lan-leak")) parts.push("nothing leaks around the tunnel");
    if (ok("dns-resolver")) parts.push("DNS resolves through " + r["dns-resolver"].value.replace(/ \(.*\)$/, ""));
    if (ok("dns-sinkhole")) parts.push("ads are blocked");
    if (ok("plex-identity")) parts.push("Plex answers");
    if (ok("acl-blocked")) parts.push("the tailnet ACL holds");
    let s = parts.length ? cap(joinWords(parts)) + "." : "";
    if (v.ids.length) s += (s ? " " : "") + "Needs a look: " + v.ids.join(", ") + ".";
    return s;
  }
  const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
  function joinWords(a) {
    if (a.length < 2) return a.join("");
    return a.slice(0, -1).join(", ") + " and " + a[a.length - 1];
  }

  function renderVerdict() {
    const report = shownReport();
    const title = $("verdict-title"), sentence = $("verdict-sentence"), when = $("verdict-when");
    if (!report) {
      title.textContent = "No runs yet.";
      title.className = "";
      sentence.textContent = "The first run starts as soon as the service is up.";
      when.textContent = "";
      return;
    }
    const v = verdictOf(report);
    title.textContent = v.title;
    title.className = v.status === "pass" ? "" : v.status;
    sentence.textContent = sentenceOf(report, v);

    const bits = [(state.selected ? dayClock(report.started_at) : "Checked " + ago(report.started_at))];
    if (!state.selected && boot.interval_s) {
      const next = new Date(report.started_at).getTime() + boot.interval_s * 1000 - Date.now();
      if (next > 0) bits.push("next in " + Math.ceil(next / 60000) + " min");
    }
    bits.push("expected egress " + report.expected_egress + (report.expected_source ? " (" + report.expected_source + ")" : ""));
    when.textContent = bits.join(" · ");
  }

  // ---- controls ---------------------------------------------------------

  function renderControls() {
    const live = state.live && state.live.running ? state.live : null;
    $("run").disabled = !!live;
    $("speed").disabled = !!live;
    const status = $("status");
    status.className = "status" + (state.error ? " error" : "");
    if (live) {
      const total = (live.ids || []).length, done = (live.done || []).length;
      let msg = live.speed ? "Speed test" : "Running checks";
      if (total) msg += " · " + done + " of " + total;
      const waiting = (live.ids || []).filter((id) => !(live.done || []).some((r) => r.id === id));
      if (live.phase && waiting.includes("speed")) msg += " · " + live.phase.replace(/^speed · /, "");
      else if (waiting.length && waiting.length <= 3) msg += " · waiting on " + waiting.join(", ");
      status.textContent = msg;
    } else {
      status.textContent = state.message;
    }
  }

  async function start(speed) {
    state.message = "";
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
        if (!state.live || !state.live.running) state.live = body;
        state.selected = null;
      } else {
        state.message = body.error || "Request failed (" + res.status + ")";
        state.error = true;
      }
    } catch (e) {
      state.message = "Cannot reach the service.";
      state.error = true;
    }
    renderAll();
  }

  // ---- checks table -----------------------------------------------------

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

  // One strip per row, all aligned: tick i is the i-th most recent run. A
  // group's strip shows the worst of its checks in each run.
  function strip(ids, label) {
    const runs = state.history.slice(-STRIP_RUNS);
    const width = STRIP_RUNS * TICK_W;
    const s = svg("svg", {
      class: "strip", width, height: STRIP_H, viewBox: "0 0 " + width + " " + STRIP_H,
      preserveAspectRatio: "none", role: "img",
      "aria-label": label + " history, " + runs.length + " runs",
    });
    const offset = STRIP_RUNS - runs.length;
    runs.forEach((run, i) => {
      const st = worstAt(run, ids);
      if (!st) return;
      const x = (offset + i) * TICK_W;
      const h = st === "fail" ? STRIP_H : st === "warn" ? STRIP_H * 0.7 : st === "skip" ? 2 : STRIP_H * 0.45;
      s.appendChild(svg("rect", { class: "t-" + st, x, y: STRIP_H - h, width: TICK_W - 1, height: h }));
      if (run.id === state.selected) {
        s.appendChild(svg("rect", { class: "t-sel", x: x - 0.5, y: -1.5, width: TICK_W, height: STRIP_H + 3 }));
      }
      const hit = svg("rect", { class: "tick-hit", x, y: 0, width: TICK_W, height: STRIP_H });
      const title = svg("title", {});
      title.textContent = dayClock(run.started_at) + " · " + st;
      hit.appendChild(title);
      hit.addEventListener("click", () => select(run.id));
      s.appendChild(hit);
    });
    return s;
  }

  // Checks are grouped by section. A group where everything passed is one
  // line; a group with problems shows only those, plus a line for the rest.
  // Clicking a heading or summary line expands the whole group.
  function renderChecks() {
    const root = $("checks");
    root.replaceChildren();
    const groups = [];
    for (const r of shownResults()) {
      if (r.id === "speed" || outOfScope(r)) continue;
      const title = SECTIONS[r.category] || "Other";
      let g = groups.find((x) => x.title === title);
      if (!g) groups.push((g = { title, rows: [] }));
      g.rows.push(r);
    }
    groups.forEach((g, i) => {
      const box = el("div", "group");
      const h = el("h2", null, g.title);
      h.addEventListener("click", () => toggleGroup(g.title));
      box.appendChild(h);
      if (i === 0) box.appendChild(axis());

      const open = state.openGroups.has(g.title);
      const problems = g.rows.filter((r) => !r.pending && (r.status === "warn" || r.status === "fail"));
      const shown = open ? g.rows : problems;
      for (const r of shown) box.appendChild(row(r));
      if (!open && shown.length < g.rows.length) box.appendChild(summaryRow(g, problems.length > 0));
      root.appendChild(box);
    });
  }

  function toggleGroup(title) {
    state.openGroups.has(title) ? state.openGroups.delete(title) : state.openGroups.add(title);
    renderChecks();
  }

  // The collapsed remainder of a group: "all 4 passed", or "3 more passed"
  // under its problems, or live progress while a run is in flight.
  function summaryRow(g, afterProblems) {
    const rest = g.rows.filter((r) => r.pending || (r.status !== "warn" && r.status !== "fail"));
    const pending = rest.filter((r) => r.pending).length;
    const passed = rest.filter((r) => !r.pending && r.status === "pass").length;
    const skipped = rest.filter((r) => !r.pending && r.status === "skip").length;
    let label;
    if (pending) label = "checking, " + (g.rows.length - pending) + " of " + g.rows.length + " done";
    else if (afterProblems) label = passed + " more passed";
    else label = (passed === 1 ? "passed" : "all " + passed + " passed");
    if (!pending && skipped) label += ", " + skipped + " skipped";

    const div = el("div", "row summary " + (pending ? "pending" : passed ? "pass" : "skip"));
    div.title = "Show every check in " + g.title;
    div.append(el("span", "mark", pending ? "·" : passed ? MARKS.pass : MARKS.skip), el("span", "id", label), el("span", "value"));
    const st = el("span", "strip");
    st.appendChild(strip(rest.map((r) => r.id), g.title));
    div.appendChild(st);
    div.addEventListener("click", () => toggleGroup(g.title));
    return div;
  }

  function axis() {
    const a = el("div", "axis");
    a.append(el("span"), el("span"), el("span"));
    // The strip has a fixed width in runs, so its left edge is a fixed
    // time back: label that, not the oldest run we happen to have.
    const span = el("span");
    span.append(el("span", null, spanLabel()), el("span", null, "now"));
    a.appendChild(span);
    return a;
  }

  function spanLabel() {
    const hours = (STRIP_RUNS * (boot.interval_s || 900)) / 3600;
    return "← " + (hours >= 1 ? Math.round(hours) + " h" : Math.round(hours * 60) + " min") + " of runs";
  }

  function row(r) {
    const cls = "row " + (r.pending ? "pending" : r.status);
    const div = el("div", cls);
    div.append(
      el("span", "mark", r.pending ? "·" : MARKS[r.status] || ""),
      el("span", "id", r.id),
      el("span", "value", r.status === "skip" ? "skipped" : r.value || "–"),
    );
    const s = el("span", "strip");
    s.appendChild(strip([r.id], r.id));
    div.appendChild(s);

    const open = state.open.has(r.id) ? !autoOpen(r) : autoOpen(r);
    if (open && (r.detail || r.expected || ABOUT[r.id])) {
      const d = el("div", "detail");
      if (ABOUT[r.id]) d.appendChild(el("p", "about", ABOUT[r.id]));
      for (const line of splitDetail(r.detail)) d.appendChild(el("p", null, line));
      if (r.expected && r.status !== "pass") d.appendChild(el("p", "expected", "expected: " + r.expected));
      div.appendChild(d);
    }
    div.querySelector(".id").addEventListener("click", () => {
      state.open.has(r.id) ? state.open.delete(r.id) : state.open.add(r.id);
      renderChecks();
    });
    return div;
  }

  const autoOpen = (r) => !r.pending && (r.status === "warn" || r.status === "fail");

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
      list.append(el("dt", null, r.id), el("dd", null, ABOUT[r.id]));
    }
  }

  // Open the help panel for the header link and for #help in the URL.
  function openHelp(scroll) {
    const d = $("help");
    d.open = true;
    if (scroll) d.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  // ---- tab icon and title ------------------------------------------------

  // The tab shows the verdict: the icon's dot takes the headline's color,
  // and the title carries the headline, so a glance at the tab is enough.
  const DOT = { warn: "#c98612", fail: "#d23b2f" };
  function renderTab() {
    const report = shownReport();
    const v = report && !state.selected ? verdictOf(report) : null;
    document.title = v ? "transmog · " + v.title.replace(/\.$/, "") : "transmog";
    const link = $("icon");
    if (!link.dataset.base) link.dataset.base = link.href;
    const color = v && DOT[v.status];
    if (!color) {
      link.href = link.dataset.base;
      return;
    }
    const svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><style>.a{fill:none;stroke:#111;stroke-width:3.4;stroke-linecap:round}@media (prefers-color-scheme:dark){.a{stroke:#e9e7e0}}</style>' +
      '<path class="a" d="M6 28V15a10 10 0 0 1 20 0v13"/><circle fill="' + color + '" cx="16" cy="21" r="5"/></svg>';
    link.href = "data:image/svg+xml," + encodeURIComponent(svg);
  }

  // ---- recent changes ---------------------------------------------------

  // Transitions only (tunnel, uplink, switch, verdict), newest first.
  function renderJournal() {
    const section = $("journal"), list = $("journal-rows");
    list.replaceChildren();
    section.hidden = !state.journal.length;
    for (const e of state.journal.slice(-8).reverse()) {
      const li = el("li", "entry k-" + e.kind); // prefixed: "verdict" is also the headline's class
      li.append(el("span", "at", dayClock(e.at)), el("span", "text", e.text));
      list.appendChild(li);
    }
  }

  // ---- speed ------------------------------------------------------------

  function renderPerf() {
    const runs = state.history.filter((h) => h.speed);
    const section = $("perf");
    const rows = $("perf-rows");
    rows.replaceChildren();
    const live = shownResults().find((r) => r.id === "speed" && !r.pending);
    const latest = live && live.metrics ? live.metrics : runs.length ? runs[runs.length - 1].speed : null;
    if (!latest) {
      section.hidden = true;
      return;
    }
    section.hidden = false;
    const when = live && shownReport() ? null : runs.length ? runs[runs.length - 1].started_at : null;
    const metric = (key, label, unit, digits, lowIsBad) => {
      const series = runs.map((h) => h.speed[key]).filter((x) => typeof x === "number");
      const r = el("div", "prow");
      const num = el("span", "value");
      num.append(el("span", "num", fmt(latest[key], digits)), document.createTextNode(" "), el("span", "unit", unit));
      const s = el("span", "strip");
      s.appendChild(sparkline(series, lowIsBad));
      r.append(el("span", "mark"), el("span", "id", label), num, s);
      rows.appendChild(r);
    };
    metric("down_mbps", "download", "Mbps", 0, true);
    metric("up_mbps", "upload", "Mbps", 0, true);
    metric("idle_ms", "latency, idle", "ms", 0, false);
    metric("loaded_ms", "latency, loaded", "ms", 0, false);
    if (when) {
      const note = el("div", "prow");
      note.append(el("span"), el("span"), el("span", "unit", "measured " + ago(when) + "; " + runs.length + " test" + (runs.length === 1 ? "" : "s") + " kept"));
      rows.appendChild(note);
    }
  }

  const fmt = (x, d) => (typeof x === "number" ? x.toFixed(d) : "–");

  // Tufte sparkline: the line, the last value as a dot, the worst value
  // marked in the accent color.
  function sparkline(series, lowIsBad) {
    const width = STRIP_RUNS * TICK_W, h = STRIP_H + 4;
    const s = svg("svg", { class: "strip", width, height: h, viewBox: "0 0 " + width + " " + h, preserveAspectRatio: "none" });
    if (series.length < 2) return s;
    // Anchored at zero: Mbps and ms are ratio scales, and a min-to-max
    // scale would turn 77 -> 103 Mbps into a cliff.
    const min = Math.min(...series), max = Math.max(...series), span = max || 1;
    const x = (i) => width - (series.length - 1 - i) * (width / Math.max(series.length - 1, STRIP_RUNS / 4));
    const y = (v) => 2 + (h - 4) * (1 - v / span);
    const d = series.map((v, i) => (i ? "L" : "M") + x(i).toFixed(1) + " " + y(v).toFixed(1)).join("");
    s.appendChild(svg("path", { class: "spark-line", d }));
    const worst = lowIsBad ? series.indexOf(min) : series.indexOf(max);
    s.appendChild(svg("circle", { class: "spark-min", cx: x(worst), cy: y(series[worst]), r: 1.8 }));
    const last = series.length - 1;
    s.appendChild(svg("circle", { class: "spark-dot", cx: x(last), cy: y(series[last]), r: 1.8 }));
    return s;
  }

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

  function renderViewing() {
    const p = $("viewing");
    if (!state.selected || !state.selectedReport) {
      p.hidden = true;
      return;
    }
    p.hidden = false;
    p.replaceChildren(document.createTextNode("Showing the run from " + dayClock(state.selectedReport.started_at) + ". "));
    const back = el("a", null, "Back to latest");
    back.href = "#";
    back.addEventListener("click", (e) => { e.preventDefault(); select(null); });
    p.append(back, document.createTextNode(" (or use ← →)"));
  }

  // ---- chrome -----------------------------------------------------------

  function renderMeta() {
    const report = shownReport();
    const bits = [boot.scope === "router" ? "on " + (boot.model || "the router") : "on this device"];
    if (report && report.version) bits.push(report.version);
    $("meta").textContent = bits.join(" · ");
    const f = $("footer");
    f.replaceChildren(
      el("span", null, "Viewing from " + boot.viewer.addr + " (" + boot.viewer.via + ")"),
      el("span", null, state.history.length + " runs kept"),
      el("span", null, boot.interval_s ? "runs every " + Math.round(boot.interval_s / 60) + " min" : ""),
    );
  }

  function renderAll() {
    renderVerdict();
    renderControls();
    renderViewing();
    renderChecks();
    renderJournal();
    renderHelp();
    renderTab();
    renderPerf();
    renderMeta();
  }

  // ---- live updates -----------------------------------------------------

  function connect() {
    const es = new EventSource("/api/events");
    const on = (name, fn) => es.addEventListener(name, (e) => { fn(JSON.parse(e.data)); });
    on("state", (s) => { state.live = s; renderControls(); renderChecks(); });
    on("run-started", (s) => { state.live = s; state.message = ""; state.error = false; renderControls(); });
    on("progress", (s) => { state.live = s; renderControls(); renderChecks(); });
    on("check-done", (r) => {
      if (!state.live) return;
      state.live.done = (state.live.done || []).concat([r]);
      renderControls();
      renderChecks();
      if (r.id === "speed") renderPerf();
    });
    on("journal", (e) => { state.journal = state.journal.concat([e]).slice(-50); renderJournal(); });
    on("phase", (p) => { if (state.live) { state.live.phase = p; renderControls(); } });
    on("run-done", (d) => {
      state.live = { running: false };
      state.latest = d.report;
      state.history = state.history.concat([d.summary]).slice(-STRIP_RUNS);
      renderAll();
    });
    es.onerror = () => {
      state.message = "Reconnecting…";
      renderControls();
    };
    es.onopen = () => {
      if (state.message === "Reconnecting…") { state.message = ""; renderControls(); }
    };
  }

  // ---- start ------------------------------------------------------------

  document.addEventListener("DOMContentLoaded", () => {
    $("run").addEventListener("click", () => start(false));
    $("help-link").addEventListener("click", (e) => { e.preventDefault(); openHelp(true); });
    if (location.hash === "#help") openHelp(false);
    $("speed").addEventListener("click", () => start(true));
    document.addEventListener("keydown", (e) => {
      if (e.target.closest && e.target.closest("input, textarea")) return;
      if (e.key === "ArrowLeft") step(-1);
      if (e.key === "ArrowRight") step(1);
      if (e.key === "Escape") select(null);
    });
    renderAll();
    connect();
    setInterval(() => { renderVerdict(); }, 30000);
  });
})();
