// Records the demo page while it runs, for the README animation.
// node tools/record-demo.mjs <frames-dir> <width> <height> <light|dark> <url>
//
// The recording tells one short story, with a pointer and a caption drawn
// over the page so a reader can follow it. Both exist only in the
// recording; nothing here ships in the binary.
//   1. the page, as the last run left it
//   2. the pointer presses Run checks, and every check runs again
//   3. the run is done, and the headline says what it proved
// Frames are written with their real durations times SLOW, so the run
// plays slower than it happened.
import { spawn } from "node:child_process";
import { writeFileSync, mkdirSync, rmSync } from "node:fs";
const [out, w, h, scheme, url] = process.argv.slice(2);
const SLOW = 1.4; // playback stretch
const REST = 1600, GLIDE = 900, PRESS = 480, END = 2800; // ms, before SLOW
const CAPTIONS = [
  "The status page, as the last run left it.",
  "Press Run checks, and every check runs again.",
  "Done. The headline says what this run proved.",
];

rmSync(out, { recursive: true, force: true }); mkdirSync(out, { recursive: true });
const TMP = process.env.TMPDIR || "/tmp";
const port = 9800 + Math.floor(Math.random() * 100);
const chrome = spawn(process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  ["--headless=new", "--disable-gpu", "--hide-scrollbars", `--remote-debugging-port=${port}`, `--user-data-dir=${TMP}/transmog-rec-${port}`, "about:blank"], { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let target;
for (let i = 0; i < 50 && !target; i++) { try { target = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find((t) => t.type === "page"); } catch { await sleep(200); } }
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => (ws.onopen = r));
let id = 0; const wait = new Map(); const frames = [];
const send = (method, params = {}) => new Promise((r) => { const i = ++id; wait.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
ws.onmessage = (m) => {
  const d = JSON.parse(m.data);
  if (d.id && wait.has(d.id)) { wait.get(d.id)(d); wait.delete(d.id); }
  if (d.method === "Page.screencastFrame") {
    frames.push({ t: d.params.metadata.timestamp, data: d.params.data });
    ws.send(JSON.stringify({ id: ++id, method: "Page.screencastFrameAck", params: { sessionId: d.params.sessionId } }));
  }
};
const js = async (expression) => (await send("Runtime.evaluate", { expression, returnByValue: true })).result?.result?.value;

// The pointer and the caption, in the page's own colors and type. The page
// forbids inline styles, so its policy is switched off in this throwaway
// browser only.
const overlay = `(() => {
  const css = document.createElement("style");
  css.textContent = \`
    #rec-caption { position: fixed; left: 0; right: 0; bottom: 0; z-index: 9998; display: flex; align-items: baseline;
      gap: 1.1rem; padding: 0.85rem 3rem 0.95rem; background: var(--ink); color: var(--paper); font: 1.3rem var(--serif); }
    #rec-caption b { font-weight: normal; font-size: 0.95rem; font-variant: small-caps; letter-spacing: 0.08em; opacity: 0.7; }
    #rec-pointer { position: fixed; left: 0; top: 0; z-index: 9999; width: 28px; height: 38px; pointer-events: none;
      transition: transform ${GLIDE}ms cubic-bezier(0.45, 0, 0.25, 1); }
    #rec-pointer path { fill: var(--ink); stroke: var(--paper); stroke-width: 1.4; stroke-linejoin: round; }
    #rec-ring { position: fixed; z-index: 9997; box-sizing: border-box; border-radius: 50%; border: 3px solid var(--focus);
      pointer-events: none; opacity: 0; }
    #rec-ring.go { animation: rec-ring ${PRESS - 40}ms ease-out; }
    @keyframes rec-ring {
      from { opacity: 1; width: 12px; height: 12px; margin: -6px 0 0 -6px; }
      85% { opacity: 1; }
      to { opacity: 0; width: 64px; height: 64px; margin: -32px 0 0 -32px; }
    }
    .rec-pressed { background: var(--ink) !important; color: var(--paper) !important; }
  \`;
  document.head.append(css);
  const svg = "http://www.w3.org/2000/svg";
  const caption = document.createElement("div"); caption.id = "rec-caption";
  const step = document.createElement("b"), text = document.createElement("span");
  caption.append(step, text);
  const ring = document.createElement("div"); ring.id = "rec-ring";
  const pointer = document.createElementNS(svg, "svg"), arrow = document.createElementNS(svg, "path");
  pointer.id = "rec-pointer"; pointer.setAttribute("viewBox", "-1 -1 15 21");
  arrow.setAttribute("d", "M0 0V16.5L4.4 12.6L7.3 19.2L9.9 18L7 11.6H12.6Z");
  pointer.append(arrow);
  document.body.append(caption, ring, pointer);
  const captions = ${JSON.stringify(CAPTIONS)};
  window.rec = {
    caption(n) { step.textContent = n + " of " + captions.length; text.textContent = captions[n - 1]; },
    move(x, y) { pointer.style.transform = "translate(" + x + "px," + y + "px)"; },
    // A point inside the element, where a hand would put the pointer.
    over(sel) { const r = document.querySelector(sel).getBoundingClientRect(); return [Math.round(r.left + r.width * 0.62), Math.round(r.top + r.height * 0.6)]; },
    press(sel, x, y) {
      const el = document.querySelector(sel);
      ring.style.left = x + "px"; ring.style.top = y + "px"; ring.classList.remove("go"); void ring.offsetWidth; ring.classList.add("go");
      el.classList.add("rec-pressed");
      setTimeout(() => { el.classList.remove("rec-pressed"); el.click(); }, ${PRESS});
    },
    title() { return document.getElementById("verdict-title").textContent; },
  };
})()`;

await send("Emulation.setDeviceMetricsOverride", { width: +w, height: +h, deviceScaleFactor: 1, mobile: false });
await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: scheme }] });
await send("Page.enable");
await send("Page.setBypassCSP", { enabled: true });
await send("Page.navigate", { url });
await sleep(2500);
await js(overlay);
await js(`rec.caption(1); rec.move(${Math.round(+w * 0.58)}, ${Math.round(+h * 0.62)})`);
await sleep(GLIDE + 100); // the pointer settles before the first frame
await send("Page.startScreencast", { format: "png", everyNthFrame: 1 });

// 1. The page at rest.
await sleep(REST);
// 2. The pointer goes to the button and presses it.
const [x, y] = await js(`rec.over("#run")`);
await js(`rec.caption(2); rec.move(${x}, ${y})`);
await sleep(GLIDE + 250);
await js(`rec.press("#run", ${x}, ${y})`);
await sleep(PRESS + 250);
// Out of the way, beside the headline, which is what changes next.
await js(`rec.move(${Math.round(+w * 0.78)}, ${Math.round(+h * 0.14)})`);
const running = (t) => /^(Checking|Problem found)/.test(t || "");
for (let i = 0; i < 40 && !running(await js(`rec.title()`)); i++) await sleep(50);
for (let i = 0; i < 400 && running(await js(`rec.title()`)); i++) await sleep(50);
// 3. The result.
await js(`rec.caption(3)`);
await sleep(END);
const stopped = Date.now() / 1000;
await send("Page.stopScreencast");
await sleep(300);

// Write frames plus an ffmpeg concat list with their stretched durations.
let list = "";
frames.forEach((f, i) => {
  const name = `f${String(i).padStart(4, "0")}.png`;
  writeFileSync(`${out}/${name}`, Buffer.from(f.data, "base64"));
  const next = frames[i + 1] ? frames[i + 1].t : Math.max(stopped, f.t + 1);
  list += `file '${name}'\nduration ${(Math.max(0.02, next - f.t) * SLOW).toFixed(3)}\n`;
});
list += `file 'f${String(frames.length - 1).padStart(4, "0")}.png'\n`;
writeFileSync(`${out}/list.txt`, list);
console.log(frames.length + " frames");
ws.close(); chrome.kill(); process.exit(0);
