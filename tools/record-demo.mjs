// Records the demo page while it runs, for the README animation.
// node tools/record-demo.mjs <frames-dir> <width> <height> <light|dark> <url> <actions-json> [ms]
// Records a screencast while running timed actions: [[ms, "js"], ...]
import { spawn } from "node:child_process";
import { writeFileSync, mkdirSync, rmSync } from "node:fs";
const [out, w, h, scheme, url, actionsJSON, totalMs = "7000"] = process.argv.slice(2);
const actions = JSON.parse(actionsJSON);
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
await send("Emulation.setDeviceMetricsOverride", { width: +w, height: +h, deviceScaleFactor: 1, mobile: false });
await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: scheme }] });
await send("Page.enable");
await send("Page.navigate", { url });
await sleep(2500);
await send("Page.startScreencast", { format: "png", everyNthFrame: 1 });
const t0 = Date.now();
for (const [at, js] of actions) {
  const d = at - (Date.now() - t0); if (d > 0) await sleep(d);
  await send("Runtime.evaluate", { expression: js });
}
const rest = +totalMs - (Date.now() - t0); if (rest > 0) await sleep(rest);
await send("Page.stopScreencast");
await sleep(300);
// Write frames plus an ffmpeg concat list with real durations.
let list = "";
frames.forEach((f, i) => {
  const name = `f${String(i).padStart(4, "0")}.png`;
  writeFileSync(`${out}/${name}`, Buffer.from(f.data, "base64"));
  const next = frames[i + 1] ? frames[i + 1].t : f.t + 1.5;
  list += `file '${name}'\nduration ${Math.max(0.02, next - f.t).toFixed(3)}\n`;
});
list += `file 'f${String(frames.length - 1).padStart(4, "0")}.png'\n`;
writeFileSync(`${out}/list.txt`, list);
console.log(frames.length + " frames");
ws.close(); chrome.kill(); process.exit(0);
