// Screenshot a page after it has actually finished loading data.
//
// `--screenshot` fires at first paint, which is too early for an app that opens a
// server over the network: it captured the login box while the DOM dump (taken
// after the virtual time budget) had the messages. This drives Edge over the
// DevTools protocol instead, waits a real amount of time, checks the DOM, then
// captures.
//
//   node tools/shot.mjs <url> <out.png> [waitMs]

import { spawn } from "node:child_process";
import { writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [url, outPath, waitRaw] = process.argv.slice(2);
if (!url || !outPath) {
  console.error("usage: node tools/shot.mjs <url> <out.png> [waitMs]");
  process.exit(2);
}
const waitMs = Number(waitRaw ?? 6000);

const EDGE = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
const PORT = 9333;
const profile = mkdtempSync(join(tmpdir(), "hive-shot-"));

const edge = spawn(
  EDGE,
  [
    "--headless",
    "--disable-gpu",
    "--no-first-run",
    "--no-sandbox",
    `--user-data-dir=${profile}`,
    `--remote-debugging-port=${PORT}`,
    "about:blank",
  ],
  { stdio: "ignore" },
);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function targetUrl() {
  for (let i = 0; i < 50; i++) {
    try {
      const res = await fetch(`http://127.0.0.1:${PORT}/json/list`);
      const list = await res.json();
      const page = list.find((t) => t.type === "page");
      if (page?.webSocketDebuggerUrl) return page.webSocketDebuggerUrl;
    } catch {
      /* not up yet */
    }
    await sleep(200);
  }
  throw new Error("devtools endpoint never appeared");
}

const ws = new WebSocket(await targetUrl());
await new Promise((resolve, reject) => {
  ws.addEventListener("open", resolve, { once: true });
  ws.addEventListener("error", reject, { once: true });
});

let nextId = 1;
const pending = new Map();

ws.addEventListener("message", (event) => {
  const msg = JSON.parse(event.data);
  const entry = pending.get(msg.id);
  if (!entry) return;
  pending.delete(msg.id);
  if (msg.error) entry.reject(new Error(JSON.stringify(msg.error)));
  else entry.resolve(msg.result);
});

function send(method, params = {}) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });
}

try {
  await send("Page.enable");
  await send("Runtime.enable");
  await send("Emulation.setDeviceMetricsOverride", {
    width: 1280,
    height: 800,
    deviceScaleFactor: 1,
    mobile: false,
  });

  await send("Page.navigate", { url });
  await sleep(waitMs);

  // Report what actually made it into the DOM, so a screenshot is never the only
  // evidence that the page worked.
  const probe = await send("Runtime.evaluate", {
    expression: "document.body.innerText.slice(0, 400)",
    returnByValue: true,
  });
  console.log("--- page text ---");
  console.log(probe.result.value.trim());

  const shot = await send("Page.captureScreenshot", { format: "png" });
  writeFileSync(outPath, Buffer.from(shot.data, "base64"));
  console.log(`\nwrote ${outPath}`);
} finally {
  ws.close();
  edge.kill();
}
