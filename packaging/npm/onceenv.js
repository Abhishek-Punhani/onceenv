#!/usr/bin/env node
// Starts the onceenv binary for this platform.
"use strict";
const { spawn } = require("node:child_process");
let bin;
try {
  bin = require("./binary.js")();
} catch (e) {
  console.error(`onceenv: ${e.message}`);
  process.exit(1);
}
const child = spawn(bin, process.argv.slice(2), { stdio: "inherit" });
for (const s of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(s, () => { child.kill(s); });
child.on("error", (e) => { console.error(`onceenv: ${e.message}`); process.exit(1); });
child.on("exit", (code, signal) => {
  if (!signal) process.exit(code);
  process.removeAllListeners(signal);
  process.kill(process.pid, signal);
});
