// load() asks the onceenv binary for this machine's secrets and puts them in
// process.env. Prefer `onceenv run --remote -- node app.js` where you can: then
// the machine token was never in this process at all.
"use strict";
const { execFileSync } = require("node:child_process");

function load({ bin, args = [], override = false } = {}) {
  const out = execFileSync(bin || require("./binary.js")(), ["fetch", ...args],
    { stdio: ["ignore", "pipe", "inherit"], maxBuffer: 64 << 20, encoding: "utf8" });
  delete process.env.ONCEENV_TOKEN; // so that children do not inherit it
  const values = JSON.parse(out);
  for (const [k, v] of Object.entries(values)) {
    if (override || process.env[k] === undefined) process.env[k] = v;
  }
  return values;
}

module.exports = { load };
