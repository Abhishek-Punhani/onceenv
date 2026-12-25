// Take this program's secrets from a onceenv hub, and follow their changes.
//
//   const { load, watch } = require("@onceenv/sdk");
//   const values = await load();
//   connect(values.get("DATABASE_URL"));
//   for await (const v of watch()) reconnect(v.get("DATABASE_URL"));
//
// The package starts the `onceenv` program and speaks protobuf with it over a
// pipe. All cryptography happens there.
"use strict";
const { spawn } = require("node:child_process");
const protobuf = require("protobufjs/light");

const root = protobuf.Root.fromJSON(require("./messages.json"));
const Request = root.lookupType("onceenv.v1.SdkRequest");
const Response = root.lookupType("onceenv.v1.SdkResponse");
const MAX = 64 << 20;

class OnceenvError extends Error {
  constructor(message, retryable = false) {
    super(message);
    this.name = "OnceenvError";
    this.retryable = retryable;
  }
}

// Values does not show its content when it is logged or turned into JSON.
class Values {
  #values;
  #versions;
  constructor(m) {
    this.#values = new Map(Object.entries(m.values));
    this.#versions = new Map(Object.entries(m.versions));
    this.cached = m.cachedSeconds;
  }
  get(name) {
    if (!this.#values.has(name)) throw new OnceenvError(`this machine was not given ${name}`);
    return this.#values.get(name);
  }
  has(name) { return this.#values.has(name); }
  names() { return [...this.#values.keys()].sort(); }
  version(name) { return this.#versions.get(name) ?? 0; }
}

// The npm package "onceenv" contains the program. Without it, the PATH decides.
function program() {
  if (process.env.ONCEENV_BIN) return process.env.ONCEENV_BIN;
  try { return require("onceenv/binary.js")(); } catch { return "onceenv"; }
}

let token; // for a second call, but not where children can see it

function start(kind, o) {
  token = process.env.ONCEENV_TOKEN || token;
  delete process.env.ONCEENV_TOKEN;
  const env = { ...process.env };
  if (token) env.ONCEENV_TOKEN = token;
  const child = spawn(o.binary || program(), ["sdk"], { stdio: ["pipe", "pipe", "inherit"], env });
  child.stdin.on("error", () => {}); // it ended early: what it said, or its code, explains more
  child.stdin.write(Request.encodeDelimited(Request.fromObject({ [kind]: { options: {
    connect: o.connect || "", cacheDir: o.cacheDir || "", cacheMaxAgeSeconds: o.cacheMaxAgeSeconds || 0, timeoutSeconds: o.timeoutSeconds || 0 } } })).finish());
  return child;
}

async function* messages(child, onWarning) {
  const failed = new Promise((_, no) => child.once("error", (e) => no(new OnceenvError(`cannot start the onceenv program: ${e.message}`))));
  failed.catch(() => {});
  let buf = Buffer.alloc(0);
  const it = child.stdout[Symbol.asyncIterator]();
  for (;;) {
    const { done, value } = await Promise.race([it.next(), failed]);
    if (done) return;
    buf = Buffer.concat([buf, value]);
    for (;;) {
      let n = 0, at = 0;
      for (; at < buf.length; at++) {
        n += (buf[at] & 127) * 2 ** (7 * at);
        if (buf[at] < 128) break;
      }
      if (at > 4 || n > MAX) throw new OnceenvError("unexpected output from the onceenv program");
      if (at === buf.length || buf.length < at + 1 + n) break;
      const m = Response.toObject(Response.decode(buf.subarray(at + 1, at + 1 + n)), { oneofs: true, defaults: true, objects: true, longs: Number });
      buf = buf.subarray(at + 1 + n);
      if (m.kind === "error") throw new OnceenvError(m.error.message, m.error.retryable);
      if (m.kind === "warning") onWarning(m.warning);
      if (m.kind === "values") yield new Values(m.values);
    }
  }
}

const warn = (m) => process.emitWarning(m, "OnceenvWarning");

async function load(o = {}) {
  const child = start("load", o);
  try {
    for await (const v of messages(child, o.onWarning || warn)) return v;
  } finally {
    child.stdin.end();
  }
  throw new OnceenvError("the onceenv program ended without an answer");
}

async function* watch(o = {}) {
  const child = start("watch", o);
  const stop = () => child.stdin.end(); // then it ends by itself
  o.signal?.addEventListener("abort", stop, { once: true });
  if (o.signal?.aborted) stop();
  try {
    yield* messages(child, o.onWarning || warn);
    if (!o.signal?.aborted) throw new OnceenvError("the onceenv program ended", true);
  } finally {
    o.signal?.removeEventListener("abort", stop);
    stop();
  }
}

module.exports = { load, watch, Values, OnceenvError };
