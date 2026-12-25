// A small web app that needs two secrets. It knows nothing about onceenv.
"use strict";
const http = require("node:http");
const { execFileSync } = require("node:child_process");
const { DB_PASSWORD, DATABASE_URL, PORT = "3000" } = process.env;
if (!DATABASE_URL) {
  console.error("DATABASE_URL is missing");
  process.exit(1);
}
http.createServer((req, res) => {
  // For the test only: a real app must never answer with this.
  const seen = Object.keys(process.env).filter((k) => k.startsWith("ONCEENV"));
  const child = execFileSync("env", { encoding: "utf8" }).includes("onceenv-machine1:");
  res.end(JSON.stringify({ url: DATABASE_URL, raw: DB_PASSWORD ?? null, onceenv_variables: seen, child_has_token: child }) + "\n");
}).listen(Number(PORT), "127.0.0.1", () => console.log("app is up"));
