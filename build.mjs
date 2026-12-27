import { readFileSync, writeFileSync } from "node:fs";
const html = readFileSync(new URL("./src/app.html", import.meta.url));
const worker = readFileSync(new URL("./src/worker.js", import.meta.url), "utf8");
const out = worker.replace("__HTML_B64__", html.toString("base64"))
  .replace("__BUILD_DATE__", new Date().toISOString());
if (out.includes("__HTML_B64__") || out.includes("__BUILD_DATE__")) throw new Error("placeholder not replaced");
writeFileSync(new URL("./_worker.js", import.meta.url), out);
console.log("built _worker.js", out.length, "bytes; html", html.length);
