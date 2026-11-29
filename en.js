#!/usr/bin/env node
import crypto from "crypto";
import readline from "readline";
import fs from "fs";

/* ---------- prompt helpers ---------- */
function ask(q) {
  return new Promise((r) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    rl.question(q, (ans) => { rl.close(); r(ans); });
  });
}

function askHidden(q) {
  return new Promise((resolve) => {
    const { stdin, stdout } = process;
    if (!stdin.isTTY) {
      const rl = readline.createInterface({ input: stdin, output: stdout });
      rl.question(q, (ans) => { rl.close(); resolve(ans); });
      return;
    }
    stdout.write(q);
    readline.emitKeypressEvents(stdin);
    stdin.setRawMode(true);
    stdin.setEncoding("utf8");
    stdin.resume();
    let buf = "";
    function cleanup() { try { stdin.setRawMode(false); } catch {}; stdin.off("keypress", onKey); stdin.pause(); }
    function onKey(str, key = {}) {
      if (key.ctrl && key.name === "c") { stdout.write("\n"); cleanup(); process.exit(1); }
      else if (key.name === "return" || key.name === "enter") { stdout.write("\n"); cleanup(); resolve(buf); }
      else if (key.name === "backspace" || key.sequence === "\x7f") { if (buf.length) { buf = buf.slice(0, -1); stdout.write("\b \b"); } }
      else if (typeof str === "string" && str.length === 1 && !key.ctrl && !key.meta) { buf += str; stdout.write("*"); }
    }
    stdin.on("keypress", onKey);
  });
}

/* ---------- base62 encode/decode ---------- */
const ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const BASE = BigInt(ALPHABET.length);
const bufToBig = (b) => (b.length ? BigInt("0x" + b.toString("hex")) : 0n);
const bigToBase62 = (n) => { if (n === 0n) return ALPHABET[0]; let s=""; while(n){ s=ALPHABET[Number(n%BASE)]+s; n/=BASE; } return s; };
function encodeBase62(buf) { const withPref = Buffer.concat([Buffer.from([1]), buf]); return bigToBase62(bufToBig(withPref)); }
function base62ToBig(s){let n=0n;for(const c of s){const i=ALPHABET.indexOf(c);if(i<0)throw new Error("Invalid char");n=n*BASE+BigInt(i);}return n;}
function bigToBuf(n){let h=n.toString(16);if(h.length%2)h="0"+h;return Buffer.from(h,"hex");}
function decodeBase62(s){const b=bigToBuf(base62ToBig(s));if(b[0]!==1)throw new Error("Invalid payload");return b.slice(1);}

/* ---------- AES-256-GCM ---------- */
async function main() {
  const text = await ask("Original: ");
  const desc = await ask("Describe: ");
  const pass = await askHidden("Password: ");
  const pass2 = await askHidden("Re-enter: ");
  if (pass !== pass2) { console.error("Password doesn't match."); process.exit(1); }

  const version = Buffer.from([1]);
  const salt = crypto.randomBytes(16);
//   const key = crypto.scryptSync(pass, salt, 32, { N: 2 ** 15, r: 8, p: 1 });
const key = crypto.scryptSync(pass, salt, 32, { N: 2 ** 14, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  const iv = crypto.randomBytes(12);

  const payload = JSON.stringify({ d: desc, t: text });
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(payload, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  const out = Buffer.concat([version, salt, iv, ciphertext, tag]);
  console.log("\n--- Encrypted String ---");
  console.log(encodeBase62(out));
  fs.writeFileSync("output.txt", encodeBase62(out));

  salt.fill(0); iv.fill(0); key.fill(0);
}
main();