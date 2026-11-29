#!/usr/bin/env node
import crypto from "crypto";
import readline from "readline";

/* ---------- prompt helpers ---------- */
function ask(q){return new Promise((r)=>{const rl=readline.createInterface({input:process.stdin,output:process.stdout,terminal:true});rl.question(q,(a)=>{rl.close();r(a);});});}
function askHidden(q){return new Promise((resolve)=>{const{stdin,stdout}=process;if(!stdin.isTTY){const rl=readline.createInterface({input:stdin,output:stdout});rl.question(q,(a)=>{rl.close();resolve(a);});return;}stdout.write(q);readline.emitKeypressEvents(stdin);stdin.setRawMode(true);stdin.setEncoding("utf8");stdin.resume();let buf="";function cleanup(){try{stdin.setRawMode(false);}catch{}stdin.off("keypress",onKey);stdin.pause();}function onKey(str,key={}){if(key.ctrl&&key.name==="c"){stdout.write("\n");cleanup();process.exit(1);}else if(key.name==="return"||key.name==="enter"){stdout.write("\n");cleanup();resolve(buf);}else if(key.name==="backspace"||key.sequence==="\x7f"){if(buf.length){buf=buf.slice(0,-1);stdout.write("\b \b");}}else if(typeof str==="string"&&str.length===1&&!key.ctrl&&!key.meta){buf+=str;stdout.write("*");}}stdin.on("keypress",onKey);});}

/* ---------- base62 decode ---------- */
const ALPHABET="0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";const BASE=BigInt(ALPHABET.length);
function base62ToBig(s){let n=0n;for(const c of s){const i=ALPHABET.indexOf(c);if(i<0)throw new Error("Invalid char");n=n*BASE+BigInt(i);}return n;}
function bigToBuf(n){let h=n.toString(16);if(h.length%2)h="0"+h;return Buffer.from(h,"hex");}
function decodeBase62(s){const b=bigToBuf(base62ToBig(s));if(b[0]!==1)throw new Error("Invalid payload");return b.slice(1);}

/* ---------- AES-256-GCM ---------- */
async function main(){
  const input=(await ask("Encrypted String: ")).trim();
  const pass=await askHidden("Password: ");
  const buf=decodeBase62(input);
  if(buf.length<1+16+12+16){console.error("Invalid data.");return;}
  const version=buf.readUInt8(0);
  if(version!==1){console.error("Wrong version.");return;}

  const salt=buf.slice(1,17);
  const iv=buf.slice(17,29);
  const tag=buf.slice(buf.length-16);
  const data=buf.slice(29,buf.length-16);

//   const key=crypto.scryptSync(pass,salt,32,{N:2**15,r:8,p:1});
const key = crypto.scryptSync(pass, salt, 32, { N: 2 ** 14, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  const dec=crypto.createDecipheriv("aes-256-gcm",key,iv);
  dec.setAuthTag(tag);
  let plain;
  try{plain=Buffer.concat([dec.update(data),dec.final()]).toString("utf8");}
  catch{console.error("Decoding failed.");return;}

  try{
    const obj=JSON.parse(plain);
    console.log("\n--- Result ---");
    console.log("Describe:",obj.d);
    console.log("Original:",obj.t);
  }catch{
    console.log("\n--- Original ---");
    console.log(plain);
  }

  salt.fill(0);iv.fill(0);key.fill(0);
}
main();