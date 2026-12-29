// nit-bg's releases: signs a release's installers with the updater key on this computer and
// writes latest.json, which the app's updater reads.
//
//   node scripts/release-nit.mjs <folder>
//
// The folder holds the version's installers: Windows' built here, Linux' and macOS' from a run
// of the CI workflow by hand (its artifacts detour-Linux and detour-macOS). Files that are signed
// already keep their signature. The key is ~/.tauri/detour-nit.key (or DETOUR_NIT_KEY); its
// password is asked for once (or comes from TAURI_SIGNING_PRIVATE_KEY_PASSWORD).
// Then upload the whole folder to a release whose tag is the version, without a "v".
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";

const REPO = "nit-bg/Detour";
// The updater asks for its own kind of package first, then for the system's.
const PACKAGES = [
  { end: "_x64-setup.exe", platforms: ["windows-x86_64", "windows-x86_64-nsis"] },
  { end: ".AppImage", platforms: ["linux-x86_64", "linux-x86_64-appimage"] },
  { end: ".deb", platforms: ["linux-x86_64-deb"] },
  { end: ".rpm", platforms: ["linux-x86_64-rpm"] },
  { end: ".app.tar.gz", platforms: ["darwin-aarch64", "darwin-x86_64", "darwin-aarch64-app", "darwin-x86_64-app"] },
];

const fail = (text) => {
  console.error(text);
  process.exit(1);
};

const dir = process.argv[2];
if (!dir || !fs.existsSync(dir)) fail("Usage: node scripts/release-nit.mjs <folder with the installers>");
const conf = JSON.parse(fs.readFileSync("src-tauri/tauri.conf.json", "utf8"));
const version = conf.version;

const names = fs.readdirSync(dir);
const found = PACKAGES.flatMap((p) => {
  const files = names.filter((n) => n.endsWith(p.end));
  if (files.length > 1) fail(`More than one *${p.end}: ${files.join(", ")}`);
  if (!files.length) console.log(`No *${p.end}: left out`);
  return files.map((name) => ({ ...p, name }));
});
if (!found.length) fail("No installers in the folder.");
for (const { name, end } of found) {
  // GitHub renames other characters, and the address in latest.json would be wrong.
  if (!/^[\w.-]+$/.test(name)) fail(`Rename ${name}: letters, digits, ".", "_" and "-" only`);
  // macOS' package has no version in its name.
  if (end !== ".app.tar.gz" && !name.includes(version)) fail(`${name} is not of version ${version}`);
}

/** Asks without showing what is typed. */
function askPassword(prompt) {
  if (!process.stdin.isTTY) fail("Run it in a terminal: it asks for the key's password.");
  return new Promise((resolve) => {
    process.stdout.write(prompt);
    process.stdin.setRawMode(true);
    process.stdin.setEncoding("utf8");
    let typed = "";
    process.stdin.on("data", function read(chunk) {
      for (const ch of chunk) {
        if (ch === "\u0003") process.exit(130);
        if (ch === "\r" || ch === "\n") {
          process.stdin.setRawMode(false);
          process.stdin.off("data", read);
          process.stdin.pause();
          process.stdout.write("\n");
          return resolve(typed);
        }
        typed = ch === "\u007f" || ch === "\b" ? typed.slice(0, -1) : typed + ch;
      }
    });
  });
}

const unsigned = found.filter((f) => !names.includes(`${f.name}.sig`));
if (unsigned.length) {
  const key = process.env.DETOUR_NIT_KEY || path.join(os.homedir(), ".tauri", "detour-nit.key");
  if (!fs.existsSync(key)) fail(`No updater key at ${key}`);
  const password = process.env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD ?? (await askPassword("Password of the updater key: "));
  const tauri = createRequire(import.meta.url).resolve("@tauri-apps/cli/tauri.js");
  for (const { name } of unsigned) {
    console.log(`Signing ${name}`);
    const run = spawnSync(process.execPath, [tauri, "signer", "sign", "-f", key, path.join(dir, name)], {
      env: { ...process.env, TAURI_SIGNING_PRIVATE_KEY_PASSWORD: password },
      stdio: ["ignore", "ignore", "inherit"],
    });
    if (run.status !== 0) fail(`Could not sign ${name}`);
  }
}

// Checked against the key in the app, as the updater does: a wrong one would stop every update.
const lines = (b64) => Buffer.from(b64, "base64").toString().split(/\r?\n/);
const pub = Buffer.from(lines(conf.plugins.updater.pubkey)[1], "base64");
const pubKey = crypto.createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), pub.subarray(10)]), format: "der", type: "spki" });
const platforms = {};
for (const { name, platforms: keys } of found) {
  const signature = fs.readFileSync(path.join(dir, `${name}.sig`), "utf8").trim();
  const sig = Buffer.from(lines(signature)[1], "base64");
  const hash = crypto.createHash("blake2b512").update(fs.readFileSync(path.join(dir, name))).digest();
  if (!sig.subarray(2, 10).equals(pub.subarray(2, 10)) || !crypto.verify(null, hash, pubKey, sig.subarray(10))) fail(`${name}: the signature does not fit the file and the key in the app`);
  console.log(`${name}: signature fits`);
  const url = `https://github.com/${REPO}/releases/download/${version}/${name}`;
  for (const k of keys) platforms[k] = { signature, url };
}

const latest = { version, notes: `Detour ${version}`, pub_date: new Date().toISOString().replace(/\.\d+Z$/, "Z"), platforms };
fs.writeFileSync(path.join(dir, "latest.json"), `${JSON.stringify(latest, null, 2)}\n`);
console.log(`latest.json: ${Object.keys(platforms).join(", ")}`);
