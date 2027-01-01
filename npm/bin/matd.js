#!/usr/bin/env node
// Downloads the prebuilt MATD binary for this platform on first
// run, caches it next to this script, then forwards all args.
// Written by Muse.
const { execFileSync } = require("child_process");
const fs = require("fs");
const https = require("https");
const path = require("path");

const VERSION = "0.1.9";
const assets = {
  "win32-x64": "matd-windows-x86_64.exe",
  "linux-x64": "matd-linux-x86_64",
  "darwin-arm64": "matd-macos-arm64",
};
const asset = assets[`${process.platform}-${process.arch}`];
if (!asset) {
  console.error(`matd: unsupported platform ${process.platform}-${process.arch}`);
  process.exit(1);
}
const binPath = path.join(__dirname, asset);

function run() {
  try {
    execFileSync(binPath, process.argv.slice(2), { stdio: "inherit" });
  } catch (e) {
    process.exit(typeof e.status === "number" ? e.status : 1);
  }
}

if (fs.existsSync(binPath)) {
  run();
} else {
  const url = `https://github.com/Alen1115/multi-agent-time-travel-debugger/releases/download/v${VERSION}/${asset}`;
  console.error(`matd: downloading ${asset} v${VERSION}...`);
  const download = (u) =>
    https.get(u, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        return download(res.headers.location);
      }
      if (res.statusCode !== 200) {
        console.error(`matd: download failed (${res.statusCode})`);
        process.exit(1);
      }
      const tmp = binPath + ".tmp";
      const out = fs.createWriteStream(tmp);
      res.pipe(out);
      out.on("finish", () => {
        fs.renameSync(tmp, binPath);
        fs.chmodSync(binPath, 0o755);
        run();
      });
    });
  download(url);
}
