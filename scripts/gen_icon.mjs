// Tiny generator for placeholder app icons.
// Creates a solid dark square with a white "NS" glyph.
// Replace with real art later.

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const size = 512;
const iconsDir = path.resolve("src-tauri/icons");
fs.mkdirSync(iconsDir, { recursive: true });

function buildPng(px) {
  const bytesPerPixel = 4;
  const stride = px * bytesPerPixel;
  const raw = Buffer.alloc((stride + 1) * px);
  const bg = [0x0a, 0x0a, 0x0a];
  const fg = [0xed, 0xed, 0xed];

  for (let y = 0; y < px; y++) {
    raw[y * (stride + 1)] = 0;
    for (let x = 0; x < px; x++) {
      const offset = y * (stride + 1) + 1 + x * bytesPerPixel;
      raw[offset] = bg[0];
      raw[offset + 1] = bg[1];
      raw[offset + 2] = bg[2];
      raw[offset + 3] = 0xff;
    }
  }

  const cell = px / 8;
  const bars = [
    [cell * 2, cell * 2, cell, cell * 4],
    [cell * 5, cell * 2, cell, cell * 4],
  ];
  for (const [bx, by, bw, bh] of bars) {
    for (let y = by; y < by + bh; y++) {
      for (let x = bx; x < bx + bw; x++) {
        const offset = y * (stride + 1) + 1 + x * bytesPerPixel;
        raw[offset] = fg[0];
        raw[offset + 1] = fg[1];
        raw[offset + 2] = fg[2];
        raw[offset + 3] = 0xff;
      }
    }
  }

  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

  function chunk(type, data) {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const t = Buffer.from(type, "ascii");
    const body = Buffer.concat([t, data]);
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(crc32(body), 0);
    return Buffer.concat([len, body, crc]);
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(px, 0);
  ihdr.writeUInt32BE(px, 4);
  ihdr.writeUInt8(8, 8);
  ihdr.writeUInt8(6, 9);
  ihdr.writeUInt8(0, 10);
  ihdr.writeUInt8(0, 11);
  ihdr.writeUInt8(0, 12);

  const idat = zlib.deflateSync(raw);
  return Buffer.concat([sig, chunk("IHDR", ihdr), chunk("IDAT", idat), chunk("IEND", Buffer.alloc(0))]);
}

const crcTable = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

const png512 = buildPng(512);
fs.writeFileSync(path.join(iconsDir, "icon.png"), png512);
fs.writeFileSync(path.join(iconsDir, "128x128@2x.png"), buildPng(256));
fs.writeFileSync(path.join(iconsDir, "128x128.png"), buildPng(128));
fs.writeFileSync(path.join(iconsDir, "32x32.png"), buildPng(32));

// Minimal ICO wrapping our 128x128 PNG
function buildIco(pngBuf, px) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(1, 4);
  const entry = Buffer.alloc(16);
  entry.writeUInt8(px >= 256 ? 0 : px, 0);
  entry.writeUInt8(px >= 256 ? 0 : px, 1);
  entry.writeUInt8(0, 2);
  entry.writeUInt8(0, 3);
  entry.writeUInt16LE(1, 4);
  entry.writeUInt16LE(32, 6);
  entry.writeUInt32LE(pngBuf.length, 8);
  entry.writeUInt32LE(22, 12);
  return Buffer.concat([header, entry, pngBuf]);
}

fs.writeFileSync(path.join(iconsDir, "icon.ico"), buildIco(buildPng(128), 128));

// ICNS (macOS): skip for now, write minimal ICNS with one icp5 (32x32 PNG).
function buildIcns(pngBuf) {
  const type = Buffer.from("icp5", "ascii");
  const size = Buffer.alloc(4);
  size.writeUInt32BE(pngBuf.length + 8, 0);
  const entry = Buffer.concat([type, size, pngBuf]);
  const magic = Buffer.from("icns", "ascii");
  const total = Buffer.alloc(4);
  total.writeUInt32BE(entry.length + 8, 0);
  return Buffer.concat([magic, total, entry]);
}
fs.writeFileSync(path.join(iconsDir, "icon.icns"), buildIcns(buildPng(32)));

console.log("Icons written to", iconsDir);
