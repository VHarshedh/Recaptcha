"use strict";
const crypto = require("node:crypto");
const fs = require("node:fs");

const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
// Original 5x7 outline templates. Only transformed path commands leave the server.
const BUILTIN_FONT = {
  A:"01110/10001/10001/11111/10001/10001/10001", B:"11110/10001/10001/11110/10001/10001/11110",
  C:"01111/10000/10000/10000/10000/10000/01111", D:"11110/10001/10001/10001/10001/10001/11110",
  E:"11111/10000/10000/11110/10000/10000/11111", F:"11111/10000/10000/11110/10000/10000/10000",
  G:"01111/10000/10000/10111/10001/10001/01111", H:"10001/10001/10001/11111/10001/10001/10001",
  J:"00111/00010/00010/00010/10010/10010/01100", K:"10001/10010/10100/11000/10100/10010/10001",
  L:"10000/10000/10000/10000/10000/10000/11111", M:"10001/11011/10101/10101/10001/10001/10001",
  N:"10001/11001/10101/10011/10001/10001/10001", P:"11110/10001/10001/11110/10000/10000/10000",
  Q:"01110/10001/10001/10001/10101/10010/01101", R:"11110/10001/10001/11110/10100/10010/10001",
  S:"01111/10000/10000/01110/00001/00001/11110", T:"11111/00100/00100/00100/00100/00100/00100",
  U:"10001/10001/10001/10001/10001/10001/01110", V:"10001/10001/10001/10001/10001/01010/00100",
  W:"10001/10001/10001/10101/10101/11011/10001", X:"10001/10001/01010/00100/01010/10001/10001",
  Y:"10001/10001/01010/00100/00100/00100/00100", Z:"11111/00001/00010/00100/01000/10000/11111",
  2:"01110/10001/00001/00010/00100/01000/11111", 3:"11110/00001/00001/01110/00001/00001/11110",
  4:"00010/00110/01010/10010/11111/00010/00010", 5:"11111/10000/10000/11110/00001/00001/11110",
  6:"01110/10000/10000/11110/10001/10001/01110", 7:"11111/00001/00010/00100/01000/01000/01000",
  8:"01110/10001/10001/01110/10001/10001/01110", 9:"01110/10001/10001/01111/00001/00001/01110",
};

function parseGlyphMatrix(ch, raw) {
  let rawRows;
  if (typeof raw === "string") {
    rawRows = raw.split("/");
  } else if (Array.isArray(raw)) {
    rawRows = raw;
  } else {
    throw new Error(`Invalid glyph template for "${ch}"`);
  }
  const rows = rawRows.length;
  if (rows < 3 || rows > 32) {
    throw new Error(`Invalid glyph row count for "${ch}"`);
  }
  let cols = -1;
  const cells = [];
  for (let y = 0; y < rows; y++) {
    const row = rawRows[y];
    let rowBits;
    if (typeof row === "string") {
      if (!/^[01]+$/.test(row)) throw new Error(`Invalid glyph string row for "${ch}"`);
      rowBits = [...row].map((c) => c === "1");
    } else if (Array.isArray(row)) {
      rowBits = row.map((v) => {
        if (v === 1 || v === "1" || v === true) return true;
        if (v === 0 || v === "0" || v === false) return false;
        throw new Error(`Invalid glyph cell value for "${ch}"`);
      });
    } else {
      throw new Error(`Invalid glyph row for "${ch}"`);
    }
    if (cols === -1) cols = rowBits.length;
    if (cols < 3 || cols > 32 || rowBits.length !== cols) {
      throw new Error(`Inconsistent or invalid glyph width for "${ch}"`);
    }
    for (let x = 0; x < cols; x++) {
      if (rowBits[x]) cells.push([x, y]);
    }
  }
  if (cells.length === 0) {
    throw new Error(`Glyph for "${ch}" must contain at least one active pixel`);
  }
  return Object.freeze({ cols, rows, cells });
}

function parseGlyphFont(rawFont) {
  if (!rawFont || typeof rawFont !== "object" || Array.isArray(rawFont)) {
    throw new Error("Invalid visual CAPTCHA font: expected JSON object");
  }
  const normalized = {};
  for (const ch of ALPHABET) {
    if (!Object.prototype.hasOwnProperty.call(rawFont, ch)) {
      throw new Error(`Visual CAPTCHA font missing character "${ch}"`);
    }
    normalized[ch] = parseGlyphMatrix(ch, rawFont[ch]);
  }
  return Object.freeze(normalized);
}

function loadGlyphFont(filePath) {
  const raw = JSON.parse(fs.readFileSync(filePath, "utf8"));
  return parseGlyphFont(raw);
}

const DEFAULT_FONT_PARSED = parseGlyphFont(BUILTIN_FONT);
const configuredFontPath = process.env.ATTESTATION_CAPTCHA_FONT_PATH;
const ACTIVE_FONT =
  configuredFontPath && configuredFontPath.trim()
    ? loadGlyphFont(configuredFontPath.trim())
    : DEFAULT_FONT_PARSED;

const random = (lo, hi) => lo + crypto.randomInt(1_000_000) / 1_000_000 * (hi - lo);
function answerHash(secret, answer, challengeId) {
  return crypto.createHmac("sha256", secret).update(answer.toLowerCase() + challengeId).digest();
}

function renderAnswer(answer, fontMap = ACTIVE_FONT) {
  const palette = ["#334155", "#475569", "#536479"], paths = [];
  const layerOffsets = Array.from({ length: 3 }, (_, layer) => [random(-80, 80) + layer * 55, random(-55, 55)]);
  const phase = random(0, Math.PI * 2);
  function transform(cx, cy, halfW, halfH) {
    const angle = random(-28, 28) * Math.PI / 180, shear = random(-0.14, 0.14);
    const scale = random(0.9, 1.08), wave = random(0.8, 2.3);
    return (x, y) => {
      x = (x - halfW) * scale + shear * y + wave * Math.sin(y / 8 + phase);
      y -= halfH;
      return [cx + x * Math.cos(angle) - y * Math.sin(angle), cy + x * Math.sin(angle) + y * Math.cos(angle)];
    };
  }
  function blob(point, x, y, layer, phaseOffset = 0, scaleFactor = 1) {
    const w = random(2.3, 2.9) * scaleFactor, h = random(4.5, 5.5) * scaleFactor, bend = random(-0.5, 0.5) * scaleFactor;
    const p = (a, b) => {
      const v = point(a, b);
      return (v[0] - layerOffsets[layer][0] + phaseOffset).toFixed(2) + " " +
        (v[1] - layerOffsets[layer][1] - phaseOffset).toFixed(2);
    };
    paths.push({ d: "M" + p(x,y) + "C" + p(x+w,y+bend) + " " + p(x+w,y+h/2) + " " + p(x+w,y+h) +
      "C" + p(x,y+h-bend) + " " + p(x,y+h/2) + " " + p(x,y) + "Z",
      color: palette[crypto.randomInt(palette.length)], layer });
  }
  function cluster(cells, cx, cy, cols = 5, rows = 7) {
    const cellSize = Math.min(5, 25 / cols, 35 / rows);
    const scaleFactor = cellSize / 5;
    const halfW = (cols * cellSize) / 2;
    const halfH = (rows * cellSize) / 2;
    const point = transform(cx, cy, halfW, halfH);
    let shard = crypto.randomInt(3);
    for (const [x, y] of cells) {
      const layer = shard++ % 3;
      const px = x * cellSize, py = y * cellSize;
      blob(point, px, py, layer, 0, scaleFactor);
      blob(point, px + cellSize / 2, py, (layer + 1) % 3, 0, scaleFactor);
      // Complementary twins share the same local bounding region and palette.
      if (crypto.randomInt(4) === 0) {
        blob(point, px, py, (layer + 2) % 3, 0.65 * scaleFactor, scaleFactor);
        blob(point, px + cellSize / 2, py, layer, -0.65 * scaleFactor, scaleFactor);
      }
    }
  }
  for (let i = 0; i < answer.length; i++) {
    const rawGlyph = fontMap[answer[i]];
    const glyph = rawGlyph && Array.isArray(rawGlyph.cells) ? rawGlyph : parseGlyphMatrix(answer[i], rawGlyph);
    cluster(glyph.cells, 35 + i * 45 + random(-7, 7), random(30, 90), glyph.cols, glyph.rows);
  }
  // Connected pseudo-glyphs use the same paired density and affine generator,
  // distributed across the full canvas height (including the center band).
  const decoyYBands = [30, 38, 46, 54, 64, 72, 80, 88];
  for (let i = decoyYBands.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [decoyYBands[i], decoyYBands[j]] = [decoyYBands[j], decoyYBands[i]];
  }
  for (let i = 0; i < 8; i++) {
    const cells = new Map(); let x = crypto.randomInt(5), y = crypto.randomInt(7);
    for (let step = 0; step < 45; step++) {
      cells.set(x+":"+y, [x,y]);
      const axis = crypto.randomInt(2), delta = crypto.randomInt(2) ? 1 : -1;
      if (axis) x = Math.max(0,Math.min(4,x+delta)); else y = Math.max(0,Math.min(6,y+delta));
    }
    const cx = Math.max(22, Math.min(288, 22 + (i % 7) * 43 + random(-7, 7)));
    const cy = Math.max(30, Math.min(90, decoyYBands[i] + random(-4, 4)));
    cluster([...cells.values()], cx, cy, 5, 7);
  }
  for (let i = paths.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1); [paths[i], paths[j]] = [paths[j], paths[i]];
  }
  return { width: 310, height: 120, background: "#f1f5f9", palette, paths,
    noise: { layerOffsets, fps: 60, particles: 300, seed: crypto.randomBytes(4).readUInt32BE(), opacity: 0.32 } };
}

function generateVisual(secret, challengeId) {
  const answer = Array.from({ length: 6 }, () => ALPHABET[crypto.randomInt(ALPHABET.length)]).join("");
  return { answerHash: answerHash(secret, answer, challengeId), instructions: renderAnswer(answer) };
}
module.exports = { generateVisual, renderAnswer, answerHash, ALPHABET, parseGlyphFont, loadGlyphFont };
