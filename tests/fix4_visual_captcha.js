"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const { ROOT_DIR } = require("./helpers");
const { generateVisual, renderAnswer } = require("../attestation/visual_captcha");
const { rasterize } = require("../attestation/raster");

async function testFix4ThreeLayerTemporalCaptcha() {
  // 4a. rasterize() emits 3 distinct layer frames and preserves width/height/noise
  const visual = generateVisual(crypto.randomBytes(32), "cid");
  const rendered = rasterize(visual.instructions);
  assert.equal(rendered.width, 310);
  assert.equal(rendered.height, 120);
  assert.equal(rendered.image, undefined);
  assert(Array.isArray(rendered.frames) && rendered.frames.length === 3);
  assert.deepEqual(rendered.noise, visual.instructions.noise);
  assert(new Set(rendered.frames).size === 3, "each layer must render its own distinct PNG");

  // 4b. visual_captcha eliminates center-band spatial leak
  const decoyYValues = [];
  for (let sample = 0; sample < 5; sample++) {
    const decoysOnly = renderAnswer("");
    for (const p of decoysOnly.paths) {
      const m = p.d.match(/^M(-?[\d.]+) (-?[\d.]+)/);
      decoyYValues.push(+m[2] + decoysOnly.noise.layerOffsets[p.layer][1]);
    }
  }
  assert(decoyYValues.some(y => y >= 45 && y <= 75), "decoys must appear in the center vertical band");
  assert(decoyYValues.some(y => y < 40) && decoyYValues.some(y => y > 80), "decoys must span full height");

  const charYValues = [];
  for (let sample = 0; sample < 10; sample++) {
    const withChars = renderAnswer("ABCDEF");
    for (const p of withChars.paths) {
      const m = p.d.match(/^M(-?[\d.]+) (-?[\d.]+)/);
      charYValues.push(+m[2] + withChars.noise.layerOffsets[p.layer][1]);
    }
  }
  assert(charYValues.some(y => y < 42) || charYValues.some(y => y > 78), "real character cy offsets must vary broadly beyond center band");

  // 4c. step_up.js paint() clears canvas, cycles all 3 frames via rAF, and moves noise particles
  const drawnImages = [];
  const particleRects = [];
  let clearCount = 0;
  let rafCallback = null;
  let nowMs = 0;
  const elements = [];
  function makeEl(tag) {
    const node = {
      tag, children: [], events: {}, value: "ABC234", width: 310, height: 120,
      append(...nodes) { this.children.push(...nodes); },
      appendChild(child) { this.children.push(child); return child; },
      setAttribute() {}, checkValidity() { return true; },
      addEventListener(name, fn) { this.events[name] = fn; },
      removeEventListener() {},
      attachShadow() { return makeEl("shadow"); },
      remove() {}, focus() {},
      getContext() {
        return {
          globalAlpha: 1,
          fillStyle: "",
          clearRect() { clearCount++; },
          drawImage(img) { drawnImages.push(img._src); },
          fillRect(x, y, w, h) {
            if (w < 10 && h < 10) particleRects.push([x, y]);
          },
        };
      },
    };
    elements.push(node);
    return node;
  }
  const ctx = vm.createContext({
    AbortController,
    performance: { now: () => nowMs },
    requestAnimationFrame: (fn) => { rafCallback = fn; return 1; },
    cancelAnimationFrame: () => { rafCallback = null; },
    setTimeout, clearTimeout, setInterval, clearInterval,
    Image: class {
      set src(v) { this._src = v; if (this.onload) this.onload(); }
    },
    document: { body: makeEl("body"), activeElement: { focus() {} }, createElement: makeEl },
    Object, Math, Array, Promise, Error, Number, window: {},
  });
  ctx.window = ctx;
  vm.runInContext(fs.readFileSync(path.join(ROOT_DIR, "compiler/step_up.js"), "utf8"), ctx);
  const modal = ctx.openVisualChallenge(rendered, 60_000);
  modal.answer.catch(() => {});
  for (let tick = 0; tick < 4; tick++) {
    nowMs += 20;
    if (rafCallback) rafCallback(nowMs);
  }
  assert(clearCount >= 4, "paint() must clear canvas before each frame tick");
  assert.deepEqual(new Set(drawnImages).size, 3, "paint() must cycle through all 3 rasterized layer frames");
  assert(particleRects.length >= 20 && particleRects[0][0] !== particleRects[particleRects.length - 1][0], "noise particles must move across frames");
  modal.destroy();
}

module.exports = { testFix4ThreeLayerTemporalCaptcha };
