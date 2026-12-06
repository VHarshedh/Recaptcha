"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const { ROOT_DIR } = require("./helpers");
const { difficultyForScore, validModalKinematics } = require("../attestation/adaptive_challenge");

async function testFix1ModalUxAndMonotonicity() {
  // 1a. Monotonic difficultyForScore
  const scores = [0.0, 0.1, 0.3499, 0.35, 0.4499, 0.45, 0.5499, 0.55, 0.6999];
  const diffs = scores.map(difficultyForScore);
  assert.deepEqual(diffs, [22, 22, 22, 22, 22, 20, 20, 18, 18]);
  for (let i = 1; i < diffs.length; i++) {
    assert(diffs[i] <= diffs[i - 1], `difficulty must be non-increasing at ${scores[i]}`);
  }

  // 1b. No programmatic input.focus() on open + 6th key held during Enter submit
  let clock = 0;
  let inputFocusCalled = false;
  const elements = [];
  function makeEl(tag) {
    const node = {
      tag, children: [], events: {}, value: "ABC234",
      append(...nodes) { this.children.push(...nodes); },
      appendChild(child) { this.children.push(child); return child; },
      setAttribute() {},
      checkValidity() { return true; },
      addEventListener(name, fn) { this.events[name] = fn; },
      removeEventListener() {},
      attachShadow() { return makeEl("shadow"); },
      remove() {},
      focus() { if (tag === "input") inputFocusCalled = true; },
      getContext() {
        return {
          clearRect() {}, fillRect() {}, drawImage() {},
          fillStyle: "", globalAlpha: 1,
        };
      },
    };
    elements.push(node);
    return node;
  }

  const ctx = vm.createContext({
    AbortController,
    performance: { now: () => clock },
    setTimeout, clearTimeout, setInterval, clearInterval,
    Image: class { set src(v) { if (this.onload) this.onload(); } },
    document: { body: makeEl("body"), activeElement: { focus() {} }, createElement: makeEl },
    Object, Math, Array, Promise, Error, Number, window: {},
  });
  ctx.window = ctx;
  vm.runInContext(fs.readFileSync(path.join(ROOT_DIR, "compiler/step_up.js"), "utf8"), ctx);

  const modal = ctx.openVisualChallenge({
    width: 310, height: 120, background: "#f1f5f9",
    palette: ["#334155"],
    frames: ["data:image/png;base64,AA==", "data:image/png;base64,BB==", "data:image/png;base64,CC=="],
    noise: { fps: 60, particles: 10, seed: 42, opacity: 0.32 },
  }, 60_000);

  assert.equal(inputFocusCalled, false, "input.focus() must not be called on modal open");

  const shadow = elements.find(e => e.tag === "shadow");
  const inputNode = elements.find(e => e.tag === "input");
  const formNode = elements.find(e => e.tag === "form");

  clock += 300;
  shadow.events.pointerdown({ type: "pointerdown", target: inputNode, isTrusted: true });
  const keys = ["A", "B", "C", "2", "3", "4"];
  for (let i = 0; i < 5; i++) {
    shadow.events.keydown({ type: "keydown", target: inputNode, isTrusted: true, key: keys[i], code: "Key" + keys[i] });
    clock += [65, 102, 74, 96, 58][i];
    shadow.events.keyup({ type: "keyup", target: inputNode, isTrusted: true, key: keys[i], code: "Key" + keys[i] });
    clock += [80, 120, 75, 110, 90][i];
  }
  // 6th key pressed, then Enter submits BEFORE 6th keyup fires
  shadow.events.keydown({ type: "keydown", target: inputNode, isTrusted: true, key: keys[5], code: "Digit4" });
  clock += 45;
  formNode.events.submit({ preventDefault() {} });

  const ans = await modal.answer;
  assert.equal(ans, "ABC234");
  const tel = modal.telemetry();
  assert.equal(tel.trustedKeydowns, 6);
  assert.equal(tel.dwellCount, 6);
  assert(validModalKinematics(tel), "6th key held at Enter submit must pass validModalKinematics");
  modal.destroy();
}

module.exports = { testFix1ModalUxAndMonotonicity };
