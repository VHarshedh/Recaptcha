"use strict";
const os = require("node:os");
const { Worker } = require("node:worker_threads");

const POOL_SIZE = Math.max(1, Math.min(4, (os.cpus() || []).length || 1));
const MAX_QUEUE = 32;
const COMPILE_TIMEOUT_MS = 10_000;

let workers = [];
const queue = [];
let nextJobId = 1;

function recycleOnFailure(slot, error) {
  if (slot.dead) return;
  slot.dead = true;
  workers = workers.filter(w => w !== slot);
  if (slot.timer) {
    clearTimeout(slot.timer);
    slot.timer = null;
  }
  const job = slot.currentJob;
  slot.currentJob = null;
  slot.busy = false;
  if (job) job.reject(error);
  pumpQueue();
}

function createSlot() {
  const worker = new Worker(require.resolve("./compile_worker"));
  worker.unref();
  const slot = { worker, busy: false, dead: false, currentJob: null, timer: null };

  worker.on("message", (message) => {
    const job = slot.currentJob;
    if (!job || (message && message.id !== undefined && message.id !== job.id)) return;
    clearTimeout(slot.timer);
    slot.timer = null;
    slot.currentJob = null;
    slot.busy = false;
    slot.worker.unref();
    if (message && message.error) job.reject(new Error(message.error));
    else job.resolve(message.result);
    pumpQueue();
  });

  worker.on("error", (err) => recycleOnFailure(slot, err));
  worker.on("exit", (code) => recycleOnFailure(slot, new Error("Compiler exited: " + code)));

  workers.push(slot);
  return slot;
}

function dispatch(slot, job) {
  slot.busy = true;
  slot.currentJob = job;
  slot.worker.ref();
  slot.timer = setTimeout(() => {
    if (slot.currentJob !== job || slot.dead) return;
    slot.dead = true;
    workers = workers.filter(w => w !== slot);
    slot.currentJob = null;
    slot.busy = false;
    slot.worker.terminate().catch(() => {});
    job.reject(new Error("Compiler timeout"));
    pumpQueue();
  }, COMPILE_TIMEOUT_MS);

  try {
    slot.worker.postMessage({ id: job.id, options: job.options });
  } catch (err) {
    clearTimeout(slot.timer);
    slot.timer = null;
    slot.currentJob = null;
    slot.busy = false;
    slot.worker.unref();
    job.reject(err);
    pumpQueue();
  }
}

function acquireIdleSlot() {
  const idle = workers.find(w => !w.busy && !w.dead);
  if (idle) return idle;
  if (workers.length < POOL_SIZE) return createSlot();
  return null;
}

function pumpQueue() {
  while (queue.length > 0) {
    let slot;
    try {
      slot = acquireIdleSlot();
    } catch (err) {
      const job = queue.shift();
      job.reject(err);
      continue;
    }
    if (!slot) break;
    const job = queue.shift();
    dispatch(slot, job);
  }
}

// Persistent bounded worker pool keeps pipeline.js templateCache warm across requests.
function compileAsync(options) {
  return new Promise((resolve, reject) => {
    const job = { id: nextJobId++, options, resolve, reject };
    let slot = null;
    try {
      slot = acquireIdleSlot();
    } catch (err) {
      reject(err);
      return;
    }
    if (slot) {
      dispatch(slot, job);
      return;
    }
    if (queue.length >= MAX_QUEUE) {
      reject(Object.assign(new Error("Compiler busy"), { status: 503, retryAfter: 1 }));
      return;
    }
    queue.push(job);
  });
}

async function shutdown() {
  while (queue.length > 0) {
    const job = queue.shift();
    job.reject(new Error("Compiler shutting down"));
  }
  const activeSlots = workers;
  workers = [];
  for (const slot of activeSlots) {
    slot.dead = true;
    if (slot.timer) {
      clearTimeout(slot.timer);
      slot.timer = null;
    }
    if (slot.currentJob) {
      const job = slot.currentJob;
      slot.currentJob = null;
      slot.busy = false;
      job.reject(new Error("Compiler shutting down"));
    }
  }
  await Promise.all(activeSlots.map(slot => slot.worker.terminate().catch(() => {})));
}

module.exports = { compileAsync, shutdown, POOL_SIZE, MAX_QUEUE };
