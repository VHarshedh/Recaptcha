"use strict";
const { parentPort } = require("node:worker_threads");
const { compile } = require("./pipeline");

parentPort.on("message", (msg) => {
  const hasEnvelope = msg && typeof msg === "object" &&
    Object.prototype.hasOwnProperty.call(msg, "id") &&
    Object.prototype.hasOwnProperty.call(msg, "options");
  const id = hasEnvelope ? msg.id : undefined;
  const options = hasEnvelope ? msg.options : msg;
  try {
    parentPort.postMessage({ id, result: compile(options) });
  } catch (error) {
    parentPort.postMessage({ id, error: error.message });
  }
});
