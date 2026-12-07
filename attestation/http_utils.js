/**
 * http_utils.js — Shared HTTP Request Body & JSON Response Helpers
 */

"use strict";

function parsePositiveIntEnv(name, fallback) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback;
}

function readBody(req, maxBytes = 65_536, timeoutMs = 10_000) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;
    let timer = null;
    const cleanup = () => {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      req.removeListener("data", onData);
      req.removeListener("end", onEnd);
      req.removeListener("error", onError);
      req.removeListener("close", onClose);
    };
    const finish = (err, buf) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (err) reject(err);
      else resolve(buf);
    };
    const onData = (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        req.pause();
        finish(Object.assign(new Error("payload too large"), { status: 413 }));
      } else {
        chunks.push(chunk);
      }
    };
    const onEnd = () => finish(null, Buffer.concat(chunks));
    const onError = (err) => finish(err);
    const onClose = () => {
      if (!settled) finish(new Error("request aborted"));
    };
    timer = setTimeout(() => {
      req.pause();
      finish(Object.assign(new Error("request body timeout"), { status: 408 }));
    }, timeoutMs);
    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("close", onClose);
  });
}

function json(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Cache-Control": "no-store",
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(payload),
  });
  res.end(payload);
}

function handleBodyLimitError(req, res, err, extraBody = {}) {
  if (!err || (err.status !== 413 && err.status !== 408)) return false;
  res.setHeader("Connection", "close");
  res.once("finish", () => req.destroy());
  json(res, err.status, {
    ...extraBody,
    error: err.status === 413 ? "Payload too large" : "Request body timeout",
  });
  return true;
}

module.exports = {
  parsePositiveIntEnv,
  readBody,
  json,
  handleBodyLimitError,
};
