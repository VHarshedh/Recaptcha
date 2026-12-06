"use strict";
function normalizeOrigin(value) {
  if (typeof value !== "string") return "";
  try {
    const url = new URL(value);
    return ["http:", "https:"].includes(url.protocol) && !url.username && !url.password &&
      url.pathname === "/" && !url.search && !url.hash ? url.origin : "";
  } catch { return ""; }
}
function requestHostOrigin(req) {
  const host = req.headers?.host;
  const forwarded = req.headers?.["x-forwarded-proto"];
  if (process.env.TRUST_PROXY === "1" && forwarded !== undefined && !["http", "https"].includes(forwarded)) return "";
  const secure = process.env.TRUST_PROXY === "1" && forwarded !== undefined ? forwarded === "https" : req.socket?.encrypted;
  return typeof host === "string" ? normalizeOrigin((secure ? "https://" : "http://") + host) : "";
}
function requestOrigin(req) {
  return req.headers?.origin === undefined ? requestHostOrigin(req) : normalizeOrigin(req.headers.origin);
}
function collectorEmbeddingOrigin(req) {
  if (req.headers?.origin !== undefined) return normalizeOrigin(req.headers.origin);
  const referer = req.headers?.referer;
  if (typeof referer === "string" && referer.length > 0) {
    try {
      return normalizeOrigin(new URL(referer).origin);
    } catch {
      return "";
    }
  }
  if (req.headers?.["sec-fetch-site"] === "cross-site") return "";
  return requestHostOrigin(req);
}
module.exports = { normalizeOrigin, requestHostOrigin, requestOrigin, collectorEmbeddingOrigin };
