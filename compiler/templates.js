"use strict";

const fs = require("node:fs");
const path = require("node:path");

const ROOT_DIR   = path.join(__dirname, "..");
const CLIENT_DIR = path.join(__dirname, "..", "client");
const SOURCE_LIST = [
  "runtime_integrity.js",
  "hardware_consistency.js",
  "kinematics.js",
  "pow_inline.js",
];

/** Strip "use strict" directives, comments, and transform UMD wrappers. */
function preprocess(src) {
  const comments = [];
  require("acorn").parse(src, { ecmaVersion: "latest", onComment: (_block, text, start, end) => {
    if (!text.includes("runtime_integrity_source_canary")) comments.push({ start, end });
  } });
  let out = src;
  for (const comment of comments.reverse()) out = out.slice(0, comment.start) + " " + out.slice(comment.end);
  out = out.replace(/^\s*["']use strict["'];?\s*$/gm, "");

  const umdRegex = /\(function\s*\(\s*root\s*,\s*factory\s*\)\s*\{[\s\S]*?Object\.defineProperty\(\s*root\s*,\s*['"](\w+)['"][\s\S]*?\}\)\s*\([^,]+,\s*function\s*\(\s*root\s*\)\s*\{([\s\S]*?)\}\);\s*$/;
  const match = out.match(umdRegex);
  if (match) {
    const modName = match[1];
    const body = match[2];
    out = `var ${modName} = (function (root) {${body}})(typeof globalThis === 'object' ? globalThis : this);\n`;
  }

  return out;
}

const templateCache = new Map();
const resolvedSources = new Map();

function readTemplate(file) {
  const key = path.resolve(file);
  if (!templateCache.has(key)) templateCache.set(key, preprocess(fs.readFileSync(key, "utf8")));
  return templateCache.get(key);
}

function clientTemplate(sourceDir, file) {
  const key = path.resolve(sourceDir, file);
  if (!resolvedSources.has(key)) {
    const candidates = path.resolve(sourceDir) === path.resolve(ROOT_DIR)
      ? [path.join(CLIENT_DIR, file), key]
      : [path.join(sourceDir, "client", file), key, path.join(CLIENT_DIR, file)];
    const found = candidates.find(fp => fs.existsSync(fp));
    resolvedSources.set(key, found ? readTemplate(found) : "");
  }
  return resolvedSources.get(key);
}

// Pre-warm canonical browser templates at module load so hot compilation never touches disk.
for (const file of SOURCE_LIST) clientTemplate(ROOT_DIR, file);
readTemplate(path.join(__dirname, "step_up.js"));

module.exports = {
  ROOT_DIR,
  CLIENT_DIR,
  SOURCE_LIST,
  preprocess,
  readTemplate,
  clientTemplate,
};
