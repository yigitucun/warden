import fs from "node:fs";
import path from "node:path";

const rootDir = process.cwd();
const enginePath = path.join(rootDir, "node_modules/chart.js/dist/chart.umd.min.js");
const wrapperPath = path.join(rootDir, "node_modules/basecoat-css/dist/js/chart.min.js");
const initPath = path.join(rootDir, "src/main/tailwind/activity-charts.js");
const outPath = path.join(rootDir, "src/main/resources/static/js/activity-metrics.min.js");

const rawEngine = fs.readFileSync(enginePath, "utf8")
  .replace(/^\/\*![\s\S]*?\*\/\s*/, "")
  .replace(/"undefined"!=typeof window&&\(window\.Chart=[a-zA-Z0-9_$]+\),?/g, "")
  .trim();

const rawWrapper = fs.readFileSync(wrapperPath, "utf8").trim();
if (!rawWrapper.includes("window.Chart")) {
  throw new Error("Expected window.Chart reference in Basecoat chart wrapper");
}
const scopedWrapper = rawWrapper.replaceAll("window.Chart", "_WardenChart");

const rawInit = fs.readFileSync(initPath, "utf8").trim();

const bundle = [
  "(function(){",
  "var module={exports:{}},exports=module.exports,define=undefined;",
  rawEngine,
  "var _WardenChart=module.exports.Chart||module.exports;",
  scopedWrapper,
  rawInit,
  "})();",
  ""
].join("\n");

if (bundle.includes("window.Chart")) {
  throw new Error("Bundle must not reference window.Chart");
}

fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, bundle, "utf8");
console.log(`Built ${path.relative(rootDir, outPath)} (${bundle.length} bytes)`);
