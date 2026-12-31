// SPDX-License-Identifier: Apache-2.0
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const REGION_MARKER = "// --- Runtime validation & helpers ---";
const scriptDir = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(scriptDir, "..");
const srcPath = join(pkgRoot, "src", "index.ts");
const distDir = join(pkgRoot, "dist");

mkdirSync(distDir, { recursive: true });

const srcSource = readFileSync(srcPath, "utf8");
const markerIdx = srcSource.indexOf(REGION_MARKER);
if (markerIdx === -1) {
  throw new Error(`src/index.ts missing region marker: ${REGION_MARKER}`);
}

const typesRegion = srcSource.slice(0, markerIdx).trimEnd();
const runtimeRegion = srcSource.slice(markerIdx + REGION_MARKER.length).trim();

function extractDeclarations(runtimeTs) {
  const decls = [];
  const fnRe = /(\/\*\*[\s\S]*?\*\/\s*)?export function (\w+)\(([^)]*)\):\s*([^{]+)\{/g;
  let match;
  while ((match = fnRe.exec(runtimeTs)) !== null) {
    const jsdoc = match[1] ? `${match[1].trim()}\n` : "";
    const name = match[2];
    const params = match[3].trim();
    const ret = match[4].trim();
    decls.push(`${jsdoc}export declare function ${name}(${params}): ${ret};`);
  }
  if (decls.length === 0) {
    throw new Error("no exported functions found in src/index.ts runtime region");
  }
  return {
    dts: `${typesRegion}\n\n${decls.join("\n\n")}\n`,
    names: [...runtimeTs.matchAll(/export function (\w+)\(/g)].map((m) => m[1]),
  };
}

function stripParamTypes(paramList) {
  return paramList
    .split(",")
    .map((part) => {
      const trimmed = part.trim();
      if (!trimmed) {
        return "";
      }
      const colonIdx = trimmed.indexOf(":");
      return colonIdx === -1 ? trimmed : trimmed.slice(0, colonIdx).trim();
    })
    .filter(Boolean)
    .join(", ");
}

function stripRuntimeTypeScript(runtimeTs) {
  let js = runtimeTs;
  // Strip JSDoc comments in runtime JS while preserving declaration docs in .d.ts/.d.cts.
  js = js.replace(/\/\*\*[\s\S]*?\*\/\s*/g, "");
  // Strip function parameter and return type annotations (single- and multi-line).
  js = js.replace(
    /(export\s+)?function\s+(\w+)\(([^)]*)\)\s*:\s*[^{]+\{/g,
    (_, expPrefix, name, params) => `${expPrefix || ""}function ${name}(${stripParamTypes(params)}) {`,
  );
  // Strip simple TS type assertions and generic constructor annotations used in src/index.ts.
  js = js.replace(/\s+as\s+Record<string,\s*unknown>/g, "");
  js = js.replace(/\s+as\s+unknown\[\]/g, "");
  js = js.replace(/\bnew\s+Set<[^>]+>\(\)/g, "new Set()");
  if (/\bas\s+[A-Z]\w*/.test(js)) {
    throw new Error("unstripped TypeScript 'as' assertion remained in runtime output");
  }
  if (/\bexport\s+(?:type|interface|declare)\b/.test(js)) {
    throw new Error("TypeScript type declaration leaked into runtime output");
  }
  return js.trim();
}

const { dts: dtsSource, names: exportNames } = extractDeclarations(runtimeRegion);
const strippedEsmBody = stripRuntimeTypeScript(runtimeRegion);

const esmJs = `// SPDX-License-Identifier: Apache-2.0\n\n${strippedEsmBody}\n`;
const cjsBody = strippedEsmBody.replace(/^export function /gm, "function ");
const cjsJs = `// SPDX-License-Identifier: Apache-2.0\n"use strict";\n\n${cjsBody}\n\nmodule.exports = {\n  ${exportNames.join(",\n  ")},\n};\n`;

// Syntax-verify both generated artifacts on Node >= 18 without extra dependencies.
new vm.Script(cjsJs, { filename: "dist/index.cjs" });
new vm.Script(esmJs.replace(/^export function /gm, "function "), { filename: "dist/index.mjs" });

writeFileSync(join(distDir, "index.mjs"), esmJs, "utf8");
writeFileSync(join(distDir, "index.cjs"), cjsJs, "utf8");
writeFileSync(join(distDir, "index.d.ts"), dtsSource, "utf8");
writeFileSync(join(distDir, "index.d.cts"), dtsSource, "utf8");
