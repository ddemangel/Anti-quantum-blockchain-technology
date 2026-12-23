/**
 * Regroupe la démonstration navigateur dans un fichier HTML autonome.
 * Usage : npm run build:demo
 */
import { build } from "esbuild";
import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const result = await build({
  entryPoints: [path.join(root, "examples/browser/app.ts")],
  bundle: true,
  format: "iife",
  platform: "browser",
  target: ["es2020"],
  minify: true,
  write: false,
  legalComments: "none",
  logLevel: "warning",
});

const output = result.outputFiles?.[0];
if (!output) throw new Error("Aucun bundle produit par esbuild.");

const script = output.text.replace(/<\/script/gi, "<\\/script");
const template = await readFile(path.join(root, "examples/browser/index.template.html"), "utf8");
const html = template.replace("/*__BUNDLE__*/", () => script);
await writeFile(path.join(root, "examples/browser/index.html"), html);

const size = (Buffer.byteLength(html) / 1024).toFixed(0);
console.log(`Démo générée : examples/browser/index.html (${size} Ko)`);
