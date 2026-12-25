/**
 * Automated colour-policy check:
 * Fails if any blue or green hue (including teal, cyan, turquoise, indigo, navy, lime)
 * appears in the app's CSS, TS, or TSX source files.
 */
import fs from "node:fs";
import path from "node:path";

const SRC_DIR = path.resolve(process.cwd(), "src");
const ALLOWED_EXT = new Set([".css", ".ts", ".tsx", ".js", ".jsx"]);

function walk(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else if (ALLOWED_EXT.has(path.extname(entry.name))) out.push(full);
  }
  return out;
}

function hexToHsl(hex) {
  let clean = hex.replace("#", "");
  if (clean.length === 3) {
    clean = clean.split("").map((c) => c + c).join("");
  }
  const r = parseInt(clean.slice(0, 2), 16) / 255;
  const g = parseInt(clean.slice(2, 4), 16) / 255;
  const b = parseInt(clean.slice(4, 6), 16) / 255;
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const l = (max + min) / 2;
  if (max === min) return { h: 0, s: 0, l };
  const d = max - min;
  const s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
  let h = 0;
  if (max === r) h = ((g - b) / d + (g < b ? 6 : 0)) / 6;
  else if (max === g) h = ((b - r) / d + 2) / 6;
  else h = ((r - g) / d + 4) / 6;
  return { h: h * 360, s, l };
}

function isForbiddenHue(h, s) {
  // Neutral greys (very low saturation) are allowed.
  if (s < 0.08) return false;
  // Forbidden: lime/green/teal/cyan/turquoise/blue/indigo/navy (hue 65..265 deg)
  return h >= 65 && h <= 265;
}

const HEX_RE = /#([0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b/g;
const NAMED_FORBIDDEN = /\b(blue|navy|teal|cyan|turquoise|indigo|aqua|green|lime|emerald|olive|skyblue|steelblue|royalblue|dodgerblue|darkblue|darkgreen|forestgreen)\b/i;

const violations = [];
for (const file of walk(SRC_DIR)) {
  const lines = fs.readFileSync(file, "utf8").split(/\r?\n/);
  lines.forEach((line, idx) => {
    const trimmed = line.trim();
    if (trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*")) return;

    let m;
    while ((m = HEX_RE.exec(line)) !== null) {
      const { h, s } = hexToHsl(m[0]);
      if (isForbiddenHue(h, s)) {
        violations.push(`${path.relative(process.cwd(), file)}:${idx + 1} forbidden hex ${m[0]} (hue=${h.toFixed(1)}, sat=${(s * 100).toFixed(1)}%)`);
      }
    }
    if (/\b(?:color|background|border|fill|stroke)\s*[:=]/i.test(line) && NAMED_FORBIDDEN.test(line)) {
      violations.push(`${path.relative(process.cwd(), file)}:${idx + 1} forbidden colour keyword in: ${trimmed}`);
    }
  });
}

if (violations.length > 0) {
  console.error("FAIL: Forbidden blue/green hues found:\n" + violations.join("\n"));
  process.exit(1);
}

console.log("PASS: No blue or green hues detected in src/.");
