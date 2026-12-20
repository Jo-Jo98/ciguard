// Snapshot the demo HTML artifacts at a fixed viewport for the
// landing page screenshot strip. Run AFTER `build_demos.py` has
// emitted the HTML into `landing/public/demos/`.
//
// Outputs PNGs into `landing/public/screenshots/`. PNGs are gitignored;
// the build chain regenerates them in CI before the Astro build.
//
// Run: `node landing/scripts/build-screenshots.mjs`

import { chromium } from "playwright";
import { mkdir, stat } from "node:fs/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, join, resolve } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
const LANDING_ROOT = resolve(HERE, "..");
const DEMOS_DIR = join(LANDING_ROOT, "public", "demos");
const OUT_DIR = join(LANDING_ROOT, "public", "screenshots");

// 4 deliverable thumbnails for the landing-page strip. We screenshot at
// 1280×800 then let the strip CSS scale the image down — gives crisp
// 2× rendering on retina displays without bloating the PNG with extra
// resolution we'll never use.
const SHOTS = [
  {
    name: "per-pipeline.png",
    source: "per-pipeline-bad.html",
    label: "Per-pipeline visualiser",
  },
  {
    name: "topology.png",
    source: "topology.html",
    label: "Multi-environment topology",
  },
  {
    name: "inventory.png",
    source: "inventory.html",
    label: "Infrastructure inventory",
  },
  {
    name: "org-dashboard.png",
    source: "org-dashboard.html",
    label: "Org-level audit dashboard",
  },
];

// The per-pipeline report header once shipped to this page with every
// chip broken onto two lines, because it needs more room on one row than
// the 1280px viewport used here. The report now wraps as whole groups.
// This check fails the build if a header piece breaks its own text or
// leaves the header, so a broken header cannot reach the published strip.
// Reports without that header (topology, inventory, dashboard) pass.
async function assertHeaderIntact(page, shot) {
  const problems = await page.evaluate(() => {
    const header = document.querySelector(".app-header");
    if (!header) return [];
    const pieces = header.querySelectorAll(
      ".brand .product, .brand h1, .platform-chip, .sev-chip, .pin-chip, " +
      ".strip-label, .compare-btn, .grade-pill, .score-num",
    );
    const box = header.getBoundingClientRect();
    const found = [];
    for (const el of pieces) {
      if (!el.offsetParent) continue;
      const label = `${el.className || el.tagName} "${el.textContent.trim()}"`;
      // A piece has wrapped if forcing it onto one line makes it shorter.
      const before = el.getBoundingClientRect().height;
      const saved = el.style.whiteSpace;
      el.style.whiteSpace = "nowrap";
      const after = el.getBoundingClientRect().height;
      el.style.whiteSpace = saved;
      if (before > after + 1) found.push(`${label} wraps`);
      const r = el.getBoundingClientRect();
      if (r.right > box.right + 0.5 || r.left < box.left - 0.5) {
        found.push(`${label} is outside the header`);
      }
    }
    if (header.scrollWidth > header.clientWidth + 1) found.push("header overflows");
    return found;
  });
  if (problems.length) {
    throw new Error(
      `${shot.source}: report header is broken at the screenshot width:\n  ` +
      problems.join("\n  "),
    );
  }
}

// The same screenshot once showed the pipeline map with its last column
// cut off behind the findings panel: the map was drawn at a fixed size
// wider than the space beside the panel. The report now scales the map to
// fit. This check fails the build if a job card in a published screenshot
// is cut at either side, unless the report says so itself by showing its
// scroll cue (a pipeline too wide to fit at a readable size).
async function assertMapVisible(page, shot) {
  const problems = await page.evaluate(() => {
    const area = document.getElementById("graph-container");
    if (!area) return [];
    const box = area.getBoundingClientRect();
    const right = box.left + area.clientWidth;
    const cued = area.classList.contains("more-left") || area.classList.contains("more-right");
    const found = [];
    for (const node of area.querySelectorAll(".node")) {
      const r = node.getBoundingClientRect();
      if ((r.right > right + 0.5 || r.left < box.left - 0.5) && !cued) {
        const name = node.querySelector("text.title")?.textContent || "?";
        found.push(`job card "${name}" is cut off with no scroll cue`);
      }
    }
    return found;
  });
  if (problems.length) {
    throw new Error(
      `${shot.source}: pipeline map is broken at the screenshot width:\n  ` +
      problems.join("\n  "),
    );
  }
}

async function main() {
  await mkdir(OUT_DIR, { recursive: true });

  // Verify all source files exist before launching Chromium — clearer
  // error than letting goto() fail with a generic file-load message.
  for (const shot of SHOTS) {
    const src = join(DEMOS_DIR, shot.source);
    try {
      await stat(src);
    } catch {
      console.error(
        `error: missing source HTML: ${src}\n` +
        `Run \`python landing/scripts/build_demos.py\` first.`,
      );
      process.exit(1);
    }
  }

  const browser = await chromium.launch();
  try {
    for (const shot of SHOTS) {
      const src = join(DEMOS_DIR, shot.source);
      const out = join(OUT_DIR, shot.name);
      const ctx = await browser.newContext({
        viewport: { width: 1280, height: 800 },
        deviceScaleFactor: 2,
        colorScheme: "dark",
      });
      const page = await ctx.newPage();
      await page.goto(pathToFileURL(src).toString(), { waitUntil: "load" });
      // Give D3 a moment to paint the SVG layers — the per-pipeline
      // map renders nodes after a layout pass that fires post-load.
      await page.waitForTimeout(500);
      await assertHeaderIntact(page, shot);
      await assertMapVisible(page, shot);
      await page.screenshot({
        path: out,
        fullPage: false,
        animations: "disabled",
      });
      await ctx.close();
      console.log(`  ✓ ${out}  (${shot.label})`);
    }
  } finally {
    await browser.close();
  }

  console.log(`\nScreenshots written to ${OUT_DIR}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
