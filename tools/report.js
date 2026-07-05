#!/usr/bin/env node
/* Generates manifest.json + a coverage report from the loaded data files. */
const fs = require("fs");
const path = require("path");
const dataDir = path.join(__dirname, "..", "data");
const win = { GW: { sections: [], push(s) { this.sections.push(s); } } };

const files = fs.readdirSync(dataDir).filter(f => f.endsWith(".js")).sort();
for (const f of files) {
  new Function("window", fs.readFileSync(path.join(dataDir, f), "utf8"))(win);
}

const secs = win.GW.sections.slice().sort((a, b) => (a.num ?? 999) - (b.num ?? 999));
const manifest = { generated: "static", sections: [] };
let TT = 0, CC = 0, TB = 0, CD = 0, ST = 0, SR = 0;
const allBoxesUsed = new Set();

for (const s of secs) {
  const techniques = (s.techniques || []).map(t => ({ id: t.id, title: t.title, commands: (t.commands || []).length, boxes: t.boxes || [], status: "done" }));
  (s.techniques || []).forEach(t => { TT++; CC += (t.commands || []).length; (t.boxes || []).forEach(b => allBoxesUsed.add(b)); });
  TB += (s.tables || []).length + (s.tablesAfter || []).length;
  CD += (s.cards || []).length;
  ST += (s.steps || []).length;
  SR += (s.sources || []).length;
  manifest.sections.push({
    num: s.num, id: s.id, title: s.title, stage: s.stage || null, status: "done",
    counts: { techniques: techniques.length, tables: (s.tables || []).length + (s.tablesAfter || []).length, cards: (s.cards || []).length, steps: (s.steps || []).length, sources: (s.sources || []).length },
    techniques
  });
}

// box index coverage
const boxSection = secs.find(s => s.id === "boxes");
const boxesIndexed = new Set();
if (boxSection) (boxSection.tables || []).forEach(t => (t.rows || []).forEach(r => {
  const n = String(r[0]).replace(/<[^>]+>/g, "").replace(/\[\[|\]\]/g, "").trim();
  if (n) boxesIndexed.add(n);
}));

manifest.totals = { sections: secs.length, techniques: TT, commands: CC, tables: TB, cards: CD, steps: ST, sources: SR, boxesIndexed: boxesIndexed.size, boxesReferenced: allBoxesUsed.size };
manifest.status = "complete";

fs.writeFileSync(path.join(__dirname, "..", "manifest.json"), JSON.stringify(manifest, null, 2));

console.log("=== GHOSTWIRE COVERAGE REPORT ===\n");
console.log("Bölüm | Teknik | Komut | Tablo | Kart | Adım | Kaynak | Stage");
console.log("------|--------|-------|-------|------|------|--------|------");
for (const s of secs) {
  const c = { t: (s.techniques || []).length, cm: (s.techniques || []).reduce((a, t) => a + (t.commands || []).length, 0), tb: (s.tables || []).length + (s.tablesAfter || []).length, cd: (s.cards || []).length, st: (s.steps || []).length, sr: (s.sources || []).length };
  console.log(`${String(s.num).padStart(2)} ${(s.navTitle || s.title).slice(0, 22).padEnd(22)} | ${String(c.t).padStart(3)} | ${String(c.cm).padStart(4)} | ${String(c.tb).padStart(3)} | ${String(c.cd).padStart(3)} | ${String(c.st).padStart(3)} | ${String(c.sr).padStart(3)} | ${s.stage || "-"}`);
}
console.log("\nTOPLAM: " + secs.length + " bölüm, " + TT + " teknik, " + CC + " komut, " + TB + " tablo, " + CD + " araç kartı, " + ST + " zincir adımı, " + SR + " kaynak.");
console.log("Kutu: " + allBoxesUsed.size + " benzersiz kutu tekniklerde referanslı, " + boxesIndexed.size + " kutu Bölüm 14 indeksinde.");
console.log("manifest.json yazıldı.");
