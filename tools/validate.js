#!/usr/bin/env node
/* GHOSTWIRE schema + completeness validator.
   Loads every data/*.js into a fake window sink and checks the content
   template is fully satisfied (no empty fields, no placeholders). */
const fs = require("fs");
const path = require("path");

const dataDir = path.join(__dirname, "..", "data");
const win = { GW: { sections: [], push(s) { this.sections.push(s); } } };

const errors = [];
const warnings = [];

const files = fs.readdirSync(dataDir).filter(f => f.endsWith(".js")).sort();
for (const f of files) {
  const code = fs.readFileSync(path.join(dataDir, f), "utf8");
  try { new Function("window", code)(win); }
  catch (e) { errors.push(`[${f}] PARSE/RUNTIME: ${e.message}`); }
}

const PLACEHOLDER = /\bTODO\b|buraya eklenecek|eklenecek\.\.\.|placeholder|lorem ipsum|\bXXXX?\b|<doldur>|FIXME/i;
function bad(v) { return v == null || String(v).trim() === "" || String(v).trim() === "..."; }
function ph(v) { return v != null && PLACEHOLDER.test(String(v)); }

const REQ_TECH = ["id", "title", "when", "prereq", "output", "next", "stuck"];
const seenSecIds = new Set();
const seenNums = new Set();
let nTech = 0, nCmd = 0, nBoxRef = 0, nTable = 0, nCard = 0, nStep = 0, nSource = 0;
const boxesUsed = new Set();
const validStages = new Set(["recon", "enum", "cred", "kerberos", "lateral", "privesc", "da"]);

for (const s of win.GW.sections) {
  const tag = `[section ${s.id}]`;
  if (bad(s.id)) errors.push(`${tag} missing id`);
  if (s.num == null) warnings.push(`${tag} missing num (will sort last)`);
  if (bad(s.title)) errors.push(`${tag} missing title`);
  if (s.stage && !validStages.has(s.stage)) errors.push(`${tag} invalid stage "${s.stage}"`);
  if (seenSecIds.has(s.id)) errors.push(`${tag} DUPLICATE section id`);
  seenSecIds.add(s.id);
  if (s.num != null) { if (seenNums.has(s.num)) errors.push(`${tag} DUPLICATE num ${s.num}`); seenNums.add(s.num); }

  const hasContent = (s.techniques && s.techniques.length) || (s.cards && s.cards.length) ||
    (s.steps && s.steps.length) || (s.sources && s.sources.length) || (s.tables && s.tables.length) ||
    (s.tablesAfter && s.tablesAfter.length);
  if (!hasContent) errors.push(`${tag} has NO content (no techniques/cards/steps/sources/tables)`);
  if (s.intro && ph(s.intro)) errors.push(`${tag} intro has placeholder`);

  (s.techniques || []).forEach((t, i) => {
    nTech++;
    const tt = `${tag} tech#${i} (${t.id || "?"})`;
    for (const k of REQ_TECH) {
      if (bad(t[k])) errors.push(`${tt}: field "${k}" is empty`);
      if (ph(t[k])) errors.push(`${tt}: field "${k}" has PLACEHOLDER`);
    }
    if (!t.commands || !t.commands.length) errors.push(`${tt}: no commands`);
    (t.commands || []).forEach((c, ci) => {
      nCmd++;
      if (bad(c.code)) errors.push(`${tt}: command#${ci} empty code`);
      if (ph(c.code)) errors.push(`${tt}: command#${ci} PLACEHOLDER code`);
      if (bad(c.label)) warnings.push(`${tt}: command#${ci} missing label`);
    });
    if (!t.boxes || !t.boxes.length) warnings.push(`${tt}: no box references`);
    (t.boxes || []).forEach(b => { boxesUsed.add(b); nBoxRef++; });
    if (!t.deeper) warnings.push(`${tt}: no "deeper" source`);
  });

  (s.tables || []).forEach(t => { nTable++; if (!t.rows || !t.rows.length) errors.push(`${tag} table "${t.title}" empty`); });
  (s.tablesAfter || []).forEach(t => { nTable++; });
  (s.cards || []).forEach((c, i) => {
    nCard++;
    if (bad(c.name)) errors.push(`${tag} card#${i} missing name`);
    if (!c.commands || !c.commands.length) warnings.push(`${tag} card ${c.name}: no commands`);
    (c.commands || []).forEach(cmd => { if (ph(cmd)) errors.push(`${tag} card ${c.name}: placeholder cmd`); });
  });
  (s.steps || []).forEach((st, i) => { nStep++; if (bad(st.title)) errors.push(`${tag} step#${i} missing title`); });
  (s.sources || []).forEach((src, i) => { nSource++; if (bad(src.name)) errors.push(`${tag} source#${i} missing name`); });
}

// ---- Cross-check: boxes listed in Section 14 index vs boxes referenced by techniques ----
const boxSection = win.GW.sections.find(s => s.id === "boxes");
const boxesIndexed = new Set();
if (boxSection) {
  (boxSection.tables || []).forEach(t => (t.rows || []).forEach(r => {
    // first cell may contain markup; strip tags and cross-ref syntax
    let name = String(r[0]).replace(/<[^>]+>/g, "").replace(/\[\[|\]\]/g, "").trim();
    if (name) boxesIndexed.add(name);
  }));
}
const notIndexed = [...boxesUsed].filter(b => boxesIndexed.size && !boxesIndexed.has(b));
if (notIndexed.length) warnings.push(`Boxes referenced by techniques but NOT in Section 14 index: ${notIndexed.join(", ")}`);

// ---- Report ----
console.log("=== GHOSTWIRE VALIDATION ===");
console.log(`files loaded : ${files.length}`);
console.log(`sections     : ${win.GW.sections.length}`);
console.log(`techniques   : ${nTech}`);
console.log(`commands     : ${nCmd}`);
console.log(`tables       : ${nTable}`);
console.log(`cheat cards  : ${nCard}`);
console.log(`chain steps  : ${nStep}`);
console.log(`sources      : ${nSource}`);
console.log(`box refs     : ${nBoxRef}  (unique boxes used: ${boxesUsed.size}, indexed: ${boxesIndexed.size})`);
console.log(`nums used    : ${[...seenNums].sort((a,b)=>a-b).join(",")}`);

if (warnings.length) {
  console.log(`\n--- WARNINGS (${warnings.length}) ---`);
  warnings.forEach(w => console.log("  ! " + w));
}
if (errors.length) {
  console.log(`\n*** ERRORS (${errors.length}) ***`);
  errors.forEach(e => console.log("  ✗ " + e));
  console.log("\nRESULT: FAIL");
  process.exit(1);
} else {
  console.log("\nRESULT: PASS — schema complete, no placeholders.");
  process.exit(0);
}
