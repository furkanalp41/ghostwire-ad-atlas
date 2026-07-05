/* ============================================================
   GHOSTWIRE engine — "MÜHENDİS·HAYALET" operations console.
   Vanilla JS, no deps, file:// safe. Data from data/*.js (GW.push).
   In-memory state only (NO localStorage/sessionStorage).
   ============================================================ */
(function () {
  "use strict";
  window.GW = window.GW || { sections: [], push: function (s) { this.sections.push(s); } };

  // ---------- stages ----------
  var STAGES = [
    { key: "recon", label: "RECON", color: "var(--recon)" },
    { key: "enum", label: "ENUM", color: "var(--recon)" },
    { key: "cred", label: "CRED", color: "var(--warn)" },
    { key: "kerberos", label: "KERBEROS", color: "var(--warn)" },
    { key: "lateral", label: "LATERAL", color: "var(--owned)" },
    { key: "privesc", label: "PRIVESC", color: "var(--breach)" },
    { key: "da", label: "DOMAIN ADMIN", color: "var(--breach)" }
  ];
  function stageColor(key) { for (var i = 0; i < STAGES.length; i++) if (STAGES[i].key === key) return STAGES[i].color; return "var(--recon)"; }
  function stageLabel(key) { for (var i = 0; i < STAGES.length; i++) if (STAGES[i].key === key) return STAGES[i].label; return ""; }

  var ICON = {
    target: "M12 2v3m0 14v3m10-10h-3M5 12H2m18.5 0a8.5 8.5 0 1 1-17 0 8.5 8.5 0 0 1 17 0Zm-6 0a2.5 2.5 0 1 1-5 0 2.5 2.5 0 0 1 5 0Z",
    lock: "M7 11V8a5 5 0 0 1 10 0v3M6 11h12v9H6z",
    term: "M4 6h16v12H4z M8 10l2.5 2.5L8 15 M12.5 15H16",
    next: "M5 12h11m0 0-4-4m4 4-4 4M18 5v14",
    warn: "M12 3 1 21h22L12 3Zm0 6v6m0 3h.01"
  };
  var META = {
    when:   { label: "NE ZAMAN / SİNYAL", color: "var(--recon)", icon: ICON.target, cls: "when" },
    prereq: { label: "ÖN KOŞUL",          color: "var(--warn)",  icon: ICON.lock,   cls: "prereq" },
    output: { label: "ÇIKTI / BEKLENTİ",  color: "var(--owned)", icon: ICON.term,   cls: "output" },
    next:   { label: "SONRA NE",          color: "var(--recon)", icon: ICON.next,   cls: "next" },
    stuck:  { label: "TAKILIRSAN",        color: "var(--breach)",icon: ICON.warn,   cls: "stuck" }
  };

  // ---------- variables ----------
  var VAR_DEFS = [
    { name: "IP",      demo: "10.10.10.5" },
    { name: "DC_IP",   demo: "10.10.10.2" },
    { name: "DC_HOST", demo: "dc01.corp.local" },
    { name: "DOMAIN",  demo: "corp.local" },
    { name: "USER",    demo: "j.doe" },
    { name: "PASS",    demo: "Password123!" },
    { name: "HASH",    demo: "aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c" },
    { name: "LHOST",   demo: "10.10.14.2" }
  ];
  var V = {};
  VAR_DEFS.forEach(function (d) { V[d.name] = ""; });   // start empty → tokens visible
  var VAR_RE = /(\$[A-Z][A-Z0-9_]*)/g;

  var owned = {};   // technique global id -> true

  // ---------- text utils ----------
  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)/g, "&amp;")
      .replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }
  var SAFE_TAGS = /&lt;(\/?)(b|strong|i|em|u|code|br|small|sup|sub)&gt;/g;
  function allowHtml(x) {
    return x.replace(SAFE_TAGS, "<$1$2>")
      .replace(/&lt;span class=['"]port-open['"]&gt;/g, '<span class="port-open">')
      .replace(/&lt;\/span&gt;/g, "</span>");
  }
  function fmtHtml(html) {
    if (html == null) return "";
    return String(html)
      .replace(/\[\[([a-z0-9\-]+)(?:\|([^\]]+))?\]\]/g, function (_, id, label) { return '<a class="xref" data-goto="' + id + '">' + (label || id) + "</a>"; })
      .replace(/`([^`]+)`/g, function (_, c) { return "<code>" + c + "</code>"; });
  }
  function inlineFmt(s) {
    if (s == null) return "";
    var out = allowHtml(esc(s));
    out = out.replace(/`([^`]+)`/g, function (_, c) { return "<code>" + c + "</code>"; });
    out = out.replace(/\[\[([a-z0-9\-]+)(?:\|([^\]]+))?\]\]/g, function (_, id, label) { return '<a class="xref" data-goto="' + id + '">' + (label || id) + "</a>"; });
    out = out.replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>");
    out = out.replace(/\*([^*\n]+)\*/g, "<i>$1</i>");
    return out;
  }
  function renderCode(tpl) {
    return String(tpl).split("\n").map(function (line) {
      line = line.replace(/\[\[([a-z0-9\-]+)\]\]/g, "$1");
      var out = "", last = 0, m; VAR_RE.lastIndex = 0;
      while ((m = VAR_RE.exec(line)) !== null) {
        out += hlPlain(line.slice(last, m.index));
        var nm = m[1].slice(1), known = Object.prototype.hasOwnProperty.call(V, nm);
        var val = known && V[nm] !== "" ? V[nm] : m[1];
        out += '<span class="var' + (known && V[nm] !== "" ? " set" : "") + '" data-name="' + esc(nm) + '">' + esc(val) + "</span>";
        last = m.index + m[1].length;
      }
      out += hlPlain(line.slice(last));
      return out;
    }).join("\n");
  }
  function hlPlain(txt) {
    var h = txt.indexOf("#");
    if (h !== -1 && (h === 0 || txt[h - 1] === " ")) return esc(txt.slice(0, h)) + '<span class="cm">' + esc(txt.slice(h)) + "</span>";
    return esc(txt);
  }
  function substitute(tpl) {
    return String(tpl).replace(/\[\[([a-z0-9\-]+)\]\]/g, "$1").replace(VAR_RE, function (whole, tok) {
      var nm = tok.slice(1);
      return (Object.prototype.hasOwnProperty.call(V, nm) && V[nm] !== "") ? V[nm] : tok;
    });
  }
  function copyText(text, btn, okHtml) {
    var done = function () { if (!btn) return; var o = btn.innerHTML; btn.innerHTML = okHtml || "COPIED ✓"; btn.classList.add("ok"); setTimeout(function () { btn.innerHTML = o; btn.classList.remove("ok"); }, 1200); };
    try { if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).then(done, function () { legacy(text); done(); }); return; } } catch (e) {}
    legacy(text); done();
  }
  function legacy(t) { var ta = document.createElement("textarea"); ta.value = t; ta.style.position = "fixed"; ta.style.top = "-1000px"; document.body.appendChild(ta); ta.select(); try { document.execCommand("copy"); } catch (e) {} document.body.removeChild(ta); }
  function el(tag, cls, html) { var e = document.createElement(tag); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; }
  function svgIcon(d, color, size) { size = size || 16; return '<svg width="' + size + '" height="' + size + '" viewBox="0 0 24 24" fill="none" stroke="' + color + '" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="' + d + '"></path></svg>'; }

  // ---------- technique card ----------
  var CVE_RE = /(CVE-\d{4}-\d{3,7})/;
  function techGlobalId(sid, tid) { return sid + "/" + tid; }

  function buildTech(t, s) {
    var gid = techGlobalId(s.id, t.id);
    var color = stageColor(s.stage);
    var card = el("article", "tech" + (owned[gid] ? " owned" : ""));
    card.id = "t-" + s.id + "-" + t.id;
    card.dataset.gid = gid;

    // top bar
    var top = el("div", "topbar"); top.style.background = color; top.style.boxShadow = "0 0 14px " + color; card.appendChild(top);

    // head
    var head = el("div", "tech-head");
    var idnum = el("span", "idnum"); idnum.style.color = color; idnum.style.textShadow = "0 0 16px " + color;
    idnum.textContent = String(s.num).padStart(2, "0");
    head.appendChild(idnum);
    var cveM = ((t.title || "") + " " + (t.term || "") + " " + (t.when || "")).match(CVE_RE);
    var htxt = el("div", "htxt");
    htxt.innerHTML = '<div class="stage">' + esc((stageLabel(s.stage) || s.title.toUpperCase()).slice(0, 26)) + "</div>" +
      '<div class="titlerow"><h3>' + esc(t.title) + "</h3>" +
      (t.term ? '<span class="term">' + esc(t.term) + "</span>" : "") +
      (cveM ? '<span class="cve">' + esc(cveM[1]) + "</span>" : "") + "</div>";
    head.appendChild(htxt);
    var ownBtn = el("button", "own-btn"); ownBtn.type = "button";
    ownBtn.innerHTML = '<span class="d"></span><span class="ol">' + (owned[gid] ? "OWNED" : "MARK OWNED") + "</span>";
    ownBtn.addEventListener("click", function () { toggleOwned(gid, card, ownBtn); });
    head.appendChild(ownBtn);
    card.appendChild(head);

    // grid: meta + commands
    var grid = el("div", "tech-grid");
    var meta = el("div", "tech-meta");
    ["when", "prereq", "output", "next", "stuck"].forEach(function (k) {
      if (!t[k]) return;
      var mc = META[k];
      var row = el("div", "meta-row " + mc.cls);
      row.innerHTML = svgIcon(mc.icon, mc.color) +
        '<div style="min-width:0"><div class="mlabel">' + mc.label + '</div><div class="mtext">' + inlineFmt(t[k]) + "</div></div>";
      meta.appendChild(row);
    });
    grid.appendChild(meta);

    var cmds = el("div", "tech-cmds");
    (t.commands || []).forEach(function (c) {
      cmds.appendChild(buildCmd(c));
    });
    grid.appendChild(cmds);
    card.appendChild(grid);

    // footer
    if ((t.boxes && t.boxes.length) || t.deeper) {
      var foot = el("div", "tech-foot");
      if (t.boxes && t.boxes.length) {
        foot.appendChild(el("span", "lab", "SEEN IN"));
        t.boxes.forEach(function (b) { var tag = el("button", "box-tag"); tag.type = "button"; tag.textContent = b; tag.addEventListener("click", function () { openPalette(b); }); foot.appendChild(tag); });
      }
      if (t.deeper) foot.appendChild(el("div", "deeper", "<b>Daha derin:</b> " + inlineFmt(t.deeper)));
      card.appendChild(foot);
    }
    return card;
  }

  function buildCmd(c) {
    var lbl = (c.label || "sh");
    var block = el("div", "cmd");
    var pre = document.createElement("pre"); pre.dataset.tpl = c.code; pre.innerHTML = renderCode(c.code);
    var hb = el("div", "cmd-head");
    hb.innerHTML = '<span class="cmd-lights"><i></i><i></i><i></i></span><span class="cmd-tool">' + esc(lbl) + "</span>";
    var copy = el("button", "cmd-copy"); copy.type = "button";
    copy.innerHTML = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="12" height="12" rx="1.5"></rect><path d="M6 15H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v1"></path></svg>COPY';
    copy.addEventListener("click", function () { copyText(substitute(pre.dataset.tpl), copy, "COPIED ✓"); });
    hb.appendChild(copy);
    block.appendChild(hb); block.appendChild(pre);
    return block;
  }

  function toggleOwned(gid, card, btn) {
    if (owned[gid]) { delete owned[gid]; card.classList.remove("owned"); if (btn) btn.querySelector(".ol").textContent = "MARK OWNED"; }
    else { owned[gid] = true; card.classList.add("owned"); if (btn) btn.querySelector(".ol").textContent = "OWNED"; }
    refreshOwnedUI();
  }

  // ---------- tables / cards / steps / sources ----------
  function buildTable(tbl) {
    var wrap = el("div", "gw-table-wrap"), table = el("table", "gw");
    if (tbl.title) { var cap = document.createElement("caption"); cap.textContent = tbl.title; table.appendChild(cap); }
    if (tbl.headers) { var th = el("thead"), tr = el("tr"); tbl.headers.forEach(function (h) { var c = el("th"); c.innerHTML = inlineFmt(h); tr.appendChild(c); }); th.appendChild(tr); table.appendChild(th); }
    var tb = el("tbody");
    (tbl.rows || []).forEach(function (r) { var tr = el("tr"); r.forEach(function (cell) { var td = el("td"); td.innerHTML = inlineFmt(cell); tr.appendChild(td); }); tb.appendChild(tr); });
    table.appendChild(tb); wrap.appendChild(table); return wrap;
  }
  function buildCards(cards) {
    var grid = el("div", "cards");
    cards.forEach(function (c) {
      var card = el("div", "ccard");
      var body = el("div", "cc-body");
      body.innerHTML = "<h3>" + esc(c.name) + "</h3>" + (c.install ? '<div class="inst">' + esc(c.install) + "</div>" : "");
      if (c.commands && c.commands.length) {
        var ul = el("ul", "clist");
        c.commands.forEach(function (cmd) { var li = el("li"); li.dataset.tpl = cmd; li.innerHTML = renderCode(cmd); li.title = "tıkla → kopyala"; li.addEventListener("click", function () { copyText(substitute(li.dataset.tpl), null); toast("Kopyalandı"); }); ul.appendChild(li); });
        body.appendChild(ul);
      }
      if (c.gotchas) body.appendChild(el("div", "gotcha", "<b>Sık hata:</b> " + inlineFmt(c.gotchas)));
      card.appendChild(el("div", "cc-top"));
      card.appendChild(body);
      grid.appendChild(card);
    });
    return grid;
  }
  function buildSteps(steps) {
    var wrap = el("div", "chain");
    steps.forEach(function (s, i) {
      var step = el("div", "chain-step");
      var col = el("div", "col"); col.innerHTML = '<div class="dot">' + (i + 1) + "</div>" + (i < steps.length - 1 ? '<div class="ln"></div>' : "");
      var body = el("div", "body");
      body.innerHTML = "<h4>" + esc(s.title) + "</h4>" + (s.desc ? "<div>" + inlineFmt(s.desc) + "</div>" : "");
      (s.commands || []).forEach(function (c) { body.appendChild(buildCmd(c)); });
      step.appendChild(col); step.appendChild(body); wrap.appendChild(step);
    });
    return wrap;
  }
  function buildSources(sources) {
    var grid = el("div", "src-list");
    sources.forEach(function (s) {
      var d = el("div", "src");
      d.innerHTML = "<h4>" + esc(s.name) + "</h4>" +
        (s.url ? '<div class="u">' + (/^https?:/.test(s.url) ? '<a href="' + esc(s.url) + '" target="_blank" rel="noopener">' + esc(s.url) + "</a>" : esc(s.url)) + "</div>" : "") +
        (s.note ? '<div class="note">' + inlineFmt(s.note) + "</div>" : "");
      grid.appendChild(d);
    });
    return grid;
  }

  // ---------- section ----------
  var sectionsSorted = [];
  function countTech(s) { return (s.techniques || []).length; }
  function sectionNote(s) {
    var bits = [];
    if (s.stage) bits.push(stageLabel(s.stage));
    var tc = countTech(s); if (tc) bits.push(tc + " teknik");
    if (s.cards) bits.push(s.cards.length + " kart");
    if (s.steps) bits.push(s.steps.length + " adım");
    if (s.sources) bits.push(s.sources.length + " kaynak");
    return bits.join(" · ");
  }
  function buildSection(s) {
    var frag = document.createDocumentFragment();
    var sec = el("section", "section"); sec.id = s.id; sec.dataset.stage = s.stage || "";

    var div = el("div", "divider");
    var row = el("div", "row");
    row.innerHTML =
      '<span class="num">' + (s.num != null ? String(s.num).padStart(2, "0") : "") + "</span>" +
      '<span class="name">' + esc((s.navTitle || s.title).toUpperCase()) + "</span>" +
      '<span class="line"></span>' +
      '<span class="note">' + esc(sectionNote(s)) + "</span>";
    div.appendChild(row);
    sec.appendChild(div);

    if (s.intro) sec.appendChild(el("div", "section-intro", fmtHtml(s.intro)));

    var body = el("div", "sec-body");
    if (s.callouts) s.callouts.forEach(function (c) { body.appendChild(el("div", "callout " + (c.kind || "tip"), inlineFmt(c.text))); });
    if (s.tables) s.tables.forEach(function (t) { body.appendChild(buildTable(t)); });
    if (s.techniques) s.techniques.forEach(function (t) { body.appendChild(buildTech(t, s)); });
    if (s.cards) body.appendChild(buildCards(s.cards));
    if (s.steps) body.appendChild(buildSteps(s.steps));
    if (s.sources) body.appendChild(buildSources(s.sources));
    if (s.tablesAfter) s.tablesAfter.forEach(function (t) { body.appendChild(buildTable(t)); });
    if (s.extra) body.appendChild(el("div", "section-intro", fmtHtml(s.extra)));
    sec.appendChild(body);
    frag.appendChild(sec);
    return frag;
  }

  // ---------- hero graph ----------
  function buildHero() {
    var hero = el("section", "hero-wrap"); hero.id = "hero";
    var box = el("div", "hero");
    box.innerHTML = '<div class="h-grid"></div><div class="h-glow"></div>' + heroGraphSVG();
    var copy = el("div", "hero-copy");
    copy.innerHTML =
      '<div class="hero-eyebrow">// GHOSTWIRE OPERATIONS CONSOLE</div>' +
      '<h1>DOMAIN<br>COMPROMISE<br>ATLAS</h1>' +
      '<p>Active Directory kill-chain’i canlı bir graf gibi haritalanmış. Foothold’dan Domain Admin’e giden yolu izle — her teknik, sahip olduğu düğüme bağlı. TR açıklama · EN komut · tam offline.</p>';
    box.appendChild(copy);
    var stats = el("div", "hero-stats");
    stats.innerHTML =
      '<div class="hstat owned"><div class="k">SAHİPLENİLEN TEKNİK</div><div class="v"><span id="hero-owned">0</span><small>/' + TOTAL_TECH + '</small></div></div>' +
      '<div class="hstat"><div class="k">BÖLÜM · KOMUT</div><div class="v">' + sectionsSorted.length + '<small> · ' + TOTAL_CMD + '</small></div></div>' +
      '<div class="hstat da"><div class="k">DA DURUMU</div><div class="v" id="hero-da">LOCKED</div></div>';
    box.appendChild(stats);
    var legend = el("div", "hero-legend");
    legend.innerHTML = [
      ["USER", "border:1.4px solid var(--recon)"], ["HOST", "border:1.4px solid var(--dim)"],
      ["GROUP", "border:1.4px solid var(--warn)"], ["DOMAIN CTRL", "border:1.4px solid var(--breach)"],
      ["OWNED", "background:var(--owned)"]
    ].map(function (l) { return '<div class="lg"><span class="d" style="' + l[1] + '"></span><span class="t">' + l[0] + "</span></div>"; }).join("");
    box.appendChild(legend);
    box.appendChild(el("div", "hero-hint", "foothold → Domain Admin · kırmızı iz = shortest path"));
    hero.appendChild(box);
    return hero;
  }
  function heroGraphSVG() {
    var N = [
      { x: 95, y: 90, t: "user", l: "J.DOE", owned: true }, { x: 95, y: 240, t: "host", l: "WS01" },
      { x: 95, y: 385, t: "host", l: "WS02" }, { x: 285, y: 150, t: "group", l: "RDP_USERS" },
      { x: 285, y: 315, t: "user", l: "SVC-SQL" }, { x: 490, y: 95, t: "host", l: "FILE01" },
      { x: 490, y: 245, t: "group", l: "HELPDESK" }, { x: 490, y: 390, t: "user", l: "SVC-WEB" },
      { x: 700, y: 165, t: "dc", l: "DC01" }, { x: 695, y: 350, t: "host", l: "BACKUP$" },
      { x: 795, y: 255, t: "dc", l: "KRBTGT" }, { x: 910, y: 350, t: "dc", l: "DA", da: true }
    ];
    var E = [[0, 3], [1, 3], [1, 4], [2, 4], [3, 5], [3, 6], [4, 6], [4, 7], [5, 8], [6, 8], [7, 9], [8, 10], [8, 11], [9, 11], [6, 8]];
    var typeStroke = { user: "var(--recon)", host: "var(--dim)", group: "var(--warn)", dc: "var(--breach)" };
    var edges = E.map(function (e) { var a = N[e[0]], b = N[e[1]]; return '<line x1="' + a.x + '" y1="' + a.y + '" x2="' + b.x + '" y2="' + b.y + '" stroke="var(--lineb)" stroke-width="1.1" style="opacity:.5"></line>'; }).join("");
    // trace path jdoe->rdp->file01->dc01->da
    var seq = [0, 3, 5, 8, 11];
    var path = "M" + seq.map(function (i) { return N[i].x + " " + N[i].y; }).join(" L");
    var trace = '<path d="' + path + '" fill="none" stroke="var(--breach)" stroke-width="1.6" style="opacity:.24"></path>' +
      '<path d="' + path + '" fill="none" stroke="var(--breach)" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" stroke-dasharray="3400" style="filter:drop-shadow(0 0 5px var(--breach));animation:gw-trace 2.9s ease forwards"></path>';
    var nodes = N.map(function (n) {
      var stroke = typeStroke[n.t], fill = n.owned ? "var(--owned)" : "var(--panel)", r = n.t === "dc" ? 8 : 6.5;
      var ring = n.da ? '<circle cx="' + n.x + '" cy="' + n.y + '" r="15" fill="none" stroke="var(--breach)" stroke-width="1.3" style="animation:gw-pulse 2.7s ease-in-out infinite"></circle>' : "";
      var glow = n.da ? "drop-shadow(0 0 8px var(--breach))" : (n.owned ? "drop-shadow(0 0 6px var(--owned))" : "none");
      return '<g>' + ring + '<circle cx="' + n.x + '" cy="' + n.y + '" r="' + r + '" fill="' + fill + '" stroke="' + stroke + '" stroke-width="1.6" style="filter:' + glow + '"></circle>' +
        '<text x="' + n.x + '" y="' + (n.y - 13) + '" text-anchor="middle" style="font-family:var(--f-mono);font-size:10px;letter-spacing:.4px;fill:var(--dim)">' + n.l + "</text></g>";
    }).join("");
    return '<svg class="graph" viewBox="0 0 1000 470" preserveAspectRatio="xMidYMid meet">' + edges + trace + nodes + "</svg>";
  }

  // ---------- nav ----------
  function buildNav() {
    var nav = document.getElementById("nav-list");
    sectionsSorted.forEach(function (s) {
      var link = el("button", "nav-link"); link.type = "button"; link.dataset.target = s.id;
      link.innerHTML = '<span class="bar"></span><span class="n">' + (s.num != null ? String(s.num).padStart(2, "0") : "•") + '</span><span class="lbl">' + esc(s.navTitle || s.title) + '</span><span class="dot"></span>';
      link.addEventListener("click", function () { gotoSection(s.id); closeNavMobile(); });
      nav.appendChild(link);
    });
  }
  // ---------- router: show one section per view ----------
  var sectionById = {}, firstId = null;
  function parseHash() {
    var h = decodeURIComponent((location.hash || "").replace(/^#/, ""));
    if (!h) return { sec: firstId, tech: null };
    var p = h.split("/");
    return { sec: sectionById[p[0]] ? p[0] : firstId, tech: p[1] || null };
  }
  function route() {
    var r = parseHash();
    document.querySelectorAll(".section").forEach(function (s) { s.classList.toggle("active", s.id === r.sec); });
    var hero = document.getElementById("hero"); if (hero) hero.classList.toggle("show", r.sec === firstId);
    setActive(r.sec);
    closeNavMobile();
    if (r.tech) {
      var c = document.getElementById("t-" + r.sec + "-" + r.tech);
      if (c) { window.scrollTo(0, 0); setTimeout(function () { c.scrollIntoView({ block: "center" }); c.classList.remove("flash"); void c.offsetWidth; c.classList.add("flash"); }, 40); }
      else window.scrollTo(0, 0);
    } else window.scrollTo(0, 0);
  }
  function gotoSection(id) { if (!id) return; if (location.hash === "#" + id) route(); else location.hash = id; }
  function setActive(id) {
    document.querySelectorAll(".nav-link").forEach(function (l) { l.classList.toggle("active", l.dataset.target === id); });
    var stage = ""; for (var i = 0; i < sectionsSorted.length; i++) if (sectionsSorted[i].id === id) { stage = sectionsSorted[i].stage; break; }
    updateRail(stage);
  }

  // ---------- rail ----------
  function buildRail() {
    var rail = document.getElementById("rail");
    STAGES.forEach(function (st, i) {
      var seg = el("button", "seg"); seg.type = "button"; seg.dataset.stage = st.key; seg.title = st.label;
      seg.innerHTML = '<span class="d" style="background:' + st.color + '"></span><span class="t">' + st.label + "</span>";
      seg.addEventListener("click", function () { for (var j = 0; j < sectionsSorted.length; j++) if (sectionsSorted[j].stage === st.key) { gotoSection(sectionsSorted[j].id); break; } });
      rail.appendChild(seg);
      if (i < STAGES.length - 1) rail.appendChild(el("span", "conn", "›"));
    });
  }
  function updateRail(stage) {
    document.querySelectorAll("#rail .seg").forEach(function (seg) {
      var on = seg.dataset.stage === stage;
      seg.classList.toggle("active", on);
      seg.querySelector(".t").style.color = on ? "var(--ink)" : "var(--faint)";
    });
  }

  // ---------- variables panel ----------
  function buildVars() {
    var body = document.getElementById("vars-body");
    VAR_DEFS.forEach(function (d) {
      var f = el("div", "vfield"); f.dataset.name = d.name;
      f.innerHTML = '<div class="vf-top"><span class="led"></span><label>' + d.name + '</label><span class="key">$' + d.name + '</span></div>';
      var input = document.createElement("input"); input.type = "text"; input.value = V[d.name]; input.spellcheck = false; input.placeholder = d.demo;
      input.addEventListener("input", function () { V[d.name] = input.value; f.classList.toggle("set", input.value !== ""); refreshVars(); });
      f.appendChild(input);
      body.appendChild(f);
    });
    document.getElementById("vars-demo").addEventListener("click", function () { setVars(function (d) { return d.demo; }); });
    document.getElementById("vars-reset").addEventListener("click", function () { setVars(function () { return ""; }); });
    document.getElementById("vars-trigger").addEventListener("click", toggleVars);
    document.getElementById("vars-close").addEventListener("click", toggleVars);
  }
  function setVars(fn) {
    VAR_DEFS.forEach(function (d) { V[d.name] = fn(d); });
    document.querySelectorAll("#vars-body .vfield").forEach(function (f) { var inp = f.querySelector("input"); inp.value = V[f.dataset.name]; f.classList.toggle("set", inp.value !== ""); });
    refreshVars();
  }
  function refreshVars() {
    document.querySelectorAll("pre[data-tpl], li[data-tpl]").forEach(function (p) { p.innerHTML = renderCode(p.dataset.tpl); });
    var n = VAR_DEFS.filter(function (d) { return V[d.name] !== ""; }).length;
    var badge = document.getElementById("vars-badge"); if (badge) { badge.textContent = n + " SET"; badge.style.color = n ? "var(--owned)" : "var(--dim)"; }
  }
  var varsOpen = false;
  function toggleVars() { varsOpen = !varsOpen; document.getElementById("vars-panel").classList.toggle("open", varsOpen); document.getElementById("scrim").classList.toggle("show", varsOpen || navOpen); }

  // ---------- mode ----------
  function initMode() {
    var mt = document.getElementById("mode-toggle");
    function apply(m) {
      document.documentElement.dataset.mode = m;
      mt.querySelectorAll("button").forEach(function (b) { b.classList.toggle("on", b.dataset.mode === m); });
      document.body.classList.toggle("no-scan", false);
    }
    mt.querySelectorAll("button").forEach(function (b) { b.addEventListener("click", function () { apply(b.dataset.mode); }); });
    apply(document.documentElement.dataset.mode || "ghost");
  }

  // ---------- owned UI ----------
  var TOTAL_TECH = 0, TOTAL_CMD = 0;
  function refreshOwnedUI() {
    var n = Object.keys(owned).length;
    var ho = document.getElementById("hero-owned"); if (ho) ho.textContent = n;
    var da = document.getElementById("hero-da"); if (da) { var pwned = n >= TOTAL_TECH && TOTAL_TECH > 0; da.textContent = pwned ? "PWNED" : "LOCKED"; da.style.color = pwned ? "var(--owned)" : "var(--breach)"; da.style.textShadow = "0 0 12px " + (pwned ? "var(--owned)" : "var(--breach)"); }
    var fo = document.getElementById("foot-owned"); if (fo) fo.textContent = n + " SAHİPLENİLDİ";
    // per-section nav dots
    var bySec = {}; Object.keys(owned).forEach(function (gid) { bySec[gid.split("/")[0]] = true; });
    document.querySelectorAll(".nav-link").forEach(function (l) { l.classList.toggle("owned", !!bySec[l.dataset.target]); });
  }

  // ---------- scroll spy ----------
  function initSpy() {
    var els = sectionsSorted.map(function (s) { return document.getElementById(s.id); }).filter(Boolean);
    function onScroll() {
      var top = 120, cur = els[0];
      for (var i = 0; i < els.length; i++) { if (els[i].getBoundingClientRect().top <= top) cur = els[i]; else break; }
      if (cur) setActive(cur.id);
    }
    window.addEventListener("scroll", throttle(onScroll, 110), { passive: true }); onScroll();
  }
  function throttle(fn, ms) { var t = 0, p = false; return function () { var now = +new Date(); if (now - t > ms) { t = now; fn(); } else if (!p) { p = true; setTimeout(function () { p = false; t = +new Date(); fn(); }, ms); } }; }

  // ---------- search / palette ----------
  var index = [], hits = [], sel = 0;
  function buildIndex() {
    sectionsSorted.forEach(function (s) {
      index.push({ cat: "section", anchor: s.id, sectionId: s.id, label: s.navTitle || s.title, sub: (s.num != null ? String(s.num).padStart(2, "0") : "") + (s.stage ? " · " + stageLabel(s.stage) : ""), hay: ((s.navTitle || s.title) + " " + (s.title || "")).toLowerCase() });
      (s.techniques || []).forEach(function (t) {
        var cmds = (t.commands || []).map(function (c) { return c.code; }).join(" ");
        index.push({ cat: "technique", anchor: "t-" + s.id + "-" + t.id, sectionId: s.id, label: t.title, sub: (t.term || "") + " · " + (s.navTitle || ""), hay: [t.title, t.term, t.when, t.output, t.next, cmds, (t.boxes || []).join(" ")].join(" ").toLowerCase() });
      });
      (s.cards || []).forEach(function (c) { index.push({ cat: "tool", anchor: s.id, sectionId: s.id, label: c.name, sub: "araç kartı", hay: (c.name + " " + (c.commands || []).join(" ")).toLowerCase() }); });
      if (s.id === "boxes") (s.tables || []).forEach(function (t) { (t.rows || []).forEach(function (r) { var nm = String(r[0]).replace(/<[^>]+>/g, "").replace(/\[\[|\]\]/g, "").trim(); if (nm) index.push({ cat: "box", anchor: s.id, sectionId: s.id, label: nm, sub: (r[1] || "") + " · " + (r[2] || ""), hay: r.join(" ").toLowerCase() }); }); });
    });
  }
  function fuzzy(q, text) {
    var qi = 0, sc = 0, streak = 0;
    for (var i = 0; i < text.length && qi < q.length; i++) {
      if (text[i] === q[qi]) { sc += 1 + streak; if (i === 0 || " -/.".indexOf(text[i - 1]) > -1) sc += 3; streak++; qi++; } else streak = 0;
    }
    return qi === q.length ? sc : -1;
  }
  function runSearch(q) {
    q = q.trim().toLowerCase();
    var res = document.getElementById("pal-results"), cnt = document.getElementById("pal-count");
    res.innerHTML = "";
    if (!q) { hits = []; res.innerHTML = '<div class="pal-empty">teknik · komut · araç · CVE · kutu ara…</div>'; cnt.textContent = ""; return; }
    var scored = [];
    index.forEach(function (e) { var a = fuzzy(q, e.label.toLowerCase()) * 3, b = e.hay.indexOf(q) > -1 ? 40 : -1, c = fuzzy(q, e.hay); var best = Math.max(a, b, c); if (best > 0) scored.push({ e: e, s: best }); });
    scored.sort(function (x, y) { return y.s - x.s; });
    hits = scored.slice(0, 40).map(function (x) { return x.e; }); sel = 0;
    cnt.textContent = hits.length + " sonuç";
    if (!hits.length) { res.innerHTML = '<div class="pal-empty">sinyal yok: “' + esc(q) + '”</div>'; return; }
    hits.forEach(function (e, i) {
      var b = el("button", "pal-item" + (i === 0 ? " sel" : "")); b.type = "button";
      b.innerHTML = '<span class="pal-cat ' + e.cat + '">' + e.cat.toUpperCase() + '</span><span class="pal-label">' + esc(e.label) + '</span><span class="pal-sub">' + esc(e.sub || "") + "</span>";
      b.addEventListener("click", function () { gotoHit(e); });
      b.addEventListener("mouseenter", function () { document.querySelectorAll(".pal-item").forEach(function (x) { x.classList.remove("sel"); }); b.classList.add("sel"); sel = i; });
      res.appendChild(b);
    });
  }
  function gotoHit(e) {
    closePalette();
    var target = e.sectionId;
    if (e.cat === "technique") target = e.sectionId + "/" + e.anchor.replace("t-" + e.sectionId + "-", "");
    if (location.hash === "#" + target) route(); else location.hash = target;
  }
  var paletteOpen = false;
  function openPalette(prefill) {
    paletteOpen = true; document.getElementById("palette").classList.add("open");
    var inp = document.getElementById("pal-input"); inp.value = prefill || ""; inp.focus(); inp.select(); runSearch(inp.value);
  }
  function closePalette() { paletteOpen = false; document.getElementById("palette").classList.remove("open"); }
  function moveSel(d) {
    var rows = document.querySelectorAll(".pal-item"); if (!rows.length) return;
    rows[sel] && rows[sel].classList.remove("sel"); sel = (sel + d + rows.length) % rows.length; rows[sel].classList.add("sel"); rows[sel].scrollIntoView({ block: "nearest" });
  }

  // ---------- toast ----------
  var toastEl;
  function toast(m) { if (!toastEl) { toastEl = el("div", "toast"); document.body.appendChild(toastEl); } toastEl.textContent = m; toastEl.classList.add("show"); clearTimeout(toastEl._t); toastEl._t = setTimeout(function () { toastEl.classList.remove("show"); }, 1200); }

  // ---------- mobile nav ----------
  var navOpen = false;
  function toggleNavMobile() { navOpen = !navOpen; document.getElementById("nav").classList.toggle("open", navOpen); document.getElementById("scrim").classList.toggle("show", navOpen || varsOpen); }
  function closeNavMobile() { if (navOpen) { navOpen = false; document.getElementById("nav").classList.remove("open"); document.getElementById("scrim").classList.toggle("show", varsOpen); } }

  // ---------- keyboard ----------
  function initKeys() {
    document.addEventListener("keydown", function (ev) {
      var typing = /^(INPUT|TEXTAREA)$/.test(document.activeElement.tagName);
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") { ev.preventDefault(); openPalette(); return; }
      if (ev.key === "/" && !typing && !paletteOpen) { ev.preventDefault(); openPalette(); return; }
      if (paletteOpen) {
        if (ev.key === "Escape") closePalette();
        else if (ev.key === "ArrowDown") { ev.preventDefault(); moveSel(1); }
        else if (ev.key === "ArrowUp") { ev.preventDefault(); moveSel(-1); }
        else if (ev.key === "Enter") { ev.preventDefault(); if (hits[sel]) gotoHit(hits[sel]); }
        return;
      }
      if (ev.key === "Escape") { if (varsOpen) toggleVars(); closeNavMobile(); return; }
      if (typing) return;
      if (ev.key === "j" || ev.key === "ArrowDown") { ev.preventDefault(); moveSection(1); }
      else if (ev.key === "k" || ev.key === "ArrowUp") { ev.preventDefault(); moveSection(-1); }
      else if (ev.key === "g") window.scrollTo({ top: 0, behavior: "smooth" });
    });
  }
  function moveSection(d) {
    var cur = parseHash().sec, i = 0;
    for (var k = 0; k < sectionsSorted.length; k++) if (sectionsSorted[k].id === cur) { i = k; break; }
    var ni = Math.max(0, Math.min(sectionsSorted.length - 1, i + d));
    gotoSection(sectionsSorted[ni].id);
  }

  // ---------- boot ----------
  function boot() {
    sectionsSorted = window.GW.sections.slice().sort(function (a, b) { return (a.num == null ? 999 : a.num) - (b.num == null ? 999 : b.num); });
    sectionsSorted.forEach(function (s) { sectionById[s.id] = s; (s.techniques || []).forEach(function (t) { TOTAL_TECH++; TOTAL_CMD += (t.commands || []).length; }); });
    firstId = sectionsSorted.length ? sectionsSorted[0].id : null;

    initMode();
    buildNav();
    buildRail();
    buildVars();

    var content = document.getElementById("content");
    content.appendChild(buildHero());
    sectionsSorted.forEach(function (s) { content.appendChild(buildSection(s)); });
    content.appendChild(buildFooter());

    document.getElementById("foot-total").textContent = TOTAL_TECH + " TEKNİK";

    // wire header + palette
    document.getElementById("search-trigger").addEventListener("click", function () { openPalette(); });
    document.getElementById("burger").addEventListener("click", toggleNavMobile);
    document.getElementById("scrim").addEventListener("click", function () { if (varsOpen) toggleVars(); closeNavMobile(); });
    document.getElementById("palette").addEventListener("click", function (ev) { if (ev.target.id === "palette") closePalette(); });
    document.getElementById("pal-input").addEventListener("input", function (e) { runSearch(e.target.value); });

    buildIndex();
    initKeys();
    document.addEventListener("click", function (ev) { var a = ev.target.closest("[data-goto]"); if (a) { ev.preventDefault(); gotoSection(a.dataset.goto); } });

    refreshVars();
    refreshOwnedUI();

    // router: one section per view — hashchange swaps the visible "page"
    window.addEventListener("hashchange", route);
    route();
    console.log("[GHOSTWIRE] boot ok — " + sectionsSorted.length + " sections, " + TOTAL_TECH + " techniques, " + TOTAL_CMD + " commands");
  }
  function buildFooter() {
    var f = el("footer", "foot");
    f.innerHTML = '<span>MÜHENDİS·HAYALET</span><span class="dot"></span><span>built for the exam, in the dark</span><span class="r">GHOSTWIRE // ' + sectionsSorted.length + " bölüm · " + TOTAL_TECH + " teknik · offline</span>";
    return f;
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot); else boot();
})();
