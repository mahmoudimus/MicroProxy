/*
 * What the documentation site adds to the plain Markdown pages. Each page reads the same without it,
 * and on GitHub: nothing here holds content of its own.
 *
 * - <div class="mp-explorer-source" markdown data-pick="flags">: the tables inside become one table
 *   (Tabulator) to search, filter by section, sort and, with data-pick, pick rows from. The headings
 *   inside are the filter, so links to them still work: #modes shows that section.
 * - <div class="mp-tabs" markdown>: **Label** and what follows it, up to the next, become tabs.
 * - <div class="mp-copy" data-label="Copy the prompt" markdown>: a button with that label under its code block.
 * - <div class="mp-wire">: the command builder of the home page.
 */
(function () {
  "use strict";

  function el(tag, attrs, parent, text) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) { if (attrs[k] != null) e.setAttribute(k, attrs[k]); });
    if (text != null) e.textContent = text;
    if (parent) parent.appendChild(e);
    return e;
  }

  function copyButton(parent, text, label) {
    label = label || "Copy";
    var b = el("button", { type: "button" }, parent, label);
    b.addEventListener("click", function () {
      navigator.clipboard.writeText(text()).then(function () { b.textContent = "Copied"; },
          function () { b.textContent = "Select and copy"; });
      setTimeout(function () { b.textContent = label; }, 1600);
    });
    return b;
  }

  /* ---------------------------------------------------------------- tabs */

  function tabs(box, n) {
    var panels = [], list = el("div", { role: "tablist", "class": "mp-tablist", "aria-label": "Ways to do it" });
    Array.from(box.children).forEach(function (c) {
      var label = c.tagName === "P" && c.children.length === 1 && c.firstElementChild.tagName === "STRONG"
          && c.textContent.trim() === c.firstElementChild.textContent.trim();
      if (label) panels.push({ name: c.textContent.trim(), parts: [], label: c });
      else if (panels.length) panels[panels.length - 1].parts.push(c);
    });
    if (panels.length < 2) return;
    box.prepend(list);
    function show(i, focus) {
      panels.forEach(function (p, j) {
        p.button.setAttribute("aria-selected", String(i === j));
        p.button.tabIndex = i === j ? 0 : -1;
        p.panel.hidden = i !== j;
      });
      if (focus) panels[i].button.focus();
    }
    panels.forEach(function (p, i) {
      var id = "mp-tab-" + n + "-" + i;
      p.button = el("button", { type: "button", role: "tab", id: id, "aria-controls": id + "-p" }, list, p.name);
      p.panel = el("div", { role: "tabpanel", id: id + "-p", "aria-labelledby": id, tabindex: "0" }, box);
      p.parts.forEach(function (c) { p.panel.appendChild(c); });
      p.label.remove();
      p.button.addEventListener("click", function () {
        show(i);
        // (Every group with that label follows: who reads Java, reads Java.)
        document.dispatchEvent(new CustomEvent("mp-tab", { detail: { name: p.name, from: box } }));
      });
      p.button.addEventListener("keydown", function (e) {
        var step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
        if (step) show((i + step + panels.length) % panels.length, true);
      });
    });
    document.addEventListener("mp-tab", function (e) {
      var i = panels.findIndex(function (p) { return p.name === e.detail.name; });
      if (i >= 0 && e.detail.from !== box) show(i);
    });
    show(0);
  }

  /* ------------------------------------------------------------ explorer */

  var LONG = 110; // characters of a cell that is cut to one line until it is opened

  /** The default a flag's or key's meaning names, if it is short enough for a column of its own. */
  function defaultOf(text) {
    var m = /\bdefaults? (?:is |to )?((?:[^\s;),]|,(?=\S))+)/.exec(text);
    if (!m || /^(unset|for|with|the|as|when|makes?|each|only|also|in|of|on:?$)/i.test(m[1])) return "";
    return m[1].length <= 26 ? m[1].replace(/[.:]$/, "") : "";
  }

  function headsOf(table) {
    return Array.from(table.querySelectorAll("thead th")).map(function (h) { return h.textContent.trim(); });
  }

  /** Moves the sections whose table has other columns than the longest one out of it, to below: they stay as they are. */
  function setApart(source, box) {
    var all = Array.from(source.querySelectorAll("table"));
    var longest = all.reduce(function (a, b) { return b.rows.length > a.rows.length ? b : a; }, all[0]);
    var like = headsOf(longest).join("|"), kids = Array.from(source.children), from = 0, last = box;
    while (from < kids.length) {
      var to = from + 1;
      while (to < kids.length && !/^H[23]$/.test(kids[to].tagName)) to++;
      var part = kids.slice(from, to), other = part.some(function (k) {
        return Array.from(k.tagName === "TABLE" ? [k] : k.querySelectorAll("table")).some(function (t) { return headsOf(t).join("|") !== like; });
      });
      if (other) part.forEach(function (k) { last.after(k); last = k; });
      from = to;
    }
  }

  function rowsOf(source) {
    var rows = [], section = "", id = "", heads = [];
    Array.from(source.querySelectorAll("h2, h3, table")).forEach(function (n) {
      if (n.tagName !== "TABLE") {
        section = n.firstChild.textContent.trim();
        id = n.id;
        return;
      }
      heads = headsOf(n);
      n.querySelectorAll("tbody tr").forEach(function (tr) {
        var r = { id: rows.length, section: section, anchor: id };
        Array.from(tr.cells).forEach(function (td, i) {
          r["h" + i] = td.innerHTML;
          r["t" + i] = td.textContent.trim();
        });
        r.all = Array.from(tr.cells).map(function (c) { return c.textContent; }).join(" ").toLowerCase();
        r.def = defaultOf(r.t1 || "");
        rows.push(r);
      });
    });
    return { rows: rows, heads: heads };
  }

  /** Marks the words searched for, in text only. */
  function mark(node, words) {
    if (!words.length) return;
    var re = new RegExp("(" + words.map(function (w) { return w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }).join("|") + ")", "ig");
    var walk = document.createTreeWalker(node, NodeFilter.SHOW_TEXT), found = [], t;
    while ((t = walk.nextNode())) if (t.data.search(re) >= 0) found.push(t);
    found.forEach(function (text) {
      var f = document.createDocumentFragment();
      text.data.split(re).forEach(function (part, i) {
        if (i % 2) el("mark", { "class": "mp-hit" }, f, part);
        else f.appendChild(document.createTextNode(part));
      });
      text.replaceWith(f);
    });
  }

  function explorer(source) {
    if (typeof Tabulator === "undefined" || !source.querySelector("tbody tr")) return;
    source.classList.add("mp-source");
    var box = el("div", { "class": "mp-explorer" });
    source.before(box);
    setApart(source, source);
    var data = rowsOf(source), rows = data.rows, pick = source.dataset.pick;
    var sections = [], words = [], searched = "", chosen = "", open = {};
    rows.forEach(function (r) {
      var s = sections.find(function (x) { return x.name === r.section; });
      if (s) s.n++; else sections.push({ name: r.section, id: r.anchor, n: 1 });
    });

    var bar = el("div", { "class": "mp-bar" }, box);
    var search = el("input", { type: "search", placeholder: source.dataset.search || "Search this table", "aria-label": "Search the table" }, bar);
    var count = el("span", { "class": "mp-count", role: "status" }, bar);
    var chips = el("div", { "class": "mp-chips", role: "group", "aria-label": "Sections" }, box);
    if (sections.length > 1) {
      [{ name: "", n: rows.length }].concat(sections).forEach(function (s) {
        var b = el("button", { type: "button", "class": "mp-chip", "data-s": s.name }, chips, (s.name || "Everything") + " ");
        el("small", {}, b, String(s.n));
        b.addEventListener("click", function () { choose(s.name === chosen ? "" : s.name, true); });
      });
    }
    var notes = el("div", { "class": "mp-notes" }, box), holder = el("div", {}, box), after = el("div", {}, box);

    /** What the page says about a section besides its table: before the table, and after it. */
    function describe() {
      notes.textContent = after.textContent = "";
      var s = sections.find(function (x) { return x.name === chosen; });
      var h = s && s.id && document.getElementById(s.id), past = false;
      for (var n = h && h.nextElementSibling; n && !/^H[23]$/.test(n.tagName); n = n.nextElementSibling) {
        if (n.querySelector("table") || n.tagName === "TABLE") past = true;
        else (past ? after : notes).appendChild(n.cloneNode(true));
      }
    }

    var narrow = window.matchMedia("(max-width: 60em)").matches;

    /** On a narrow screen, a row's other cells below its second one, each with its column's name. */
    function under(cell, below) {
      if (!below.length) return cell;
      var all = document.createElement("div");
      all.appendChild(cell);
      below.forEach(function (b) {
        var line = el("div", { "class": "mp-under" }, all);
        el("span", {}, line, b[0] ? b[0] + ": " : "");
        var v = el("span", {}, line);
        v.innerHTML = b[1];
        if (b[2]) v.firstChild.textContent = b[2];
      });
      return all;
    }

    function cell(key) {
      return function (c) {
        var r = c.getRow().getData(), d = document.createElement("div");
        var below = [];
        if (narrow && key === 1) {
          if (r.def) below.push(["Default", "<code></code>", r.def]);
          data.heads.forEach(function (h, i) { if (i > 1 && r["t" + i] && pick !== "flags") below.push([h, r["h" + i]]); });
        }
        d.innerHTML = r["h" + key] || "";
        // (A flag's property goes under its name: a column of its own leaves the meaning too little room.)
        if (pick === "flags" && key === 0 && r.t2) el("span", { "class": "mp-prop" }, d).innerHTML = r.h2;
        mark(d, words);
        if (key > 0 && (r["t" + key] || "").length > LONG) {
          var isOpen = open[r.id] || (words.length && d.querySelector("mark"));
          if (!isOpen) d.className = "mp-clamp";
          var wrap = el("div", { "class": "mp-cut" });
          wrap.appendChild(d);
          var more = el("button", { type: "button", "class": "mp-more", "aria-expanded": String(!!isOpen) }, wrap, isOpen ? "Less" : "More");
          more.addEventListener("click", function (e) {
            e.stopPropagation();
            open[r.id] = !d.classList.toggle("mp-clamp");
            more.textContent = open[r.id] ? "Less" : "More";
            more.setAttribute("aria-expanded", String(open[r.id]));
            c.getRow().normalizeHeight();
          });
          return under(wrap, below);
        }
        return under(d, below);
      };
    }

    var columns = data.heads.map(function (h, i) {
      return { title: h, field: "t" + i, formatter: cell(i), variableHeight: true, headerSort: true,
        widthGrow: i === 1 ? 5 : pick === "flags" ? 3 : 2, minWidth: narrow ? (i === 1 ? 170 : 100) : i === 1 ? 260 : 130, cssClass: i === 0 ? "mp-key" : "", visible: !(narrow && i > 1) && !(pick === "flags" && i === 2) };
    });
    if (rows.filter(function (r) { return r.def; }).length > rows.length / 5) {
      columns.splice(1, 0, { title: "Default", field: "def", widthGrow: 1, minWidth: 104, visible: !narrow, variableHeight: true,
        formatter: function (c) { return c.getValue() ? el("code", {}, null, c.getValue()) : ""; } });
    }
    columns.push({ title: "", field: "rank", visible: false, sorter: "number" });
    if (pick) {
      columns.unshift({ title: "", formatter: "rowSelection", headerSort: false, width: 32, minWidth: 32, hozAlign: "center",
        cellClick: function (e, c) { e.stopPropagation(); } });
    }

    var table = new Tabulator(holder, {
      data: rows, columns: columns, layout: "fitColumns", index: "id",
      height: rows.length > 25 ? "34rem" : false,
      selectableRows: pick ? true : false, selectableRowsPersistence: true,
      placeholder: "Nothing matches. Try fewer words, or show everything.",
    });

    function filter() {
      words = search.value.toLowerCase().split(/\s+/).filter(Boolean);
      // (What is searched for in a name comes before what only mentions it.)
      var upd = rows.map(function (r) {
        var name = r.t0.toLowerCase().replace(/^-+/, "");
        var rank = !words.length ? 0 : name.indexOf(words[0]) === 0 ? 0
            : words.every(function (w) { return name.indexOf(w) >= 0; }) ? 1 : 2;
        r.rank = rank * 1e5 + r.id;
        return { id: r.id, rank: r.rank };
      });
      if (searched !== words.join(" ")) {
        searched = words.join(" ");
        upd.forEach(function (u) { table.getRow(u.id).getData().rank = u.rank; });
        table.setSort("rank", "asc");
      }
      table.setFilter(function (r) {
        return (!chosen || r.section === chosen) && words.every(function (w) { return r.all.indexOf(w) >= 0; });
      });
      table.redraw(true);
      var n = table.getDataCount("active");
      count.textContent = n === rows.length ? n + " entries" : n + " of " + rows.length;
      chips.querySelectorAll("button").forEach(function (b) { b.setAttribute("aria-pressed", String(b.dataset.s === chosen)); });
    }
    function choose(name, tell) {
      chosen = name;
      describe();
      filter();
      if (!tell) return;
      var s = sections.find(function (x) { return x.name === name; });
      history.replaceState(null, "", s ? "#" + s.id : location.pathname + location.search);
    }
    function fromHash() {
      if (!source.hidden) return; // the plain tables: the browser goes to the heading
      var s = sections.find(function (x) { return x.id && "#" + x.id === decodeURIComponent(location.hash); });
      if (!s) {
        if (chosen && !location.hash) choose("");
        return;
      }
      choose(s.name);
      box.scrollIntoView();
    }

    table.on("tableBuilt", function () {
      source.hidden = true;
      var q = new URLSearchParams(location.search).get("find");
      if (q) search.value = q;
      filter();
      fromHash();
    });
    search.addEventListener("input", filter);
    search.addEventListener("keydown", function (e) { if (e.key === "Escape") { search.value = ""; filter(); } });
    window.addEventListener("hashchange", fromHash);
    if (pick) tray(box, table, pick);

    var plain = el("button", { type: "button", "class": "mp-link" }, box, "Show as plain tables");
    plain.addEventListener("click", function () {
      source.hidden = !source.hidden;
      holder.hidden = bar.hidden = chips.hidden = notes.hidden = after.hidden = !source.hidden;
      plain.textContent = source.hidden ? "Show as plain tables" : "Show the searchable table";
      if (source.hidden) table.redraw(true);
    });
  }

  /** What a flag is in a properties file: `<...>` stands for what the reader fills in. */
  function properties(r) {
    var names = (r.t2 || "").split(",").map(function (n) { return n.trim(); }).filter(Boolean);
    var args = r.t0.indexOf(" ") > 0 ? r.t0.slice(r.t0.indexOf(" ") + 1).trim() : "";
    var each = args.match(/<[^>]+>|\[[^\]]+\]/g) || [];
    if (!names.length) return "# " + r.t0.split(" ")[0] + ": command line only";
    return names.map(function (n, i) {
      var eq = n.indexOf("="), value;
      if (eq > 0) return n.slice(0, eq) + " = " + n.slice(eq + 1).replace("...", args);
      if (n.indexOf("<") >= 0) value = /^<[^>]*=/.test(args) ? "<value>" : args.slice(args.indexOf("=") + 1);
      else if (names.length === 1) value = args || "true";
      else if (each.length === names.length) value = each[i];
      else if (each.length === names.length - 1) value = i ? each[i - 1] : "true";
      else value = "<value>";
      return n + " = " + value.replace(/^\[([^\]<]+)\]$/, "<$1>");
    }).join("\n");
  }

  /** The rows picked, as a command line and as a properties file. */
  function tray(box, table, kind) {
    var t = el("div", { "class": "mp-tray", hidden: "" }, box), head = el("div", { "class": "mp-tray-head" }, t);
    var title = el("b", {}, head), as = "command", buttons = {};
    if (kind === "flags") {
      [["command", "Command line"], ["file", "Properties file"]].forEach(function (k) {
        buttons[k[0]] = el("button", { type: "button" }, head, k[1]);
        buttons[k[0]].addEventListener("click", function () { as = k[0]; draw(); });
      });
    }
    copyButton(head, function () { return pre.textContent; });
    el("button", { type: "button" }, head, "Clear").addEventListener("click", function () { table.deselectRow(); });
    var pre = el("pre", {}, t);
    function draw() {
      var picked = table.getSelectedData();
      t.hidden = !picked.length;
      title.textContent = picked.length === 1 ? "1 picked" : picked.length + " picked";
      Object.keys(buttons).forEach(function (k) { buttons[k].setAttribute("aria-pressed", String(k === as)); });
      if (kind !== "flags") {
        pre.textContent = picked.map(function (r) { return r.t0.split(/\s+\.\.\.\s+/)[0] + " = " + (r.def || ""); }).join("\n");
      } else if (as === "command") {
        pre.textContent = ["java -jar microproxy.jar"].concat(picked.map(function (r) { return r.t0; })).join(" \\\n    ");
      } else {
        pre.textContent = picked.map(properties).join("\n");
      }
    }
    table.on("rowSelectionChanged", draw);
  }

  /* ---------------------------------------------------------------- wire */

  function wire(box) {
    var pre = box.querySelector("pre"), out = box.querySelector(".mp-out"), hint = box.querySelector(".mp-try");
    var by = function (n) { return box.querySelector('input[data-n="' + n + '"]'); };
    function draw() {
      // (A reverse proxy's clients speak to it as to a server: no CONNECT to open, no SOCKS, no proxy password.)
      ["socks", "auth", "mitm"].forEach(function (n) {
        by(n).disabled = by("reverse").checked;
        if (by(n).disabled) by(n).checked = false;
      });
      // A forward proxy for other machines does not start without a login.
      if (by("server").checked && !by("reverse").checked) by("auth").checked = by("auth").disabled = true;
      pre.textContent = "java -jar microproxy.jar";
      var scheme = "http";
      box.querySelectorAll("input:checked").forEach(function (i) {
        if (!i.value) return;
        pre.appendChild(document.createTextNode(" \\\n    "));
        el("span", { "class": i.closest(".mp-from") ? "c" : i.closest(".mp-to") ? "s" : "" }, pre, i.value);
      });
      var on = function (n) { return by(n).checked; };
      // (Over SOCKS, as in a CONNECT, only port 443 is open by default.)
      if (on("mitm") || on("socks")) scheme = "https";
      hint.textContent = "";
      hint.append("Then try: ");
      var to = on("reverse") ? "curl -i http://127.0.0.1:8080/"
          : "curl -x " + (on("socks") ? "socks5h" : "http") + "://127.0.0.1:8080" + (on("auth") ? " -U user:password" : "") + (on("mitm") ? " --cacert microproxy-ca.pem" : "")
            + " -I " + scheme + "://example.com/";
      el("code", {}, hint, to);
    }
    copyButton(out, function () { return pre.textContent; });
    box.classList.add("mp-on");
    box.addEventListener("change", draw);
    draw();
  }

  function start() {
    // Names in tables break between their words, not inside one.
    document.querySelectorAll(".md-typeset td code").forEach(function (c) {
      var walk = document.createTreeWalker(c, NodeFilter.SHOW_TEXT), all = [], t;
      while ((t = walk.nextNode())) all.push(t);
      all.forEach(function (text) {
        text.data.split(/(?<=[_.(,])(?=[A-Za-z<])|(?<=[a-z])(?=[A-Z])/).forEach(function (part, i) {
          if (i) c.insertBefore(document.createElement("wbr"), text);
          if (text.parentNode === c) c.insertBefore(document.createTextNode(part), text);
        });
        if (text.parentNode === c) text.remove();
      });
    });
    document.querySelectorAll(".mp-tabs").forEach(tabs);
    document.querySelectorAll(".mp-explorer-source").forEach(explorer);
    // Any other long table gets the search and the sorting, too.
    document.querySelectorAll(".md-typeset table:not([class])").forEach(function (t) {
      if (t.closest(".mp-explorer-source, .mp-explorer, .mp-perf-root, details") || t.tBodies[0].rows.length < 15) return;
      var d = el("div"), wrap = t.closest(".md-typeset__scrollwrap") || t;
      wrap.before(d);
      d.appendChild(wrap);
      explorer(d);
    });
    document.querySelectorAll(".mp-wire").forEach(wire);
    document.querySelectorAll(".mp-copy").forEach(function (box) {
      var code = box.querySelector("pre code");
      if (code) copyButton(box, function () { return code.textContent.trim(); }, box.dataset.label);
    });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
