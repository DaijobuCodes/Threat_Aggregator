// Small helper script: tabs, table paging/filtering, sample preview.
// No libraries needed.

(function () {
  const $ = (s, root = document) => root.querySelector(s);
  const $$ = (s, root = document) => Array.from(root.querySelectorAll(s));

  // ---------- Tabs (works on both pages) ----------
  function showTab(group, name) {
    $$(".tab", group).forEach(t => t.classList.toggle("active", t.dataset.tab === name));
    $$(".panel").forEach(p => {
      if (p.id.startsWith("panel-")) p.classList.toggle("active", p.id === "panel-" + name);
    });
    try { history.replaceState(null, "", "#" + name); } catch (e) {}
  }
  $$(".tabs").forEach(group => {
    $$(".tab", group).forEach(t => t.addEventListener("click", () => showTab(group, t.dataset.tab)));
    const hash = location.hash.slice(1);
    if (hash && $(`.tab[data-tab="${hash}"]`, group)) showTab(group, hash);
  });
  $$("[data-goto]").forEach(a => a.addEventListener("click", e => {
    e.preventDefault();
    showTab($(".tabs"), a.dataset.goto);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }));

  // ---------- Paged tables ----------
  $$("table[data-pg]").forEach(table => {
    const size = parseInt(table.dataset.pg, 10);
    const rows = $$("tbody tr", table);
    const filterBar = table.id ? $(`[data-filter-for="${table.id}"]`) : null;
    let page = 0;

    const pager = document.createElement("div");
    pager.className = "pager";
    table.after(pager);

    function matching() {
      if (!filterBar) return rows;
      const q = $('[data-f="q"]', filterBar).value.trim().toLowerCase();
      const type = $('[data-f="type"]', filterBar).value;
      const sev = $('[data-f="sev"]', filterBar).value;
      return rows.filter(r =>
        (!q || r.dataset.q.includes(q)) &&
        (!type || r.dataset.type === type) &&
        (!sev || r.dataset.sev === sev));
    }

    function render() {
      const list = matching();
      const pages = Math.max(1, Math.ceil(list.length / size));
      page = Math.min(page, pages - 1);
      rows.forEach(r => (r.hidden = true));
      list.slice(page * size, page * size + size).forEach(r => (r.hidden = false));

      if (filterBar) {
        $('[data-f="count"]', filterBar).textContent =
          list.length === rows.length ? `${rows.length} indicators` : `${list.length} of ${rows.length} match`;
      }
      pager.innerHTML = "";
      if (list.length <= size) return;
      const info = document.createElement("span");
      info.className = "muted small";
      info.textContent = `${page * size + 1}–${Math.min(list.length, page * size + size)} of ${list.length}`;
      const prev = document.createElement("button");
      prev.type = "button"; prev.textContent = "← Prev"; prev.disabled = page === 0;
      prev.onclick = () => { page--; render(); };
      const label = document.createElement("span");
      label.className = "muted small"; label.textContent = `Page ${page + 1} / ${pages}`;
      const next = document.createElement("button");
      next.type = "button"; next.textContent = "Next →"; next.disabled = page >= pages - 1;
      next.onclick = () => { page++; render(); };
      pager.append(info, prev, label, next);
    }

    if (filterBar) $$("input, select", filterBar).forEach(el =>
      el.addEventListener("input", () => { page = 0; render(); }));
    render();
  });

  // ---------- Blocklist severity switch ----------
  const minSev = $("#min-sev");
  if (minSev) {
    $$("button", minSev).forEach(b => b.addEventListener("click", () => {
      $$("button", minSev).forEach(x => x.classList.toggle("active", x === b));
      const min = b.dataset.min;
      $$("[data-dl]").forEach(a => {
        const base = a.getAttribute("href").split("?")[0];
        a.setAttribute("href", min === "Low" ? base : `${base}?min=${min}`);
      });
      $$(".count").forEach(c => {
        const n = min === "High" ? c.dataset.high : min === "Medium" ? c.dataset.med : c.dataset.all;
        c.textContent = `${n} entries`;
      });
    }));
  }

  // ---------- Load page ----------
  const form = $("#load-form");
  if (form) {
    const boxes = $$('input[name="samples"]');
    const fileInput = $("#file-input");
    const urls = $("#urls-box"), paste = $("#paste-box");

    function update() {
      const nS = boxes.filter(b => b.checked).length;
      const nF = fileInput.files.length;
      const nU = urls.value.split("\n").filter(l => l.trim()).length;
      const nP = paste.value.trim() ? 1 : 0;
      $("#n-samples").textContent = nS; $("#n-upload").textContent = nF;
      $("#n-urls").textContent = nU; $("#n-paste").textContent = nP;
      boxes.forEach(b => b.closest(".sample").classList.toggle("checked", b.checked));
      const total = nS + nF + nU + nP;
      $("#summary").textContent = total ? `${total} feed${total > 1 ? "s" : ""} selected` : "No feeds selected";
      $("#run-btn").disabled = total === 0;
      $("#file-list").innerHTML = Array.from(fileInput.files).map(f => `<li>${f.name.replace(/</g, "&lt;")}</li>`).join("");
    }
    [...boxes, fileInput, urls, paste].forEach(el => el.addEventListener("input", update));
    boxes.forEach(b => b.addEventListener("change", update));
    $("#sel-all") && $("#sel-all").addEventListener("click", e => { e.preventDefault(); boxes.forEach(b => (b.checked = true)); update(); });
    $("#sel-none") && $("#sel-none").addEventListener("click", e => { e.preventDefault(); boxes.forEach(b => (b.checked = false)); update(); });

    // drag & drop onto the upload box
    const drop = $(".drop");
    if (drop) {
      ["dragover", "dragenter"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add("over"); }));
      ["dragleave", "drop"].forEach(ev => drop.addEventListener(ev, () => drop.classList.remove("over")));
      drop.addEventListener("drop", e => { e.preventDefault(); fileInput.files = e.dataTransfer.files; update(); });
    }

    // preview dialog
    const dlg = $("#preview");
    $$("[data-preview]").forEach(btn => btn.addEventListener("click", async e => {
      e.preventDefault(); e.stopPropagation();
      $("#preview-title").textContent = btn.dataset.preview;
      $("#preview-body").textContent = "Loading…";
      $("#preview-note").textContent = "";
      dlg.showModal();
      try {
        const res = await fetch(`/samples/${encodeURIComponent(btn.dataset.preview)}/preview`);
        const data = await res.json();
        $("#preview-body").textContent = data.text;
        $("#preview-note").textContent = data.truncated
          ? `Showing the first 60 of ${data.total_lines} lines.` : `${data.total_lines} lines.`;
      } catch (err) { $("#preview-body").textContent = "Could not load preview."; }
    }));
    $("#preview-close").addEventListener("click", () => dlg.close());
    dlg.addEventListener("click", e => { if (e.target === dlg) dlg.close(); });
    update();
  }
})();
