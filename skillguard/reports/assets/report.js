/* Progressive enhancement for the saved report. Every finding is already in the
   HTML; this adds filtering, repository switching, copying, and theme choice. */
(() => {
  "use strict";
  const $ = (selector, scope = document) => scope.querySelector(selector);
  const $$ = (selector, scope = document) => [...scope.querySelectorAll(selector)];
  const root = document.documentElement;

  /* Theme. Storage is unavailable for some file:// pages, which is fine. */
  const storage = {
    get(key) { try { return localStorage.getItem(key); } catch { return null; } },
    set(key, value) { try { localStorage.setItem(key, value); } catch { /* keep for this visit only */ } },
  };
  const saved = storage.get("skillguard-theme");
  if (saved === "dark" || saved === "light") root.dataset.theme = saved;
  const isDark = () => root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  const themeButton = $("#theme");
  if (themeButton) {
    const label = () => { themeButton.textContent = isDark() ? "Light theme" : "Dark theme"; };
    themeButton.hidden = false;
    themeButton.addEventListener("click", () => {
      root.dataset.theme = isDark() ? "light" : "dark";
      storage.set("skillguard-theme", root.dataset.theme);
      label();
    });
    label();
  }

  /* Findings: severity toggles, category, and text search combine. */
  for (const list of $$("[data-findings]")) {
    const items = $$(".finding", list).map((element) => ({ element, text: element.textContent.toLowerCase() }));
    const toggles = $$(".toggle", list);
    const search = $(".search", list);
    const category = $("select", list);
    const count = $(".result-count", list);
    const none = $(".no-match", list);
    const active = () => new Set(toggles.filter((t) => t.getAttribute("aria-pressed") === "true").map((t) => t.value));

    const apply = () => {
      const severities = active();
      const words = (search?.value || "").toLowerCase().split(/\s+/).filter(Boolean);
      let shown = 0;
      for (const { element, text } of items) {
        const visible = severities.has(element.dataset.severity)
          && (!category?.value || element.dataset.category === category.value)
          && words.every((word) => text.includes(word));
        element.hidden = !visible;
        shown += visible;
      }
      if (count) count.textContent = shown === items.length ? `${shown} shown` : `${shown} of ${items.length} shown`;
      if (none) none.hidden = shown > 0;
    };
    for (const toggle of toggles) {
      toggle.addEventListener("click", () => {
        toggle.setAttribute("aria-pressed", String(toggle.getAttribute("aria-pressed") !== "true"));
        apply();
      });
    }
    search?.addEventListener("input", apply);
    category?.addEventListener("change", apply);
    $(".clear", list)?.addEventListener("click", () => {
      for (const toggle of toggles) if (!toggle.disabled) toggle.setAttribute("aria-pressed", "true");
      if (search) search.value = "";
      if (category) category.value = "";
      apply();
    });
    const filters = $(".filters", list);
    if (filters) filters.hidden = false;
    list.addEventListener("reveal", (event) => {
      // A linked finding must be visible whatever the filters say.
      event.target.hidden = false;
    });
    apply();
  }

  /* Repositories: show one at a time. Without this script all are listed. */
  const repositories = $$(".repo");
  const select = (id, { focus = false } = {}) => {
    const wanted = repositories.find((repo) => repo.id === id) || repositories[0];
    if (!wanted) return;
    for (const repo of repositories) repo.hidden = repo !== wanted;
    for (const row of $$("[data-repo]")) {
      const chosen = row.dataset.repo === wanted.id;
      row.classList.toggle("selected", chosen);
      $("a", row)?.setAttribute("aria-current", String(chosen));
    }
    buildNavigation(wanted);
    if (focus) wanted.scrollIntoView();
  };

  const nav = $(".sections .wrap");
  let observer;
  const buildNavigation = (scope) => {
    if (!nav) return;
    // The list of projects belongs to no single project.
    const blocks = [...$$("#overview"), ...$$(".block[data-nav]", scope)];
    nav.replaceChildren(...blocks.map((block) => {
      const link = document.createElement("a");
      link.href = `#${block.id}`;
      link.textContent = block.dataset.nav;
      return link;
    }));
    $(".sections").hidden = nav.children.length < 2;
    observer?.disconnect();
    observer = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        for (const link of nav.children) link.setAttribute("aria-current", String(link.hash === `#${entry.target.id}`));
      }
    }, { rootMargin: "-20% 0px -70% 0px" });
    for (const block of blocks) observer.observe(block);
  };

  for (const link of $$("[data-repo] a")) {
    link.addEventListener("click", (event) => {
      event.preventDefault();
      history.replaceState(null, "", link.hash);
      select(link.hash.slice(1), { focus: true });
    });
  }

  /* Links to one finding open it, even in another repository. */
  const openLinked = () => {
    const target = location.hash.length > 1 ? document.getElementById(decodeURIComponent(location.hash.slice(1))) : null;
    const repo = target?.closest(".repo");
    // Going back to the list of projects keeps the chosen one open.
    if (repo || !target) select(repo?.id);
    if (target?.matches(".finding")) {
      target.dispatchEvent(new CustomEvent("reveal", { bubbles: true }));
      target.open = true;
      requestAnimationFrame(() => target.scrollIntoView({ block: "center" }));
    }
  };
  addEventListener("hashchange", openLinked);
  select();
  openLinked();

  /* Copy a finding as text for an issue or a chat. */
  document.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-copy]");
    if (!button) return;
    const original = button.textContent;
    try {
      await navigator.clipboard.writeText(button.dataset.copy);
      button.textContent = "Copied";
    } catch {
      button.textContent = "Copying is blocked here";
    }
    setTimeout(() => { button.textContent = original; }, 1600);
  });

  /* Sortable tables. */
  for (const table of $$("table[data-sortable]")) {
    for (const [index, header] of $$("th", table).entries()) {
      const button = $("button", header);
      button?.addEventListener("click", () => {
        const descending = header.getAttribute("aria-sort") !== "descending";
        for (const other of $$("th", table)) other.removeAttribute("aria-sort");
        header.setAttribute("aria-sort", descending ? "descending" : "ascending");
        const body = $("tbody", table);
        const value = (row) => row.cells[index].dataset.value ?? row.cells[index].textContent.trim();
        const rows = $$("tr", body).sort((a, b) => {
          const [x, y] = [value(a), value(b)];
          const order = x !== "" && y !== "" && !isNaN(x) && !isNaN(y) ? x - y : x.localeCompare(y);
          return descending ? -order : order;
        });
        body.append(...rows);
      });
    }
  }

  /* "/" jumps to the search box, as on code hosts. */
  addEventListener("keydown", (event) => {
    if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey) return;
    if (event.target.closest("input, textarea, select, [contenteditable]")) return;
    const search = $$(".search").find((field) => field.offsetParent);
    if (search) { event.preventDefault(); search.focus(); }
  });

  /* Closed <details> print as one line, so open them for paper. */
  let reopened = [];
  addEventListener("beforeprint", () => {
    reopened = $$("details.finding:not([open])").filter((item) => !item.hidden);
    for (const item of reopened) item.open = true;
  });
  addEventListener("afterprint", () => { for (const item of reopened) item.open = false; });
})();
