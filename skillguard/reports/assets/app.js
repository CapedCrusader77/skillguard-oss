/* The local dashboard: start scans, follow their progress, manage history. */
(() => {
  "use strict";
  const main = document.querySelector("main[data-token]");
  if (!main) return;
  const form = document.getElementById("scan-form");
  const progress = document.getElementById("progress");
  const send = async (path, options = {}) => {
    const response = await fetch(path, {
      ...options,
      headers: { "Content-Type": "application/json", "X-SkillGuard-Key": main.dataset.token },
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || "The dashboard did not answer as expected.");
    return data;
  };
  const say = (text, failed = false) => {
    if (!progress) return;
    progress.hidden = false;
    progress.textContent = text;
    progress.classList.toggle("failed", failed);
  };
  const busy = (on) => {
    for (const button of document.querySelectorAll("#scan-form button, #audit-form button, [data-rescan]")) button.disabled = on;
    progress?.classList.toggle("running", on);
  };

  const run = async (request) => {
    busy(true);
    say("Starting");
    try {
      let job = await send("/api/scans", { method: "POST", body: JSON.stringify(request) });
      while (job.state === "waiting" || job.state === "running") {
        say(job.message);
        await new Promise((resolve) => setTimeout(resolve, 400));
        job = await send(`/api/jobs/${job.id}`);
      }
      if (job.state === "failed") throw new Error(job.message);
      location.assign(`/scans/${job.scan}`);
    } catch (error) {
      say(error instanceof TypeError ? "The dashboard is not running any more. Start it again with skillguard serve." : error.message, true);
      busy(false);
    }
  };

  form?.addEventListener("submit", (event) => {
    event.preventDefault();
    run({ target: form.target.value, full: form.full.checked, runtime: form.runtime.checked });
  });

  const audit = document.getElementById("audit-form");
  audit?.addEventListener("submit", (event) => {
    event.preventDefault();
    run({ audit: true, packages: audit.packages.checked });
  });

  document.addEventListener("click", async (event) => {
    const again = event.target.closest("[data-rescan]");
    if (again) {
      if (again.dataset.audit) {
        audit?.scrollIntoView({ block: "center" });
        run({ audit: true, packages: again.dataset.audit === "true" });
        return;
      }
      if (form) { form.target.value = again.dataset.rescan; form.scrollIntoView({ block: "center" }); }
      run({ target: again.dataset.rescan, full: again.dataset.full === "true", runtime: again.dataset.runtime === "true" });
      return;
    }
    const remove = event.target.closest("[data-delete]");
    if (!remove) return;
    /* A second click confirms, so one slip does not lose a result. */
    if (!remove.dataset.armed) {
      remove.dataset.armed = "true";
      remove.textContent = "Confirm delete";
      setTimeout(() => { delete remove.dataset.armed; remove.textContent = "Delete"; }, 4000);
      return;
    }
    try {
      await send(`/api/scans/${remove.dataset.delete}`, { method: "DELETE" });
      location.reload();
    } catch (error) { say(error.message, true); }
  });

  /* Coming back with the browser's Back button must not show a stuck form. */
  addEventListener("pageshow", (event) => { if (event.persisted) location.reload(); });
})();
