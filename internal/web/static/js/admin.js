// La autorización y cada formulario funcionan sin JavaScript. Este archivo
// propio activa la modalidad nativa (foco, Escape y fondo inerte), atajos y
// aplicación de filtros. No lee ni almacena correos, permisos o credenciales.
(() => {
  "use strict";
  const dialog = document.getElementById("action-dialog");
  const search = document.querySelector('input[type="search"]');
  if (dialog && dialog.showModal) {
    const cancel = dialog.querySelector(".cancel");
    dialog.removeAttribute("open");
    dialog.showModal();
    dialog.addEventListener("cancel", event => {
      event.preventDefault();
      location.replace(cancel.href);
    });
    dialog.addEventListener("click", event => {
      if (event.target !== dialog) return;
      const b = dialog.getBoundingClientRect();
      if (event.clientX < b.x || event.clientX > b.right || event.clientY < b.y || event.clientY > b.bottom) {
        location.replace(cancel.href);
      }
    });
    dialog.querySelector("[autofocus]")?.focus({ preventScroll: true });
  }
  // Cmd/Ctrl+K queda reservado al selector común de aplicaciones.
  if (search && !dialog) {
    document.addEventListener("keydown", event => {
      if (event.key !== "/" || event.ctrlKey || event.altKey || event.metaKey || event.defaultPrevented) return;
      if (event.target.closest("input,select,textarea,[contenteditable],details[open]")) return;
      if (search.getClientRects().length) {
        event.preventDefault();
        search.focus();
      }
    });
    search.addEventListener("keydown", event => {
      if (event.key === "Escape" && search.value) {
        event.preventDefault();
        search.value = "";
        if (search.form.matches(".filters")) search.form.requestSubmit();
      }
    });
    search.addEventListener("search", () => {
      if (!search.value && search.form.matches(".filters") && new URLSearchParams(location.search).has("q")) search.form.requestSubmit();
    });
  }
  const compact = matchMedia("(max-width:520px)");
  function adapt() {
    for (const field of document.querySelectorAll(".filters [data-short]")) {
      const prop = field.tagName === "OPTION" ? "textContent" : "placeholder";
      field.dataset.full ??= field[prop];
      field[prop] = compact.matches ? field.dataset.short : field.dataset.full;
    }
  }
  adapt();
  compact.addEventListener("change", adapt);
  for (const select of document.querySelectorAll(".filters select")) {
    select.addEventListener("change", () => select.form.requestSubmit());
  }
  for (const form of document.querySelectorAll('main form[method="post"]')) {
    form.addEventListener("submit", event => {
      if (form.hasAttribute("aria-busy")) event.preventDefault();
      else {
        form.setAttribute("aria-busy", "true");
        if (event.submitter) event.submitter.disabled = true;
      }
    });
  }
  // La ventana es una página de confirmación, por lo que al cancelarla
  // hay que devolver el foco incluso tras una navegación completa. Sólo
  // se conserva el índice del control y la posición de desplazamiento.
  const page = document.querySelector("main .page");
  const openers = [...page.querySelectorAll("a[href]")];
  const focusKey = "account.admin.return";
  if (!dialog) {
    try {
      const stored = JSON.parse(sessionStorage.getItem(focusKey) || "null");
      if (stored && stored.screen === page.dataset.screen) {
        sessionStorage.removeItem(focusKey);
        const item = openers[stored.index];
        if (item && stored.until > Date.now() && !page.querySelector('[role="status"],[role="alert"]')) {
          item.focus({ preventScroll: true });
          scrollTo(0, stored.y);
        }
      }
    } catch { /* el almacenamiento es opcional */ }
    page.addEventListener("click", event => {
      const a = event.target.closest("a[href]");
      if (!a || event.ctrlKey || event.metaKey) return;
      const url = new URL(a.href);
      if (!url.searchParams.has("op") && !url.pathname.startsWith("/admin/cuenta/")) return;
      try {
        sessionStorage.setItem(focusKey, JSON.stringify({
          screen: page.dataset.screen, index: openers.indexOf(a), y: scrollY, until: Date.now() + 120000
        }));
      } catch { /* el almacenamiento es opcional */ }
    });
  }
  // Volver no debe rescatar una decisión obsoleta de la caché del navegador.
  window.addEventListener("pageshow", event => { if (event.persisted) location.reload(); });
})();
