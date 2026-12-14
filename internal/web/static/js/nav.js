"use strict";
// Loaded before first paint on static/Go pages, imported once by React apps.
// No network calls. Preference hints are restricted to known navigation routes.
(function () {
    function valid(value) { return typeof value === "string" && modes.includes(value); }
    const root = document.documentElement;
    const host = root.dataset.kcHost;
    const docdrop = host === "linkup" || (!host && !!document.getElementById("app"));
    const tabup = host === "tabup";
    const key = docdrop ? "theme" : "color-scheme";
    const media = matchMedia("(prefers-color-scheme: dark)");
    const modes = ["light", "dark", "system"];
    const url = new URL(location.href);
    const dev = location.hostname === "127.0.0.1" && ["4173", "4174", "4175"].includes(location.port);
    function get(k) {
        try {
            return localStorage.getItem(k);
        }
        catch {
            return null;
        }
    }
    function remember(k, value) {
        try {
            localStorage.setItem(k, value);
        }
        catch { /* optional preference */ }
    }
    function localChoice(k) {
        return dev && document.cookie.split("; ").find(pair => pair.startsWith(k + "="))?.split("=")[1];
    }
    function share(k, value) {
        if (dev)
            document.cookie = k + "=" + value + "; Path=/; SameSite=Strict";
    }
    const entry = !host || (url.pathname === "/" && !url.hash);
    const incoming = entry && url.searchParams.get("kc_theme");
    const forced = host === "linkup" && url.searchParams.get("theme");
    const stored = tabup ? root.dataset.theme : get(key);
    let selected = valid(incoming) ? incoming : valid(forced) ? forced :
        localChoice("kc_pilot_theme") || stored || (host && !docdrop ? "system" : "dark");
    if (!modes.includes(selected))
        selected = "dark";
    function sync() {
        const theme = selected === "system" ? (media.matches ? "dark" : "light") : selected;
        root.dataset.theme = theme;
        if (tabup) {
            root.classList.toggle("kc-light", theme === "light");
            root.classList.toggle("dark", theme === "dark");
        }
        if (docdrop) {
            root.classList.toggle("dark", theme === "dark");
            root.classList.toggle("light", theme === "light");
            root.style.colorScheme = theme;
        }
        const scheme = document.querySelector('meta[name="color-scheme"]');
        if (scheme)
            scheme.content = theme;
        const tint = document.querySelector('meta[name="theme-color"]');
        if (tint)
            tint.content = theme === "light" ? "#f6f8fc" : "#080b11";
        document.querySelectorAll(".kn [data-kn-mode]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.knMode === selected)));
    }
    function apply(mode) {
        selected = mode;
        if (tabup) {
            document.cookie = "tabup_theme=" + (mode === "system" ? "" : mode) + "; Path=/; SameSite=Lax; Max-Age=" + (mode === "system" ? 0 : 31536000);
        }
        else
            remember(key, mode);
        share("kc_pilot_theme", mode);
        sync();
        document.dispatchEvent(new CustomEvent("kc:appearance", { detail: mode }));
    }
    if (valid(incoming)) {
        url.searchParams.delete("kc_theme");
        history.replaceState(history.state, "", url.href);
    }
    if (valid(incoming) || !host)
        apply(selected);
    else
        sync();
    document.addEventListener("kc:set-theme", e => {
        if (e instanceof CustomEvent && valid(e.detail))
            apply(e.detail);
    });
    media.addEventListener("change", sync);
    window.addEventListener("storage", e => {
        if (tabup)
            return;
        if (e.key === key || e.key === null) {
            selected = valid(e.newValue) ? e.newValue : "dark";
            sync();
        }
    });
    function update() {
        sync();
        const lang = document.querySelector(".kn-languages [aria-current=page]")?.lang;
        if (lang)
            share("kc_pilot_lang", lang);
    }
    document.addEventListener("DOMContentLoaded", update);
    window.addEventListener("pageshow", e => {
        if (e.persisted) {
            if (tabup) {
                sync();
                return;
            }
            const pref = localChoice("kc_pilot_theme") || get(key);
            if (valid(pref))
                selected = pref;
            sync();
        }
    });
    function close(keep) {
        document.querySelectorAll(".kn details[open]").forEach(d => { if (!(keep instanceof Node && d.contains(keep)))
            d.open = false; });
    }
    document.addEventListener("toggle", e => {
        if (e.target instanceof Element && e.target.matches(".kn details[open]")) {
            close(e.target);
            update();
        }
    }, true);
    document.addEventListener("focusin", e => close(e.target));
    document.addEventListener("click", e => {
        const target = e.target;
        close(target);
        if (!(target instanceof Element))
            return;
        const choice = target.closest(".kn [data-kn-mode], .kn [data-kn-close]");
        if (choice) {
            if (valid(choice.dataset.knMode))
                apply(choice.dataset.knMode);
            const box = choice.closest("details");
            if (!box)
                return;
            box.open = false;
            box.querySelector("summary")?.focus({ preventScroll: true });
        }
    });
    document.addEventListener("keydown", e => {
        if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k" && !e.defaultPrevented && !e.repeat) {
            const menu = document.querySelector("details.kn-switch");
            if (!menu || !(e.target instanceof Element) || e.target.closest("input,textarea,[contenteditable]"))
                return;
            e.preventDefault();
            menu.open = !menu.open;
            menu.querySelector("summary")?.focus({ preventScroll: true });
        }
        if (e.key === "Escape") {
            const active = document.querySelector(".kn details[open]");
            if (active) {
                active.open = false;
                active.querySelector("summary")?.focus({ preventScroll: true });
            }
        }
    });
    function transfer(e) {
        if (!(e.target instanceof Element))
            return;
        const a = e.target.closest("a[href]");
        if (!a || !document.querySelector(".kn"))
            return;
        const dest = new URL(a.href);
        // The review harness rewrites only suite origins to loopback.
        const local = location.hostname === "127.0.0.1" && dest.hostname === "127.0.0.1" &&
            dest.protocol === "http:" && a.closest(".kn-switch");
        const home = dest.hostname === "kaicorplabs.com" || (local && dest.port === "4173");
        const tool = (local && ["4175", "4181", "4182", "4183", "4184", "4185", "4186", "4188"].includes(dest.port)) || ["trippanel", "docdrop", "secret", "qr", "pixel", "tabup", "link", "status"].some(sub => dest.hostname === sub + ".kaicorplabs.com");
        const account = dest.hostname === "account.kaicorplabs.com" || (local && dest.port === "4174");
        if (dest.origin === location.origin || (!local && dest.protocol !== "https:") || (!home && !tool && !account))
            return;
        if (dest.hash || (tool && (dest.pathname !== "/" || !a.closest(".kn") || [...dest.searchParams.keys()].some(k => !["lang", "kc_theme", "sso"].includes(k)))) || (account && !["/", "/entrar", "/cuenta", "/registro"].includes(dest.pathname)))
            return;
        const lang = document.querySelector(".kn-languages [aria-current=page]")?.lang;
        if (lang && !home && (a.closest(".kn-switch") || !dest.searchParams.has("lang")))
            dest.searchParams.set("lang", lang);
        dest.searchParams.set("kc_theme", selected);
        a.href = dest.href;
    }
    document.addEventListener("click", transfer, true);
    document.addEventListener("auxclick", transfer, true);
})();
