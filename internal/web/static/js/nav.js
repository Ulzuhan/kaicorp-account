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
    // Only non-sensitive UI enums may cross the hosted suite. Session cookies,
    // OAuth URLs, signed links and self-hosted installations are independent.
    const suiteHosts = ["kaicorplabs.com", ...["account", "docdrop", "secret", "link", "qr", "pixel", "tabup", "trippanel", "oneleft"]
            .map(name => name + ".kaicorplabs.com")];
    const hosted = url.protocol === "https:" && suiteHosts.includes(url.hostname);
    const review = url.hostname === "127.0.0.1" && /^436[0-8]$/.test(url.port);
    const labs = url.hostname === "kaicorplabs.com" || (review && url.port === "4360");
    const languages = ["en", "es", "fr", "de"];
    function uiPreference(field, value) {
        if (!hosted && !review)
            return;
        const name = (hosted ? "kc_ui_" : "kc_review_") + field + "=";
        const allowed = field === "theme" ? modes : languages;
        try {
            const entries = document.cookie.split(/;\s*/).filter(pair => pair.startsWith(name));
            const saved = entries.length === 1 ? entries[0].slice(name.length) : "";
            if (value && allowed.includes(value) && saved !== value) {
                const scope = hosted ? "; Domain=kaicorplabs.com; Secure; Max-Age=15552000" : "";
                document.cookie = name + value + "; Path=/; SameSite=Lax" + scope;
            }
            return allowed.includes(saved) ? saved : undefined;
        }
        catch {
            return;
        }
    }
    const savedLang = uiPreference("lang");
    const explicitLang = url.searchParams.get("lang");
    const publicRoot = url.pathname === "/" && !url.hash && !url.searchParams.has("viaje");
    if (labs) {
        // Localized URLs have priority. Reopen the bare homepage in the last
        // chosen language. The English picker records "en" before navigation.
        if (publicRoot && !url.search && savedLang && savedLang !== "en") {
            location.replace("/" + savedLang + "/");
            return;
        }
        uiPreference("lang", root.lang);
    }
    else if (explicitLang && languages.includes(explicitLang) &&
        (publicRoot || host === "trippanel" && url.pathname === "/demo" ||
            url.hostname === "account.kaicorplabs.com" || review && url.port === "4361")) {
        uiPreference("lang", explicitLang);
    }
    else if (savedLang && (host || docdrop)) {
        // The React clients and LinkUp read this before mounting their UI.
        remember("kc-lang", savedLang);
    }
    function shareLanguage(lang) {
        if (!languages.includes(lang))
            return;
        uiPreference("lang", lang);
        share("kc_pilot_lang", lang);
    }
    document.addEventListener("click", event => {
        if (!(event.target instanceof Element))
            return;
        const option = event.target.closest(".kn-languages a[lang]");
        if (option)
            shareLanguage(option.lang);
        // The sign-in URL is local to each product. Capture the language actually
        // rendered, including installations with a pre-existing local preference.
        if (event.target.closest(".kn-login, a[href^='/api/auth/login'], a[href^='/auth/login']")) {
            const lang = document.querySelector("header.kn")?.lang;
            if (lang)
                shareLanguage(lang);
            uiPreference("theme", selected);
        }
    }, true);
    const entry = !host || publicRoot || (host === "trippanel" && url.pathname === "/demo" && !url.hash);
    const incoming = entry && url.searchParams.get("kc_theme");
    const forced = host === "linkup" && url.searchParams.get("theme");
    const stored = tabup ? root.dataset.theme : get(key);
    const preference = uiPreference("theme") || localChoice("kc_pilot_theme") || stored;
    let selected = valid(incoming) ? incoming : valid(forced) ? forced :
        valid(preference) ? preference : "system";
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
        uiPreference("theme", mode);
        sync();
        document.dispatchEvent(new CustomEvent("kc:appearance", { detail: mode }));
    }
    if (valid(incoming)) {
        url.searchParams.delete("kc_theme");
        history.replaceState(history.state, "", url.href);
    }
    if (valid(incoming) || valid(forced))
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
            selected = valid(e.newValue) ? e.newValue : "system";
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
            const pref = uiPreference("theme") || localChoice("kc_pilot_theme") || (tabup ? selected : get(key));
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
        const home = dest.hostname === "kaicorplabs.com" || (local && ["4173", "4360"].includes(dest.port));
        const tool = (local && ["4175", "4181", "4182", "4183", "4184", "4185", "4186", "4188", "4362", "4363", "4364", "4365", "4366", "4367", "4368"].includes(dest.port)) || ["trippanel", "docdrop", "secret", "qr", "pixel", "tabup", "link", "status", "games"].some(sub => dest.hostname === sub + ".kaicorplabs.com");
        const account = dest.hostname === "account.kaicorplabs.com" || (local && ["4174", "4361"].includes(dest.port));
        if (dest.origin === location.origin || (!local && dest.protocol !== "https:") || (!home && !tool && !account))
            return;
        // Public availability and the monitoring dashboard both carry display preferences only.
        const status = dest.origin === "https://status.kaicorplabs.com" && ["/", "/app"].includes(dest.pathname);
        if (dest.hash || (tool && (!status && (dest.pathname !== "/" || !a.closest(".kn")) || [...dest.searchParams.keys()].some(k => !["lang", "kc_theme", "sso"].includes(k)))) || (account && !["/", "/entrar", "/cuenta", "/registro"].includes(dest.pathname)))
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
