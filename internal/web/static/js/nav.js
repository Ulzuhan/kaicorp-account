// Loaded before first paint on static/Go pages, imported once by React apps.
// No network calls. Preference hints are restricted to known navigation routes.
(function () {
  "use strict";
  const root = document.documentElement;
  const docdrop = !!document.getElementById("app");
  const key = docdrop ? "theme" : "color-scheme";
  const media = matchMedia("(prefers-color-scheme: dark)");
  const modes = ["light", "dark", "system"];
  const url = new URL(location.href);
  const dev = location.hostname === "127.0.0.1" && ["4173","4174","4175"].includes(location.port);
  function get(k) {
    try { return localStorage.getItem(k); } catch { return null; }
  }
  function remember(k,value) {
    try { localStorage.setItem(k,value); } catch { /* optional preference */ }
  }
  function localChoice(k) {
    return dev && document.cookie.split("; ").find(pair=>pair.startsWith(k+"="))?.split("=")[1];
  }
  function share(k,value) {
    if (dev) document.cookie = k+"="+value+"; Path=/; SameSite=Strict";
  }
  let selected = url.searchParams.get("kc_theme") || localChoice("kc_pilot_theme") || get(key);
  if (!modes.includes(selected)) selected="dark";
  function sync() {
    const theme=selected==="system" ? (media.matches ? "dark":"light") : selected;
    root.dataset.theme=theme;
    if (docdrop) {
      root.classList.toggle("dark",theme==="dark");
      root.classList.toggle("light",theme==="light");
      root.style.colorScheme=theme;
    }
    const scheme=document.querySelector('meta[name="color-scheme"]');
    if (scheme) scheme.content=theme;
    const tint=document.querySelector('meta[name="theme-color"]');
    if (tint) tint.content=theme==="light" ? "#f6f8fc":"#080b11";
    document.querySelectorAll(".kn [data-kn-mode]").forEach(b=>b.setAttribute("aria-pressed",String(b.dataset.knMode===selected)));
  }
  function apply(mode) {
    selected=mode;
    remember(key,mode);
    share("kc_pilot_theme",mode);
    sync();
  }
  if(modes.includes(url.searchParams.get("kc_theme"))) {
    url.searchParams.delete("kc_theme");
    history.replaceState(history.state,"",url.href);
  }
  apply(selected);
  media.addEventListener("change",sync);
  window.addEventListener("storage",e=>{
    if(e.key===key || e.key===null){selected=modes.includes(e.newValue)?e.newValue:"dark";sync();}
  });
  function update() {
    sync();
    const lang=document.querySelector(".kn-languages [aria-current=page]")?.lang;
    if (lang) share("kc_pilot_lang",lang);
  }
  document.addEventListener("DOMContentLoaded",update);
  window.addEventListener("pageshow",e=>{
    if(e.persisted) {
      const pref=localChoice("kc_pilot_theme")||get(key);
      if(modes.includes(pref))selected=pref;
      sync();
    }
  });
  function close(keep) {
    document.querySelectorAll(".kn details[open]").forEach(d=>{if(!d.contains(keep))d.open=false;});
  }
  document.addEventListener("toggle",e=>{
    if (e.target.matches?.(".kn details[open]")) {close(e.target);update();}
  },true);
  document.addEventListener("focusin",e=>close(e.target));
  document.addEventListener("click",e=>{
    const target=e.target;
    close(target);
    const choice=target.closest(".kn [data-kn-mode], .kn [data-kn-close]");
    if (choice) {
      if(modes.includes(choice.dataset.knMode))apply(choice.dataset.knMode);
      const box=choice.closest("details");
      box.open=false;
      box.querySelector("summary").focus({preventScroll:true});
    }
  });
  document.addEventListener("keydown",e=>{
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase()==="k" && !e.defaultPrevented && !e.repeat) {
      const menu=document.querySelector(".kn-switch");
      if (!menu || e.target.closest?.("input,textarea,[contenteditable]")) return;
      e.preventDefault();
      menu.open=!menu.open;
      menu.querySelector("summary").focus({preventScroll:true});
    }
    if (e.key==="Escape") {
      const active=document.querySelector(".kn details[open]");
      if(active){active.open=false;active.querySelector("summary").focus({preventScroll:true});}
    }
  });
  function transfer(e) {
    const a=e.target.closest?.("a[href]");
    if(!a || !document.querySelector(".kn"))return;
    const dest=new URL(a.href);
    const home=dest.hostname==="kaicorplabs.com";
    const doc=dest.hostname==="docdrop.kaicorplabs.com";
    const account=dest.hostname==="account.kaicorplabs.com";
    if(dest.origin===location.origin || dest.protocol!=="https:" || (!home&&!doc&&!account))return;
    if(dest.hash || (doc&&dest.pathname!=="/") || (account&&!["/","/entrar","/cuenta","/registro"].includes(dest.pathname)))return;
    const lang=document.querySelector(".kn-languages [aria-current=page]")?.lang;
    if(lang&&!home&&!dest.searchParams.has("lang"))dest.searchParams.set("lang",lang);
    dest.searchParams.set("kc_theme",selected);
    a.href=dest.href;
  }
  document.addEventListener("click",transfer,true);
  document.addEventListener("auxclick",transfer,true);
})();
