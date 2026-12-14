// The thread pages' script (thread-pages/worker.js renders the pages; they read without it).
// A link to one post of a long thread (/threads/ID#bp1_...) opens the thread's newest page. When
// the post is on an earlier page, this opens the page that holds it (?post=), and does the same for
// a link to a post on another page. It also runs the bar as the research page does (the theme
// button, ⌘K or / for search) and shows each time as the research page does ("41 minutes ago"),
// with the exact UTC time on hover.
(() => {
  "use strict";
  const POST = /^bp1_[0-9a-f]{24}$/;
  const THREAD = /^\/threads\/bt1_[0-9a-f]{24}$/;
  function find() {
    const id = decodeURIComponent(location.hash.slice(1));
    if (!POST.test(id) || !THREAD.test(location.pathname) || document.getElementById(id)) return;
    // Asked for once already: the post is gone, and the page says so.
    if (new URLSearchParams(location.search).get("post") === id) return;
    location.replace(`${location.pathname}?post=${id}#${id}`);
  }
  find();
  window.addEventListener("hashchange", find);

  const toggle = document.getElementById("theme-toggle");
  const current = () => document.documentElement.dataset.theme || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
  if (toggle) toggle.addEventListener("click", () => {
    const next = current() === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("pf-theme", next); } catch { /* storage unavailable */ }
  });
  const search = document.querySelector("a.kbar-open");
  if (search) document.addEventListener("keydown", (event) => {
    const typing = event.target instanceof Element && event.target.closest("input, textarea, [contenteditable]");
    if (((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") || (event.key === "/" && !typing)) {
      event.preventDefault();
      location.href = search.href;
    }
  });

  const rtf = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
  const ago = (ms) => {
    const s = (ms - Date.now()) / 1000;
    for (const [unit, size] of [["year", 31536000], ["month", 2592000], ["week", 604800], ["day", 86400], ["hour", 3600], ["minute", 60]]) {
      if (Math.abs(s) >= size) return rtf.format(Math.round(s / size), unit);
    }
    return "just now";
  };
  const times = [...document.querySelectorAll("time[datetime]")];
  const label = () => {
    for (const node of times) {
      const ms = Date.parse(node.getAttribute("datetime"));
      if (!Number.isFinite(ms)) continue;
      if (!node.title) node.title = node.textContent;
      node.textContent = ago(ms);
    }
  };
  label();
  if (times.length) setInterval(label, 60000);
})();
