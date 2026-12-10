// Stwo on Ethereum: the page is static, so its only script is the theme switch.
(() => {
  "use strict";
  const current = () => document.documentElement.dataset.theme || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
  document.getElementById("theme-toggle").addEventListener("click", () => {
    const next = current() === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("pf-theme", next); } catch { /* storage unavailable */ }
  });
})();
