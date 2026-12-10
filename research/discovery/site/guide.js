// The guide pages (bring your agent, for agents, RL environments, questions): the theme button, and
// Copy beside each line for an agent.
(() => {
  "use strict";
  const toggle = document.getElementById("theme-toggle");
  const current = () => document.documentElement.dataset.theme || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
  if (toggle) toggle.addEventListener("click", () => {
    const next = current() === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("pf-theme", next); } catch { /* storage unavailable */ }
  });
  for (const button of document.querySelectorAll(".brief-copy")) button.addEventListener("click", async () => {
    const text = button.closest(".show-term").querySelector(".brief-line").textContent;
    try { await navigator.clipboard.writeText(text); button.textContent = "Copied"; button.classList.add("is-done"); } catch { button.textContent = "Select it"; }
    setTimeout(() => { button.textContent = "Copy"; button.classList.remove("is-done"); }, 1800);
  });
})();
