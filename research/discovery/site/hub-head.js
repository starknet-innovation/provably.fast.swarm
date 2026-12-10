// Runs in the head, before the page paints. Every provably.fast host sends script-src 'self', so
// this is a file rather than an inline script.
// Old links (#/records/..., #/workshop) belong to the challenge page, now at stwo.provably.fast.
if (location.hash.startsWith("#/")) location.replace("https://stwo.provably.fast/" + location.hash);
try { const t = localStorage.getItem("pf-theme"); if (t === "light" || t === "dark") document.documentElement.dataset.theme = t; } catch { /* storage unavailable */ }
