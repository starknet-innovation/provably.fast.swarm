"use strict";

(function exposeRefreshController(root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  if (root) root.PvfastRefresh = api;
})(typeof globalThis === "object" ? globalThis : this, () => {
  async function readBoundedResponse(response, maxBytes) {
    if (!Number.isInteger(maxBytes) || maxBytes <= 0) throw new Error("response byte limit must be a positive integer");
    if (!response || response.ok !== true || !response.body || typeof response.body.getReader !== "function") return null;
    const declaredLength = response.headers && response.headers.get("content-length");
    if (declaredLength !== null) {
      const parsedLength = Number(declaredLength);
      if (!Number.isSafeInteger(parsedLength) || parsedLength < 0 || parsedLength > maxBytes) return null;
    }
    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!(value instanceof Uint8Array)) return null;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel("optional response exceeds byte limit").catch(() => {});
          return null;
        }
        chunks.push(value);
      }
    } catch (_) {
      return null;
    } finally {
      if (typeof reader.releaseLock === "function") reader.releaseLock();
    }
    const joined = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      joined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return joined.buffer;
  }

  async function loadOptionalResource({ load, parentSignal, timeoutMs }) {
    if (typeof load !== "function") throw new Error("optional resource loader is required");
    if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) throw new Error("optional resource timeout must be a positive integer");
    const abortController = new AbortController();
    let timeoutId = null;
    let resolveAbort;
    const aborted = new Promise((resolve) => { resolveAbort = resolve; });
    const stop = () => {
      abortController.abort();
      resolveAbort(null);
    };
    if (parentSignal) {
      if (parentSignal.aborted) stop();
      else parentSignal.addEventListener("abort", stop, { once: true });
    }
    const timeout = new Promise((resolve) => {
      timeoutId = setTimeout(() => {
        abortController.abort();
        resolve(null);
      }, timeoutMs);
    });
    try {
      const loaded = Promise.resolve().then(() => load(abortController.signal)).catch(() => null);
      return await Promise.race([loaded, timeout, aborted]);
    } finally {
      if (timeoutId !== null) clearTimeout(timeoutId);
      if (parentSignal) parentSignal.removeEventListener("abort", stop);
    }
  }

  return {
    loadOptionalResource,
    readBoundedResponse,
    createRefreshController({ load, validate, render, reportError, timeoutMs = 10000 }) {
    if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) throw new Error("refresh timeout must be a positive integer");
    let inFlight = null;

    function refresh() {
      if (inFlight) return inFlight;
      inFlight = (async () => {
        const abortController = new AbortController();
        let timeoutId = null;
        try {
          const timeout = new Promise((_, reject) => {
            timeoutId = setTimeout(() => {
              reject(new Error(`artifact refresh timed out after ${timeoutMs}ms`));
              abortController.abort();
            }, timeoutMs);
          });
          const payload = await validate(await Promise.race([load(abortController.signal), timeout]));
          render(payload);
          return { ok: true };
        } catch (error) {
          const typedError = error instanceof Error ? error : new Error(String(error));
          reportError(typedError);
          return { ok: false, error: typedError };
        } finally {
          if (timeoutId !== null) clearTimeout(timeoutId);
          inFlight = null;
        }
      })();
      return inFlight;
    }

    return { refresh };
    },
  };
});
