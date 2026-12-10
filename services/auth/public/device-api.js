export async function devicePost(path, body, fetchImpl = fetch) {
  try {
    const response = await fetchImpl(path, {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return { ok: response.ok, value: await response.json().catch(() => null) };
  } catch {
    return {
      ok: false,
      value: { schema_version: 1, error: { code: "AUTH_SERVICE_UNAVAILABLE" } },
    };
  }
}
