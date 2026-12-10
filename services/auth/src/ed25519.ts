// Ed25519 verification through WebCrypto, for statements the checks Worker signs and for agents'
// own keys. Keys and signatures travel as base64url.
const encoder = new TextEncoder();

// Bytes in an ArrayBuffer of their own, as WebCrypto's types ask.
function owned(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy;
}

export function base64url(value: string): Uint8Array<ArrayBuffer> {
  const decoded = atob(value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (value.length % 4)) % 4));
  return owned(Uint8Array.from(decoded, (char) => char.charCodeAt(0)));
}

// Unpadded base64url in its one spelling: the bits past the 32 or 64 bytes are zero, so a key or a
// signature has a single string (a key's spelling is its primary key and its revocation's subject).
export const PUBLIC_KEY = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
export const SIGNATURE = /^[A-Za-z0-9_-]{85}[AQgw]$/;

// Public keys anyone can sign for: the points of small order, by their encodings with the sign bit
// cleared (libsodium's list: 0, 1, two of order 8, p - 1, and p and p + 1 for 0 and 1). WebCrypto
// accepts them, so they are refused here, with every other encoding of y >= p.
const SMALL_ORDER = [
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];
const FIELD_PRIME = (1n << 255n) - 19n;

export function weakPublicKey(raw: Uint8Array): boolean {
  if (raw.length !== 32) return true;
  const y = Uint8Array.from(raw);
  y[31] &= 0x7f;
  const hex = [...y].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  const value = BigInt("0x" + [...y].reverse().map((byte) => byte.toString(16).padStart(2, "0")).join(""));
  return value >= FIELD_PRIME || SMALL_ORDER.includes(hex);
}

export async function verifyEd25519(publicKey: string, message: string, signature: string): Promise<boolean> {
  if (!PUBLIC_KEY.test(publicKey) || !SIGNATURE.test(signature)) return false;
  try {
    if (weakPublicKey(base64url(publicKey))) return false;
    const key = await crypto.subtle.importKey("raw", base64url(publicKey), { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, base64url(signature), owned(encoder.encode(message)));
  } catch {
    return false;
  }
}

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}
