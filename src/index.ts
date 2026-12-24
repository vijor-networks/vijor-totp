/**
 * TOTP (RFC 6238): HMAC-SHA1, 30 s step, 6 digits, ±1 step window. Zero dependencies (node:crypto only).
 *
 * `verifyTotpStep` returns the matched step so the caller can refuse replays: store the last consumed step per
 * user and reject any code whose step is <= it. A code that matches an older step (2..10 back) is reported as
 * `expired`, so the UI can say "that code already expired" instead of "wrong code".
 */
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

const STEP_MS = 30_000;
/** RFC 4226 requires at least 128 bits; shorter secrets (or an empty one) are refused. */
export const MIN_SECRET_BYTES = 16;
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export type TotpResult = "ok" | "expired" | "invalid";

/** RFC 4648 base32 without padding. */
export function base32Encode(buf: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

/** Lenient decode: lowercase, spaces, dashes and padding are accepted. Throws on any other character. */
export function base32Decode(input: string): Buffer {
  const stripped = input.toUpperCase().replace(/[\s-]/g, "");
  // Linear trim of trailing padding (a /=+$/ regex backtracks quadratically on long runs of "=").
  let end = stripped.length;
  while (end > 0 && stripped.charCodeAt(end - 1) === 61) end--;
  const clean = stripped.slice(0, end);
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = B32.indexOf(ch);
    if (idx === -1) throw new Error("Invalid character in TOTP secret.");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** 20 random bytes as base32: what authenticator apps expect. */
export function generateTotpSecret(): string {
  return base32Encode(randomBytes(20));
}

function hotp(key: Buffer, counter: bigint, digits: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(counter);
  const mac = createHmac("sha1", key).update(msg).digest();
  const offset = (mac[mac.length - 1] ?? 0) & 0x0f;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 10 ** digits).padStart(digits, "0");
}

/** The code for a given instant (default: now). */
export function totpCode(secretB32: string, atMs: number = Date.now(), digits = 6): string {
  return hotp(secretKey(secretB32), BigInt(Math.floor(atMs / STEP_MS)), digits);
}

/** Decodes the secret and refuses one shorter than MIN_SECRET_BYTES. */
function secretKey(secretB32: string): Buffer {
  const key = base32Decode(secretB32);
  if (key.length < MIN_SECRET_BYTES) throw new Error(`TOTP secret must be at least ${MIN_SECRET_BYTES} bytes.`);
  return key;
}

/** Verifies with a ±1 step window and returns the matched step (for replay protection). Never throws. */
export function verifyTotpStep(
  secretB32: string,
  code: string,
  atMs: number = Date.now(),
  digits = 6,
): { result: TotpResult; step: number | null } {
  const presented = typeof code === "string" ? code.replace(/\s/g, "") : "";
  if (presented.length !== digits || !/^\d+$/.test(presented)) return { result: "invalid", step: null };
  let key: Buffer;
  try {
    key = secretKey(secretB32);
  } catch {
    return { result: "invalid", step: null };
  }
  const step = BigInt(Math.floor(atMs / STEP_MS));
  const same = (a: string, b: string): boolean => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
  for (const delta of [0n, -1n, 1n]) {
    if (same(hotp(key, step + delta, presented.length), presented)) return { result: "ok", step: Number(step + delta) };
  }
  for (let back = 2n; back <= 10n; back += 1n) {
    if (same(hotp(key, step - back, presented.length), presented)) return { result: "expired", step: Number(step - back) };
  }
  return { result: "invalid", step: null };
}

/** Shorthand: true only for `ok`. Remember to also reject a step already used. */
export function verifyTotp(secretB32: string, code: string, atMs: number = Date.now()): boolean {
  return verifyTotpStep(secretB32, code, atMs).result === "ok";
}

/** `otpauth://` URI for the QR code that authenticator apps scan. */
export function otpauthUrl(secretB32: string, account: string, issuer: string, digits = 6): string {
  const label = encodeURIComponent(`${issuer}:${account}`);
  // encodeURIComponent, not URLSearchParams: some apps show "+" literally instead of a space.
  return `otpauth://totp/${label}?secret=${secretB32}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=${digits}&period=30`;
}
