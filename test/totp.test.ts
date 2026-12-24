import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { base32Decode, base32Encode, generateTotpSecret, otpauthUrl, totpCode, verifyTotp, verifyTotpStep } from "../src/index.ts";

// RFC 6238 appendix B, SHA-1: ASCII secret "12345678901234567890" (last 6 digits of the 8-digit vectors).
const RFC_SECRET = base32Encode(Buffer.from("12345678901234567890"));

describe("base32", () => {
  it("round-trips and matches the RFC secret", () => {
    const buf = Buffer.from("12345678901234567890");
    assert.ok(base32Decode(base32Encode(buf)).equals(buf));
    assert.equal(RFC_SECRET, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
  });
  it("accepts lowercase, spaces, dashes and padding; rejects other characters", () => {
    assert.ok(base32Decode("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq==").equals(Buffer.from("12345678901234567890")));
    assert.throws(() => base32Decode("GEZD1"));
  });
  it("trims only trailing padding, and does so in linear time", () => {
    assert.equal(base32Decode("MY======").toString(), "f");
    assert.throws(() => base32Decode("MY==MY"));
    assert.equal(base32Decode("=".repeat(100_000)).length, 0);
    const start = performance.now();
    assert.throws(() => base32Decode("A" + "=".repeat(100_000) + "1"));
    base32Decode("MY" + "=".repeat(100_000));
    assert.ok(performance.now() - start < 1000);
  });
});

describe("totpCode", () => {
  it("matches the RFC 6238 vectors", () => {
    assert.equal(totpCode(RFC_SECRET, 59_000), "287082");
    assert.equal(totpCode(RFC_SECRET, 1_111_111_109_000), "081804");
    assert.equal(totpCode(RFC_SECRET, 1_111_111_111_000), "050471");
    assert.equal(totpCode(RFC_SECRET, 1_234_567_890_000), "005924");
    assert.equal(totpCode(RFC_SECRET, 2_000_000_000_000), "279037");
  });
  it("supports 8 digits", () => {
    assert.equal(totpCode(RFC_SECRET, 59_000, 8), "94287082");
    assert.equal(verifyTotpStep(RFC_SECRET, "94287082", 59_000, 8).result, "ok");
  });
  it("refuses short or empty secrets", () => {
    assert.throws(() => totpCode("", 0));
    assert.throws(() => totpCode("GEZDGNBV", 0));
    assert.equal(verifyTotpStep("", "000000", 0).result, "invalid");
  });
});

describe("verifyTotpStep", () => {
  const at = 1_111_111_111_000;
  it("accepts the current step and ±1, returning the matched step", () => {
    const now = verifyTotpStep(RFC_SECRET, "050471", at);
    assert.deepEqual(now, { result: "ok", step: Math.floor(at / 30_000) });
    assert.equal(verifyTotpStep(RFC_SECRET, "081804", at).result, "ok");
    assert.equal(verifyTotpStep(RFC_SECRET, "050 471", at).result, "ok");
  });
  it("reports an old code as expired, not as invalid", () => {
    const old = totpCode(RFC_SECRET, at - 5 * 30_000);
    assert.equal(verifyTotpStep(RFC_SECRET, old, at).result, "expired");
  });
  it("rejects garbage and never throws", () => {
    assert.equal(verifyTotpStep(RFC_SECRET, "abc123", at).result, "invalid");
    assert.equal(verifyTotpStep(RFC_SECRET, "05047", at).result, "invalid");
    assert.equal(verifyTotpStep(RFC_SECRET, "94287082", 59_000).result, "invalid"); // 8 digits when 6 are configured
    assert.equal(verifyTotpStep("not base32!", "050471", at).result, "invalid");
    assert.equal(verifyTotpStep(RFC_SECRET, undefined as unknown as string, at).result, "invalid");
    assert.equal(verifyTotp(RFC_SECRET, "287082", at), false);
  });
});

describe("secret and otpauth URI", () => {
  it("generates a 32-character base32 secret", () => {
    assert.match(generateTotpSecret(), /^[A-Z2-7]{32}$/);
  });
  it("builds a URI that apps can scan", () => {
    const s = generateTotpSecret();
    const url = otpauthUrl(s, "ana@example.com", "Mi App");
    assert.ok(url.startsWith("otpauth://totp/Mi%20App%3Aana%40example.com?"));
    assert.ok(url.includes(`secret=${s}`));
    assert.ok(url.includes("issuer=Mi%20App"));
  });
});
