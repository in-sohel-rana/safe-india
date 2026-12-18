"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { parseTwoFactorResponse } = require("../lib/twofactor-response");

test("accepts a case-insensitive explicit provider success", () => {
  const result = parseTwoFactorResponse(200, '{"Status":"Success","Details":"Message accepted"}');

  assert.equal(result.status, "submitted");
  assert.equal(result.error, undefined);
});

test("records provider errors even when the HTTP response is successful", () => {
  const result = parseTwoFactorResponse(200, '{"Status":"Error","Details":"Template rejected"}');

  assert.equal(result.status, "failed");
  assert.match(result.error, /Template rejected/);
});

test("does not treat an unrecognized HTTP 200 response as a successful submission", () => {
  const result = parseTwoFactorResponse(200, '{"requestId":"abc123"}');

  assert.equal(result.status, "failed");
  assert.match(result.error, /did not include a recognized status/);
});

test("fails on HTTP errors and includes a provider detail when available", () => {
  const result = parseTwoFactorResponse(401, '{"message":"Invalid API key"}');

  assert.equal(result.status, "failed");
  assert.equal(result.error, "2Factor returned HTTP 401: Invalid API key");
});
