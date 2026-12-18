"use strict";

const ACCEPTED_STATUSES = new Set(["success", "submitted", "accepted", "queued", "pending", "ok"]);

function findField(value, name) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const entry = Object.entries(value).find(([key]) => key.toLowerCase() === name.toLowerCase());
  return entry ? entry[1] : undefined;
}

function formatDetail(value) {
  if (typeof value === "string") return value.trim().slice(0, 500);
  if (value == null) return "";
  try {
    return JSON.stringify(value).slice(0, 500);
  } catch {
    return "";
  }
}

function parseTwoFactorResponse(httpStatus, rawBody) {
  const raw = String(rawBody || "");
  let providerResponse;
  try {
    providerResponse = JSON.parse(raw);
  } catch {
    providerResponse = { raw: raw.slice(0, 500) };
  }

  const providerStatus = typeof providerResponse === "string"
    ? providerResponse
    : findField(providerResponse, "status");
  const normalizedStatus = String(providerStatus || "").trim().toLowerCase();
  const detail = formatDetail(
    findField(providerResponse, "details") ??
    findField(providerResponse, "message") ??
    findField(providerResponse, "error")
  );
  const accepted = httpStatus >= 200 && httpStatus < 300 && ACCEPTED_STATUSES.has(normalizedStatus);
  let error;
  if (!accepted) {
    if (httpStatus < 200 || httpStatus >= 300) {
      error = `2Factor returned HTTP ${httpStatus}${detail ? `: ${detail}` : ""}`;
    } else if (!normalizedStatus) {
      error = `2Factor response did not include a recognized status${detail ? `: ${detail}` : ""}`;
    } else {
      error = `2Factor returned status "${String(providerStatus).slice(0, 100)}"${detail ? `: ${detail}` : ""}`;
    }
  }

  return {
    status: accepted ? "submitted" : "failed",
    httpStatus,
    providerResponse,
    ...(error ? { error } : {})
  };
}

module.exports = { parseTwoFactorResponse };
