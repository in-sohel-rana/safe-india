require("dotenv").config();
const express = require("express");
const http = require("http");
const cors = require("cors");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: process.env.CORS_ORIGIN || "*" } });
const PORT = Number(process.env.PORT || 3000);
const API_KEY = process.env.DEVICE_API_KEY || "dev-only-change-me";
const TWOFACTOR_API_KEY = process.env.TWOFACTOR_API_KEY || "";
const TWOFACTOR_SMS_URL = process.env.TWOFACTOR_SMS_URL || "https://2factor.in/API/V1/SMS/SEND";
const TWOFACTOR_SENDER_ID = process.env.TWOFACTOR_SENDER_ID || "";
const TWOFACTOR_TEMPLATE_ID = process.env.TWOFACTOR_TEMPLATE_ID || "";
const UPLOAD_DIR = path.join(__dirname, "uploads");
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

app.use(cors({ origin: process.env.CORS_ORIGIN || "*" }));
app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));

const incidents = new Map(); // Demo persistence: memory only. Use a database before production.
function deviceAuth(req, res, next) {
  const supplied = req.header("X-API-Key");
  if (!supplied || supplied !== API_KEY) return res.status(401).json({ error: "Invalid or missing device API key" });
  next();
}
function safeIncident(i) {
  return { ...i, media: i.media.map(m => ({ ...m, url: `/uploads/${encodeURIComponent(m.filename)}` })) };
}
const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname || "").slice(0, 12);
    cb(null, `${Date.now()}-${crypto.randomBytes(8).toString("hex")}${ext}`);
  }
});
const maxMb = Number(process.env.MAX_UPLOAD_MB || 100);
const upload = multer({
  storage,
  limits: { fileSize: maxMb * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const ok = /^(audio|video)\//.test(file.mimetype);
    cb(ok ? null : new Error("Only audio/video evidence files are accepted"), ok);
  }
});

app.get("/api/health", (_req, res) => res.json({ ok: true, service: "Safe India API", mode: "demo", time: new Date().toISOString() }));

// Create a new SOS incident. Coordinates must come from Android location APIs.
app.post("/api/incidents", deviceAuth, (req, res) => {
  const { name, phone, latitude, longitude, accuracy, address, triggerType, consent, trustedContacts } = req.body || {};
  const lat = Number(latitude), lng = Number(longitude);
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180) {
    return res.status(400).json({ error: "Valid latitude and longitude are required" });
  }
  if (consent !== true) return res.status(400).json({ error: "Explicit evidence/location consent must be confirmed by the app" });
  const id = `SI-${new Date().toISOString().slice(0,10).replace(/-/g,"")}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
  const incident = {
    id, name: String(name || "Unknown user").slice(0,100), phone: String(phone || "").slice(0,30),
    latitude: lat, longitude: lng, accuracy: Number(accuracy) || null,
    address: String(address || "").slice(0,300), triggerType: String(triggerType || "manual").slice(0,30),
    trustedContacts: Array.isArray(trustedContacts) ? trustedContacts
      .filter(c => c && /^\+?[1-9]\d{7,14}$/.test(String(c.phone || "")) && c.verified === true)
      .slice(0, 5).map(c => ({ name: String(c.name || "Trusted contact").slice(0,80), phone: String(c.phone), verified: true })) : [],
    status: "active", createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(), media: [], sms: []
  };
  incidents.set(id, incident);
  io.emit("incident:created", safeIncident(incident));
  res.status(201).json({ incident: safeIncident(incident) });
});


// Send SOS SMS only to contacts the user previously verified and opted in.
app.post("/api/incidents/:id/notify-contacts", deviceAuth, async (req, res) => {
  const item = incidents.get(req.params.id);
  if (!item) return res.status(404).json({ error: "Incident not found" });
  if (!TWOFACTOR_API_KEY || !TWOFACTOR_SENDER_ID || !TWOFACTOR_TEMPLATE_ID)
    return res.status(503).json({ error: "Configure 2Factor API key, approved sender ID and DLT template ID" });
  const contacts = item.trustedContacts || [];
  if (!contacts.length) return res.status(400).json({ error: "No verified trusted contacts registered" });

  const mapUrl = `https://www.google.com/maps?q=${item.latitude},${item.longitude}`;
  const message = `SAFE INDIA SOS: ${item.name} may need help. Last known location: ${mapUrl}. Incident: ${item.id}. If safe, contact them and call local emergency services.`;
  const results = [];
  for (const contact of contacts) {
    try {
      const payload = {
        to: contact.phone,
        message,
        template_id: TWOFACTOR_TEMPLATE_ID,
        sender_id: TWOFACTOR_SENDER_ID
      };
      const response = await fetch(TWOFACTOR_SMS_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-API-Key": TWOFACTOR_API_KEY },
        body: JSON.stringify(payload)
      });
      const raw = await response.text();
      let provider;
      try { provider = JSON.parse(raw); } catch { provider = { raw: raw.slice(0, 500) }; }
      const ok = response.ok && !/^(failed|error)$/i.test(String(provider.status || ""));
      const result = { phone: contact.phone, status: ok ? "submitted" : "failed", httpStatus: response.status, providerResponse: provider };
      results.push(result);
      item.sms.push({ ...result, sentAt: new Date().toISOString() });
    } catch (error) {
      const result = { phone: contact.phone, status: "failed", error: error.message };
      results.push(result);
      item.sms.push({ ...result, sentAt: new Date().toISOString() });
    }
  }
  item.updatedAt = new Date().toISOString();
  io.emit("incident:sms", { incidentId: item.id, results });
  res.json({ incidentId: item.id, results, note: "Submitted is not proof of handset delivery; check provider delivery reports/webhooks." });
});

app.get("/api/incidents", (_req, res) => {
  res.json({ incidents: [...incidents.values()].map(safeIncident).sort((a,b) => b.createdAt.localeCompare(a.createdAt)) });
});
app.get("/api/incidents/:id", (req, res) => {
  const item = incidents.get(req.params.id);
  if (!item) return res.status(404).json({ error: "Incident not found" });
  res.json({ incident: safeIncident(item) });
});

// Update coordinates periodically while SOS is active.
app.post("/api/incidents/:id/location", deviceAuth, (req, res) => {
  const item = incidents.get(req.params.id);
  if (!item) return res.status(404).json({ error: "Incident not found" });
  const lat = Number(req.body.latitude), lng = Number(req.body.longitude);
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180)
    return res.status(400).json({ error: "Valid latitude and longitude are required" });
  item.latitude = lat; item.longitude = lng; item.accuracy = Number(req.body.accuracy) || null;
  item.address = String(req.body.address || item.address || "").slice(0,300);
  item.updatedAt = new Date().toISOString();
  io.emit("incident:location", safeIncident(item));
  res.json({ incident: safeIncident(item) });
});

// Upload one recorded audio/video file. This is evidence upload, not a live WebRTC stream.
app.post("/api/incidents/:id/media", deviceAuth, upload.single("file"), (req, res) => {
  const item = incidents.get(req.params.id);
  if (!item) {
    if (req.file) fs.unlinkSync(req.file.path);
    return res.status(404).json({ error: "Incident not found" });
  }
  if (!req.file) return res.status(400).json({ error: "Upload field must be named 'file'" });
  const media = {
    id: crypto.randomUUID(), filename: req.file.filename, originalName: path.basename(req.file.originalname),
    mimeType: req.file.mimetype, size: req.file.size, uploadedAt: new Date().toISOString()
  };
  item.media.push(media); item.updatedAt = new Date().toISOString();
  io.emit("incident:media", { incidentId: item.id, media: { ...media, url: `/uploads/${encodeURIComponent(media.filename)}` } });
  res.status(201).json({ media: { ...media, url: `/uploads/${encodeURIComponent(media.filename)}` } });
});

app.post("/api/incidents/:id/acknowledge", (req, res) => {
  const item = incidents.get(req.params.id);
  if (!item) return res.status(404).json({ error: "Incident not found" });
  item.status = "acknowledged"; item.acknowledgedAt = new Date().toISOString();
  io.emit("incident:updated", safeIncident(item));
  res.json({ incident: safeIncident(item) });
});
app.post("/api/incidents/:id/close", (req, res) => {
  const item = incidents.get(req.params.id);
  if (!item) return res.status(404).json({ error: "Incident not found" });
  item.status = "closed"; item.closedAt = new Date().toISOString();
  io.emit("incident:updated", safeIncident(item));
  res.json({ incident: safeIncident(item) });
});

// Demo uploads are served directly. Do not expose this folder publicly in production.
app.use("/uploads", express.static(UPLOAD_DIR, { fallthrough: false }));
app.use((err, _req, res, _next) => {
  const status = err instanceof multer.MulterError ? 413 : 400;
  res.status(status).json({ error: err.message || "Request failed" });
});

server.listen(PORT, process.env.HOST || "0.0.0.0", () => {
  console.log(`Safe India API listening on http://localhost:${PORT}`);
});
