require("dotenv").config();
const express = require("express");
const http = require("http");
const cors = require("cors");
const multer = require("multer");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const { execFile } = require("child_process");
const { promisify } = require("util");

const execFileAsync = promisify(execFile);
const { Server } = require("socket.io");
const db = require("./config/database");

const OPERATOR_USERNAME = process.env.OPERATOR_USERNAME || "";
const OPERATOR_PASSWORD_HASH = process.env.OPERATOR_PASSWORD_HASH || "";
const SESSION_SECRET = process.env.SESSION_SECRET || "";
if (!OPERATOR_USERNAME || !/^\$2[aby]\$(1[0-4])\$[./A-Za-z0-9]{53}$/.test(OPERATOR_PASSWORD_HASH) || Buffer.byteLength(SESSION_SECRET) < 32) {
  throw new Error("Configure OPERATOR_USERNAME, a bcrypt OPERATOR_PASSWORD_HASH with cost 10-14, and a SESSION_SECRET of at least 32 bytes.");
}

const app = express();
const server = http.createServer(app);
const CORS_ORIGIN = process.env.CORS_ORIGIN || "*";
const io = new Server(server, { cors: { origin: CORS_ORIGIN } });
const PORT = Number(process.env.PORT || 3000);
const SESSION_COOKIE_NAME = "safeindia.operator.sid";
const secureSessionCookie = process.env.SESSION_COOKIE_SECURE !== "false";
const MAPTILER_API_KEY = process.env.MAPTILER_API_KEY || "";
if (process.env.TRUST_PROXY === "1") app.set("trust proxy", 1);
const sessionMiddleware = session({
  name: SESSION_COOKIE_NAME,
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: secureSessionCookie,
    sameSite: "strict",
    maxAge: 8 * 60 * 60 * 1000
  }
});
io.engine.use(sessionMiddleware);
function socketHasSameOrigin(socket) {
  const request = socket.request;
  const origin = request.headers.origin;
  const host = request.headers.host;
  if (origin && CORS_ORIGIN !== "*" && origin === CORS_ORIGIN) return true;
  const forwardedProtocol = process.env.TRUST_PROXY === "1"
    ? String(request.headers["x-forwarded-proto"] || "").split(",")[0].trim()
    : "";
  const protocol = forwardedProtocol || (request.socket.encrypted ? "https" : "http");
  if (!origin || !host || !["http", "https"].includes(protocol)) return false;
  try {
    return new URL(origin).origin === new URL(`${protocol}://${host}`).origin;
  } catch {
    return false;
  }
}
io.use((socket, next) => {
  if (!socketHasSameOrigin(socket)) return next(new Error("Socket origin rejected"));
  if (!socket.request.session || !socket.request.session.operator) return next(new Error("Operator session required"));
  next();
});
io.on("connection", socket => {
  const expiresAt = socket.request.session.cookie.expires;
  if (!expiresAt) return;
  const timeout = setTimeout(() => socket.disconnect(true), Math.max(0, new Date(expiresAt).getTime() - Date.now()));
  socket.on("disconnect", () => clearTimeout(timeout));
});
const API_KEY = process.env.DEVICE_API_KEY || "";
console.log("Device API key configured:", Boolean(API_KEY));
console.log("Device API key length:", API_KEY.length);
if (!API_KEY || API_KEY === "dev-only-change-me") {
  throw new Error("Configure a strong DEVICE_API_KEY in .env before starting Safe India API.");
}
const TWOFACTOR_API_KEY = process.env.TWOFACTOR_API_KEY || "";
const TWOFACTOR_SMS_URL = process.env.TWOFACTOR_SMS_URL || "https://2factor.in/API/V1/SMS/SEND";
const TWOFACTOR_SENDER_ID = process.env.TWOFACTOR_SENDER_ID || "";
const TWOFACTOR_TEMPLATE_ID = process.env.TWOFACTOR_TEMPLATE_ID || "";
const UPLOAD_DIR = path.join(__dirname, "uploads");
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const EVIDENCE_TEMP_DIR = path.join(
  __dirname,
  "private_evidence_chunks"
);

fs.mkdirSync(EVIDENCE_TEMP_DIR, { recursive: true });

app.use(cors({ origin: CORS_ORIGIN }));
app.use(express.json({ limit: "1mb" }));
app.use(sessionMiddleware);

const loginAttempts = new Map();
const LOGIN_ATTEMPT_WINDOW_MS = 15 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 5;

function requireOperator(req, res, next) {
  res.set("Cache-Control", "no-store");
  if (!req.session.operator) return res.status(401).json({ error: "Operator sign-in required" });
  next();
}
function requireSameOrigin(req, res, next) {
  const origin = req.get("origin");
  if (origin && CORS_ORIGIN !== "*" && origin === CORS_ORIGIN) return next();
  const expectedOrigin = `${req.protocol}://${req.get("host")}`;
  if (!origin || origin !== expectedOrigin) {
    return res.status(403).json({ error: "Request origin is not allowed" });
  }
  next();
}
function deviceAuth(req, res, next) {
  const supplied = req.header("X-API-Key");
  if (!supplied || supplied !== API_KEY) return res.status(401).json({ error: "Invalid or missing device API key" });
  next();
}
function safeIncident(i) {
  return { ...i, media: i.media.map(m => ({ ...m, url: `/uploads/${encodeURIComponent(m.filename)}` })) };
}

function asIso(value) {
  return value ? new Date(value).toISOString() : null;
}

async function addIncidentEvent(connection, incidentId, eventType, actorType = "system", actorId = null, details = null) {
  await connection.execute(
    `INSERT INTO incident_events (incident_id, event_type, actor_type, actor_id, details)
     VALUES (?, ?, ?, ?, ?)`,
    [incidentId, eventType, actorType, actorId, details == null ? null : JSON.stringify(details)]
  );
}

async function getIncident(id, connection = db) {
  const [rows] = await connection.execute("SELECT * FROM incidents WHERE id = ? LIMIT 1", [id]);
  if (!rows.length) return null;
  const row = rows[0];
  const [contactRows] = await connection.execute(
    "SELECT name, phone, verified FROM incident_trusted_contacts WHERE incident_id = ? ORDER BY id ASC", [id]
  );
  const [locationRows] = await connection.execute(
    "SELECT latitude, longitude, accuracy, address, recorded_at FROM incident_locations WHERE incident_id = ? ORDER BY recorded_at ASC, id ASC", [id]
  );
  const [mediaRows] = await connection.execute(
    "SELECT id, filename, original_name, mime_type, size_bytes, uploaded_at FROM incident_media WHERE incident_id = ? ORDER BY uploaded_at ASC, id ASC", [id]
  );
  const [smsRows] = await connection.execute(
    "SELECT phone, status, http_status, provider_response, error_message, sent_at FROM notification_logs WHERE incident_id = ? ORDER BY sent_at ASC, id ASC", [id]
  );
  return {
    id: row.id,
    name: row.name,
    phone: row.phone,
    latitude: Number(row.latitude),
    longitude: Number(row.longitude),
    accuracy: row.accuracy == null ? null : Number(row.accuracy),
    address: row.address || "",
    triggerType: row.trigger_type,
    status: row.status,
    createdAt: asIso(row.created_at),
    updatedAt: asIso(row.updated_at),
    acknowledgedAt: asIso(row.acknowledged_at),
    closedAt: asIso(row.closed_at),
    trustedContacts: contactRows.map(c => ({ name: c.name, phone: c.phone, verified: Boolean(c.verified) })),
    locations: locationRows.map(l => ({ latitude: Number(l.latitude), longitude: Number(l.longitude), accuracy: l.accuracy == null ? null : Number(l.accuracy), address: l.address || "", recordedAt: asIso(l.recorded_at) })),
    media: mediaRows.map(m => ({ id: m.id, filename: m.filename, originalName: m.original_name, mimeType: m.mime_type, size: Number(m.size_bytes), uploadedAt: asIso(m.uploaded_at) })),
    sms: smsRows.map(n => ({ phone: n.phone, status: n.status, httpStatus: n.http_status, providerResponse: n.provider_response, error: n.error_message || undefined, sentAt: asIso(n.sent_at) }))
  };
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

app.get("/api/health", async (_req, res) => {
  try {
    await db.query("SELECT 1");
    res.json({ ok: true, service: "Safe India API", mode: "mysql", database: "connected", time: new Date().toISOString() });
  } catch (error) {
    console.error("Database health check failed:", error.message);
    res.status(503).json({ ok: false, service: "Safe India API", mode: "mysql", database: "disconnected", time: new Date().toISOString() });
  }
});

app.get("/api/operator/session", (req, res) => {
  res.set("Cache-Control", "no-store");
  res.json({
    authenticated: Boolean(req.session.operator),
    username: req.session.operator ? req.session.operator.username : null
  });
});
app.get("/api/operator/map-config", requireOperator, (req, res) => {
  if (!MAPTILER_API_KEY) {
    return res.status(503).json({ error: "Configure MAPTILER_API_KEY to enable dashboard map tiles." });
  }
  res.json({
    tileUrl: `https://api.maptiler.com/maps/streets-v4/256/{z}/{x}/{y}.png?key=${encodeURIComponent(MAPTILER_API_KEY)}`,
    attribution: '&copy; <a href="https://www.maptiler.com/copyright/">MapTiler</a> &copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap contributors</a>'
  });
});
app.post("/api/operator/login", requireSameOrigin, async (req, res) => {
  res.set("Cache-Control", "no-store");
  const now = Date.now();
  for (const [ip, attempt] of loginAttempts) {
    if (now - attempt.startedAt >= LOGIN_ATTEMPT_WINDOW_MS) loginAttempts.delete(ip);
  }
  const ip = req.ip;
  let attempt = loginAttempts.get(ip);
  if (attempt && now - attempt.startedAt >= LOGIN_ATTEMPT_WINDOW_MS) {
    loginAttempts.delete(ip);
    attempt = null;
  }
  if (attempt && attempt.count >= MAX_LOGIN_ATTEMPTS) {
    return res.status(429).json({ error: "Too many sign-in attempts. Try again later." });
  }

  const username = String(req.body.username || "");
  const password = String(req.body.password || "");
  try {
    const passwordMatches = Buffer.byteLength(password, "utf8") <= 72
      && await bcrypt.compare(password, OPERATOR_PASSWORD_HASH);
    if (username !== OPERATOR_USERNAME || !passwordMatches) {
      if (!attempt) attempt = { count: 0, startedAt: now };
      attempt.count += 1;
      loginAttempts.set(ip, attempt);
      return res.status(401).json({ error: "Invalid username or password" });
    }
  } catch (error) {
    console.error("Operator password verification failed:", error.message);
    return res.status(500).json({ error: "Sign-in is temporarily unavailable" });
  }

  loginAttempts.delete(ip);
  req.session.regenerate(error => {
    if (error) return res.status(500).json({ error: "Could not start operator session" });
    req.session.operator = { username: OPERATOR_USERNAME };
    req.session.save(saveError => {
      if (saveError) return res.status(500).json({ error: "Could not save operator session" });
      res.json({ authenticated: true, username: OPERATOR_USERNAME });
    });
  });
});
app.post("/api/operator/logout", requireSameOrigin, requireOperator, (req, res) => {
  const sessionId = req.sessionID;
  req.session.destroy(error => {
    if (error) return res.status(500).json({ error: "Could not end operator session" });
    for (const socket of io.sockets.sockets.values()) {
      if (socket.request.sessionID === sessionId) socket.disconnect(true);
    }
    res.clearCookie(SESSION_COOKIE_NAME, {
      httpOnly: true,
      secure: secureSessionCookie,
      sameSite: "strict",
      path: "/"
    });
    res.status(204).end();
  });
});

// Create a new SOS incident. Coordinates must come from Android location APIs.
app.post("/api/incidents", deviceAuth, async (req, res) => {
  const { name, phone, latitude, longitude, accuracy, address, triggerType, consent, trustedContacts } = req.body || {};
  const lat = Number(latitude), lng = Number(longitude);
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180) {
    return res.status(400).json({ error: "Valid latitude and longitude are required" });
  }
  if (consent !== true) return res.status(400).json({ error: "Explicit evidence/location consent must be confirmed by the app" });
  const id = `SI-${new Date().toISOString().slice(0,10).replace(/-/g,"")}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
  const cleanContacts = Array.isArray(trustedContacts) ? trustedContacts
    .filter(c => c && /^\+?[1-9]\d{7,14}$/.test(String(c.phone || "")) && c.verified === true)
    .slice(0, 5).map(c => ({ name: String(c.name || "Trusted contact").slice(0,80), phone: String(c.phone), verified: true })) : [];
  const incident = {
    id, name: String(name || "Unknown user").slice(0,100), phone: String(phone || "").slice(0,30),
    latitude: lat, longitude: lng, accuracy: Number(accuracy) || null,
    address: String(address || "").slice(0,300), triggerType: String(triggerType || "manual").slice(0,30)
  };
  const connection = await db.getConnection();
  try {
    await connection.beginTransaction();
    await connection.execute(
      `INSERT INTO incidents (id, name, phone, latitude, longitude, accuracy, address, trigger_type, status)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active')`,
      [incident.id, incident.name, incident.phone, incident.latitude, incident.longitude, incident.accuracy, incident.address, incident.triggerType]
    );
    for (const contact of cleanContacts) {
      await connection.execute(
        "INSERT INTO incident_trusted_contacts (incident_id, name, phone, verified) VALUES (?, ?, ?, 1)",
        [id, contact.name, contact.phone]
      );
    }
    await connection.execute(
      "INSERT INTO incident_locations (incident_id, latitude, longitude, accuracy, address) VALUES (?, ?, ?, ?, ?)",
      [id, lat, lng, incident.accuracy, incident.address]
    );
    await addIncidentEvent(connection, id, "incident_created", "device", null, { triggerType: incident.triggerType, consent: true });
    await connection.commit();
    const saved = await getIncident(id);
    io.emit("incident:created", safeIncident(saved));
    res.status(201).json({ incident: safeIncident(saved) });
  } catch (error) {
    await connection.rollback();
    console.error("Incident creation failed:", error.message);
    res.status(500).json({ error: "Could not create incident" });
  } finally {
    connection.release();
  }
});


// Send SOS SMS only to contacts the user previously verified and opted in.
app.post("/api/incidents/:id/notify-contacts", deviceAuth, async (req, res) => {
  try {
    const item = await getIncident(req.params.id);
    if (!item) return res.status(404).json({ error: "Incident not found" });
    if (!TWOFACTOR_API_KEY || !TWOFACTOR_SENDER_ID || !TWOFACTOR_TEMPLATE_ID)
      return res.status(503).json({ error: "Configure 2Factor API key, approved sender ID and DLT template ID" });
    const contacts = item.trustedContacts || [];
    if (!contacts.length) return res.status(400).json({ error: "No verified trusted contacts registered" });

    const mapUrl = `https://www.google.com/maps?q=${item.latitude},${item.longitude}`;
    const message = `SAFE INDIA SOS: ${item.name} may need help. Last known location: ${mapUrl}. Incident: ${item.id}. If safe, contact them and call local emergency services.`;
    const results = [];
    for (const contact of contacts) {
      let result;
      try {
        const payload = { to: contact.phone, message, template_id: TWOFACTOR_TEMPLATE_ID, sender_id: TWOFACTOR_SENDER_ID };
        const response = await fetch(TWOFACTOR_SMS_URL, {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-API-Key": TWOFACTOR_API_KEY },
          body: JSON.stringify(payload)
        });
        const raw = await response.text();
        let provider;
        try { provider = JSON.parse(raw); } catch { provider = { raw: raw.slice(0, 500) }; }
        const ok = response.ok && !/^(failed|error)$/i.test(String(provider.status || ""));
        result = { phone: contact.phone, status: ok ? "submitted" : "failed", httpStatus: response.status, providerResponse: provider };
      } catch (error) {
        result = { phone: contact.phone, status: "failed", error: error.message };
      }
      results.push(result);
      await db.execute(
        `INSERT INTO notification_logs (incident_id, phone, status, http_status, provider_response, error_message)
         VALUES (?, ?, ?, ?, ?, ?)`,
        [item.id, result.phone, result.status, result.httpStatus || null,
          result.providerResponse == null ? null : JSON.stringify(result.providerResponse), result.error || null]
      );
    }
    await db.execute("UPDATE incidents SET updated_at = CURRENT_TIMESTAMP(3) WHERE id = ?", [item.id]);
    await db.execute(
      "INSERT INTO incident_events (incident_id, event_type, actor_type, details) VALUES (?, 'contacts_notified', 'device', ?)",
      [item.id, JSON.stringify({ count: results.length, submitted: results.filter(r => r.status === "submitted").length, failed: results.filter(r => r.status === "failed").length })]
    );
    io.emit("incident:sms", { incidentId: item.id, results });
    res.json({ incidentId: item.id, results, note: "Submitted is not proof of handset delivery; check provider delivery reports/webhooks." });
  } catch (error) {
    console.error("Contact notification failed:", error.message);
    res.status(500).json({ error: "Could not process contact notifications" });
  }
});

app.get("/api/incidents", requireOperator, async (_req, res) => {
  try {
    const [rows] = await db.query("SELECT id FROM incidents ORDER BY created_at DESC");
    const items = await Promise.all(rows.map(row => getIncident(row.id)));
    res.json({ incidents: items.map(safeIncident) });
  } catch (error) {
    console.error("Incident list failed:", error.message);
    res.status(500).json({ error: "Could not load incidents" });
  }
});
app.get("/api/incidents/:id", requireOperator, async (req, res) => {
  try {
    const item = await getIncident(req.params.id);
    if (!item) return res.status(404).json({ error: "Incident not found" });
    res.json({ incident: safeIncident(item) });
  } catch (error) {
    console.error("Incident lookup failed:", error.message);
    res.status(500).json({ error: "Could not load incident" });
  }
});

// Update coordinates periodically while SOS is active.
app.post("/api/incidents/:id/location", deviceAuth, async (req, res) => {
  const lat = Number(req.body.latitude), lng = Number(req.body.longitude);
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180)
    return res.status(400).json({ error: "Valid latitude and longitude are required" });
  const connection = await db.getConnection();
  try {
    await connection.beginTransaction();
    const [updated] = await connection.execute(
      "UPDATE incidents SET latitude = ?, longitude = ?, accuracy = ?, address = COALESCE(?, address), updated_at = CURRENT_TIMESTAMP(3) WHERE id = ?",
      [lat, lng, Number(req.body.accuracy) || null, req.body.address ? String(req.body.address).slice(0,300) : null, req.params.id]
    );
    if (!updated.affectedRows) {
      await connection.rollback();
      return res.status(404).json({ error: "Incident not found" });
    }
    const [currentRows] = await connection.execute("SELECT address, accuracy FROM incidents WHERE id = ?", [req.params.id]);
    const current = currentRows[0];
    await connection.execute(
      "INSERT INTO incident_locations (incident_id, latitude, longitude, accuracy, address) VALUES (?, ?, ?, ?, ?)",
      [req.params.id, lat, lng, current.accuracy, current.address]
    );
    await addIncidentEvent(connection, req.params.id, "location_updated", "device", null, { latitude: lat, longitude: lng, accuracy: current.accuracy });
    await connection.commit();
    const item = await getIncident(req.params.id);
    io.emit("incident:location", safeIncident(item));
    res.json({ incident: safeIncident(item) });
  } catch (error) {
    await connection.rollback();
    console.error("Location update failed:", error.message);
    res.status(500).json({ error: "Could not update incident location" });
  } finally {
    connection.release();
  }
});

// Upload one recorded audio/video file. This is evidence upload, not a live WebRTC stream.
app.post("/api/incidents/:id/media", deviceAuth, upload.single("file"), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "Upload field must be named 'file'" });
  try {
    const [rows] = await db.execute("SELECT id FROM incidents WHERE id = ? LIMIT 1", [req.params.id]);
    if (!rows.length) {
      fs.unlink(req.file.path, () => {});
      return res.status(404).json({ error: "Incident not found" });
    }
    const media = {
      id: crypto.randomUUID(), filename: req.file.filename, originalName: path.basename(req.file.originalname),
      mimeType: req.file.mimetype, size: req.file.size, uploadedAt: new Date().toISOString()
    };
    await db.execute(
      `INSERT INTO incident_media (id, incident_id, filename, original_name, mime_type, size_bytes)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [media.id, req.params.id, media.filename, media.originalName, media.mimeType, media.size]
    );
    await db.execute("UPDATE incidents SET updated_at = CURRENT_TIMESTAMP(3) WHERE id = ?", [req.params.id]);
    await db.execute(
      "INSERT INTO incident_events (incident_id, event_type, actor_type, details) VALUES (?, 'media_uploaded', 'device', ?)",
      [req.params.id, JSON.stringify({ mediaId: media.id, mimeType: media.mimeType, size: media.size })]
    );
    const responseMedia = { ...media, url: `/uploads/${encodeURIComponent(media.filename)}` };
    io.emit("incident:media", { incidentId: req.params.id, media: responseMedia });
    res.status(201).json({ media: responseMedia });
  } catch (error) {
    fs.unlink(req.file.path, () => {});
    console.error("Media metadata save failed:", error.message);
    res.status(500).json({ error: "Could not save media metadata" });
  }
});

async function assembleEvidenceChunks(session, chunks) {
  if (!chunks.length) {
    throw new Error("No evidence chunks found.");
  }

  const sessionDir = path.join(EVIDENCE_TEMP_DIR, session.id);

  const listPath = path.join(sessionDir, "concat-list.txt");

  const extension = session.media_type === "video" ? "mp4" : "m4a";

  const finalFilename =
    `${session.id}-${crypto.randomBytes(6).toString("hex")}.${extension}`;

  const finalPath = path.join(UPLOAD_DIR, finalFilename);

  const listContent = chunks.map(chunk => {
    const fullPath = path.join(sessionDir, chunk.filename);

    if (!fs.existsSync(fullPath)) {
      throw new Error(`Missing evidence chunk ${chunk.sequence_no}`);
    }

    return `file '${fullPath.replace(/'/g, "'\\''")}'`;
  }).join("\n");

  fs.writeFileSync(listPath, listContent);

  const commonArgs = [
    "-y",
    "-f", "concat",
    "-safe", "0",
    "-i", listPath
  ];

  if (session.media_type === "video") {
    await execFileAsync("ffmpeg", [
      ...commonArgs,
      "-c:v", "libx264",
      "-preset", "veryfast",
      "-crf", "23",
      "-c:a", "aac",
      "-b:a", "128k",
      "-movflags", "+faststart",
      finalPath
    ], { timeout: 15 * 60 * 1000, maxBuffer: 10 * 1024 * 1024 });
  } else {
    await execFileAsync("ffmpeg", [
      ...commonArgs,
      "-vn",
      "-c:a", "aac",
      "-b:a", "128k",
      "-movflags", "+faststart",
      finalPath
    ], { timeout: 15 * 60 * 1000, maxBuffer: 10 * 1024 * 1024 });
  }

  const stats = fs.statSync(finalPath);

  if (!stats.size) {
    throw new Error("Final evidence file is empty.");
  }

  return {
    filename: finalFilename,
    path: finalPath,
    size: stats.size,
    mimeType: session.media_type === "video"
      ? "video/mp4"
      : "audio/mp4",
    originalName: `safe-india-evidence-${session.id}.${extension}`
  };
}


// Start a new audio/video evidence session.
app.post("/api/incidents/:id/evidence/start", deviceAuth, async (req, res) => {
  const mediaType = String(req.body.mediaType || "").toLowerCase();

  if (!["audio", "video"].includes(mediaType)) {
    return res.status(400).json({ error: "Media type must be audio or video." });
  }

  try {
    const [incidents] = await db.execute(
      "SELECT id FROM incidents WHERE id = ? LIMIT 1",
      [req.params.id]
    );

    if (!incidents.length) {
      return res.status(404).json({ error: "Incident not found." });
    }

    const sessionId = crypto.randomUUID();

    await db.execute(
      `INSERT INTO evidence_sessions
       (id, incident_id, media_type, status)
       VALUES (?, ?, ?, 'uploading')`,
      [sessionId, req.params.id, mediaType]
    );

    fs.mkdirSync(path.join(EVIDENCE_TEMP_DIR, sessionId), {
      recursive: true
    });

    io.emit("incident:evidence_started", {
      incidentId: req.params.id,
      sessionId,
      mediaType
    });

    return res.status(201).json({
      sessionId,
      incidentId: req.params.id,
      mediaType,
      status: "uploading"
    });
  } catch (error) {
    console.error("Evidence session start failed:", error.message);
    return res.status(500).json({ error: "Could not start evidence session." });
  }
});


// Upload one numbered recording segment.
app.post(
  "/api/incidents/:id/evidence/:sessionId/chunk",
  deviceAuth,
  upload.single("file"),
  async (req, res) => {
    if (!req.file) {
      return res.status(400).json({ error: "Upload field must be named 'file'." });
    }

    const sessionId = req.params.sessionId;
    const sequenceNo = Number(req.body.sequenceNo);

    const removeTemporaryUpload = () => {
      if (req.file && fs.existsSync(req.file.path)) {
        fs.unlinkSync(req.file.path);
      }
    };

    if (!/^[0-9a-f-]{36}$/i.test(sessionId) ||
        !Number.isSafeInteger(sequenceNo) ||
        sequenceNo < 1) {
      removeTemporaryUpload();
      return res.status(400).json({ error: "Invalid session ID or sequence number." });
    }

    try {
      const [sessions] = await db.execute(
        `SELECT id, incident_id, media_type, status
         FROM evidence_sessions
         WHERE id = ? AND incident_id = ?
         LIMIT 1`,
        [sessionId, req.params.id]
      );

      if (!sessions.length || sessions[0].status !== "uploading") {
        removeTemporaryUpload();
        return res.status(409).json({ error: "Evidence session is not accepting uploads." });
      }

      const session = sessions[0];
      const expectedPrefix = session.media_type + "/";

      if (!req.file.mimetype.startsWith(expectedPrefix)) {
        removeTemporaryUpload();
        return res.status(400).json({
          error: `This session accepts ${session.media_type} files only.`
        });
      }

      const sessionDir = path.join(EVIDENCE_TEMP_DIR, sessionId);
      fs.mkdirSync(sessionDir, { recursive: true });

      const chunkFilename =
        `${String(sequenceNo).padStart(8, "0")}-${crypto.randomBytes(6).toString("hex")}${path.extname(req.file.filename)}`;

      const destination = path.join(sessionDir, chunkFilename);

      fs.renameSync(req.file.path, destination);
      
      const connection = await db.getConnection();

      try {
        await connection.beginTransaction();

        await connection.execute(
          `INSERT INTO evidence_chunks
           (session_id, sequence_no, filename, mime_type, size_bytes)
           VALUES (?, ?, ?, ?, ?)`,
          [sessionId, sequenceNo, chunkFilename, req.file.mimetype, req.file.size]
        );

        await connection.execute(
          `UPDATE evidence_sessions
           SET total_chunks = (
             SELECT COUNT(*) FROM evidence_chunks WHERE session_id = ?
           )
           WHERE id = ? AND status = 'uploading'`,
          [sessionId, sessionId]
        );

        await connection.commit();
      } catch (dbError) {
        await connection.rollback();

        if (fs.existsSync(destination)) fs.unlinkSync(destination);

        throw dbError;
      } finally {
        connection.release();
      }

      io.emit("incident:evidence_chunk", {
        incidentId: req.params.id,
        sessionId,
        sequenceNo,
        size: req.file.size,
        status: "uploaded"
      });

      return res.status(201).json({
        sessionId,
        sequenceNo,
        status: "uploaded"
      });
    } catch (error) {
      removeTemporaryUpload();
      console.error("Evidence chunk upload failed:", error.message);

      if (error.code === "ER_DUP_ENTRY") {
        return res.status(409).json({ error: "This segment was already uploaded." });
      }

      return res.status(500).json({ error: "Could not upload evidence segment." });
    }
  }
);



// Finalize and combine all uploaded segments into one evidence file.
app.post(
  "/api/incidents/:id/evidence/:sessionId/complete",
  deviceAuth,
  async (req, res) => {
    const sessionId = req.params.sessionId;

    if (!/^[0-9a-f-]{36}$/i.test(sessionId)) {
      return res.status(400).json({ error: "Invalid evidence session ID." });
    }

    try {
      const [sessions] = await db.execute(
        `SELECT * FROM evidence_sessions
         WHERE id = ? AND incident_id = ?
         LIMIT 1`,
        [sessionId, req.params.id]
      );

      if (!sessions.length) {
        return res.status(404).json({ error: "Evidence session not found." });
      }

      const session = sessions[0];

      if (session.status === "completed") {
        return res.json({
          sessionId,
          status: "completed",
          mediaId: session.final_media_id
        });
      }

      if (session.status !== "uploading") {
        return res.status(409).json({
          error: "Evidence session cannot be finalized."
        });
      }

      const [chunks] = await db.execute(
        `SELECT sequence_no, filename, mime_type, size_bytes
         FROM evidence_chunks
         WHERE session_id = ?
         ORDER BY sequence_no ASC`,
        [sessionId]
      );

      if (!chunks.length) {
        return res.status(400).json({
          error: "No evidence segments have been uploaded."
        });
      }

      // Require a complete sequence: 1, 2, 3, ...
      for (let i = 0; i < chunks.length; i++) {
        if (Number(chunks[i].sequence_no) !== i + 1) {
          return res.status(409).json({
            error: `Missing evidence segment ${i + 1}. Upload missing segments before finalizing.`
          });
        }
      }

      // Lock the session so it cannot be finalized twice.
      const [locked] = await db.execute(
        `UPDATE evidence_sessions
         SET status = 'processing'
         WHERE id = ? AND status = 'uploading'`,
        [sessionId]
      );

      if (!locked.affectedRows) {
        return res.status(409).json({
          error: "Evidence session is already being processed."
        });
      }

      io.emit("incident:evidence_processing", {
        incidentId: req.params.id,
        sessionId
      });

      let finalFile;
      let databaseCommitted = false;

      try {
        // Combine all uploaded chunks into ONE final media file.
        finalFile = await assembleEvidenceChunks(session, chunks);

        const mediaId = crypto.randomUUID();
        const connection = await db.getConnection();

        try {
          await connection.beginTransaction();

          // Save the final media record.
          await connection.execute(
            `INSERT INTO incident_media
             (id, incident_id, filename, original_name, mime_type, size_bytes)
             VALUES (?, ?, ?, ?, ?, ?)`,
            [
              mediaId,
              req.params.id,
              finalFile.filename,
              finalFile.originalName,
              finalFile.mimeType,
              finalFile.size
            ]
          );

          // Mark the evidence session as completed.
          const [updated] = await connection.execute(
            `UPDATE evidence_sessions
             SET status = 'completed',
                 final_media_id = ?,
                 completed_at = CURRENT_TIMESTAMP(3)
             WHERE id = ? AND status = 'processing'`,
            [mediaId, sessionId]
          );

          if (!updated.affectedRows) {
            throw new Error("Could not mark evidence session as completed.");
          }

          // Record the evidence upload event.
          await connection.execute(
            `INSERT INTO incident_events
             (incident_id, event_type, actor_type, details)
             VALUES (?, 'media_uploaded', 'device', ?)`,
            [
              req.params.id,
              JSON.stringify({
                mediaId,
                sessionId,
                mimeType: finalFile.mimeType,
                size: finalFile.size,
                chunks: chunks.length
              })
            ]
          );

          // Update the incident timestamp.
          await connection.execute(
            "UPDATE incidents SET updated_at = CURRENT_TIMESTAMP(3) WHERE id = ?",
            [req.params.id]
          );

          await connection.commit();
          databaseCommitted = true;
        } catch (dbError) {
          await connection.rollback();
          throw dbError;
        } finally {
          connection.release();
        }

        const media = {
          id: mediaId,
          filename: finalFile.filename,
          originalName: finalFile.originalName,
          mimeType: finalFile.mimeType,
          size: finalFile.size,
          uploadedAt: new Date().toISOString(),
          url: `/uploads/${encodeURIComponent(finalFile.filename)}`
        };

        // Remove temporary chunks after successful database commit.
        // Cleanup failure must not undo a completed evidence record.
        try {
          fs.rmSync(path.join(EVIDENCE_TEMP_DIR, sessionId), {
            recursive: true,
            force: true
          });
        } catch (cleanupError) {
          console.error(
            "Evidence chunk cleanup failed:",
            cleanupError.message
          );
        }

        io.emit("incident:media", {
          incidentId: req.params.id,
          media
        });

        io.emit("incident:evidence_completed", {
          incidentId: req.params.id,
          sessionId,
          media
        });

        return res.status(201).json({
          sessionId,
          status: "completed",
          media
        });

      } catch (processingError) {
        // Never delete a final file after its database transaction commits.
        if (
          !databaseCommitted &&
          finalFile &&
          fs.existsSync(finalFile.path)
        ) {
          try {
            fs.unlinkSync(finalFile.path);
          } catch (cleanupError) {
            console.error(
              "Unregistered evidence file cleanup failed:",
              cleanupError.message
            );
          }
        }

        // Mark as failed only if it was not already committed.
        if (!databaseCommitted) {
          await db.execute(
            `UPDATE evidence_sessions
             SET status = 'failed'
             WHERE id = ? AND status = 'processing'`,
            [sessionId]
          );
        }

        throw processingError;
      }

    } catch (error) {
      console.error("Evidence finalization failed:", error.message);

      io.emit("incident:evidence_failed", {
        incidentId: req.params.id,
        sessionId,
        error: "Evidence processing failed."
      });

      return res.status(500).json({
        error: "Could not finalize evidence recording."
      });
    }
  }
);


app.post("/api/incidents/:id/acknowledge", requireSameOrigin, requireOperator, async (req, res) => {
  try {
    const [result] = await db.execute(
      "UPDATE incidents SET status = 'acknowledged', acknowledged_at = CURRENT_TIMESTAMP(3), updated_at = CURRENT_TIMESTAMP(3) WHERE id = ?",
      [req.params.id]
    );
    if (!result.affectedRows) return res.status(404).json({ error: "Incident not found" });
    await db.execute(
      "INSERT INTO incident_events (incident_id, event_type, actor_type, actor_id) VALUES (?, 'incident_acknowledged', 'operator', ?)",
      [req.params.id, req.session.operator.username]
    );
    const item = await getIncident(req.params.id);
    io.emit("incident:updated", safeIncident(item));
    res.json({ incident: safeIncident(item) });
  } catch (error) {
    console.error("Incident acknowledge failed:", error.message);
    res.status(500).json({ error: "Could not acknowledge incident" });
  }
});
app.post("/api/incidents/:id/close", requireSameOrigin, requireOperator, async (req, res) => {
  try {
    const [result] = await db.execute(
      "UPDATE incidents SET status = 'closed', closed_at = CURRENT_TIMESTAMP(3), updated_at = CURRENT_TIMESTAMP(3) WHERE id = ?",
      [req.params.id]
    );
    if (!result.affectedRows) return res.status(404).json({ error: "Incident not found" });
    await db.execute(
      "INSERT INTO incident_events (incident_id, event_type, actor_type, actor_id) VALUES (?, 'incident_closed', 'operator', ?)",
      [req.params.id, req.session.operator.username]
    );
    const item = await getIncident(req.params.id);
    io.emit("incident:updated", safeIncident(item));
    res.json({ incident: safeIncident(item) });
  } catch (error) {
    console.error("Incident close failed:", error.message);
    res.status(500).json({ error: "Could not close incident" });
  }
});

app.use("/api", (_req, res) => res.status(404).json({ error: "API route not found" }));

const PUBLIC_DIR = path.join(__dirname, "public");
app.get("/", (req, res) => {
  res.set("Cache-Control", "no-store");
  const page = req.session.operator ? "index.html" : "login.html";
  res.sendFile(path.join(PUBLIC_DIR, page));
});
app.get("/index.html", (req, res) => {
  res.set("Cache-Control", "no-store");
  if (!req.session.operator) return res.redirect("/");
  res.sendFile(path.join(PUBLIC_DIR, "index.html"));
});
app.use(express.static(PUBLIC_DIR, { index: false }));
app.use("/uploads", requireOperator, express.static(UPLOAD_DIR, { fallthrough: false }));
app.use((err, _req, res, _next) => {
  const status = err instanceof multer.MulterError ? 413 : 400;
  res.status(status).json({ error: err.message || "Request failed" });
});

async function startServer() {
  await db.query("SELECT 1");
  server.listen(PORT, process.env.HOST || "0.0.0.0", () => {
    console.log(`Safe India API listening on http://localhost:${PORT} (MySQL connected)`);
  });
}

startServer().catch(error => {
  console.error("Safe India API could not start because MySQL is unavailable:", error.message);
  process.exit(1);
});

async function shutdown(signal) {
  console.log(`${signal} received; shutting down Safe India API`);
  server.close(async () => {
    try { await db.end(); } catch (error) { console.error("Database pool shutdown failed:", error.message); }
    process.exit(0);
  });
}
process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
