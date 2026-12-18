# Safe India SOS API + Dashboard demo

This is a small Node.js API and live dashboard bridge for a controlled prototype test. It is **not production-ready emergency infrastructure**.

## What it does
- Accepts SOS incident creation from the Android app, including actual latitude/longitude returned by Android location APIs.
- Pushes new incidents and location updates to the dashboard over Socket.IO.
- Accepts recorded audio/video evidence uploads and shows uploaded files in the dashboard.
- Protects the dashboard, incident reads/actions, uploaded media and Socket.IO with a single operator session for the prototype.
- Uses MapTiler raster tiles for the dashboard map.

## Important distinctions
- The API does not calculate or invent a user's location. The Android app must obtain a location fix and send its coordinates.
- `address` is optional text. For a real street address, Android should use Geocoder or the dashboard/backend should use a reverse-geocoding provider. This demo labels coordinates as the authoritative location and does not fake a street address.
- Media endpoint uploads recorded files. It is **not a live camera stream**. A true low-latency live feed requires a separate WebRTC media server/signalling service and authenticated viewer access.
- The demo stores incidents in memory; restarting Node clears incident records. Files remain in `uploads/`. Add PostgreSQL, object storage and retention policies before any real pilot.
- The device API key is a prototype control, not sufficient production authentication. Use per-device credentials, TLS, operator login/RBAC, audit trails, rate limits, encrypted storage and security review before real users.
- Android camera/microphone access is permission- and OS-restricted. Recording must be user-consented, visibly indicated and compliant with applicable law. Never record covertly.

## Run locally
1. Install Node.js 20+.
2. Copy `.env.example` to `.env`; set a long random `DEVICE_API_KEY`, an operator username, a bcrypt password hash, a random `SESSION_SECRET` of at least 32 bytes, and a MapTiler API key.
3. Run `npm install`.
4. Run `npm start`.
5. For local HTTP testing, set `SESSION_COOKIE_SECURE=false`; then open `http://localhost:3000` and sign in. For deployment, use HTTPS and keep `SESSION_COOKIE_SECURE=true`.

Choose a unique operator password under 72 UTF-8 bytes. Generate its bcrypt hash on the server without putting the password in shell history:
```bash
read -s -p "Operator password: " OPERATOR_PASSWORD; echo
OPERATOR_PASSWORD="$OPERATOR_PASSWORD" node -e 'require("bcryptjs").hash(process.env.OPERATOR_PASSWORD, 12).then(console.log)'
unset OPERATOR_PASSWORD
```
Copy the printed hash into `OPERATOR_PASSWORD_HASH` in `.env`, then remove any temporary password value. Generate the session key with `openssl rand -hex 32`. Never share these values or commit `.env`.

The operator session is stored in process memory for this prototype. It is cleared on restart and is not suitable for multiple PM2 workers. Use a persistent session store before production. When HTTPS terminates at one trusted reverse proxy, set `TRUST_PROXY=1`; use `SESSION_COOKIE_SECURE=false` only for local HTTP testing.

Create a MapTiler key in MapTiler Cloud, restrict it to the dashboard's exact website domain, and set it as `MAPTILER_API_KEY` in `.env`. The browser must use this key to request tiles, so domain restrictions are important. MapTiler raster tiles may require a plan that includes raster access. The dashboard displays MapTiler/OpenStreetMap attribution and the MapTiler logo.

The Android phone and dashboard must be able to reach the same server. For a phone on the same Wi-Fi, use the computer's LAN IP, e.g. `http://192.168.1.20:3000`. Allow port 3000 through the computer firewall. Do not expose plain HTTP over the public internet. For remote tests, deploy behind HTTPS.

## API
All device write routes require header `X-API-Key: <DEVICE_API_KEY>`.

### Health
`GET /api/health`

### Create SOS incident
`POST /api/incidents`
```json
{
  "name": "Demo User",
  "phone": "+91XXXXXXXXXX",
  "latitude": 23.6686,
  "longitude": 87.6963,
  "accuracy": 12.5,
  "address": "Optional reverse-geocoded address",
  "triggerType": "shake",
  "consent": true
}
```
Response includes `incident.id`. Keep this ID for location and media uploads.

### Update location
`POST /api/incidents/:id/location`
```json
{ "latitude": 23.6687, "longitude": 87.6964, "accuracy": 8.0 }
```
Send periodic updates while the SOS is active, subject to battery/network policy.

### Upload audio/video recording
`POST /api/incidents/:id/media` as `multipart/form-data`, file field name `file`.
Supported MIME types start with `audio/` or `video/`.

### Read incidents
`GET /api/incidents`
`GET /api/incidents/:id`

### Dashboard actions
`POST /api/incidents/:id/acknowledge`
`POST /api/incidents/:id/close`

## Real-time Socket.IO events
- `incident:created`
- `incident:location`
- `incident:media`
- `incident:updated`
- `incident:sms`

The dashboard uses Socket.IO long polling to support reverse proxies that reject WebSocket upgrades, reconnects automatically after temporary failures, and updates incidents without a page reload. Click **Enable alarm sound** once after opening the dashboard; browsers require a user gesture before playing SOS sounds. The visual alert still appears if sound is disabled.

## Android integration outline (Kotlin)
Use Android's fused location provider to obtain a location fix after the user activates SOS. Send the JSON to `POST /api/incidents` with `X-API-Key`. On success, store the returned incident ID securely for the active session. Upload completed audio/video files to `/media` using multipart field `file`. Do not assume background camera capture is allowed: follow foreground-service and runtime-permission rules, show persistent recording indication and stop on user cancellation/incident completion.

## SMS
This API does not send SMS. Integrate an approved SMS gateway on the server, keep its credentials server-side, and send only to user-verified trusted contacts. Never put SMS provider secrets in the Android app.

## Production checklist
- PostgreSQL persistence and migrations.
- HTTPS/TLS, proper operator login, device authentication/rotation.
- Per-user consent records and verified trusted contacts.
- Private object storage, signed media URLs, malware/type checks, quotas, retention/deletion.
- Location/media access audit log and least-privilege roles.
- SMS provider integration and delivery callbacks.
- WebRTC server for actual live audio/video (if truly required).
- Police escalation only after formal written authorisation and tested integration.


## Trusted-contact SMS via 2Factor
The starter includes `POST /api/incidents/:id/notify-contacts`. At incident creation, pass a `trustedContacts` array containing only user-verified, opted-in contacts:
```json
"trustedContacts": [
  { "name": "Emergency Contact", "phone": "+919876543210", "verified": true }
]
```
Configure `TWOFACTOR_API_KEY`, `TWOFACTOR_SENDER_ID`, and `TWOFACTOR_TEMPLATE_ID` in `.env`. The provider API key remains on the server and must never be embedded in the Android app. Register/approve the entity, sender/header and SOS message template under applicable DLT/TRAI requirements. The current 2Factor public documentation identifies the transactional SMS endpoint as `/API/V1/SMS/SEND` and requires DLT templates; confirm the exact request field names and authentication method for your account with 2Factor before live sending. A successful API submission is not proof of handset delivery; use delivery reports/webhooks.


## Full Android API documentation
See [`API_DOCUMENTATION.md`](./API_DOCUMENTATION.md) for REST request/response examples, Socket.IO events, trusted-contact SMS, Android integration guidance, and the additional WebRTC endpoints/architecture required for actual live audio/video.
