# Safe India — Android App API & Live Audio/Video Integration Guide

Version: 1.1  
Purpose: Controlled prototype integration guide  
Backend: Node.js + Express + Socket.IO  
Map: Leaflet + MapTiler raster maps (OpenStreetMap contributors)
SMS: 2Factor adapter (account-specific request verification required)  
Live media: WebRTC using a media server such as LiveKit (recommended integration path)

> Safety boundary: This is a prototype specification, not a certified emergency-response service. Test only with consenting participants. Do not record or stream covertly. Police integration is not included.

## 1. System architecture

```text
Safe India Android App
  ├─ SOS trigger: manual / shake / voice phrase
  ├─ Location: Android Fused Location Provider
  ├─ Audio/video: CameraX + microphone permission + WebRTC SDK
  └─ HTTPS API calls
        |
        v
Safe India API (Node.js)
  ├─ Incident and location REST endpoints
  ├─ Trusted-contact SMS via 2Factor
  ├─ WebSocket/Socket.IO dashboard events
  ├─ Short-lived WebRTC access-token endpoint [to implement]
  └─ Private incident metadata
        |
        +----> PostgreSQL (recommended; current starter uses memory)
        +----> Private object storage for uploaded evidence
        +----> WebRTC media server (LiveKit / equivalent)
                      |
                      +---- Volunteer Dashboard: authorised live viewer
```

**Important:** Socket.IO sends incident metadata and event notifications; it does not carry live camera/microphone media. For low-latency live audio/video, use WebRTC and a dedicated media server. The current starter supports recorded audio/video file upload only. Live streaming requires the additional WebRTC server and token endpoint described below.

## 2. Base URL and authentication

Local development:
- Dashboard/API: `http://<SERVER-LAN-IP>:3000`
- Android device and dashboard must reach the same server.
- Use HTTPS for any network outside a trusted isolated test LAN. Do not send API keys over public plain HTTP.

Device write requests:
- Header: `X-API-Key: <DEVICE_API_KEY>`
- Content-Type: `application/json` except multipart media uploads.

The shared device API key is suitable only for a closed prototype. Production must use per-user/device authentication, short-lived access tokens, rotation, rate limits, audit logs and role-based access control.

Operator dashboard:
- Configure `OPERATOR_USERNAME`, a bcrypt `OPERATOR_PASSWORD_HASH`, and a random `SESSION_SECRET` of at least 32 bytes.
- `POST /api/operator/login` starts an HTTP-only, same-site session; `POST /api/operator/logout` ends it.
- Dashboard pages, incident reads and actions, uploaded media, and Socket.IO connections require an operator session.
- Map tile configuration is returned only to an authenticated operator; `MAPTILER_API_KEY` must be restricted to the dashboard domain in MapTiler Cloud.
- Device write routes continue to use `X-API-Key` separately.
- Sessions are in process memory for this prototype and are cleared on restart. Do not use multiple PM2 workers or treat this as production-ready.

## 3. REST API endpoints

### 3.1 Health check

`GET /api/health`

Response:
```json
{
  "ok": true,
  "service": "Safe India API",
  "mode": "demo",
  "time": "2026-12-17T10:00:00.000Z"
}
```

### 3.2 Create SOS incident

`POST /api/incidents`

Headers:
```http
X-API-Key: <DEVICE_API_KEY>
Content-Type: application/json
```

Request:
```json
{
  "name": "Demo User",
  "phone": "+919876543210",
  "latitude": 23.6686,
  "longitude": 87.6963,
  "accuracy": 12.5,
  "address": "Optional reverse-geocoded address",
  "triggerType": "shake",
  "consent": true,
  "trustedContacts": [
    {
      "name": "Emergency Contact",
      "phone": "+919876543210",
      "verified": true
    }
  ]
}
```

Rules:
- `latitude` and `longitude` must be the actual location fix from Android.
- `consent` must be true after the user has been informed about location and evidence processing.
- Include only trusted contacts whose numbers have been verified and whose owners have opted in.
- Address is optional. The backend must not fabricate an address; reverse-geocode coordinates with a provider if a readable address is required.

Response `201`:
```json
{
  "incident": {
    "id": "SI-20261217-ABC123",
    "name": "Demo User",
    "phone": "+919876543210",
    "latitude": 23.6686,
    "longitude": 87.6963,
    "accuracy": 12.5,
    "triggerType": "shake",
    "status": "active",
    "createdAt": "2026-12-17T10:00:00.000Z",
    "media": [],
    "sms": []
  }
}
```

Save `incident.id` in the active incident session. Use it for subsequent location, evidence, and SMS requests.

### 3.3 Update current location

`POST /api/incidents/{incidentId}/location`

Request:
```json
{
  "latitude": 23.6687,
  "longitude": 87.6964,
  "accuracy": 8.0,
  "address": "Optional updated reverse-geocoded address"
}
```

Send periodic updates only while an incident is active and location permission is available. Choose a battery-aware interval and clearly show location sharing to the user.

### 3.4 Upload recorded evidence file

`POST /api/incidents/{incidentId}/media`

- Header: `X-API-Key`
- Body: `multipart/form-data`
- File field name: `file`
- Accepted MIME prefixes: `audio/` or `video/`

This endpoint uploads a completed recording/clip. It is not a live stream.

### 3.5 Notify trusted contacts using 2Factor

`POST /api/incidents/{incidentId}/notify-contacts`

The API uses server-side environment variables:
- `TWOFACTOR_API_KEY`
- `TWOFACTOR_SMS_URL`
- `TWOFACTOR_SENDER_ID`
- `TWOFACTOR_TEMPLATE_ID`

The trusted contact list must have been verified and stored with the incident. Confirm the precise API request schema, authentication header, DLT sender and approved template against your 2Factor account before live SMS. API acceptance is not the same as handset delivery; use delivery reports/webhooks.

Each response is marked `submitted` only when the HTTP response succeeds and 2Factor returns an explicit recognized success status. Failure details, HTTP status, and provider response are saved in the incident and shown in the operator dashboard. Configure each `.env` entry as `NAME=value`; use the 2Factor API key from its dashboard, not the device API key.

### 3.6 Read incidents

- `GET /api/incidents`
- `GET /api/incidents/{incidentId}`

Both incident read routes require an authenticated operator session.

### 3.7 Acknowledge and close

- `POST /api/incidents/{incidentId}/acknowledge`
- `POST /api/incidents/{incidentId}/close`

These dashboard actions require an authenticated operator session. They do not yet provide per-user roles or an audit trail.

## 4. Real-time dashboard events

Connect to Socket.IO at the API origin.

Events:
- `incident:created` — new SOS created
- `incident:location` — GPS position updated
- `incident:media` — evidence file uploaded
- `incident:updated` — incident status changed
- `incident:sms` — SMS submission results

These events carry metadata and media URLs only. They do not transmit live audio/video.

## 5. Live audio/video — WebRTC integration

### Recommended approach

Use a dedicated WebRTC media server, for example LiveKit (self-hosted or managed). The Android application publishes camera/microphone tracks to a private incident room. The volunteer dashboard subscribes as an authorised viewer.

Room naming:
`safe-india-{incidentId}`

Suggested participant roles:
- `victim-publisher`: can publish camera/microphone tracks.
- `volunteer-viewer`: can subscribe only; cannot publish.
- `supervisor-viewer`: can subscribe and manage incident permissions.

### Required backend endpoint to implement

`POST /api/incidents/{incidentId}/live-session`

Authenticated Android request. The backend must:
1. Confirm the incident exists and is active.
2. Verify the caller is the incident owner/device.
3. Create or reuse the private room `safe-india-{incidentId}`.
4. Generate a short-lived publisher token restricted to that room and publishing permissions.
5. Return the media server URL, room name and token.
6. Never expose the LiveKit API secret to Android or dashboard JavaScript.

Example response shape:
```json
{
  "provider": "livekit",
  "serverUrl": "wss://YOUR-MEDIA-HOST",
  "roomName": "safe-india-SI-20261217-ABC123",
  "participantName": "victim-publisher",
  "token": "<SHORT_LIVED_SIGNED_TOKEN>",
  "expiresAt": "2026-12-17T10:10:00.000Z"
}
```

### Required dashboard endpoint to implement

`POST /api/incidents/{incidentId}/viewer-session`

Authenticated volunteer operator request. The server verifies role and assignment, then returns a short-lived token restricted to subscribe-only permissions. Do not return a publisher token to the dashboard.

### Android client flow

1. Ask for and explain camera and microphone permissions before an emergency occurs; ask again if permissions are missing.
2. When SOS activates, create the incident and obtain its ID.
3. Call `/live-session` for a short-lived publisher token.
4. Join the WebRTC room and publish the permitted tracks.
5. Show a clear, persistent recording/streaming indicator and an immediate stop control.
6. If the app loses network, retry safely and keep sending GPS updates when possible.
7. Stop publishing when the user cancels, the incident is closed, or the session expires.

Android background camera/microphone access is restricted by OS version and foreground-service rules. A live feed cannot be guaranteed from every locked-screen/background state. Do not attempt covert recording or bypass OS permission indicators.

### Dashboard flow

1. Receive `incident:created` and place the real GPS pin on the map.
2. Operator selects the incident and is authorised by the backend.
3. Dashboard calls `/viewer-session`.
4. Dashboard connects to the WebRTC room and subscribes to audio/video tracks.
5. Show connection state, stream start time and operator identity.
6. Log access and disconnect when the incident is closed or viewer permission expires.

## 6. Android permission and implementation checklist

Likely Android permissions/features (final manifest depends on target SDK and architecture):
- `ACCESS_COARSE_LOCATION`
- `ACCESS_FINE_LOCATION`
- `RECORD_AUDIO`
- `CAMERA`
- `INTERNET`
- Foreground-service permissions/types required by the target Android version for location and camera/microphone use.

Use Android's Fused Location Provider for location. Use CameraX for camera access and a supported WebRTC SDK for live media. Shake detection should use the accelerometer with debounce, sensitivity settings and cancellation protection. Voice trigger should use an on-device keyword model where feasible; microphone listening must be clearly disclosed and implemented within Android background execution rules.

## 7. Security, privacy and reliability requirements before a real pilot

- HTTPS/TLS everywhere beyond isolated local testing.
- Per-user/device authentication; no shared static key in a distributed app.
- Multi-user role-based dashboard access, audit trails and short-lived viewer tokens.
- Private media storage; signed, expiring playback URLs.
- Encryption in transit and at rest.
- Consent records, visible recording indicator and stop control.
- Access logs for every live stream and evidence playback.
- Configurable retention/deletion; minimise collection.
- SMS delivery callbacks and retry policy with duplicate prevention.
- GPS accuracy, timestamp and stale-location indicator on map.
- Network loss and battery-drain testing.
- False-trigger cancellation and accidental activation safeguards.
- Formal approvals and tested processes before police escalation.

## 8. What is included in the current starter ZIP

Included:
- Node/Express demo API.
- In-memory incident store.
- Incident creation and GPS update endpoints.
- Audio/video file upload endpoint.
- Socket.IO incident events.
- Leaflet dashboard with map pins and uploaded-file playback.
- 2Factor SMS adapter scaffold and `.env` configuration.

Not yet included:
- LiveKit/WebRTC server deployment.
- `/live-session` and `/viewer-session` token endpoints.
- Android Kotlin client implementation.
- Persistent session and incident stores, operator RBAC/audit trails, and secure private object storage.
- SMS DLT approval/account-specific payload validation.

**Do not describe the current starter as supporting live video yet.** Live media requires the additional WebRTC work above.
