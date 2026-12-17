SAFE INDIA - MYSQL INTEGRATION CANDIDATE

Contents:
  server.js             Updated API using MySQL instead of the in-memory incident Map
  config/database.js    mysql2/promise connection pool

IMPORTANT
- Do not overwrite the live server.js until the separate-port test succeeds.
- This candidate expects the six existing tables in database `safe`.
- It does not recreate or modify the database schema.
- It requires DB_HOST, DB_PORT, DB_NAME, DB_USER, DB_PASSWORD,
  DB_CONNECTION_LIMIT, and DEVICE_API_KEY in the existing .env.
- DEVICE_API_KEY must be a strong secret; the old development fallback is rejected.

Suggested safe test on the server (after uploading and extracting this folder):
1. From the existing application root, extract this folder so it is named
   safe-india-mysql-integration.
2. Run: PORT=3001 HOST=127.0.0.1 node safe-india-mysql-integration/server.js
   This uses the existing root .env because dotenv loads from the current directory.
3. In another SSH session run:
   curl -i http://127.0.0.1:3001/api/health
   Expected: HTTP 200 and mode=mysql, database=connected.
4. Stop the test process with Ctrl+C. Do not stop the existing PM2 process.

Only after the separate-port test passes should the candidate be reviewed and
copied into the live application. Keep the pre-integration backup.

This candidate has passed Node.js syntax checks in the preparation environment;
it has not yet been run against the production host or live API clients.
