import { Database } from "bun:sqlite";
import bcrypt from "bcryptjs";
import { randomBytes } from "crypto";

interface Entry {
  id: number;
  subject: string;
  text: string;
  timestamp_formatted: string;
  timestamp: number;
}

interface RateLimitEntry {
  count: number;
  resetAt: number;
}

const PORT = 3000;
const DB_PATH = "./data/database.db";

// Session lifetime in milliseconds.
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;

// Login rate limit in milliseconds.
const RATE_WINDOW_MS = 15 * 60 * 1000;

// Max login attempts.
const RATE_MAX_ATTEMPTS = 10;

// Initialise the database.
const db = new Database(DB_PATH);
db.exec("PRAGMA journal_mode = WAL;");
db.exec("PRAGMA foreign_keys = ON;");

// Prepared statements
const statements = {
  getPasswordHash: db.query<{ value: string }, []>(
    `SELECT value FROM config WHERE key = 'password_hash'`
  ),
  insertSession: db.query<void, [string, number, number]>(
    `INSERT INTO session (token, created_at, expires_at) VALUES (?1, ?2, ?3)`
  ),
  getSession: db.query<{ expires_at: number }, [string]>(
    `SELECT expires_at FROM session WHERE token = ?1`
  ),
  deleteSession: db.query<void, [string]>(
    `DELETE FROM session WHERE token = ?1`
  ),
  pruneExpiredSessions: db.query<void, [number]>(
    `DELETE FROM session WHERE expires_at < ?1`
  ),
  getAllEntries: db.query<Entry, []>(
    `SELECT id, subject, text, timestamp_formatted, timestamp
     FROM entry ORDER BY timestamp DESC`
  ),
  insertEntry: db.query<void, [string, string, string, number]>(
    `INSERT INTO entry (subject, text, timestamp_formatted, timestamp)
     VALUES (?1, ?2, ?3, ?4)`
  ),
  deleteAllEntries: db.query<void, []>(
    `DELETE FROM entry`
  ),
};

// Rate limit checking.
const rateLimitMap = new Map<string, RateLimitEntry>();

function checkRateLimit(ip: string): boolean {
  const now = Date.now();
  const entry = rateLimitMap.get(ip);

  if (!entry || now > entry.resetAt) {
    rateLimitMap.set(ip, { count: 1, resetAt: now + RATE_WINDOW_MS });
    return true;
  }

  if (entry.count >= RATE_MAX_ATTEMPTS) {
    return false;
  }

  entry.count++;
  return true;
}

/** Generate a new session token */
function newToken(): string {
  return randomBytes(32).toString("hex");
}

/** Extract session token from a request */
function getTokenFromRequest(req: Request): string | null {
  const cookie = req.headers.get("cookie") ?? "";
  const match = cookie.match(/(?:^|;\s*)session=([a-f0-9]{64})/);
  return match ? match[1] : null;
}

/** Validate a session token */
function validateSession(token: string): boolean {
  const row = statements.getSession.get(token);
  if (!row) return false;
  if (Date.now() > row.expires_at) {
    statements.deleteSession.run(token); // lazy expiry cleanup
    return false;
  }
  return true;
}

/** Unauthorised response builder. */
function unauthorised(): Response {
  return Response.json({ error: "Unauthorised" }, { status: 401 });
}

/** Bad request response builder. */
function badRequest(msg: string): Response {
  return Response.json({ error: msg }, { status: 400 });
}

/** Format a timestamp for display. */
function formatTimestamp(date = new Date()): string {
    const weekday = new Intl.DateTimeFormat("en-GB", { weekday: "short" }).format(date);
    const day = new Intl.DateTimeFormat("en-GB", { day: "2-digit" }).format(date);
    const month = new Intl.DateTimeFormat("en-GB", { month: "long" }).format(date);
    const year = new Intl.DateTimeFormat("en-GB", { year: "numeric" }).format(date);

    const time = new Intl.DateTimeFormat("en-GB", {
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
    }).format(date);

    return `${weekday} ${day} ${month} ${year} at ${time}`;
}

/** Set session cookie builder */
function sessionCookie(token: string): string {
  const maxAge = Math.floor(SESSION_TTL_MS / 1000);
  return `session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}

/** Immediately expire the session cookie */
function clearSessionCookie(): string {
  return `session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`;
}

/** Login route handler */
async function handleLogin(req: Request, clientIp: string): Promise<Response> {
  // Check rate limit
  if (!checkRateLimit(clientIp)) {
    return Response.json(
      { error: "Too many attempts. Try again in 15 minutes." },
      { status: 429 }
    );
  }

  // Parse JSON body
  let body: { password?: unknown };
  try {
    body = await req.json();
  } catch {
    return badRequest("Invalid JSON");
  }

  // Validate password field
  if (typeof body.password !== "string" || body.password.length === 0) {
    return badRequest("password must be a non-empty string");
  }

  // Fetch password hash from DB
  const hashRow = statements.getPasswordHash.get();
  if (!hashRow) {
    console.error("No password hash in DB — run: bun scripts/init-db.ts");
    return Response.json({ error: "Server misconfigured" }, { status: 500 });
  }

  // Compare hashes
  const ok = await bcrypt.compare(body.password, hashRow.value);
  if (!ok) {
    return Response.json({ success: false }, { status: 200 });
  }

  // Prune expired sessions
  statements.pruneExpiredSessions.run(Date.now());

  // Create new session token
  const token = newToken();
  const now = Date.now();
  statements.insertSession.run(token, now, now + SESSION_TTL_MS);

  // Return success with session cookie
  return new Response(JSON.stringify({ success: true }), {
    status: 200,
    headers: {
      "Content-Type": "application/json",
      "Set-Cookie": sessionCookie(token),
    },
  });
}

/** Logout route handler */
function handleLogout(req: Request): Response {
  const token = getTokenFromRequest(req);
  if (token) statements.deleteSession.run(token);

  return new Response(JSON.stringify({ success: true }), {
    status: 200,
    headers: {
      "Content-Type": "application/json",
      "Set-Cookie": clearSessionCookie(),
    },
  });
}

/** Fetch entries route handler. */
function handleGetEntries(req: Request): Response {
  const token = getTokenFromRequest(req);
  if (!token || !validateSession(token)) return unauthorised();

  const entries = statements.getAllEntries.all();
  return Response.json({ entries });
}

/** Create entry route handler. */
async function handlePostEntry(req: Request): Promise<Response> {
  const token = getTokenFromRequest(req);
  if (!token || !validateSession(token)) return unauthorised();

  let body: { subject?: unknown; text?: unknown };
  try {
    body = await req.json();
  } catch {
    return badRequest("Invalid JSON");
  }

  if (typeof body.subject !== "string") {
    return badRequest("subject must be string");
  }
  if (typeof body.text !== "string") {
    return badRequest("text must be a string");
  }

  // Trim and limit lengths
  const subject = body.subject.trim().slice(0, 200);
  const text = body.text.trim().slice(0, 50_000);

  const now = Date.now();
  const formatted = formatTimestamp(new Date(now));

  statements.insertEntry.run(subject, text, formatted, now);
  return Response.json({ success: true }, { status: 201 });
}

/** Delete all entries route handler. */
function handleDeleteEntries(req: Request): Response {
  const token = getTokenFromRequest(req);
  if (!token || !validateSession(token)) return unauthorised();

  statements.deleteAllEntries.run();
  return Response.json({ success: true });
}

// HTML pages to serve.
const HTML_FILES = {
  index: new URL("../public/index.html", import.meta.url),
  diary: new URL("../public/diary.html", import.meta.url),
  newEntry: new URL("../public/new-entry.html", import.meta.url),
} as const;

/** Serve an HTML page with security headers. */
function htmlPage(file: URL): Response {
  return new Response(Bun.file(file), {
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "X-XSS-Protection": "1; mode=block",
    },
  });
}

/** Route handler for incoming requests. */
async function router(req: Request): Promise<Response> {
  const url    = new URL(req.url);
  const path   = url.pathname;
  const method = req.method;

  // Extract IP address for rate limiting. If behind a proxy, use the X-Forwarded-For header.
  const clientIp =
    req.headers.get("x-forwarded-for")?.split(",")[0].trim() ?? "unknown";

  // Serve HTML pages
  if (method === "GET" && path === "/") return htmlPage(HTML_FILES.index);
  if (method === "GET" && path === "/diary") {
    return htmlPage(HTML_FILES.diary);
  }
  if (method === "GET" && path === "/new") return htmlPage(HTML_FILES.newEntry);

  // API endpoints
  if (method === "POST"   && path === "/login")   return handleLogin(req, clientIp);
  if (method === "POST"   && path === "/logout")  return handleLogout(req);
  if (method === "GET"    && path === "/entries") return handleGetEntries(req);
  if (method === "POST"   && path === "/entries") return handlePostEntry(req);
  if (method === "DELETE" && path === "/entries") return handleDeleteEntries(req);

  // Not found.
  return new Response("Not found", { status: 404 });
}

// Start the Bun server.
const server = Bun.serve({ fetch: router, port: PORT });
console.log(`Diary server running on http://localhost:${server.port}`);
console.log("Initialise with:  bun scripts/init-db.ts");
