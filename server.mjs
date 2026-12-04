import "dotenv/config";
import crypto from "node:crypto";
import { createServer } from "node:http";
import express from "express";
import { SignJWT, jwtVerify } from "jose";
import pg from "pg";
import { Server as SocketIOServer } from "socket.io";
import { z } from "zod";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("[server] DATABASE_URL is required");
  process.exit(1);
}

const JWT_SECRET =
  process.env.JWT_SECRET || crypto.randomBytes(32).toString("hex");
const secretKey = new TextEncoder().encode(JWT_SECRET);

const needsSsl =
  DATABASE_URL.includes("sslmode=require") ||
  DATABASE_URL.includes(".render.com");

const pool = new pg.Pool({
  connectionString: DATABASE_URL,
  ssl: needsSsl ? { rejectUnauthorized: false } : undefined,
});

async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username VARCHAR(32) NOT NULL UNIQUE,
      display_name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      recovery_code_hash TEXT NOT NULL,
      public_key TEXT NOT NULL,
      encrypted_key_backup TEXT,
      avatar_color VARCHAR(16) NOT NULL DEFAULT '#69E5C1',
      last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS conversations (
      id SERIAL PRIMARY KEY,
      type VARCHAR(16) NOT NULL DEFAULT 'direct',
      title TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS conversation_members (
      id SERIAL PRIMARY KEY,
      conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (conversation_id, user_id)
    );

    CREATE TABLE IF NOT EXISTS messages (
      id SERIAL PRIMARY KEY,
      conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
      sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      ciphertext TEXT NOT NULL,
      nonce TEXT NOT NULL,
      sender_public_key TEXT NOT NULL,
      encrypted_keys JSONB NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}

function hashSecret(value) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(value, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifySecret(value, stored) {
  const [salt, keyHex] = String(stored || "").split(":");
  if (!salt || !keyHex) return false;
  const expected = Buffer.from(keyHex, "hex");
  const actual = crypto.scryptSync(value, salt, 64);
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}

function generateRecoveryCode() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = crypto.randomBytes(12);
  let raw = "";
  for (let i = 0; i < 12; i++) raw += chars[bytes[i] % chars.length];
  return `WSL-${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`;
}

async function signAuthToken(userId, username) {
  return new SignJWT({ sub: String(userId), username })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime("90d")
    .sign(secretKey);
}

async function verifyAuthToken(token) {
  try {
    const { payload } = await jwtVerify(token, secretKey, { algorithms: ["HS256"] });
    const userId = Number(payload.sub);
    const username = typeof payload.username === "string" ? payload.username : "";
    if (!Number.isInteger(userId) || userId <= 0 || !username) return null;
    return { userId, username };
  } catch {
    return null;
  }
}

function serializeUser(u) {
  return {
    id: u.id,
    username: u.username,
    displayName: u.display_name,
    publicKey: u.public_key,
    avatarColor: u.avatar_color,
    encryptedKeyBackup: u.encrypted_key_backup ?? null,
  };
}

function serializeMessage(m) {
  return {
    id: m.id,
    conversationId: m.conversation_id,
    senderId: m.sender_id,
    ciphertext: m.ciphertext,
    nonce: m.nonce,
    senderPublicKey: m.sender_public_key,
    encryptedKeys: m.encrypted_keys,
    createdAt: m.created_at,
  };
}

const AVATAR_COLORS = ["#69E5C1", "#F4B8A6", "#A9C7FF", "#FFD68A", "#D6C0F7", "#B9E2C2"];
const usernameSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(3, "اسم المستخدم يجب أن يكون 3 أحرف على الأقل")
  .max(32, "اسم المستخدم طويل جداً")
  .regex(/^[a-z0-9_.]+$/, "يسمح فقط بالأحرف الإنجليزية والأرقام والنقطة والشرطة السفلية");

const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

async function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Bearer ")) {
    res.status(401).json({ error: "يرجى تسجيل الدخول أولاً" });
    return;
  }
  const parsed = await verifyAuthToken(header.slice(7).trim());
  if (!parsed) {
    res.status(401).json({ error: "انتهت صلاحية الجلسة، أعد تسجيل الدخول" });
    return;
  }
  req.auth = parsed;
  next();
}

const app = express();
const httpServer = createServer(app);
app.set("trust proxy", 1);

app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", process.env.CORS_ORIGIN || "*");
  res.header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
  res.header(
    "Access-Control-Allow-Headers",
    "Content-Type, Authorization, X-Wasel-Proxy, X-Wasel-Target",
  );
  if (req.method === "OPTIONS") {
    res.sendStatus(204);
    return;
  }
  next();
});

app.use(express.json({ limit: "2mb" }));

app.get("/", (_req, res) => {
  res.json({ ok: true, service: "Wasel Chat Cloud Server" });
});

app.get("/api/ping", (_req, res) => {
  res.json({ ok: true, service: "waselchat", time: Date.now() });
});

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, timestamp: Date.now() });
});

// --- مسارات المصادقة واسترداد الحساب ---
app.post("/api/auth/register", wrap(async (req, res) => {
  const schema = z.object({
    username: usernameSchema,
    password: z.string().min(6, "كلمة المرور يجب أن تكون 6 أحرف على الأقل"),
    displayName: z.string().trim().min(1).max(60).optional(),
    publicKey: z.string().min(16, "مفتاح التشفير الطرفي مطلوب"),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? "بيانات غير صالحة" });
    return;
  }

  const { username, password, displayName, publicKey } = parsed.data;
  const existing = await pool.query("SELECT id FROM users WHERE username = $1 LIMIT 1", [username]);
  if (existing.rows.length > 0) {
    res.status(409).json({ error: "اسم المستخدم محجوز بالفعل" });
    return;
  }

  const recoveryCode = generateRecoveryCode();
  const color = AVATAR_COLORS[Math.floor(Math.random() * AVATAR_COLORS.length)];
  const { rows } = await pool.query(
    `INSERT INTO users (username, display_name, password_hash, recovery_code_hash, public_key, avatar_color)
     VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
    [username, displayName || username, hashSecret(password), hashSecret(recoveryCode), publicKey, color],
  );

  const user = rows[0];
  const token = await signAuthToken(user.id, user.username);
  res.status(201).json({ token, user: serializeUser(user), recoveryCode });
}));

app.post("/api/auth/login", wrap(async (req, res) => {
  const schema = z.object({
    username: usernameSchema,
    password: z.string().min(1, "كلمة المرور مطلوبة"),
    publicKey: z.string().min(16).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? "بيانات غير صالحة" });
    return;
  }

  const { username, password, publicKey } = parsed.data;
  const { rows } = await pool.query("SELECT * FROM users WHERE username = $1 LIMIT 1", [username]);
  let user = rows[0];
  if (!user || !verifySecret(password, user.password_hash)) {
    res.status(401).json({ error: "اسم المستخدم أو كلمة المرور غير صحيحة" });
    return;
  }

  if (publicKey && publicKey !== user.public_key && !user.encrypted_key_backup) {
    const upd = await pool.query(
      "UPDATE users SET public_key = $1, last_seen_at = NOW() WHERE id = $2 RETURNING *",
      [publicKey, user.id],
    );
    user = upd.rows[0];
  }

  const token = await signAuthToken(user.id, user.username);
  res.json({ token, user: serializeUser(user) });
}));

app.post("/api/auth/reset-password", wrap(async (req, res) => {
  const schema = z.object({
    username: usernameSchema,
    recoveryCode: z.string().min(8, "رمز الاسترداد غير صالح"),
    newPassword: z.string().min(6, "كلمة المرور الجديدة يجب أن تكون 6 أحرف على الأقل"),
    publicKey: z.string().min(16).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? "بيانات غير صالحة" });
    return;
  }

  const { username, recoveryCode, newPassword, publicKey } = parsed.data;
  const { rows } = await pool.query("SELECT * FROM users WHERE username = $1 LIMIT 1", [username]);
  const user = rows[0];
  if (!user || !verifySecret(recoveryCode.trim().toUpperCase(), user.recovery_code_hash)) {
    res.status(401).json({ error: "اسم المستخدم أو رمز الاسترداد غير صحيح" });
    return;
  }

  const newRecoveryCode = generateRecoveryCode();
  const nextPubKey = publicKey && !user.encrypted_key_backup ? publicKey : user.public_key;
  const upd = await pool.query(
    `UPDATE users SET password_hash = $1, recovery_code_hash = $2, public_key = $3, last_seen_at = NOW()
     WHERE id = $4 RETURNING *`,
    [hashSecret(newPassword), hashSecret(newRecoveryCode), nextPubKey, user.id],
  );

  const updated = upd.rows[0];
  const token = await signAuthToken(updated.id, updated.username);
  res.json({ token, user: serializeUser(updated), newRecoveryCode });
}));

app.post("/api/auth/backup-key", requireAuth, wrap(async (req, res) => {
  const schema = z.object({
    encryptedKeyBackup: z.string().min(16),
    publicKey: z.string().min(16).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "بيانات النسخ الاحتياطي غير صالحة" });
    return;
  }

  await pool.query(
    `UPDATE users SET encrypted_key_backup = $1, public_key = COALESCE($2, public_key) WHERE id = $3`,
    [parsed.data.encryptedKeyBackup, parsed.data.publicKey ?? null, req.auth.userId],
  );
  res.json({ ok: true });
}));

app.get("/api/auth/me", requireAuth, wrap(async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM users WHERE id = $1 LIMIT 1", [req.auth.userId]);
  if (!rows[0]) {
    res.status(404).json({ error: "المستخدم غير موجود" });
    return;
  }
  res.json({ user: serializeUser(rows[0]) });
}));

app.patch("/api/auth/profile", requireAuth, wrap(async (req, res) => {
  const schema = z.object({ displayName: z.string().trim().min(1).max(60) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "الاسم غير صالح" });
    return;
  }
  const { rows } = await pool.query(
    "UPDATE users SET display_name = $1 WHERE id = $2 RETURNING *",
    [parsed.data.displayName, req.auth.userId],
  );
  res.json({ user: serializeUser(rows[0]) });
}));

// --- Socket.io للحضور والكتابة والرسائل الفورية ---
const onlineSockets = new Map();
const isUserOnline = (userId) => (onlineSockets.get(userId)?.size ?? 0) > 0;

const io = new SocketIOServer(httpServer, {
  cors: { origin: process.env.CORS_ORIGIN || "*", methods: ["GET", "POST"] },
  transports: ["websocket", "polling"],
});

io.use(async (socket, next) => {
  const token = typeof socket.handshake.auth?.token === "string" ? socket.handshake.auth.token : "";
  const auth = await verifyAuthToken(token);
  if (!auth) return next(new Error("Unauthorized"));
  socket.data.userId = auth.userId;
  next();
});

io.on("connection", (socket) => {
  const userId = socket.data.userId;
  const set = onlineSockets.get(userId) ?? new Set();
  const wasOffline = set.size === 0;
  set.add(socket.id);
  onlineSockets.set(userId, set);
  socket.join(`user:${userId}`);
  if (wasOffline) io.emit("presence:update", { userId, online: true });

  socket.on("typing:update", async (payload) => {
    if (!payload || typeof payload.conversationId !== "number") return;
    const { rows } = await pool.query(
      "SELECT user_id FROM conversation_members WHERE conversation_id = $1",
      [payload.conversationId],
    );
    if (!rows.some((r) => r.user_id === userId)) return;
    for (const r of rows) {
      if (r.user_id !== userId) {
        io.to(`user:${r.user_id}`).emit("typing:update", {
          conversationId: payload.conversationId,
          userId,
          typing: Boolean(payload.typing),
        });
      }
    }
  });

  socket.on("disconnect", async () => {
    const current = onlineSockets.get(userId);
    if (current) {
      current.delete(socket.id);
      if (current.size === 0) {
        onlineSockets.delete(userId);
        await pool.query("UPDATE users SET last_seen_at = NOW() WHERE id = $1", [userId]).catch(() => {});
        io.emit("presence:update", { userId, online: false });
      }
    }
  });
});

// --- مسارات المستخدمين والمحادثات والرسائل المشفرة ---
app.get("/api/users/search", requireAuth, wrap(async (req, res) => {
  const q = typeof req.query.q === "string" ? req.query.q.trim() : "";
  const me = req.auth.userId;
  const { rows } = q
    ? await pool.query(
        `SELECT id, username, display_name, public_key, avatar_color, last_seen_at
         FROM users WHERE id <> $1 AND (username ILIKE $2 OR display_name ILIKE $2) LIMIT 30`,
        [me, `%${q}%`],
      )
    : await pool.query(
        `SELECT id, username, display_name, public_key, avatar_color, last_seen_at
         FROM users WHERE id <> $1 LIMIT 30`,
        [me],
      );

  res.json({
    users: rows.map((u) => ({
      id: u.id,
      username: u.username,
      displayName: u.display_name,
      publicKey: u.public_key,
      avatarColor: u.avatar_color,
      lastSeenAt: u.last_seen_at,
      online: isUserOnline(u.id),
    })),
  });
}));

app.get("/api/chats", requireAuth, wrap(async (req, res) => {
  const me = req.auth.userId;
  const convRes = await pool.query(
    `SELECT c.* FROM conversations c
     INNER JOIN conversation_members cm ON cm.conversation_id = c.id
     WHERE cm.user_id = $1 ORDER BY c.updated_at DESC`,
    [me],
  );
  if (convRes.rows.length === 0) {
    res.json({ chats: [] });
    return;
  }

  const convIds = convRes.rows.map((c) => c.id);
  const memRes = await pool.query(
    `SELECT cm.conversation_id, u.id, u.username, u.display_name, u.public_key, u.avatar_color
     FROM conversation_members cm
     INNER JOIN users u ON u.id = cm.user_id
     WHERE cm.conversation_id = ANY($1::int[])`,
    [convIds],
  );

  const chats = await Promise.all(
    convRes.rows.map(async (conv) => {
      const members = memRes.rows
        .filter((m) => m.conversation_id === conv.id)
        .map((m) => ({
          id: m.id,
          username: m.username,
          displayName: m.display_name,
          publicKey: m.public_key,
          avatarColor: m.avatar_color,
          online: isUserOnline(m.id),
        }));

      const lastMsgRes = await pool.query(
        "SELECT * FROM messages WHERE conversation_id = $1 ORDER BY id DESC LIMIT 1",
        [conv.id],
      );

      return {
        id: conv.id,
        type: conv.type,
        title: conv.title,
        updatedAt: conv.updated_at,
        members,
        lastMessage: lastMsgRes.rows[0] ? serializeMessage(lastMsgRes.rows[0]) : null,
      };
    }),
  );

  res.json({ chats });
}));

app.post("/api/chats/direct", requireAuth, wrap(async (req, res) => {
  const schema = z.object({ targetUserId: z.number().int().positive() });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "معرف المستخدم غير صالح" });
    return;
  }

  const me = req.auth.userId;
  const targetId = parsed.data.targetUserId;
  if (me === targetId) {
    res.status(400).json({ error: "لا يمكنك بدء محادثة مع نفسك" });
    return;
  }

  const targetRes = await pool.query("SELECT id FROM users WHERE id = $1 LIMIT 1", [targetId]);
  if (targetRes.rows.length === 0) {
    res.status(404).json({ error: "المستخدم غير موجود" });
    return;
  }

  const existing = await pool.query(
    `SELECT c.id FROM conversations c
     INNER JOIN conversation_members cm1 ON cm1.conversation_id = c.id AND cm1.user_id = $1
     INNER JOIN conversation_members cm2 ON cm2.conversation_id = c.id AND cm2.user_id = $2
     WHERE c.type = 'direct' LIMIT 1`,
    [me, targetId],
  );
  if (existing.rows[0]) {
    res.json({ conversationId: existing.rows[0].id });
    return;
  }

  const created = await pool.query(
    "INSERT INTO conversations (type) VALUES ('direct') RETURNING id",
  );
  const convId = created.rows[0].id;
  await pool.query(
    "INSERT INTO conversation_members (conversation_id, user_id) VALUES ($1, $2), ($1, $3)",
    [convId, me, targetId],
  );
  res.status(201).json({ conversationId: convId });
}));

app.get("/api/chats/:id", requireAuth, wrap(async (req, res) => {
  const convId = Number(req.params.id);
  const me = req.auth.userId;
  if (!Number.isInteger(convId) || convId <= 0) {
    res.status(400).json({ error: "معرف المحادثة غير صالح" });
    return;
  }

  const memRes = await pool.query(
    `SELECT u.id, u.username, u.display_name, u.public_key, u.avatar_color
     FROM conversation_members cm
     INNER JOIN users u ON u.id = cm.user_id
     WHERE cm.conversation_id = $1`,
    [convId],
  );
  if (!memRes.rows.some((m) => m.id === me)) {
    res.status(403).json({ error: "غير مصرح لك بالوصول لهذه المحادثة" });
    return;
  }

  const msgRes = await pool.query(
    "SELECT * FROM messages WHERE conversation_id = $1 ORDER BY id ASC LIMIT 100",
    [convId],
  );

  res.json({
    chat: {
      id: convId,
      members: memRes.rows.map((m) => ({
        id: m.id,
        username: m.username,
        displayName: m.display_name,
        publicKey: m.public_key,
        avatarColor: m.avatar_color,
        online: isUserOnline(m.id),
      })),
    },
    messages: msgRes.rows.map(serializeMessage),
  });
}));

app.post("/api/chats/:id/messages", requireAuth, wrap(async (req, res) => {
  const convId = Number(req.params.id);
  const me = req.auth.userId;
  if (!Number.isInteger(convId) || convId <= 0) {
    res.status(400).json({ error: "معرف المحادثة غير صالح" });
    return;
  }

  const schema = z.object({
    ciphertext: z.string().min(4),
    nonce: z.string().min(8),
    senderPublicKey: z.string().min(16),
    encryptedKeys: z.record(z.string(), z.object({ nonce: z.string().min(8), key: z.string().min(8) })),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "صيغة الرسالة المشفرة غير صالحة" });
    return;
  }

  const memRes = await pool.query(
    "SELECT user_id FROM conversation_members WHERE conversation_id = $1",
    [convId],
  );
  if (!memRes.rows.some((m) => m.user_id === me)) {
    res.status(403).json({ error: "غير مصرح لك بالإرسال في هذه المحادثة" });
    return;
  }

  const ins = await pool.query(
    `INSERT INTO messages (conversation_id, sender_id, ciphertext, nonce, sender_public_key, encrypted_keys)
     VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
    [
      convId,
      me,
      parsed.data.ciphertext,
      parsed.data.nonce,
      parsed.data.senderPublicKey,
      JSON.stringify(parsed.data.encryptedKeys),
    ],
  );
  await pool.query("UPDATE conversations SET updated_at = NOW() WHERE id = $1", [convId]);

  const saved = serializeMessage(ins.rows[0]);
  for (const m of memRes.rows) {
    io.to(`user:${m.user_id}`).emit("message:new", saved);
  }
  res.status(201).json({ message: saved });
}));

app.use((err, _req, res, _next) => {
  console.error("[server] unhandled error:", err?.message || "unknown");
  res.status(500).json({ error: "حدث خطأ داخلي في الخادم" });
});

const port = Number(process.env.PORT || 3000);
initDatabase()
  .then(() => {
    httpServer.listen(port, "0.0.0.0", () => {
      console.log(`[server-waselchat] listening on 0.0.0.0:${port}`);
    });
  })
  .catch((err) => {
    console.error("[server] database init failed:", err);
    process.exit(1);
  });
