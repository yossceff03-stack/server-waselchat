import "dotenv/config";
import crypto from "node:crypto";
import fs from "node:fs";
import { createServer } from "node:http";
import os from "node:os";
import path from "node:path";
import express from "express";
import { SignJWT, jwtVerify } from "jose";
import pg from "pg";
import { Server as SocketIOServer } from "socket.io";
import { z } from "zod";

const DATABASE_URL = process.env.DATABASE_URL || "";
const JWT_SECRET = process.env.JWT_SECRET || "wasel-local-dev-secret-change-in-prod";
const secretKey = new TextEncoder().encode(JWT_SECRET);
const THREE_DAYS_MS = 3 * 24 * 60 * 60 * 1000;

let pool = null;
const DATA_FILE = path.resolve(process.cwd(), "data.json");
let localStore = {
  seq: { users: 1, conversations: 1, messages: 1 },
  users: [],
  conversations: [],
  members: [],
  messages: [],
  media: [],
  blocks: [],
};

function saveLocalStore() {
  fs.writeFileSync(DATA_FILE, JSON.stringify(localStore, null, 2));
}

async function cleanupExpiredServerData() {
  try {
    if (pool) {
      await pool.query("DELETE FROM messages WHERE created_at < NOW() - INTERVAL '3 days'");
      await pool.query("DELETE FROM media_blobs WHERE created_at < NOW() - INTERVAL '3 days'");
    } else {
      const cutoff = Date.now() - THREE_DAYS_MS;
      const beforeMsgs = localStore.messages.length;
      const beforeMedia = localStore.media.length;
      localStore.messages = localStore.messages.filter((m) => new Date(m.created_at).getTime() >= cutoff);
      localStore.media = localStore.media.filter((m) => new Date(m.created_at).getTime() >= cutoff);
      if (localStore.messages.length !== beforeMsgs || localStore.media.length !== beforeMedia) {
        saveLocalStore();
      }
    }
  } catch (err) {
    console.error("[cleanup] error:", err?.message || "failed");
  }
}

async function initStorage() {
  if (DATABASE_URL) {
    const needsSsl = DATABASE_URL.includes("sslmode=require") || DATABASE_URL.includes(".render.com");
    pool = new pg.Pool({
      connectionString: DATABASE_URL,
      ssl: needsSsl ? { rejectUnauthorized: false } : undefined,
    });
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
        show_online BOOLEAN NOT NULL DEFAULT TRUE,
        show_read_receipts BOOLEAN NOT NULL DEFAULT TRUE,
        last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      ALTER TABLE users ADD COLUMN IF NOT EXISTS show_online BOOLEAN NOT NULL DEFAULT TRUE;
      ALTER TABLE users ADD COLUMN IF NOT EXISTS show_read_receipts BOOLEAN NOT NULL DEFAULT TRUE;
      CREATE TABLE IF NOT EXISTS user_blocks (
        blocker_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        blocked_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (blocker_id, blocked_id)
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
        client_msg_id VARCHAR(64),
        msg_type VARCHAR(16) NOT NULL DEFAULT 'text',
        media_id VARCHAR(64),
        ciphertext TEXT NOT NULL,
        nonce TEXT NOT NULL,
        sender_public_key TEXT NOT NULL,
        encrypted_keys JSONB NOT NULL,
        delivered_at TIMESTAMPTZ,
        read_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      ALTER TABLE messages ADD COLUMN IF NOT EXISTS client_msg_id VARCHAR(64);
      ALTER TABLE messages ADD COLUMN IF NOT EXISTS msg_type VARCHAR(16) NOT NULL DEFAULT 'text';
      ALTER TABLE messages ADD COLUMN IF NOT EXISTS media_id VARCHAR(64);
      ALTER TABLE messages ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ;
      ALTER TABLE messages ADD COLUMN IF NOT EXISTS read_at TIMESTAMPTZ;
      CREATE TABLE IF NOT EXISTS media_blobs (
        id VARCHAR(64) PRIMARY KEY,
        uploader_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        conversation_id INTEGER,
        mime_type TEXT NOT NULL,
        file_name TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        ciphertext TEXT NOT NULL,
        nonce TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      ALTER TABLE media_blobs ADD COLUMN IF NOT EXISTS conversation_id INTEGER;
    `);
    await cleanupExpiredServerData();
    setInterval(() => void cleanupExpiredServerData(), 60 * 60 * 1000);
    console.log("[storage] PostgreSQL active (3-day auto-cleanup enabled)");
    return;
  }

  if (fs.existsSync(DATA_FILE)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
      localStore = { media: [], blocks: [], ...parsed };
    } catch {
      saveLocalStore();
    }
  } else {
    saveLocalStore();
  }
  await cleanupExpiredServerData();
  setInterval(() => void cleanupExpiredServerData(), 60 * 60 * 1000);
  console.log("[storage] Local mode active (data.json, 3-day auto-cleanup enabled)");
}

const db = {
  async findUserByUsername(username) {
    if (pool) {
      const { rows } = await pool.query("SELECT * FROM users WHERE username = $1 LIMIT 1", [username]);
      return rows[0] || null;
    }
    return localStore.users.find((u) => u.username === username) || null;
  },
  async findUserById(id) {
    if (pool) {
      const { rows } = await pool.query("SELECT * FROM users WHERE id = $1 LIMIT 1", [id]);
      return rows[0] || null;
    }
    return localStore.users.find((u) => u.id === id) || null;
  },
  async createUser({ username, displayName, passwordHash, recoveryCodeHash, publicKey, avatarColor }) {
    if (pool) {
      const { rows } = await pool.query(
        `INSERT INTO users (username, display_name, password_hash, recovery_code_hash, public_key, avatar_color)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
        [username, displayName, passwordHash, recoveryCodeHash, publicKey, avatarColor],
      );
      return rows[0];
    }
    const now = new Date().toISOString();
    const user = {
      id: localStore.seq.users++,
      username,
      display_name: displayName,
      password_hash: passwordHash,
      recovery_code_hash: recoveryCodeHash,
      public_key: publicKey,
      encrypted_key_backup: null,
      avatar_color: avatarColor,
      show_online: true,
      show_read_receipts: true,
      last_seen_at: now,
      created_at: now,
    };
    localStore.users.push(user);
    saveLocalStore();
    return user;
  },
  async updateUserOnLogin(id, publicKey) {
    if (pool) {
      const { rows } = await pool.query(
        "UPDATE users SET public_key = $1, last_seen_at = NOW() WHERE id = $2 RETURNING *",
        [publicKey, id],
      );
      return rows[0];
    }
    const u = localStore.users.find((x) => x.id === id);
    if (u) { u.public_key = publicKey; u.last_seen_at = new Date().toISOString(); saveLocalStore(); }
    return u;
  },
  async updateUserResetPassword(id, { passwordHash, recoveryCodeHash, publicKey }) {
    if (pool) {
      const { rows } = await pool.query(
        `UPDATE users SET password_hash = $1, recovery_code_hash = $2, public_key = $3, last_seen_at = NOW()
         WHERE id = $4 RETURNING *`,
        [passwordHash, recoveryCodeHash, publicKey, id],
      );
      return rows[0];
    }
    const u = localStore.users.find((x) => x.id === id);
    if (u) {
      u.password_hash = passwordHash;
      u.recovery_code_hash = recoveryCodeHash;
      u.public_key = publicKey;
      u.last_seen_at = new Date().toISOString();
      saveLocalStore();
    }
    return u;
  },
  async updateUserBackupKey(id, { encryptedKeyBackup, publicKey }) {
    if (pool) {
      await pool.query(
        "UPDATE users SET encrypted_key_backup = $1, public_key = COALESCE($2, public_key) WHERE id = $3",
        [encryptedKeyBackup, publicKey ?? null, id],
      );
      return;
    }
    const u = localStore.users.find((x) => x.id === id);
    if (u) { u.encrypted_key_backup = encryptedKeyBackup; if (publicKey) u.public_key = publicKey; saveLocalStore(); }
  },
  async updateUserSettings(id, patch) {
    if (pool) {
      const { rows } = await pool.query(
        `UPDATE users SET
           display_name = COALESCE($1, display_name),
           show_online = COALESCE($2, show_online),
           show_read_receipts = COALESCE($3, show_read_receipts)
         WHERE id = $4 RETURNING *`,
        [patch.displayName ?? null, patch.showOnline ?? null, patch.showReadReceipts ?? null, id],
      );
      return rows[0];
    }
    const u = localStore.users.find((x) => x.id === id);
    if (u) {
      if (patch.displayName !== undefined) u.display_name = patch.displayName;
      if (patch.showOnline !== undefined) u.show_online = patch.showOnline;
      if (patch.showReadReceipts !== undefined) u.show_read_receipts = patch.showReadReceipts;
      saveLocalStore();
    }
    return u;
  },
  async updatePasswordHash(id, passwordHash) {
    if (pool) {
      await pool.query("UPDATE users SET password_hash = $1 WHERE id = $2", [passwordHash, id]);
      return;
    }
    const u = localStore.users.find((x) => x.id === id);
    if (u) { u.password_hash = passwordHash; saveLocalStore(); }
  },
  async touchLastSeen(id) {
    if (pool) {
      await pool.query("UPDATE users SET last_seen_at = NOW() WHERE id = $1", [id]).catch(() => {});
      return;
    }
    const u = localStore.users.find((x) => x.id === id);
    if (u) { u.last_seen_at = new Date().toISOString(); saveLocalStore(); }
  },
  async isBlocked(a, b) {
    if (pool) {
      const { rows } = await pool.query(
        "SELECT 1 FROM user_blocks WHERE (blocker_id = $1 AND blocked_id = $2) OR (blocker_id = $2 AND blocked_id = $1) LIMIT 1",
        [a, b],
      );
      return rows.length > 0;
    }
    return localStore.blocks.some(
      (bl) => (bl.blocker_id === a && bl.blocked_id === b) || (bl.blocker_id === b && bl.blocked_id === a),
    );
  },
  async setBlock(blockerId, blockedId, blocked) {
    if (pool) {
      if (blocked) {
        await pool.query(
          "INSERT INTO user_blocks (blocker_id, blocked_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
          [blockerId, blockedId],
        );
      } else {
        await pool.query("DELETE FROM user_blocks WHERE blocker_id = $1 AND blocked_id = $2", [blockerId, blockedId]);
      }
      return;
    }
    if (blocked) {
      if (!localStore.blocks.some((b) => b.blocker_id === blockerId && b.blocked_id === blockedId)) {
        localStore.blocks.push({ blocker_id: blockerId, blocked_id: blockedId });
      }
    } else {
      localStore.blocks = localStore.blocks.filter((b) => !(b.blocker_id === blockerId && b.blocked_id === blockedId));
    }
    saveLocalStore();
  },
  async getBlockedUsers(blockerId) {
    if (pool) {
      const { rows } = await pool.query(
        `SELECT u.id, u.username, u.display_name, u.avatar_color FROM user_blocks ub
         INNER JOIN users u ON u.id = ub.blocked_id WHERE ub.blocker_id = $1`,
        [blockerId],
      );
      return rows;
    }
    const ids = localStore.blocks.filter((b) => b.blocker_id === blockerId).map((b) => b.blocked_id);
    return localStore.users.filter((u) => ids.includes(u.id));
  },
  async searchUsers(meId, q) {
    if (pool) {
      const { rows } = q
        ? await pool.query(
            `SELECT id, username, display_name, public_key, avatar_color, show_online, last_seen_at
             FROM users WHERE id <> $1 AND (username ILIKE $2 OR display_name ILIKE $2) LIMIT 30`,
            [meId, `%${q}%`],
          )
        : await pool.query(
            `SELECT id, username, display_name, public_key, avatar_color, show_online, last_seen_at
             FROM users WHERE id <> $1 LIMIT 30`,
            [meId],
          );
      return rows;
    }
    const low = q.toLowerCase();
    return localStore.users
      .filter((u) => u.id !== meId && (!low || u.username.includes(low) || u.display_name.toLowerCase().includes(low)))
      .slice(0, 30);
  },
  async getUserChats(meId) {
    if (pool) {
      const convRes = await pool.query(
        `SELECT c.* FROM conversations c
         INNER JOIN conversation_members cm ON cm.conversation_id = c.id
         WHERE cm.user_id = $1 ORDER BY c.updated_at DESC`,
        [meId],
      );
      if (convRes.rows.length === 0) return [];
      const convIds = convRes.rows.map((c) => c.id);
      const memRes = await pool.query(
        `SELECT cm.conversation_id, u.id, u.username, u.display_name, u.public_key, u.avatar_color, u.show_online
         FROM conversation_members cm
         INNER JOIN users u ON u.id = cm.user_id
         WHERE cm.conversation_id = ANY($1::int[])`,
        [convIds],
      );
      return Promise.all(
        convRes.rows.map(async (conv) => {
          const lastRes = await pool.query(
            "SELECT * FROM messages WHERE conversation_id = $1 ORDER BY id DESC LIMIT 1",
            [conv.id],
          );
          return { conv, members: memRes.rows.filter((m) => m.conversation_id === conv.id), lastMessage: lastRes.rows[0] || null };
        }),
      );
    }
    const myConvIds = new Set(localStore.members.filter((m) => m.user_id === meId).map((m) => m.conversation_id));
    return localStore.conversations
      .filter((c) => myConvIds.has(c.id))
      .sort((a, b) => new Date(b.updated_at).getTime() - new Date(a.updated_at).getTime())
      .map((conv) => {
        const memIds = localStore.members.filter((m) => m.conversation_id === conv.id).map((m) => m.user_id);
        const members = localStore.users.filter((u) => memIds.includes(u.id));
        const convMsgs = localStore.messages.filter((m) => m.conversation_id === conv.id);
        return { conv, members, lastMessage: convMsgs[convMsgs.length - 1] || null };
      });
  },
  async findOrCreateDirectChat(meId, targetId) {
    if (pool) {
      const existing = await pool.query(
        `SELECT c.id FROM conversations c
         INNER JOIN conversation_members cm1 ON cm1.conversation_id = c.id AND cm1.user_id = $1
         INNER JOIN conversation_members cm2 ON cm2.conversation_id = c.id AND cm2.user_id = $2
         WHERE c.type = 'direct' LIMIT 1`,
        [meId, targetId],
      );
      if (existing.rows[0]) return { conversationId: existing.rows[0].id, created: false };
      const ins = await pool.query("INSERT INTO conversations (type) VALUES ('direct') RETURNING id");
      const convId = ins.rows[0].id;
      await pool.query("INSERT INTO conversation_members (conversation_id, user_id) VALUES ($1, $2), ($1, $3)", [convId, meId, targetId]);
      return { conversationId: convId, created: true };
    }
    for (const conv of localStore.conversations) {
      if (conv.type !== "direct") continue;
      const memIds = localStore.members.filter((m) => m.conversation_id === conv.id).map((m) => m.user_id);
      if (memIds.includes(meId) && memIds.includes(targetId)) return { conversationId: conv.id, created: false };
    }
    const now = new Date().toISOString();
    const convId = localStore.seq.conversations++;
    localStore.conversations.push({ id: convId, type: "direct", title: null, created_at: now, updated_at: now });
    localStore.members.push({ conversation_id: convId, user_id: meId });
    localStore.members.push({ conversation_id: convId, user_id: targetId });
    saveLocalStore();
    return { conversationId: convId, created: true };
  },
  async getConversationMembers(convId) {
    if (pool) {
      const { rows } = await pool.query(
        `SELECT u.id, u.username, u.display_name, u.public_key, u.avatar_color, u.show_online
         FROM conversation_members cm INNER JOIN users u ON u.id = cm.user_id WHERE cm.conversation_id = $1`,
        [convId],
      );
      return rows;
    }
    const memIds = localStore.members.filter((m) => m.conversation_id === convId).map((m) => m.user_id);
    return localStore.users.filter((u) => memIds.includes(u.id));
  },
  async getConversationMessages(convId) {
    if (pool) {
      const { rows } = await pool.query("SELECT * FROM messages WHERE conversation_id = $1 ORDER BY id ASC LIMIT 200", [convId]);
      return rows;
    }
    return localStore.messages.filter((m) => m.conversation_id === convId).slice(-200);
  },
  async createMessage({ conversationId, senderId, clientMsgId, msgType, mediaId, ciphertext, nonce, senderPublicKey, encryptedKeys }) {
    if (pool) {
      if (clientMsgId) {
        const dup = await pool.query(
          "SELECT * FROM messages WHERE conversation_id = $1 AND sender_id = $2 AND client_msg_id = $3 LIMIT 1",
          [conversationId, senderId, clientMsgId],
        );
        if (dup.rows[0]) return dup.rows[0];
      }
      const ins = await pool.query(
        `INSERT INTO messages (conversation_id, sender_id, client_msg_id, msg_type, media_id, ciphertext, nonce, sender_public_key, encrypted_keys)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING *`,
        [conversationId, senderId, clientMsgId || null, msgType || "text", mediaId || null, ciphertext, nonce, senderPublicKey, JSON.stringify(encryptedKeys)],
      );
      await pool.query("UPDATE conversations SET updated_at = NOW() WHERE id = $1", [conversationId]);
      return ins.rows[0];
    }
    if (clientMsgId) {
      const dup = localStore.messages.find((m) => m.conversation_id === conversationId && m.sender_id === senderId && m.client_msg_id === clientMsgId);
      if (dup) return dup;
    }
    const now = new Date().toISOString();
    const msg = {
      id: localStore.seq.messages++,
      conversation_id: conversationId,
      sender_id: senderId,
      client_msg_id: clientMsgId || null,
      msg_type: msgType || "text",
      media_id: mediaId || null,
      ciphertext,
      nonce,
      sender_public_key: senderPublicKey,
      encrypted_keys: encryptedKeys,
      delivered_at: null,
      read_at: null,
      created_at: now,
    };
    localStore.messages.push(msg);
    const conv = localStore.conversations.find((c) => c.id === conversationId);
    if (conv) conv.updated_at = now;
    saveLocalStore();
    return msg;
  },
  async deleteMessage(convId, msgId, requesterId) {
    if (pool) {
      const { rows } = await pool.query(
        "DELETE FROM messages WHERE id = $1 AND conversation_id = $2 AND sender_id = $3 RETURNING id, media_id",
        [msgId, convId, requesterId],
      );
      if (rows[0]?.media_id) {
        await pool.query("DELETE FROM media_blobs WHERE id = $1", [rows[0].media_id]).catch(() => {});
      }
      return rows.length > 0;
    }
    const idx = localStore.messages.findIndex((m) => m.id === msgId && m.conversation_id === convId && m.sender_id === requesterId);
    if (idx === -1) return false;
    const [removed] = localStore.messages.splice(idx, 1);
    if (removed?.media_id) localStore.media = localStore.media.filter((b) => b.id !== removed.media_id);
    saveLocalStore();
    return true;
  },
  async markReceipts(convId, readerId, type) {
    const now = new Date().toISOString();
    if (pool) {
      const q = type === "read"
        ? `UPDATE messages SET delivered_at = COALESCE(delivered_at, NOW()), read_at = COALESCE(read_at, NOW())
           WHERE conversation_id = $1 AND sender_id <> $2 AND read_at IS NULL RETURNING id`
        : `UPDATE messages SET delivered_at = COALESCE(delivered_at, NOW())
           WHERE conversation_id = $1 AND sender_id <> $2 AND delivered_at IS NULL RETURNING id`;
      const { rows } = await pool.query(q, [convId, readerId]);
      return { ids: rows.map((r) => r.id), timestamp: now };
    }
    const ids = [];
    for (const m of localStore.messages) {
      if (m.conversation_id !== convId || m.sender_id === readerId) continue;
      if (type === "read" && !m.read_at) { m.delivered_at = m.delivered_at || now; m.read_at = now; ids.push(m.id); }
      else if (type === "delivered" && !m.delivered_at) { m.delivered_at = now; ids.push(m.id); }
    }
    if (ids.length > 0) saveLocalStore();
    return { ids, timestamp: now };
  },
  async saveMediaBlob({ id, uploaderId, conversationId, mimeType, fileName, sizeBytes, ciphertext, nonce }) {
    if (pool) {
      await pool.query(
        `INSERT INTO media_blobs (id, uploader_id, conversation_id, mime_type, file_name, size_bytes, ciphertext, nonce)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
        [id, uploaderId, conversationId || null, mimeType, fileName, sizeBytes, ciphertext, nonce],
      );
      return;
    }
    localStore.media.push({
      id,
      uploader_id: uploaderId,
      conversation_id: conversationId || null,
      mime_type: mimeType,
      file_name: fileName,
      size_bytes: sizeBytes,
      ciphertext,
      nonce,
      created_at: new Date().toISOString(),
    });
    saveLocalStore();
  },
  async getMediaBlob(id) {
    if (pool) {
      const { rows } = await pool.query("SELECT * FROM media_blobs WHERE id = $1 LIMIT 1", [id]);
      return rows[0] || null;
    }
    return localStore.media.find((m) => m.id === id) || null;
  },
};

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
    showOnline: u.show_online !== false,
    showReadReceipts: u.show_read_receipts !== false,
    encryptedKeyBackup: u.encrypted_key_backup ?? null,
  };
}

function serializeMessage(m) {
  return {
    id: m.id,
    clientMsgId: m.client_msg_id ?? null,
    conversationId: m.conversation_id,
    senderId: m.sender_id,
    msgType: m.msg_type ?? "text",
    mediaId: m.media_id ?? null,
    ciphertext: m.ciphertext,
    nonce: m.nonce,
    senderPublicKey: m.sender_public_key,
    encryptedKeys: m.encrypted_keys,
    deliveredAt: m.delivered_at ?? null,
    readAt: m.read_at ?? null,
    createdAt: m.created_at,
  };
}

const AVATAR_COLORS = ["#69E5C1", "#F4B8A6", "#A9C7FF", "#FFD68A", "#D6C0F7", "#B9E2C2"];
const usernameSchema = z.string().trim().toLowerCase().min(3).max(32).regex(/^[a-z0-9_.]+$/);
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

async function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Bearer ")) { res.status(401).json({ error: "يرجى تسجيل الدخول أولاً" }); return; }
  const parsed = await verifyAuthToken(header.slice(7).trim());
  if (!parsed) { res.status(401).json({ error: "انتهت صلاحية الجلسة" }); return; }
  req.auth = parsed;
  next();
}

const app = express();
const httpServer = createServer(app);
app.set("trust proxy", 1);

app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", process.env.CORS_ORIGIN || "*");
  res.header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
  res.header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Wasel-Proxy, X-Wasel-Target");
  if (req.method === "OPTIONS") { res.sendStatus(204); return; }
  next();
});
app.use(express.json({ limit: "50mb" }));

app.get("/", (_req, res) => res.json({ ok: true, service: "Wasel Chat Server" }));
app.get("/api/ping", (_req, res) => res.json({ ok: true, service: "waselchat", time: Date.now() }));
app.get("/api/health", (_req, res) => res.json({ ok: true, timestamp: Date.now() }));

app.post("/api/auth/register", wrap(async (req, res) => {
  const schema = z.object({
    username: usernameSchema,
    password: z.string().min(6),
    displayName: z.string().trim().min(1).max(60).optional(),
    publicKey: z.string().min(16),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: "بيانات غير صالحة" }); return; }
  const { username, password, displayName, publicKey } = parsed.data;
  if (await db.findUserByUsername(username)) { res.status(409).json({ error: "اسم المستخدم محجوز بالفعل" }); return; }
  const recoveryCode = generateRecoveryCode();
  const color = AVATAR_COLORS[Math.floor(Math.random() * AVATAR_COLORS.length)];
  const user = await db.createUser({
    username,
    displayName: displayName || username,
    passwordHash: hashSecret(password),
    recoveryCodeHash: hashSecret(recoveryCode),
    publicKey,
    avatarColor: color,
  });
  const token = await signAuthToken(user.id, user.username);
  res.status(201).json({ token, user: serializeUser(user), recoveryCode });
}));

app.post("/api/auth/login", wrap(async (req, res) => {
  const schema = z.object({ username: usernameSchema, password: z.string().min(1), publicKey: z.string().min(16).optional() });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: "بيانات غير صالحة" }); return; }
  const { username, password, publicKey } = parsed.data;
  let user = await db.findUserByUsername(username);
  if (!user || !verifySecret(password, user.password_hash)) {
    res.status(401).json({ error: "اسم المستخدم أو كلمة المرور غير صحيحة" }); return;
  }
  if (publicKey && publicKey !== user.public_key && !user.encrypted_key_backup) {
    user = await db.updateUserOnLogin(user.id, publicKey);
  }
  const token = await signAuthToken(user.id, user.username);
  res.json({ token, user: serializeUser(user) });
}));

app.post("/api/auth/reset-password", wrap(async (req, res) => {
  const schema = z.object({
    username: usernameSchema,
    recoveryCode: z.string().min(8),
    newPassword: z.string().min(6),
    publicKey: z.string().min(16).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: "بيانات غير صالحة" }); return; }
  const { username, recoveryCode, newPassword, publicKey } = parsed.data;
  const user = await db.findUserByUsername(username);
  if (!user || !verifySecret(recoveryCode.trim().toUpperCase(), user.recovery_code_hash)) {
    res.status(401).json({ error: "اسم المستخدم أو رمز الاسترداد غير صحيح" }); return;
  }
  const newRecoveryCode = generateRecoveryCode();
  const nextPubKey = publicKey && !user.encrypted_key_backup ? publicKey : user.public_key;
  const updated = await db.updateUserResetPassword(user.id, {
    passwordHash: hashSecret(newPassword),
    recoveryCodeHash: hashSecret(newRecoveryCode),
    publicKey: nextPubKey,
  });
  const token = await signAuthToken(updated.id, updated.username);
  res.json({ token, user: serializeUser(updated), newRecoveryCode });
}));

app.post("/api/auth/change-password", requireAuth, wrap(async (req, res) => {
  const schema = z.object({ currentPassword: z.string().min(1), newPassword: z.string().min(6) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: "كلمة المرور الجديدة قصيرة" }); return; }
  const user = await db.findUserById(req.auth.userId);
  if (!user || !verifySecret(parsed.data.currentPassword, user.password_hash)) {
    res.status(401).json({ error: "كلمة المرور الحالية غير صحيحة" }); return;
  }
  await db.updatePasswordHash(user.id, hashSecret(parsed.data.newPassword));
  res.json({ ok: true });
}));

app.post("/api/auth/regenerate-recovery", requireAuth, wrap(async (req, res) => {
  const schema = z.object({ password: z.string().min(1) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: "كلمة المرور مطلوبة" }); return; }
  const user = await db.findUserById(req.auth.userId);
  if (!user || !verifySecret(parsed.data.password, user.password_hash)) {
    res.status(401).json({ error: "كلمة المرور غير صحيحة" }); return;
  }
  const recoveryCode = generateRecoveryCode();
  await db.updateUserResetPassword(user.id, {
    passwordHash: user.password_hash,
    recoveryCodeHash: hashSecret(recoveryCode),
    publicKey: user.public_key,
  });
  res.json({ recoveryCode });
}));

app.post("/api/auth/backup-key", requireAuth, wrap(async (req, res) => {
  const schema = z.object({ encryptedKeyBackup: z.string().min(16), publicKey: z.string().min(16).optional() });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: "بيانات غير صالحة" }); return; }
  await db.updateUserBackupKey(req.auth.userId, parsed.data);
  res.json({ ok: true });
}));

app.get("/api/auth/me", requireAuth, wrap(async (req, res) => {
  const user = await db.findUserById(req.auth.userId);
  if (!user) { res.status(404).json({ error: "المستخدم غير موجود" }); return; }
  res.json({ user: serializeUser(user) });
}));

app.patch("/api/auth/profile", requireAuth, wrap(async (req, res) => {
  const schema = z.object({
    displayName: z.string().trim().min(1).max(60).optional(),
    showOnline: z.boolean().optional(),
    showReadReceipts: z.boolean().optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: "بيانات غير صالحة" }); return; }
  const updated = await db.updateUserSettings(req.auth.userId, parsed.data);
  res.json({ user: serializeUser(updated) });
}));

app.get("/api/privacy/blocks", requireAuth, wrap(async (req, res) => {
  const rows = await db.getBlockedUsers(req.auth.userId);
  res.json({
    blocked: rows.map((u) => ({ id: u.id, username: u.username, displayName: u.display_name, avatarColor: u.avatar_color })),
  });
}));

app.post("/api/privacy/block", requireAuth, wrap(async (req, res) => {
  const schema = z.object({ targetUserId: z.number().int().positive(), blocked: z.boolean() });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: "طلب غير صالح" }); return; }
  await db.setBlock(req.auth.userId, parsed.data.targetUserId, parsed.data.blocked);
  res.json({ ok: true });
}));

const onlineSockets = new Map();
const isUserOnline = (u) => (u.show_online !== false) && (onlineSockets.get(u.id)?.size ?? 0) > 0;

const io = new SocketIOServer(httpServer, {
  cors: { origin: process.env.CORS_ORIGIN || "*", methods: ["GET", "POST"] },
  transports: ["websocket", "polling"],
  maxHttpBufferSize: 50 * 1024 * 1024,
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
    const members = await db.getConversationMembers(payload.conversationId);
    if (!members.some((m) => m.id === userId)) return;
    for (const m of members) {
      if (m.id !== userId) {
        io.to(`user:${m.id}`).emit("typing:update", {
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
        await db.touchLastSeen(userId);
        io.emit("presence:update", { userId, online: false });
      }
    }
  });
});

app.get("/api/users/search", requireAuth, wrap(async (req, res) => {
  const q = typeof req.query.q === "string" ? req.query.q.trim() : "";
  const rows = await db.searchUsers(req.auth.userId, q);
  res.json({
    users: rows.map((u) => ({
      id: u.id,
      username: u.username,
      displayName: u.display_name,
      publicKey: u.public_key,
      avatarColor: u.avatar_color,
      lastSeenAt: u.last_seen_at,
      online: isUserOnline(u),
    })),
  });
}));

app.get("/api/chats", requireAuth, wrap(async (req, res) => {
  const items = await db.getUserChats(req.auth.userId);
  res.json({
    chats: items.map(({ conv, members, lastMessage }) => ({
      id: conv.id,
      type: conv.type,
      title: conv.title,
      updatedAt: conv.updated_at,
      members: members.map((m) => ({
        id: m.id,
        username: m.username,
        displayName: m.display_name,
        publicKey: m.public_key,
        avatarColor: m.avatar_color,
        online: isUserOnline(m),
      })),
      lastMessage: lastMessage ? serializeMessage(lastMessage) : null,
    })),
  });
}));

app.post("/api/chats/direct", requireAuth, wrap(async (req, res) => {
  const schema = z.object({ targetUserId: z.number().int().positive() });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: "معرف غير صالح" }); return; }
  const me = req.auth.userId;
  const targetId = parsed.data.targetUserId;
  if (me === targetId) { res.status(400).json({ error: "لا يمكنك مراسلة نفسك" }); return; }
  if (!(await db.findUserById(targetId))) { res.status(404).json({ error: "المستخدم غير موجود" }); return; }
  if (await db.isBlocked(me, targetId)) { res.status(403).json({ error: "المراسلة محظورة بينكما" }); return; }
  const { conversationId, created } = await db.findOrCreateDirectChat(me, targetId);
  res.status(created ? 201 : 200).json({ conversationId });
}));

app.get("/api/chats/:id", requireAuth, wrap(async (req, res) => {
  const convId = Number(req.params.id);
  const me = req.auth.userId;
  if (!Number.isInteger(convId) || convId <= 0) { res.status(400).json({ error: "معرف غير صالح" }); return; }
  const members = await db.getConversationMembers(convId);
  if (!members.some((m) => m.id === me)) { res.status(403).json({ error: "غير مصرح لك بدخول هذه المحادثة" }); return; }
  const msgs = await db.getConversationMessages(convId);
  res.json({
    chat: {
      id: convId,
      members: members.map((m) => ({
        id: m.id,
        username: m.username,
        displayName: m.display_name,
        publicKey: m.public_key,
        avatarColor: m.avatar_color,
        online: isUserOnline(m),
      })),
    },
    messages: msgs.map(serializeMessage),
  });
}));

app.post("/api/chats/:id/messages", requireAuth, wrap(async (req, res) => {
  const convId = Number(req.params.id);
  const me = req.auth.userId;
  if (!Number.isInteger(convId) || convId <= 0) { res.status(400).json({ error: "معرف غير صالح" }); return; }
  const schema = z.object({
    clientMsgId: z.string().max(64).optional(),
    msgType: z.enum(["text", "image", "video", "audio", "file"]).optional(),
    mediaId: z.string().max(64).optional(),
    ciphertext: z.string().min(4),
    nonce: z.string().min(8),
    senderPublicKey: z.string().min(16),
    encryptedKeys: z.record(z.string(), z.object({ nonce: z.string().min(8), key: z.string().min(8) })),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: "صيغة الرسالة غير صالحة" }); return; }
  const members = await db.getConversationMembers(convId);
  if (!members.some((m) => m.id === me)) { res.status(403).json({ error: "غير مصرح" }); return; }
  for (const m of members) {
    if (m.id !== me && (await db.isBlocked(me, m.id))) {
      res.status(403).json({ error: "تعذر الإرسال بسبب حظر المستخدم" }); return;
    }
  }
  const row = await db.createMessage({ conversationId: convId, senderId: me, ...parsed.data });
  const saved = serializeMessage(row);
  for (const m of members) io.to(`user:${m.id}`).emit("message:new", saved);
  res.status(201).json({ message: saved });
}));

app.delete("/api/chats/:id/messages/:msgId", requireAuth, wrap(async (req, res) => {
  const convId = Number(req.params.id);
  const msgId = Number(req.params.msgId);
  const me = req.auth.userId;
  const members = await db.getConversationMembers(convId);
  if (!members.some((m) => m.id === me)) { res.status(403).json({ error: "غير مصرح" }); return; }
  const deleted = await db.deleteMessage(convId, msgId, me);
  if (!deleted) { res.status(404).json({ error: "الرسالة غير موجودة أو ليست من إرسالك" }); return; }
  for (const m of members) io.to(`user:${m.id}`).emit("message:deleted", { conversationId: convId, messageId: msgId });
  res.json({ ok: true });
}));

app.post("/api/chats/:id/receipt", requireAuth, wrap(async (req, res) => {
  const convId = Number(req.params.id);
  const me = req.auth.userId;
  const schema = z.object({ type: z.enum(["delivered", "read"]) });
  const parsed = schema.safeParse(req.body);
  if (!Number.isInteger(convId) || convId <= 0 || !parsed.success) { res.status(400).json({ error: "طلب غير صالح" }); return; }
  const members = await db.getConversationMembers(convId);
  if (!members.some((m) => m.id === me)) { res.status(403).json({ error: "غير مصرح" }); return; }
  const meUser = await db.findUserById(me);
  if (parsed.data.type === "read" && meUser?.show_read_receipts === false) {
    res.json({ ok: true, count: 0 });
    return;
  }
  const { ids, timestamp } = await db.markReceipts(convId, me, parsed.data.type);
  if (ids.length > 0) {
    for (const m of members) {
      if (m.id !== me) {
        io.to(`user:${m.id}`).emit("message:receipt", {
          conversationId: convId,
          type: parsed.data.type,
          messageIds: ids,
          timestamp,
        });
      }
    }
  }
  res.json({ ok: true, count: ids.length });
}));

app.post("/api/media", requireAuth, wrap(async (req, res) => {
  const schema = z.object({
    conversationId: z.number().int().positive().optional(),
    ciphertext: z.string().min(4),
    nonce: z.string().min(8),
    mimeType: z.string().min(1).max(120),
    fileName: z.string().min(1).max(200),
    sizeBytes: z.number().int().nonnegative().max(35 * 1024 * 1024),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: "حجم الملف يتجاوز الحد المسموح (35MB)" }); return; }
  const id = crypto.randomUUID();
  await db.saveMediaBlob({ id, uploaderId: req.auth.userId, ...parsed.data });
  res.status(201).json({ mediaId: id });
}));

app.get("/api/media/:id", requireAuth, wrap(async (req, res) => {
  const blob = await db.getMediaBlob(req.params.id);
  if (!blob) { res.status(404).json({ error: "الملف غير موجود أو انتهت مدة الـ 3 أيام" }); return; }
  if (blob.conversation_id) {
    const members = await db.getConversationMembers(blob.conversation_id);
    if (!members.some((m) => m.id === req.auth.userId)) {
      res.status(403).json({ error: "غير مصرح لك بتحميل هذا الملف" }); return;
    }
  }
  res.json({
    id: blob.id,
    mimeType: blob.mime_type,
    fileName: blob.file_name,
    sizeBytes: blob.size_bytes,
    ciphertext: blob.ciphertext,
    nonce: blob.nonce,
  });
}));

app.use((err, _req, res, _next) => {
  console.error("[server] error:", err?.message || "unknown");
  res.status(500).json({ error: "حدث خطأ داخلي في الخادم" });
});

const port = Number(process.env.PORT || 3000);
initStorage()
  .then(() => {
    httpServer.listen(port, "0.0.0.0", () => {
      console.log(`🚀 [server-waselchat] listening on 0.0.0.0:${port}`);
    });
  })
  .catch((err) => {
    console.error("[server] init failed:", err);
    process.exit(1);
  });
