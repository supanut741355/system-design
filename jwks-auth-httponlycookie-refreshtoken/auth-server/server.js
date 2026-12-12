
import express from "express";
import cookieParser from "cookie-parser";
import crypto from "node:crypto";
import {
  SignJWT
} from "jose";

const app = express();

app.use(express.json());
app.use(cookieParser());

const ACCESS_COOKIE = "access_token";
const REFRESH_COOKIE = "refresh_token";

const ACCESS_TTL = 15 * 60 * 1000;
const REFRESH_TTL = 7 * 24 * 60 * 60 * 1000;

const COOKIE_OPTIONS = {
  httpOnly: true,
  secure: false, // true in production HTTPS
  sameSite: "lax"
};

// Demo storage only
// Production: PostgreSQL
const refreshStore = new Map();

const privateKey = await importPKCS8(
  process.env.PRIVATE_KEY,
  "RS256"
);

const ISSUER = "http://localhost:3001";
const AUDIENCE = "order-service";
const KID = "key-2026-01";

function hashToken(token) {
  return crypto
    .createHash("sha256")
    .update(token)
    .digest("hex");
}

function createRefreshToken() {
  return crypto.randomBytes(32).toString("hex");
}

async function createAccessToken(user) {
  return new SignJWT({
    scope: "orders:read orders:write"
  })
    .setProtectedHeader({
      alg: "RS256",
      kid: KID
    })
    .setSubject(user.id)
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setIssuedAt()
    .setExpirationTime("15m")
    .sign(privateKey);
}

function setCookies(res, accessToken, refreshToken) {
  res.cookie(ACCESS_COOKIE, accessToken, {
    ...COOKIE_OPTIONS,
    path: "/",
    maxAge: ACCESS_TTL
  });

  res.cookie(REFRESH_COOKIE, refreshToken, {
    ...COOKIE_OPTIONS,
    path: "/auth/refresh",
    maxAge: REFRESH_TTL
  });
}

function clearCookies(res) {
  res.clearCookie(ACCESS_COOKIE, {
    ...COOKIE_OPTIONS,
    path: "/"
  });

  res.clearCookie(REFRESH_COOKIE, {
    ...COOKIE_OPTIONS,
    path: "/auth/refresh"
  });
}

// LOGIN
app.post("/login", async (req, res) => {
  const { email, password } = req.body;

  // Demo only
  if (
    email !== "admin@example.com" ||
    password !== "password123"
  ) {
    return res.status(401).json({
      message: "Invalid credentials"
    });
  }

  const user = { id: "user-001" };

  const accessToken = await createAccessToken(user);
  const refreshToken = createRefreshToken();

  const familyId = crypto.randomUUID();

  refreshStore.set(hashToken(refreshToken), {
    userId: user.id,
    familyId,
    expiresAt: Date.now() + REFRESH_TTL,
    usedAt: null,
    revokedAt: null
  });

  setCookies(res, accessToken, refreshToken);

  res.json({
    message: "Login successful"
  });
});

// REFRESH TOKEN ROTATION
app.post("/auth/refresh", async (req, res) => {
  const oldToken = req.cookies[REFRESH_COOKIE];

  if (!oldToken) {
    return res.status(401).json({
      message: "Refresh token missing"
    });
  }

  const oldHash = hashToken(oldToken);
  const record = refreshStore.get(oldHash);

  if (!record) {
    clearCookies(res);
    return res.status(401).json({
      message: "Invalid refresh token"
    });
  }

  // Token reuse detection
  if (record.usedAt || record.revokedAt) {
    // Revoke the entire token family
    for (const item of refreshStore.values()) {
      if (item.familyId === record.familyId) {
        item.revokedAt = Date.now();
      }
    }

    clearCookies(res);

    return res.status(401).json({
      message: "Refresh token reuse detected"
    });
  }

  if (record.expiresAt < Date.now()) {
    record.revokedAt = Date.now();
    clearCookies(res);

    return res.status(401).json({
      message: "Refresh token expired"
    });
  }

  // Mark old token as used
  record.usedAt = Date.now();

  // Generate new tokens
  const user = { id: record.userId };

  const newAccessToken = await createAccessToken(user);
  const newRefreshToken = createRefreshToken();

  refreshStore.set(hashToken(newRefreshToken), {
    userId: record.userId,
    familyId: record.familyId,
    expiresAt: Date.now() + REFRESH_TTL,
    usedAt: null,
    revokedAt: null
  });

  setCookies(res, newAccessToken, newRefreshToken);

  res.json({
    message: "Token refreshed"
  });
});

// LOGOUT
app.post("/logout", (req, res) => {
  const token = req.cookies[REFRESH_COOKIE];

  if (token) {
    const record = refreshStore.get(hashToken(token));

    if (record) {
      for (const item of refreshStore.values()) {
        if (item.familyId === record.familyId) {
          item.revokedAt = Date.now();
        }
      }
    }
  }

  clearCookies(res);

  res.json({
    message: "Logout successful"
  });
});

app.listen(3001, () => {
  console.log("Auth server running on :3001");
});
