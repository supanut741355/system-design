
import express from "express";
import cookieParser from "cookie-parser";
import cors from "cors";
import fs from "node:fs";
import crypto from "node:crypto";
import {
  importPKCS8,
  exportJWK,
  SignJWT
} from "jose";

const app = express();

app.use(express.json());
app.use(cookieParser());

app.use(cors({
  origin: "http://localhost:5173",
  credentials: true
}));

const ISSUER = "http://localhost:3001";
const AUDIENCE = "order-service";
const COOKIE_NAME = "access_token";

const privateKeyPem = fs.readFileSync(
  "./keys/private.pem",
  "utf8"
);

const publicKeyPem = fs.readFileSync(
  "./keys/public.pem",
  "utf8"
);

const kid = "key-2026-01";

const privateKey = await importPKCS8(
  privateKeyPem,
  "RS256"
);

// Public JWKS
const publicKey = crypto.createPublicKey(publicKeyPem);
const jwk = publicKey.export({ format: "jwk" });

app.get("/.well-known/jwks.json", (req, res) => {
  res.json({
    keys: [{
      ...jwk,
      kid,
      use: "sig",
      alg: "RS256"
    }]
  });
});

// Login
app.post("/login", async (req, res) => {
  const { email, password } = req.body;

  // Demo only: production ต้องตรวจสอบ password hash จาก DB
  if (
    email !== "admin@example.com" ||
    password !== "password123"
  ) {
    return res.status(401).json({
      message: "Invalid credentials"
    });
  }

  const accessToken = await new SignJWT({
    sub: "user-001",
    email,
    scope: "orders:read orders:write"
  })
    .setProtectedHeader({
      alg: "RS256",
      kid
    })
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setIssuedAt()
    .setExpirationTime("15m")
    .sign(privateKey);

  //เก็บ token ไว้ใน cookie
  res.cookie(COOKIE_NAME, accessToken, {
    httpOnly: true,
    secure: false, // true ใน production HTTPS
    sameSite: "lax",
    path: "/",
    maxAge: 15 * 60 * 1000
  });

  res.json({
    message: "Login successful"
  });
});

// Logout
app.post("/logout", (req, res) => {
  res.clearCookie(COOKIE_NAME, {
    httpOnly: true,
    secure: false,
    sameSite: "lax",
    path: "/"
  });

  res.json({
    message: "Logout successful"
  });
});

app.listen(3001, () => {
  console.log("Auth server running on :3001");
});
