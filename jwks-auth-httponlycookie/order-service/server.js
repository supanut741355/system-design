
import express from "express";
import cookieParser from "cookie-parser";
import cors from "cors";
import {
  createRemoteJWKSet,
  jwtVerify
} from "jose";

const app = express();

app.use(express.json());
app.use(cookieParser());

app.use(cors({
  origin: "http://localhost:5173",
  credentials: true
}));

const COOKIE_NAME = "access_token";

const JWKS = createRemoteJWKSet(
  new URL(
    "http://localhost:3001/.well-known/jwks.json"
  )
);

// Authentication Middleware
async function authenticate(req, res, next) {
  try {
    const token = req.cookies[COOKIE_NAME];

    if (!token) {
      return res.status(401).json({
        message: "Unauthorized"
      });
    }

    const { payload } = await jwtVerify(
      token,
      JWKS,
      {
        issuer: "http://localhost:3001",
        audience: "order-service",
        algorithms: ["RS256"]
      }
    );

    req.user = payload;

    next();

  } catch (error) {
    return res.status(401).json({
      message: "Invalid or expired token"
    });
  }
}

// Authorization Middleware
function requireScope(scope) {
  return (req, res, next) => {
    const scopes = (req.user.scope || "").split(" ");

    if (!scopes.includes(scope)) {
      return res.status(403).json({
        message: "Forbidden"
      });
    }

    next();
  };
}

// Protected API
app.get(
  "/orders",
  authenticate,
  requireScope("orders:read"),
  (req, res) => {
    res.json({
      message: "Success",
      user: req.user.sub,
      orders: [
        { id: "ORD-001", status: "pending" },
        { id: "ORD-002", status: "shipped" }
      ]
    });
  }
);

app.listen(3002, () => {
  console.log("Order service running on :3002");
});
