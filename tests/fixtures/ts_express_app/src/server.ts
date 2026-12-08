import express from "express";
import jwt from "jsonwebtoken";
import { pool } from "./db";

const app = express();
app.use(express.json());

// Hard-coded signing secret and no expiry on the token.
const JWT_SECRET = "dev-secret";

// No rate limiting on login.
app.post("/login", async (req, res) => {
  const { email, password } = req.body;
  const result = await pool.query("SELECT id FROM users WHERE email = '" + email + "' AND password = '" + password + "'");
  if (result.rows.length === 0) return res.status(401).end();
  const token = jwt.sign({ sub: result.rows[0].id }, JWT_SECRET);
  res.cookie("session", token);
  res.json({ token });
});

app.listen(3000);
