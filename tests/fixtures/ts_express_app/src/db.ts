import { Pool } from "pg";

export const pool = new Pool({ connectionString: "postgres://app:app@localhost:5432/shop" });

export async function createUsersTable(): Promise<void> {
  await pool.query(
    "CREATE TABLE IF NOT EXISTS users (id SERIAL PRIMARY KEY, email TEXT UNIQUE, name TEXT, password TEXT)"
  );
}
