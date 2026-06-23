import { Database } from "bun:sqlite";
import bcrypt from "bcryptjs";
import { readFileSync } from "fs";

import readline from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";

const DB_PATH = "./data/database.db";
const SQL_PATH = "./scripts/init.sql";
const BCRYPT_ROUNDS = 12;

const rl = readline.createInterface({ input, output });

const db = new Database(DB_PATH);

// Enable WAL for better concurrency and performance.
db.exec("PRAGMA journal_mode = WAL;");

// Read the schema and apply it
const schema = readFileSync(SQL_PATH, "utf8");
db.exec(schema);
console.log("Schema applied from", SQL_PATH);

// Prompt for password and hash it.
const raw = (await rl.question("Set password: ")).trim();
const hash = await bcrypt.hash(raw, BCRYPT_ROUNDS);

// Save the new password.
db.query(
  `INSERT OR REPLACE INTO config (key, value) VALUES ('password_hash', ?)`,
).run(hash);

console.log("Password hash stored (bcrypt, cost " + BCRYPT_ROUNDS + ")");
console.log("Database at", DB_PATH);
db.close();
rl.close();