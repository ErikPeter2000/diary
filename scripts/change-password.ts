import { Database } from "bun:sqlite";
import bcrypt from "bcryptjs";

import readline from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";

const DB_PATH = "./data/database.db";
const BCRYPT_ROUNDS = 12;

const rl = readline.createInterface({ input, output });
const db = new Database(DB_PATH);

const raw = (await rl.question("Set password: ")).trim();
const hash = await bcrypt.hash(raw, BCRYPT_ROUNDS);

db.query(
  `INSERT OR REPLACE INTO config (key, value) VALUES ('password_hash', ?)`,
).run(hash);

console.log("Password hash stored (bcrypt, cost " + BCRYPT_ROUNDS + ")");
console.log("Database at", DB_PATH);
db.close();
rl.close();