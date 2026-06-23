import { Database } from "bun:sqlite";

const NEW_DB_PATH = "./data/database.db";
const OLD_DB_PATH = "./data/old.db";

const dbNew = new Database(NEW_DB_PATH);
const dbOld = new Database(OLD_DB_PATH);

// Old and new database entry schema.
interface Entry {
    id: number;
    subject: string;
    text: string;
    timestamp_formatted: string;
    timestamp: number;
}

// Ensure the new database has no entries before migrating.
const countNew = dbNew.query<{ count: number }, []>(
    `SELECT COUNT(*) AS count FROM entry`
).all()[0].count;

if (countNew > 0) {
    console.error("New database has entries. Please clear it before migrating.");
    process.exit(1);
}

// Fetch all entries from the old database.
const entries: Entry[] = dbOld.query<Entry, []>(
    `SELECT id, subject, text, timestamp_formatted, timestamp FROM entry ORDER BY timestamp ASC`
).all();

console.log(`Migrating ${entries.length} entries from old database to new database.`);

// Insert entries into the new database.
const insert = dbNew.query<void, [string, string, string, number]>(
    `INSERT INTO entry (subject, text, timestamp_formatted, timestamp) VALUES (?1, ?2, ?3, ?4)`
);

for (const entry of entries) {
    insert.run(entry.subject, entry.text, entry.timestamp_formatted, entry.timestamp);
}

console.log("Migration completed successfully.");

dbNew.close();
dbOld.close();