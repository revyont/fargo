const bcrypt = require("bcrypt");
const db = require("./db");

const users = [
  {
    username: "adamscurtis1999",
    password: "grandpalovesjovi",
    role: "user",
    full_name: "Adam E. Curtis",
    balance: 2100000.0,
    phone: "(555) 019-2831",
    email: "adam.curtis@example.com",
  },
  {
    username: "lecturer",
    password: "WellsFargoAdmin2026!",
    role: "admin",
    full_name: "Wells Fargo Admin",
    balance: 2100000.0,
  },
];

for (const u of users) {
  const hash = bcrypt.hashSync(u.password, 10);
  db.prepare(
    `
    INSERT OR IGNORE INTO users (username, password_hash, role, full_name, balance, phone, email)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `,
  ).run(
    u.username,
    hash,
    u.role,
    u.full_name,
    u.balance,
    u.phone || null,
    u.email || null,
  );
}

const student = db
  .prepare(`SELECT id FROM users WHERE username = 'adamscurtis1999'`)
  .get();
const existing = db
  .prepare(`SELECT COUNT(*) AS c FROM transactions WHERE user_id = ?`)
  .get(student.id);

if (existing.c === 0) {
  const insert = db.prepare(
    `INSERT INTO transactions (user_id, description, amount) VALUES (?, ?, ?)`,
  );
  insert.run(
    student.id,
    "Incoming Wire Transfer - Adam E. Curtis Associates",
    2100000.0,
  );
}

console.log("Database reset. Login: adamscurtis1999 / grandpalovesjovi");
