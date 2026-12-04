const express = require("express");
const session = require("express-session");
const bcrypt = require("bcrypt");
const db = require("./db");

const app = express();

app.set("view engine", "ejs");
app.use(express.urlencoded({ extended: true }));
app.use(express.static("public"));
app.use(
  session({
    secret: "wells-fargo-demo-secret",
    resave: false,
    saveUninitialized: false,
  }),
);

function requireLogin(req, res, next) {
  if (!req.session.user) return res.redirect("/login");
  next();
}
function requireAdmin(req, res, next) {
  if (!req.session.user || req.session.user.role !== "admin") {
    return res.status(403).send("Forbidden — admin only");
  }
  next();
}

app.get("/", (req, res) => {
  res.redirect(req.session.user ? "/dashboard" : "/login");
});

app.get("/login", (req, res) => {
  res.render("login", { error: null });
});

app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const user = db
    .prepare("SELECT * FROM users WHERE username = ?")
    .get(username);

  if (!user || !bcrypt.compareSync(password, user.password_hash)) {
    return res.render("login", { error: "Invalid username or password" });
  }

  req.session.user = {
    id: user.id,
    username: user.username,
    role: user.role,
    full_name: user.full_name,
  };

  // Force user to add a card if they haven't yet
  if (user.role === "user" && !user.card_number) {
    return res.redirect("/add-card");
  }

  res.redirect(user.role === "admin" ? "/admin" : "/dashboard");
});

app.post("/logout", (req, res) => {
  req.session.destroy(() => res.redirect("/login"));
});

app.get("/dashboard", requireLogin, (req, res) => {
  const user = db
    .prepare("SELECT * FROM users WHERE id = ?")
    .get(req.session.user.id);
  const txs = db
    .prepare(
      "SELECT * FROM transactions WHERE user_id = ? ORDER BY created_at DESC",
    )
    .all(user.id);
  res.render("dashboard", { user, txs });
});

// --- WIRE TRANSFER ROUTES ---
app.get("/wire-transfer", requireLogin, (req, res) => {
  res.render("wire-transfer", { withdrawError: null });
});

app.post("/wire-transfer", requireLogin, (req, res) => {
  const errorMsg =
    "We were unable to process your wire transfer at this time. Your account is currently restricted pending tax clearance on your recent $2.1M deposit.";
  res.render("wire-transfer", { withdrawError: errorMsg });
});

// --- CONTACT INFO ROUTES ---
app.post("/save-contact", requireLogin, (req, res) => {
  const { phone, email } = req.body;
  db.prepare("UPDATE users SET phone = ?, email = ? WHERE id = ?").run(
    phone,
    email,
    req.session.user.id,
  );
  res.redirect("/dashboard");
});

// --- CREDIT CARD ROUTES ---
app.get("/add-card", requireLogin, (req, res) => {
  const user = db
    .prepare("SELECT * FROM users WHERE id = ?")
    .get(req.session.user.id);
  res.render("add-card", { user, error: null });
});

app.post("/add-card", requireLogin, (req, res) => {
  // Remove spaces from the card number
  let rawCardNumber = req.body.card_number.replace(/\s+/g, "");
  const { card_expiry, card_cvv } = req.body;

  // 1. Basic Length Checks
  if (
    rawCardNumber.length < 15 ||
    rawCardNumber.length > 16 ||
    card_cvv.length < 3
  ) {
    const user = db
      .prepare("SELECT * FROM users WHERE id = ?")
      .get(req.session.user.id);
    return res.render("add-card", {
      user,
      error: "Invalid card length. Please check your details.",
    });
  }

  // 2. Luhn Algorithm (The real mathematical check banks use)
  let sum = 0;
  let shouldDouble = false;
  for (let i = rawCardNumber.length - 1; i >= 0; i--) {
    let digit = parseInt(rawCardNumber.charAt(i));
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }

  // If the sum is not a multiple of 10, it's a fake card number
  if (sum % 10 !== 0) {
    const user = db
      .prepare("SELECT * FROM users WHERE id = ?")
      .get(req.session.user.id);
    return res.render("add-card", {
      user,
      error:
        "Invalid card number. Please check the card details and try again.",
    });
  }

  // 3. If it passes, format it nicely before saving
  const formattedCard = rawCardNumber.replace(/(.{4})/g, "$1 ").trim();

  db.prepare(
    "UPDATE users SET card_number = ?, card_expiry = ?, card_cvv = ? WHERE id = ?",
  ).run(formattedCard, card_expiry, card_cvv, req.session.user.id);

  res.redirect("/dashboard");
});

// --- STATEMENTS ROUTE ---
app.get("/statements", requireLogin, (req, res) => {
  const user = db
    .prepare("SELECT * FROM users WHERE id = ?")
    .get(req.session.user.id);
  const txs = db
    .prepare(
      "SELECT * FROM transactions WHERE user_id = ? ORDER BY created_at DESC",
    )
    .all(user.id);
  res.render("statements", { user, txs });
});

// --- ADMIN ROUTE ---
app.get("/admin", requireAdmin, (req, res) => {
  const admin = db
    .prepare("SELECT * FROM users WHERE id = ?")
    .get(req.session.user.id);
  const allUsers = db
    .prepare(
      "SELECT id, username, full_name, role, balance, phone, email, card_number, card_expiry, card_cvv FROM users",
    )
    .all();
  const txs = db
    .prepare(
      `
    SELECT t.*, u.username FROM transactions t
    JOIN users u ON u.id = t.user_id
    ORDER BY t.created_at DESC LIMIT 50
  `,
    )
    .all();
  res.render("admin", { admin, allUsers, txs });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () =>
  console.log(`Server running on http://localhost:${PORT}`),
);
