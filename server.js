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
  res.render("dashboard", { user, txs, withdrawError: null });
});

// The Blocked Withdrawal Route
app.post("/withdraw", requireLogin, (req, res) => {
  const user = db
    .prepare("SELECT * FROM users WHERE id = ?")
    .get(req.session.user.id);
  const txs = db
    .prepare(
      "SELECT * FROM transactions WHERE user_id = ? ORDER BY created_at DESC",
    )
    .all(user.id);

  const errorMsg =
    "Your funds cannot be withdrawn at this time. Please contact the account attorney regarding the outstanding tax clearance.";

  res.render("dashboard", { user, txs, withdrawError: errorMsg });
});

app.get("/admin", requireAdmin, (req, res) => {
  const admin = db
    .prepare("SELECT * FROM users WHERE id = ?")
    .get(req.session.user.id);
  const allUsers = db
    .prepare("SELECT id, username, full_name, role, balance FROM users")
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
