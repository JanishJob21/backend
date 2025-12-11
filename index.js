require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");

const app = express();
app.use(express.json());
app.use(cors());

// -------------------- MONGO CONNECT --------------------
mongoose.connect(process.env.MONGO_URI)
    .then(() => console.log("MongoDB Connected"))
    .catch(err => console.log("MongoDB Error:", err));


// -------------------- USER SCHEMA ----------------------
const userSchema = new mongoose.Schema({
    name: String,
    email: { type: String, unique: true },
    password: String,
    role: { type: String, default: "employee" }
});
const User = mongoose.model("User", userSchema);


// -------------------- ATTENDANCE SCHEMA ----------------
const attendanceSchema = new mongoose.Schema({
    user: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
    date: String,
    status: String
});
const Attendance = mongoose.model("Attendance", attendanceSchema);


// -------------------- LEAVE SCHEMA ---------------------
const leaveSchema = new mongoose.Schema({
    user: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
    fromDate: String,
    toDate: String,
    reason: String,
    status: { type: String, default: "Pending" }
});
const Leave = mongoose.model("Leave", leaveSchema);


// -------------------- JWT VERIFY MIDDLEWARE ------------
const verifyToken = (req, res, next) => {
    let token = req.headers.authorization;
    if (!token) return res.status(401).send("Token missing");

    token = token.replace("Bearer ", "");

    jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
        if (err) return res.status(403).send("Invalid token");
        req.userId = decoded.userId;
        req.role = decoded.role;
        next();
    });
};


// -------------------- REGISTER -------------------------
app.post("/api/register", async (req, res) => {
  try {
    const { name, email, password, role } = req.body;

    const exists = await User.findOne({ email });
    if (exists)
      return res.status(400).json({ message: "User already exists" });

    const hashed = await bcrypt.hash(password, 10);

    const user = new User({ name, email, password: hashed, role });
    await user.save();

    return res.json({ message: "Registration Successful" });
  } catch (err) {
    return res.status(500).json({ message: "Error registering user" });
  }
});




// -------------------- LOGIN ----------------------------
app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });
    if (!user)
      return res.status(400).json({ message: "Invalid credentials" });

    const match = await bcrypt.compare(password, user.password);
    if (!match)
      return res.status(400).json({ message: "Invalid credentials" });

    const token = jwt.sign(
      { userId: user._id, role: user.role },
      process.env.JWT_SECRET
    );

    return res.json({
      message: "Login Successful",
      token,
      role: user.role,
      user: {
        name: user.name,
        email: user.email
      }
    });

  } catch {
    return res.status(500).json({ message: "Server error" });
  }
});




// --------------------------------------------------------
//                ATTENDANCE APIs
// --------------------------------------------------------

// ✔ ADD ATTENDANCE
app.post("/api/attendance", verifyToken, async (req, res) => {
    const { date, status } = req.body;

    const already = await Attendance.findOne({ user: req.userId, date });
    if (already) return res.status(400).send("Already marked");

    const attendance = new Attendance({
        user: req.userId,
        date,
        status
    });

    await attendance.save();
    res.json(attendance);
});


// ✔ GET ATTENDANCE FOR USER
app.get("/api/attendance", verifyToken, async (req, res) => {
    const records = await Attendance.find({ user: req.userId });
    res.json(records);
});


// ✔ UPDATE ATTENDANCE
app.put("/api/attendance/:id", verifyToken, async (req, res) => {
    const updated = await Attendance.findOneAndUpdate(
        { _id: req.params.id, user: req.userId },
        req.body,
        { new: true }
    );

    if (!updated) return res.status(404).send("Not found");

    res.json(updated);
});


// ✔ DELETE ATTENDANCE
app.delete("/api/attendance/:id", verifyToken, async (req, res) => {
    const deleted = await Attendance.findOneAndDelete({
        _id: req.params.id,
        user: req.userId
    });

    if (!deleted) return res.status(404).send("Not found");

    res.json({ message: "Attendance deleted" });
});



// --------------------------------------------------------
//                  LEAVE APIs
// --------------------------------------------------------

// ✔ APPLY LEAVE
app.post("/api/leave", verifyToken, async (req, res) => {
    const { fromDate, toDate, reason } = req.body;

    const leave = new Leave({
        user: req.userId,
        fromDate,
        toDate,
        reason
    });

    await leave.save();
    res.json({ message: "Leave Applied", leave });
});


// ✔ GET ALL LEAVES (admin only)
app.get("/api/leave", verifyToken, async (req, res) => {
  try {
    // Only admin can see all leaves
    if (req.role !== "admin") return res.status(403).send("Admins only");

    const all = await Leave.find().populate("user", "name email"); // Populate user name
    res.json(all);
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});




// ✔ UPDATE LEAVE STATUS (admin)
app.put("/api/leave/:id", verifyToken, async (req, res) => {
    if (req.role !== "admin") return res.status(403).send("Admins only");

    const updated = await Leave.findByIdAndUpdate(
        req.params.id,
        { status: req.body.status },
        { new: true }
    );

    res.json(updated);
});


// ✔ DELETE LEAVE
app.delete("/api/leave/:id", verifyToken, async (req, res) => {
    const deleted = await Leave.findOneAndDelete({
        _id: req.params.id,
        user: req.userId
    });

    if (!deleted) return res.status(404).send("Not found");

    res.json({ message: "Leave deleted" });
});


// -------------------- SERVER START ----------------------
app.listen(process.env.PORT, () =>
    console.log(`Server running on port ${process.env.PORT}`)
);
