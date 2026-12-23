const express = require("express");
const router = express.Router();
const { exec } = require("child_process");
router.get("/api/orders/:id", async (req, res) => {
  res.json({ id: req.params.id });
});
router.post("/api/search", (req, res) => {
  exec(req.body.query, () => {});
});
module.exports = router;
