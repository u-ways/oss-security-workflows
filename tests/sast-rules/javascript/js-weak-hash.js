const crypto = require("crypto");

function digest(data) {
  // ruleid: js-weak-hash
  crypto.createHash("md5").update(data);
  // ruleid: js-weak-hash
  crypto.createHash("sha1").update(data);
  // ok: js-weak-hash
  return crypto.createHash("sha256").update(data).digest("hex");
}
