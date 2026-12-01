const https = require("https");

// ruleid: js-tls-reject-unauthorized-false
const agent = new https.Agent({ rejectUnauthorized: false });
// ruleid: js-tls-reject-unauthorized-false
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
// ok: js-tls-reject-unauthorized-false
const safe = new https.Agent({ rejectUnauthorized: true });
module.exports = { agent, safe };
