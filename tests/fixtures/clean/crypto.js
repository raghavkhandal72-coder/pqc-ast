// Clean fixture.
const crypto = require("crypto");

const hash = crypto.createHash("sha384");
const cipher = crypto.createCipheriv("chacha20-poly1305", key, nonce);
