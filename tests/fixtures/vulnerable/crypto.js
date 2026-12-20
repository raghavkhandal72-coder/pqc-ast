// Intentionally vulnerable fixture.
const crypto = require("crypto");

const ecdh = crypto.createECDH("prime256v1");
const hash = crypto.createHash("sha1");
const cipher = crypto.createCipheriv("des-cbc", key, iv);
const pair = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
