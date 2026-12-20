// Deliberately vulnerable sample.
const crypto = require("crypto");

const ecdh = crypto.createECDH("prime256v1");
ecdh.generateKeys();

const hash = crypto.createHash("md5").update("hello").digest("hex");
console.log(ecdh.getPublicKey("hex"), hash);
