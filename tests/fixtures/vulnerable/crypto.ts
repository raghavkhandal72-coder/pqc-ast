// Intentionally vulnerable fixture.
import { createHash, createDiffieHellman } from "crypto";

const dh = createDiffieHellman(2048);
const digest = createHash("md5");
type LegacyCipher = "rc4";
