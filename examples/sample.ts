import { createECDH, generateKeyPairSync } from "node:crypto";
import { createServer } from "node:tls";
import jwt from "jsonwebtoken";

const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const token = jwt.sign({ sub: "1" }, privateKey, { algorithm: "RS256" });
const ecdh = createECDH("prime256v1");

createServer({ minVersion: "TLSv1.1" }); // legacy TLS (auto-fix)
