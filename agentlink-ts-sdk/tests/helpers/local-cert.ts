/** Runtime-generated localhost self-signed cert for TLS pinning tests.
 *
 * No private key is committed to the repository: a throwaway EC P-256
 * keypair + self-signed cert is created in a temp dir per test run via the
 * `openssl` CLI (available on macOS/Linux by default). SANs cover
 * 127.0.0.1 and localhost so Node's TLS hostname verification succeeds.
 */
import { spawnSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tlsSpkiPin } from "../../src/index.js";

export interface LocalCert {
  cert: string;
  key: string;
  pin: string;
  spki_sha256_hex: string;
}

export function makeLocalCert(): LocalCert {
  const dir = mkdtempSync(join(tmpdir(), "agentlink-tls-test-"));
  const certPath = join(dir, "cert.pem");
  const keyPath = join(dir, "key.pem");
  const result = spawnSync("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
    "-keyout", keyPath, "-out", certPath, "-days", "1", "-nodes",
    "-subj", "/CN=localhost",
    "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
  ], { encoding: "utf8" });
  if (result.status !== 0) {
    throw new Error("openssl is required to generate test certificates: " + result.stderr);
  }
  const cert = readFileSync(certPath, "utf8");
  const key = readFileSync(keyPath, "utf8");
  // Validate the cert parses and derive the SPKI pin from it (self-consistent).
  new X509Certificate(cert);
  const pin = tlsSpkiPin(cert);
  const spki_sha256_hex = Buffer.from(pin.replace(/^sha256\//, ""), "base64").toString("hex");
  return { cert, key, pin, spki_sha256_hex };
}
