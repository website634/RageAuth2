import crypto from "node:crypto";
import tls, { type PeerCertificate } from "node:tls";

export function verifyCoreTlsIdentity(
  hostname: string,
  certificate: PeerCertificate,
  pins: readonly Buffer[]
): Error | undefined {
  const hostnameError = tls.checkServerIdentity(hostname, certificate);
  if (hostnameError) {
    return hostnameError;
  }
  if (pins.length < 1 || !certificate.raw) {
    return new Error("RageAuth core TLS certificate pin is unavailable");
  }

  let spki: Buffer | null = null;
  let digest: Buffer | null = null;
  try {
    const parsed = new crypto.X509Certificate(certificate.raw);
    const exported = parsed.publicKey.export({
      format: "der",
      type: "spki"
    });
    spki = Buffer.isBuffer(exported) ? exported : Buffer.from(exported);
    digest = crypto.createHash("sha256").update(spki).digest();
    const matched = pins.some(
      (pin) =>
        pin.length === digest!.length &&
        crypto.timingSafeEqual(pin, digest!)
    );
    return matched
      ? undefined
      : new Error("RageAuth core TLS public-key pin did not match");
  } catch {
    return new Error("RageAuth core TLS certificate could not be verified");
  } finally {
    spki?.fill(0);
    digest?.fill(0);
  }
}
