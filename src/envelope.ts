/**
 * Enveloppe signée : l'unité de message prête à circuler (API, file d'attente,
 * stockage). Format JSON stable, signatures hybrides Ed25519 + ML-DSA.
 *
 * Le contenu signé est la sérialisation canonique de `{ v, suite, payload }`.
 * Toute modification d'un seul octet du payload ou de l'en-tête invalide
 * l'enveloppe.
 */
import {
  canonicalJson,
  fromBase64Url,
  toBase64Url,
  utf8,
  fromUtf8,
} from "./encoding.js";
import { isSignatureSuite, type SignatureSuiteName } from "./algorithms.js";
import {
  signHybrid,
  verifyHybrid,
  type HybridSigningKeyPair,
  type HybridVerifyKey,
  type HybridVerifyResult,
} from "./sign.js";

export interface SignedEnvelope {
  readonly v: 1;
  readonly suite: SignatureSuiteName;
  /** Contenu brut encodé en base64url. */
  readonly payload: string;
  readonly signature: {
    readonly ed25519: string;
    readonly mlDsa: string;
  };
}

export interface EnvelopeVerification {
  readonly valid: boolean;
  readonly detail: HybridVerifyResult;
  /** Payload décodé uniquement si `valid` est vrai, sinon `null`. */
  readonly payload: Uint8Array | null;
}

function signingInput(envelope: Pick<SignedEnvelope, "v" | "suite" | "payload">): Uint8Array {
  return utf8(canonicalJson({ v: envelope.v, suite: envelope.suite, payload: envelope.payload }));
}

/** Signe un payload et renvoie une enveloppe sérialisable. */
export function signEnvelope(
  payload: Uint8Array | string,
  keyPair: HybridSigningKeyPair,
): SignedEnvelope {
  const bytes = typeof payload === "string" ? utf8(payload) : payload;
  const body = { v: 1 as const, suite: keyPair.suite, payload: toBase64Url(bytes) };
  const signature = signHybrid(signingInput(body), keyPair);
  return {
    ...body,
    signature: {
      ed25519: toBase64Url(signature.ed25519),
      mlDsa: toBase64Url(signature.mlDsa),
    },
  };
}

/** Vérifie une enveloppe et renvoie son payload si elle est authentique. */
export function verifyEnvelope(
  envelope: SignedEnvelope,
  verifyKey: HybridVerifyKey,
): EnvelopeVerification {
  const invalid: EnvelopeVerification = {
    valid: false,
    detail: { valid: false, ed25519: false, mlDsa: false },
    payload: null,
  };
  if (envelope.v !== 1 || !isSignatureSuite(envelope.suite) || envelope.suite !== verifyKey.suite) {
    return invalid;
  }
  let detail: HybridVerifyResult;
  try {
    detail = verifyHybrid(
      signingInput(envelope),
      {
        ed25519: fromBase64Url(envelope.signature.ed25519),
        mlDsa: fromBase64Url(envelope.signature.mlDsa),
      },
      verifyKey,
    );
  } catch {
    return invalid;
  }
  if (!detail.valid) return { valid: false, detail, payload: null };
  return { valid: true, detail, payload: fromBase64Url(envelope.payload) };
}

/** Décode le payload vérifié en UTF-8. */
export function envelopePayloadToString(payload: Uint8Array): string {
  return fromUtf8(payload);
}
