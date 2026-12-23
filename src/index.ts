/**
 * hybrid-pq — cryptographie hybride post-quantique prête pour la production.
 *
 * Double sécurité : les schémas classiques (Ed25519, X25519) et les schémas
 * post-quantiques standardisés par le NIST (ML-DSA / FIPS 204, ML-KEM / FIPS 203)
 * protègent ensemble. Une opération n'est acceptée que si les deux couches
 * réussissent.
 *
 * Point d'entrée public : tout est réexporté ici.
 */
export {
  DEFAULT_KEM_SUITE,
  DEFAULT_SIGNATURE_SUITE,
  isKemSuite,
  isSignatureSuite,
  kemSizes,
  signatureSizes,
  type KemSuiteName,
  type SignatureSuiteName,
} from "./algorithms.js";

export {
  bytesToHex,
  canonicalJson,
  concatBytes,
  constantTimeEqual,
  fromBase64Url,
  fromUtf8,
  hexToBytes,
  lengthPrefix,
  randomBytes,
  toBase64Url,
  utf8,
} from "./encoding.js";

export {
  generateSigningKeyPair,
  signHybrid,
  verifyHybrid,
  verifyKeyFingerprint,
  verifyKeyOf,
  exportVerifyKey,
  importVerifyKey,
  type Ed25519KeyPair,
  type HybridSignature,
  type HybridSigningKeyPair,
  type HybridVerifyKey,
  type HybridVerifyResult,
  type MlDsaKeyPair,
} from "./sign.js";

export {
  exportSealed,
  generateKemKeyPair,
  importSealed,
  kemPublicKeyOf,
  open,
  openToString,
  seal,
  type HybridKemKeyPair,
  type HybridKemPublicKey,
  type MlKemKeyPair,
  type SealedMessage,
  type SealedMessageJson,
  type X25519KeyPair,
} from "./kem.js";

export {
  deriveIdentity,
  verifyIdentity,
  type IdentityPublicKeys,
} from "./identity.js";

export {
  envelopePayloadToString,
  signEnvelope,
  verifyEnvelope,
  type EnvelopeVerification,
  type SignedEnvelope,
} from "./envelope.js";

export { HybridPqError, isAuthenticationError } from "./errors.js";

/** Version du paquet, utile pour les en-têtes de protocole. */
export const VERSION = "0.1.0";
