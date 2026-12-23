/**
 * Signatures hybrides : Ed25519 **et** ML-DSA sur le même message.
 *
 * Politique de sécurité : une signature n'est valide que si les deux couches
 * vérifient. Une seule couche qui réussit n'autorise jamais rien.
 *
 * - Shor casse Ed25519 → ML-DSA protège encore.
 * - Défaut dans ML-DSA → Ed25519 protège encore.
 * - Les deux ne tombent que si les deux tombent en même temps.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  DEFAULT_SIGNATURE_SUITE,
  getSignatureSuite,
  type SignatureSuiteName,
} from "./algorithms.js";
import {
  concatBytes,
  fromBase64Url as fromB64,
  toBase64Url as toB64,
  utf8,
} from "./encoding.js";

export interface Ed25519KeyPair {
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
}

export interface MlDsaKeyPair {
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
}

/** Paire de clés de signature hybride. */
export interface HybridSigningKeyPair {
  readonly suite: SignatureSuiteName;
  readonly ed25519: Ed25519KeyPair;
  readonly mlDsa: MlDsaKeyPair;
}

/** Clé publique de vérification hybride (aucun secret). */
export interface HybridVerifyKey {
  readonly suite: SignatureSuiteName;
  readonly ed25519PublicKey: Uint8Array;
  readonly mlDsaPublicKey: Uint8Array;
}

/** Signature hybride : les deux signatures, sur exactement les mêmes octets. */
export interface HybridSignature {
  readonly ed25519: Uint8Array;
  readonly mlDsa: Uint8Array;
}

/** Détail de vérification, utile pour l'audit et le diagnostic. */
export interface HybridVerifyResult {
  /** Vrai uniquement si Ed25519 ET ML-DSA vérifient. */
  readonly valid: boolean;
  readonly ed25519: boolean;
  readonly mlDsa: boolean;
}

const SIGN_DOMAIN = "hybrid-pq/sign/v1";

/**
 * Construit le message réellement signé : domaine + suite + message.
 * Inclure la suite empêche toute confusion entre niveaux de sécurité.
 */
function signingPayload(message: Uint8Array | string, suite: SignatureSuiteName): Uint8Array {
  const bytes = typeof message === "string" ? utf8(message) : message;
  return concatBytes(utf8(`${SIGN_DOMAIN}|${suite}|`), bytes);
}

/** Génère une paire de clés de signature hybride (Ed25519 + ML-DSA). */
export function generateSigningKeyPair(
  suite: SignatureSuiteName = DEFAULT_SIGNATURE_SUITE,
): HybridSigningKeyPair {
  const edSecret = ed25519.utils.randomSecretKey();
  const ml = getSignatureSuite(suite).keygen();
  return {
    suite,
    ed25519: {
      publicKey: ed25519.getPublicKey(edSecret),
      secretKey: edSecret,
    },
    mlDsa: { publicKey: ml.publicKey, secretKey: ml.secretKey },
  };
}

/** Extrait la clé publique de vérification d'une paire de clés. */
export function verifyKeyOf(keyPair: HybridSigningKeyPair): HybridVerifyKey {
  return {
    suite: keyPair.suite,
    ed25519PublicKey: keyPair.ed25519.publicKey,
    mlDsaPublicKey: keyPair.mlDsa.publicKey,
  };
}

/** Signe un message avec les deux algorithmes. */
export function signHybrid(
  message: Uint8Array | string,
  keyPair: HybridSigningKeyPair,
): HybridSignature {
  const payload = signingPayload(message, keyPair.suite);
  return {
    ed25519: ed25519.sign(payload, keyPair.ed25519.secretKey),
    mlDsa: getSignatureSuite(keyPair.suite).sign(payload, keyPair.mlDsa.secretKey),
  };
}

/**
 * Vérifie une signature hybride. `valid` n'est vrai que si les DEUX couches
 * vérifient. Les erreurs d'encodage sont traitées comme un échec, jamais comme
 * une exception non contrôlée.
 */
export function verifyHybrid(
  message: Uint8Array | string,
  signature: HybridSignature,
  verifyKey: HybridVerifyKey,
): HybridVerifyResult {
  const payload = signingPayload(message, verifyKey.suite);
  let edOk = false;
  let mlOk = false;
  try {
    edOk = ed25519.verify(signature.ed25519, payload, verifyKey.ed25519PublicKey);
  } catch {
    edOk = false;
  }
  try {
    mlOk = getSignatureSuite(verifyKey.suite).verify(
      signature.mlDsa,
      payload,
      verifyKey.mlDsaPublicKey,
    );
  } catch {
    mlOk = false;
  }
  return { valid: edOk && mlOk, ed25519: edOk, mlDsa: mlOk };
}

/**
 * Empreinte courte et stable d'une clé publique de vérification.
 * Pratique pour un identifiant de clé (`kid`) dans un en-tête.
 */
export function verifyKeyFingerprint(verifyKey: HybridVerifyKey): string {
  const digest = sha256(
    concatBytes(
      utf8(`${SIGN_DOMAIN}/fingerprint|${verifyKey.suite}|`),
      verifyKey.ed25519PublicKey,
      verifyKey.mlDsaPublicKey,
    ),
  );
  return Array.from(digest.subarray(0, 8), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** Sérialise une clé publique de vérification en base64url (transport JSON). */
export function exportVerifyKey(verifyKey: HybridVerifyKey): {
  suite: SignatureSuiteName;
  ed25519: string;
  mlDsa: string;
} {
  return {
    suite: verifyKey.suite,
    ed25519: toB64(verifyKey.ed25519PublicKey),
    mlDsa: toB64(verifyKey.mlDsaPublicKey),
  };
}

/** Reconstruit une clé publique de vérification depuis sa forme transportée. */
export function importVerifyKey(exported: {
  suite: SignatureSuiteName;
  ed25519: string;
  mlDsa: string;
}): HybridVerifyKey {
  return {
    suite: exported.suite,
    ed25519PublicKey: fromB64(exported.ed25519),
    mlDsaPublicKey: fromB64(exported.mlDsa),
  };
}
