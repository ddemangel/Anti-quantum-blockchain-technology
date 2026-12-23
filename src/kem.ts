/**
 * Chiffrement hybride : X25519 **et** ML-KEM-768 pour la clé, AES-256-GCM pour
 * le message.
 *
 * La clé AES n'est pas dérivée d'un seul secret : elle est calculée à partir
 * des deux secrets partagés, des deux chiffrés et des deux clés publiques du
 * destinataire. Cette liaison empêche un attaquant de substituer une couche
 * (attaque par clé inconnue partagée) : changer n'importe quel élément change
 * la clé et fait échouer l'authentification AEAD.
 */
import { x25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  DEFAULT_KEM_SUITE,
  getKemSuite,
  type KemSuiteName,
} from "./algorithms.js";
import { HybridPqError } from "./errors.js";
import {
  concatBytes,
  fromBase64Url,
  fromUtf8,
  randomBytes,
  toBase64Url,
  utf8,
} from "./encoding.js";

export interface X25519KeyPair {
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
}

export interface MlKemKeyPair {
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
}

/** Paire de clés de chiffrement hybride (X25519 + ML-KEM). */
export interface HybridKemKeyPair {
  readonly suite: KemSuiteName;
  readonly x25519: X25519KeyPair;
  readonly mlKem: MlKemKeyPair;
}

/** Clé publique de chiffrement hybride. */
export interface HybridKemPublicKey {
  readonly suite: KemSuiteName;
  readonly x25519PublicKey: Uint8Array;
  readonly mlKemPublicKey: Uint8Array;
}

/** Message chiffré hybride, autonome et sérialisable. */
export interface SealedMessage {
  readonly suite: KemSuiteName;
  readonly ephemeralX25519PublicKey: Uint8Array;
  readonly mlKemCiphertext: Uint8Array;
  readonly iv: Uint8Array;
  readonly ciphertext: Uint8Array;
}

const KEM_DOMAIN = "hybrid-pq/kem/v1";
const IV_BYTES = 12;

/** Génère une paire de clés de chiffrement hybride. */
export function generateKemKeyPair(suite: KemSuiteName = DEFAULT_KEM_SUITE): HybridKemKeyPair {
  const xSecret = x25519.utils.randomSecretKey();
  const ml = getKemSuite(suite).keygen();
  return {
    suite,
    x25519: { publicKey: x25519.getPublicKey(xSecret), secretKey: xSecret },
    mlKem: { publicKey: ml.publicKey, secretKey: ml.secretKey },
  };
}

/** Extrait la clé publique de chiffrement d'une paire de clés. */
export function kemPublicKeyOf(keyPair: HybridKemKeyPair): HybridKemPublicKey {
  return {
    suite: keyPair.suite,
    x25519PublicKey: keyPair.x25519.publicKey,
    mlKemPublicKey: keyPair.mlKem.publicKey,
  };
}

/**
 * Combinateur de secrets. Toutes les entrées qui identifient la transaction
 * cryptographique sont liées, y compris les clés publiques du destinataire.
 */
function combineSecrets(
  suite: KemSuiteName,
  sharedX25519: Uint8Array,
  sharedMlKem: Uint8Array,
  ephemeralX25519PublicKey: Uint8Array,
  mlKemCiphertext: Uint8Array,
  recipient: HybridKemPublicKey,
): Uint8Array {
  return sha256(
    concatBytes(
      utf8(`${KEM_DOMAIN}|${suite}|`),
      sharedX25519,
      sharedMlKem,
      ephemeralX25519PublicKey,
      mlKemCiphertext,
      recipient.x25519PublicKey,
      recipient.mlKemPublicKey,
    ),
  );
}

async function importAesKey(keyMaterial: Uint8Array, usage: KeyUsage): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", keyMaterial as unknown as BufferSource, "AES-GCM", false, [
    usage,
  ]);
}

/** Chiffre un message vers une clé publique hybride. */
export async function seal(
  message: Uint8Array | string,
  recipient: HybridKemPublicKey,
): Promise<SealedMessage> {
  const plaintext = typeof message === "string" ? utf8(message) : message;
  const ephemeralSecret = x25519.utils.randomSecretKey();
  const ephemeralPublic = x25519.getPublicKey(ephemeralSecret);
  const sharedX25519 = x25519.getSharedSecret(ephemeralSecret, recipient.x25519PublicKey);
  const encapsulated = getKemSuite(recipient.suite).encapsulate(recipient.mlKemPublicKey);
  const keyMaterial = combineSecrets(
    recipient.suite,
    sharedX25519,
    encapsulated.sharedSecret,
    ephemeralPublic,
    encapsulated.cipherText,
    recipient,
  );
  const iv = randomBytes(IV_BYTES);
  const aesKey = await importAesKey(keyMaterial, "encrypt");
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv as unknown as BufferSource }, aesKey, plaintext as unknown as BufferSource),
  );
  return {
    suite: recipient.suite,
    ephemeralX25519PublicKey: ephemeralPublic,
    mlKemCiphertext: encapsulated.cipherText,
    iv,
    ciphertext,
  };
}

/** Déchiffre un message scellé avec la paire de clés du destinataire. */
export async function open(
  sealed: SealedMessage,
  recipient: HybridKemKeyPair,
): Promise<Uint8Array> {
  if (sealed.suite !== recipient.suite) {
    throw new HybridPqError(
      "SUITE_MISMATCH",
      `Suite du message (${sealed.suite}) différente de la clé (${recipient.suite}).`,
    );
  }
  const publicKey = kemPublicKeyOf(recipient);
  const sharedX25519 = x25519.getSharedSecret(
    recipient.x25519.secretKey,
    sealed.ephemeralX25519PublicKey,
  );
  const sharedMlKem = getKemSuite(recipient.suite).decapsulate(
    sealed.mlKemCiphertext,
    recipient.mlKem.secretKey,
  );
  const keyMaterial = combineSecrets(
    recipient.suite,
    sharedX25519,
    sharedMlKem,
    sealed.ephemeralX25519PublicKey,
    sealed.mlKemCiphertext,
    publicKey,
  );
  const aesKey = await importAesKey(keyMaterial, "decrypt");
  try {
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: sealed.iv as unknown as BufferSource },
      aesKey,
      sealed.ciphertext as unknown as BufferSource,
    );
    return new Uint8Array(plaintext);
  } catch (cause) {
    throw new HybridPqError(
      "DECRYPT_FAILED",
      "Déchiffrement refusé : message altéré ou mauvaise clé.",
      { cause },
    );
  }
}

/** Déchiffre et décode en UTF-8. */
export async function openToString(
  sealed: SealedMessage,
  recipient: HybridKemKeyPair,
): Promise<string> {
  return fromUtf8(await open(sealed, recipient));
}

/** Forme JSON transportable d'un message scellé (base64url). */
export interface SealedMessageJson {
  readonly suite: KemSuiteName;
  readonly eph: string;
  readonly kem: string;
  readonly iv: string;
  readonly ct: string;
}

/** Sérialise un message scellé pour le transport (JSON + base64url). */
export function exportSealed(sealed: SealedMessage): SealedMessageJson {
  return {
    suite: sealed.suite,
    eph: toBase64Url(sealed.ephemeralX25519PublicKey),
    kem: toBase64Url(sealed.mlKemCiphertext),
    iv: toBase64Url(sealed.iv),
    ct: toBase64Url(sealed.ciphertext),
  };
}

/** Reconstruit un message scellé depuis sa forme transportée. */
export function importSealed(json: SealedMessageJson): SealedMessage {
  return {
    suite: json.suite,
    ephemeralX25519PublicKey: fromBase64Url(json.eph),
    mlKemCiphertext: fromBase64Url(json.kem),
    iv: fromBase64Url(json.iv),
    ciphertext: fromBase64Url(json.ct),
  };
}
