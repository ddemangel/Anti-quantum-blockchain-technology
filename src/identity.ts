/**
 * Identité publique hybride.
 *
 * L'identifiant engage les quatre clés publiques (deux de signature, deux de
 * chiffrement) ainsi que leurs suites. Remplacer n'importe laquelle change
 * l'identifiant : un attaquant ne peut pas échanger la clé ML-DSA ou ML-KEM
 * contre la sienne sans invalider l'adresse.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, canonicalJson, concatBytes, utf8 } from "./encoding.js";
import type { HybridKemPublicKey } from "./kem.js";
import type { HybridVerifyKey } from "./sign.js";

const IDENTITY_DOMAIN = "hybrid-pq/id/v1";

/** Ensemble minimal de clés publiques décrivant une identité complète. */
export interface IdentityPublicKeys {
  readonly signing: HybridVerifyKey;
  readonly encryption: HybridKemPublicKey;
}

/**
 * Dérive un identifiant lisible du type `hpq1…` à partir des clés publiques.
 * Déterministe : mêmes clés ⇒ même identifiant.
 */
export function deriveIdentity(keys: IdentityPublicKeys): string {
  const material = canonicalJson({
    signingSuite: keys.signing.suite,
    kemSuite: keys.encryption.suite,
    ed25519: bytesToHex(keys.signing.ed25519PublicKey),
    mlDsa: bytesToHex(keys.signing.mlDsaPublicKey),
    x25519: bytesToHex(keys.encryption.x25519PublicKey),
    mlKem: bytesToHex(keys.encryption.mlKemPublicKey),
  });
  const digest = sha256(concatBytes(utf8(`${IDENTITY_DOMAIN}|`), utf8(material)));
  return `hpq1${bytesToHex(digest).slice(0, 40)}`;
}

/** Vérifie qu'un identifiant correspond bien aux clés publiques fournies. */
export function verifyIdentity(keys: IdentityPublicKeys, identity: string): boolean {
  return deriveIdentity(keys) === identity;
}
