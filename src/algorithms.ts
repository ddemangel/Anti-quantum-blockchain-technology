/**
 * Registre des algorithmes post-quantiques standardisés par le NIST.
 *
 * - Signatures : ML-DSA (FIPS 204, ex-Dilithium).
 * - Encapsulation de clé : ML-KEM (FIPS 203, ex-Kyber).
 *
 * Le choix du niveau est explicite et fait partie de l'identité cryptographique :
 * une signature produite avec ML-DSA-44 ne doit jamais être vérifiée en ML-DSA-65.
 */
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem512, ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";

export type SignatureSuiteName = "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";
export type KemSuiteName = "ML-KEM-512" | "ML-KEM-768" | "ML-KEM-1024";

export const DEFAULT_SIGNATURE_SUITE: SignatureSuiteName = "ML-DSA-65";
export const DEFAULT_KEM_SUITE: KemSuiteName = "ML-KEM-768";

export interface DsaSuite {
  readonly lengths: { publicKey: number; secretKey: number; signature: number };
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean;
}

export interface KemSuite {
  readonly lengths: { publicKey: number; secretKey: number; cipherText: number };
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  encapsulate(
    publicKey: Uint8Array,
    seed?: Uint8Array,
  ): { cipherText: Uint8Array; sharedSecret: Uint8Array };
  decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array;
}

const SIGN_SUITES: Record<SignatureSuiteName, DsaSuite> = {
  "ML-DSA-44": ml_dsa44 as unknown as DsaSuite,
  "ML-DSA-65": ml_dsa65 as unknown as DsaSuite,
  "ML-DSA-87": ml_dsa87 as unknown as DsaSuite,
};

const KEM_SUITES: Record<KemSuiteName, KemSuite> = {
  "ML-KEM-512": ml_kem512 as unknown as KemSuite,
  "ML-KEM-768": ml_kem768 as unknown as KemSuite,
  "ML-KEM-1024": ml_kem1024 as unknown as KemSuite,
};

/** Récupère l'implémentation d'une suite de signature, ou lève une erreur claire. */
export function getSignatureSuite(name: SignatureSuiteName): DsaSuite {
  const suite = SIGN_SUITES[name];
  if (!suite) throw new Error(`Suite de signature inconnue : ${String(name)}`);
  return suite;
}

/** Récupère l'implémentation d'une suite KEM, ou lève une erreur claire. */
export function getKemSuite(name: KemSuiteName): KemSuite {
  const suite = KEM_SUITES[name];
  if (!suite) throw new Error(`Suite KEM inconnue : ${String(name)}`);
  return suite;
}

/** Vérifie qu'un nom est une suite de signature supportée. */
export function isSignatureSuite(value: unknown): value is SignatureSuiteName {
  return typeof value === "string" && value in SIGN_SUITES;
}

/** Vérifie qu'un nom est une suite KEM supportée. */
export function isKemSuite(value: unknown): value is KemSuiteName {
  return typeof value === "string" && value in KEM_SUITES;
}

/** Tailles en octets des clés et signatures pour une suite de signature. */
export function signatureSizes(name: SignatureSuiteName) {
  const { publicKey, secretKey, signature } = getSignatureSuite(name).lengths;
  return { publicKey, secretKey, signature };
}

/** Tailles en octets des clés et chiffrés pour une suite KEM. */
export function kemSizes(name: KemSuiteName) {
  const { publicKey, secretKey, cipherText } = getKemSuite(name).lengths;
  return { publicKey, secretKey, cipherText };
}
