import { test } from "node:test";
import assert from "node:assert/strict";
import {
  exportVerifyKey,
  generateSigningKeyPair,
  importVerifyKey,
  signHybrid,
  signatureSizes,
  utf8,
  verifyHybrid,
  verifyKeyFingerprint,
  verifyKeyOf,
} from "../src/index.js";

test("une signature hybride valide passe les deux couches", () => {
  const keys = generateSigningKeyPair();
  const signature = signHybrid("transfert: 10 LAT", keys);
  const result = verifyHybrid("transfert: 10 LAT", signature, verifyKeyOf(keys));
  assert.equal(result.ed25519, true);
  assert.equal(result.mlDsa, true);
  assert.equal(result.valid, true);
});

test("un message modifié invalide la signature", () => {
  const keys = generateSigningKeyPair();
  const signature = signHybrid("montant: 10", keys);
  const result = verifyHybrid("montant: 1000", signature, verifyKeyOf(keys));
  assert.equal(result.valid, false);
});

test("une autre clé ne peut pas vérifier", () => {
  const alice = generateSigningKeyPair();
  const mallory = generateSigningKeyPair();
  const signature = signHybrid("bonjour", alice);
  assert.equal(verifyHybrid("bonjour", signature, verifyKeyOf(mallory)).valid, false);
});

test("la couche Ed25519 seule ne suffit pas", () => {
  const keys = generateSigningKeyPair();
  const signature = signHybrid("ordre", keys);
  const broken = {
    ed25519: signature.ed25519,
    mlDsa: new Uint8Array(signatureSizes(keys.suite).signature),
  };
  const result = verifyHybrid("ordre", broken, verifyKeyOf(keys));
  assert.equal(result.ed25519, true);
  assert.equal(result.mlDsa, false);
  assert.equal(result.valid, false);
});

test("la couche ML-DSA seule ne suffit pas", () => {
  const keys = generateSigningKeyPair();
  const signature = signHybrid("ordre", keys);
  const broken = { ed25519: new Uint8Array(64), mlDsa: signature.mlDsa };
  const result = verifyHybrid("ordre", broken, verifyKeyOf(keys));
  assert.equal(result.mlDsa, true);
  assert.equal(result.ed25519, false);
  assert.equal(result.valid, false);
});

test("chaîne et octets équivalents produisent la même vérification", () => {
  const keys = generateSigningKeyPair();
  const signature = signHybrid("égalité", keys);
  assert.equal(verifyHybrid(utf8("égalité"), signature, verifyKeyOf(keys)).valid, true);
});

test("ML-DSA-65 est supporté de bout en bout", () => {
  const keys = generateSigningKeyPair("ML-DSA-65");
  const signature = signHybrid("niveau supérieur", keys);
  assert.equal(verifyHybrid("niveau supérieur", signature, verifyKeyOf(keys)).valid, true);
  assert.equal(signature.mlDsa.length, signatureSizes("ML-DSA-65").signature);
});

test("export/import d'une clé publique et empreinte stable", () => {
  const keys = generateSigningKeyPair();
  const verifyKey = verifyKeyOf(keys);
  const restored = importVerifyKey(exportVerifyKey(verifyKey));
  assert.equal(verifyKeyFingerprint(restored), verifyKeyFingerprint(verifyKey));
  const signature = signHybrid("transport", keys);
  assert.equal(verifyHybrid("transport", signature, restored).valid, true);
});
