import { test } from "node:test";
import assert from "node:assert/strict";
import {
  envelopePayloadToString,
  generateSigningKeyPair,
  signEnvelope,
  utf8,
  verifyEnvelope,
  verifyKeyOf,
} from "../src/index.js";

test("enveloppe signée : aller-retour valide", () => {
  const keys = generateSigningKeyPair();
  const envelope = signEnvelope('{"action":"virement","montant":10}', keys);
  const result = verifyEnvelope(envelope, verifyKeyOf(keys));
  assert.equal(result.valid, true);
  assert.equal(result.detail.ed25519, true);
  assert.equal(result.detail.mlDsa, true);
  assert.equal(envelopePayloadToString(result.payload as Uint8Array), '{"action":"virement","montant":10}');
});

test("un payload altéré invalide l'enveloppe et ne renvoie rien", () => {
  const keys = generateSigningKeyPair();
  const envelope = signEnvelope("montant=10", keys);
  const forged = { ...envelope, payload: Buffer.from("montant=1000").toString("base64url") };
  const result = verifyEnvelope(forged, verifyKeyOf(keys));
  assert.equal(result.valid, false);
  assert.equal(result.payload, null);
});

test("une signature retirée invalide l'enveloppe", () => {
  const keys = generateSigningKeyPair();
  const envelope = signEnvelope("ordre", keys);
  const forged = {
    ...envelope,
    signature: { ...envelope.signature, mlDsa: envelope.signature.ed25519 },
  };
  const result = verifyEnvelope(forged, verifyKeyOf(keys));
  assert.equal(result.valid, false);
  assert.equal(result.detail.mlDsa, false);
});

test("une autre clé rejette l'enveloppe", () => {
  const keys = generateSigningKeyPair();
  const other = generateSigningKeyPair();
  const envelope = signEnvelope("secret", keys);
  assert.equal(verifyEnvelope(envelope, verifyKeyOf(other)).valid, false);
});

test("une suite incohérente est rejetée", () => {
  const keys = generateSigningKeyPair("ML-DSA-44");
  const envelope = signEnvelope("niveau", keys);
  const forged = { ...envelope, suite: "ML-DSA-65" as const };
  assert.equal(verifyEnvelope(forged, verifyKeyOf(keys)).valid, false);
});

test("le payload binaire est préservé", () => {
  const keys = generateSigningKeyPair();
  const bytes = utf8("binaire: \u0000\u0001\u0002");
  const envelope = signEnvelope(bytes, keys);
  const result = verifyEnvelope(envelope, verifyKeyOf(keys));
  assert.deepEqual(result.payload, bytes);
});
