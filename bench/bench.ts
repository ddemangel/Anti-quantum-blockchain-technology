/**
 * Banc de mesure simple : opérations par seconde pour chaque primitive.
 * Lancer avec `npm run bench`. Les chiffres dépendent de la machine.
 */
import { performance } from "node:perf_hooks";
import {
  generateKemKeyPair,
  generateSigningKeyPair,
  kemPublicKeyOf,
  open,
  seal,
  signHybrid,
  verifyHybrid,
  verifyKeyOf,
} from "../src/index.js";

async function perSecond(label: string, iterations: number, run: () => unknown): Promise<void> {
  await run(); // échauffement
  const start = performance.now();
  for (let i = 0; i < iterations; i += 1) await run();
  const elapsed = performance.now() - start;
  const perOp = elapsed / iterations;
  const ops = 1000 / perOp;
  console.log(
    `${label.padEnd(28)} ${perOp.toFixed(3).padStart(9)} ms/op  ${Math.round(ops).toLocaleString("fr-FR").padStart(10)} op/s`,
  );
}

async function main() {
  const signing = generateSigningKeyPair();
  const verifyKey = verifyKeyOf(signing);
  const message = "charge utile de référence";
  const signature = signHybrid(message, signing);

  const recipient = generateKemKeyPair();
  const recipientPublic = kemPublicKeyOf(recipient);
  const sealed = await seal(message, recipientPublic);

  const n = 200;
  console.log("Primitive                    temps/op        débit");
  await perSecond("signature hybride", n, () => signHybrid(message, signing));
  await perSecond("vérification hybride", n, () => verifyHybrid(message, signature, verifyKey));
  await perSecond("scellement hybride", n, () => seal(message, recipientPublic));
  await perSecond("ouverture hybride", n, () => open(sealed, recipient));
}

await main();
