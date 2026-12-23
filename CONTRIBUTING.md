# Contribuer

Merci de votre intérêt. Ce projet vise un code lisible, testé et honnête sur ses
limites.

## Mise en place

```bash
npm install
npm run typecheck
npm test
npm run build
```

## Règles

1. Toute modification de comportement doit venir avec un test qui échoue avant
   et passe après.
2. Respectez la politique de sécurité : une seule couche ne doit jamais suffire.
   Un test doit le vérifier.
3. Ne retirez pas un contrôle de sûreté pour gagner en performance sans mesure
   comparative et sans discussion préalable.
4. Le code est en TypeScript strict, en ESM, avec des imports portant l'extension
   `.js`. Les commentaires et la documentation sont en français.
5. Gardez les dépendances au minimum. Les primitives viennent de `@noble/*`.
6. Formatez avec `npx prettier --write .` et vérifiez avec `npm run typecheck`.

## Proposer une modification

1. Ouvrez une issue pour discuter d'un changement important.
2. Créez une branche, faites des commits clairs et atomiques.
3. Vérifiez que `npm test` et `npm run build` passent.
4. Ouvrez une demande de fusion en expliquant le problème et la solution.

## Sécurité

Pour un problème de sécurité, suivez `SECURITY.md` et n'ouvrez pas d'issue
publique.
