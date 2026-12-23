# Politique de sécurité

## Signaler une vulnérabilité

N'ouvrez pas d'issue publique pour un problème de sécurité. Utilisez le
signalement privé de vulnérabilité du dépôt (onglet Security, « Report a
vulnerability ») avec, si possible :

- une description du problème et de son impact ;
- les étapes de reproduction ou un test minimal ;
- la version et l'environnement concernés.

Vous recevrez un accusé de réception sous quelques jours. Une correction et une
divulgation coordonnée seront proposées avant toute publication.

## Périmètre

Sont concernés les défauts qui cassent les garanties annoncées : acceptation
d'une signature avec une seule couche valide, déchiffrement d'un message altéré,
substitution de clé non détectée, confusion de suites, ou fuite de secret.

Les limites connues et documentées (absence d'audit, canaux auxiliaires en
JavaScript, combinateur non standardisé) ne sont pas des vulnérabilités, mais
des sujets de durcissement. Voir la section « Sécurité et limites » du README.

## Versions prises en charge

La dernière version mineure reçoit les correctifs de sécurité. Les versions
antérieures sont corrigées au cas par cas.
