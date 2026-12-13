# Révisions Réseaux & Cyber — BTS SIO SISR

**Site en ligne : https://alexis2004quentin-lgtm.github.io/revision-reseaux-cyber/**

Site d'entraînement entre amis : **398 exercices** (263 QCM, 75 commandes Cisco IOS / iptables / Snort à taper, 60 tableaux à remplir) sur le modèle OSI, les protocoles, l'analyse de trames, l'adressage IP, le VLSM, le routage statique, les VLAN, la DMZ / iptables et Snort.

- **Connexion par prénom, sans mot de passe** : ta progression est enregistrée en ligne et revient sur n'importe quel appareil. Même prénom = même progression (ajoutez une initiale si deux personnes ont le même prénom).
- **Classement** (questions maîtrisées, réussite, activité sur 7 jours, série de jours) et **suivi** de chaque joueur : progression par thème, activité sur 14 jours, dernières sessions.
- **Une explication après chaque réponse** (les 398 exercices), reprise dans le bilan de fin de session.
- **Tab complète les commandes** comme sur un vrai switch : `conf` → `configure`, `int g` → `interface GigabitEthernet`, `-j ACC` → `ACCEPT`, `(m` → `msg:` ; s'il y a plusieurs suites possibles, elles s'affichent. Les valeurs (adresses, VLAN, noms) ne sont jamais complétées. Sur téléphone, un bouton « ⇥ Tab » fait la même chose.
- Correction immédiate, questions ratées reprises en priorité, mode sombre, version téléphone.

## Activer le classement en ligne (déjà fait pour ce dépôt, à refaire seulement sur une copie)

Le site est statique (GitHub Pages). Les progressions sont stockées dans une base **Firebase Realtime Database** (offre gratuite Spark, sans carte bancaire).

1. Sur <https://console.firebase.google.com>, crée un projet (Google Analytics inutile).
2. Menu **Build → Realtime Database → Créer une base de données**, emplacement **Belgique (europe-west1)**, démarrer en **mode verrouillé**.
3. Onglet **Règles** : colle le contenu de [`firebase-rules.json`](firebase-rules.json), puis **Publier**.
4. Copie l'adresse de la base (du type `https://xxx-default-rtdb.europe-west1.firebasedatabase.app`) dans [`config.js`](config.js), champ `db`, puis pousse le fichier.

Sans adresse dans `config.js`, le site marche quand même, mais la progression reste sur l'appareil et le classement est désactivé.

> Pas de mot de passe : n'importe qui qui connaît l'adresse de la base peut modifier les scores. C'est voulu pour un groupe d'amis, ne mettez rien de personnel dedans.

## Fichiers

| Fichier | Rôle |
| --- | --- |
| `index.html` | page |
| `style.css` | mise en forme (clair / sombre, mobile) |
| `engine.js` | correction des commandes (abréviations IOS, options iptables dans le désordre, règles Snort) et des cases de tableau |
| `complete.js` | complétion par Tab des commandes (mots-clés IOS selon le mode, options et valeurs iptables/snort, mots-clés Snort) |
| `data.js` | les exercices : `QCM` (bonne réponse toujours en premier, mélangée à l'affichage), `CMD`, `TAB` |
| `app.js` | interface, joueurs, synchro, classement |
| `config.js` | adresse de la base Firebase |
| `firebase-rules.json` | règles de sécurité de la base |

Données en base : `p/<prénom>` = progression complète d'un joueur (synchro entre ses appareils), `s/<prénom>` = résumé lu par le classement.
