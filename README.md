# ZeroTrust-Frontend-Scanner

Scanner de sécurité frontend moderne pour applications React, Vite et Next.js.

## Description

ZeroTrust-Frontend-Scanner est un outil de sécurité avancé qui analyse les applications frontend modernes pour détecter les vulnérabilités courantes, les mauvaises pratiques de sécurité et les risques potentiels. Il utilise Playwright pour une analyse dynamique approfondie et génère des rapports détaillés avec des explications éducatives sur les techniques d'attaque.

## Fonctionnalités principales

### Analyse de sécurité complète

- **Headers HTTP** : Vérification de la présence et de la configuration correcte des headers de sécurité (CSP, X-Frame-Options, HSTS, X-Content-Type-Options, etc.)
- **Content Security Policy** : Détection des règles trop permissives ou manquantes dans la CSP
- **Tokens exposés** : Identification des clés API, JWT, secrets ou credentials présents dans le code frontend
- **Endpoints** : Identification des routes accessibles et des éventuelles fuites d'informations
- **Erreurs React/Vite/Next** : Détection des mauvaises pratiques (clés manquantes, state exposé, dangerouslySetInnerHTML, etc.)

### Analyseurs avancés

- **Réseaux** : Analyse des requêtes HTTP, détection des WebSockets non sécurisés, identification des erreurs API exposées
- **Storage** : Analyse des cookies (Secure, HttpOnly, SameSite), détection des données sensibles dans localStorage/sessionStorage
- **Source Maps** : Détection des source maps exposées en production
- **Dépendances** : Identification des versions obsolètes de bibliothèques et des vulnérabilités connues
- **Formulaires** : Analyse de la sécurité des formulaires (méthode GET avec données sensibles, autocomplete, etc.)
- **Trackers et Scripts Tiers** : Détection des trackers analytics et scripts externes, évaluation des risques
- **Commentaires** : Détection des secrets et informations sensibles dans les commentaires du code

### Rapports détaillés

- **Rapport HTML moderne** : Interface épurée et professionnelle avec design minimaliste
- **Rapport Markdown** : Format texte structuré pour intégration dans la documentation
- **Explications éducatives** : Pour chaque vulnérabilité, explication détaillée de comment un attaquant pourrait l'exploiter
- **Score de sécurité** : Calcul automatique d'un score sur 100 points
- **Classification par criticité** : Vulnérabilités classées (Critique, Élevée, Moyenne, Faible, Info)

## Installation

```bash
npm install
npm run build
```

## Utilisation

### Mode interactif (recommandé)

Lancez le scanner sans arguments pour accéder au mode interactif :

```bash
npm run start
```

Le mode interactif vous guide à travers la configuration du scan avec des prompts pour :
- L'URL à scanner
- La profondeur de crawl
- Le timeout
- Le format du rapport
- Le nom du fichier de sortie

### Mode ligne de commande

```bash
npm run start -- <url> [options]
```

### Options

- `-p, --profondeur <nombre>` : Profondeur de crawl (défaut: 1)
- `-t, --timeout <ms>` : Timeout en millisecondes (défaut: 30000)
- `-o, --output <fichier>` : Nom du fichier de sortie (défaut: rapport-securite)
- `-f, --format <format>` : Format du rapport (html|markdown, défaut: html)
- `-i, --interactive` : Forcer le mode interactif

### Exemples

```bash
npm run start -- https://example.com
npm run start -- https://example.com -f markdown -o mon-rapport
npm run start -- https://example.com -p 3 -t 60000
npm run start -- --interactive
```

### Via API

```typescript
import { CrawlerPlaywright } from "zerotrust-frontend-scanner";

const crawler = new CrawlerPlaywright();
await crawler.initialiser();

const resultat = await crawler.scanner({
  url: "https://example.com",
  profondeur: 2,
  timeout: 30000,
  format: "html",
  output: "rapport-securite"
});

await crawler.fermer();
```

## Structure du projet

```
src/
├── types/                    # Types TypeScript
├── analyseurs/               # Modules d'analyse
│   ├── analyseur-headers.ts
│   ├── analyseur-csp.ts
│   ├── detecteur-tokens.ts
│   ├── scanner-endpoints.ts
│   ├── detecteur-erreurs-react.ts
│   ├── analyseur-reseaux.ts
│   ├── analyseur-storage.ts
│   ├── analyseur-sourcemaps.ts
│   ├── analyseur-dependances.ts
│   ├── analyseur-formulaires.ts
│   ├── analyseur-trackers.ts
│   └── analyseur-commentaires.ts
├── crawler/                  # Module Playwright
│   └── crawler-playwright.ts
├── generateur-rapport/       # Générateurs de rapports
│   ├── generateur-html.ts
│   └── generateur-markdown.ts
├── plugins/                  # Système de plugins
│   ├── base-plugin.ts
│   └── chargeur-plugins.ts
├── cli.ts                    # Interface en ligne de commande
└── index.ts                  # Point d'entrée
```

## Types de vulnérabilités détectées

### Headers HTTP
- Headers de sécurité manquants (CSP, X-Frame-Options, HSTS, etc.)
- Configuration incorrecte des headers
- Headers recommandés absents
- X-Frame-Options mal configuré
- HSTS sans max-age

### Content Security Policy
- CSP manquante
- Règles trop permissives (unsafe-inline, unsafe-eval, wildcards)
- Directives manquantes (default-src, script-src)

### Tokens exposés
- JWT dans le code
- Clés API hardcodées
- Secrets dans le code source
- Clés AWS (AKIA)
- Clés privées (RSA)

### Endpoints
- Endpoints détectés dans le code JavaScript
- Fuites potentielles de données sensibles dans les URLs
- Méthodes HTTP utilisées

### Erreurs React/Vite/Next
- Clés manquantes dans les listes
- State exposé avec données sensibles
- Utilisation de dangerouslySetInnerHTML
- Props non validées

### Réseaux
- Requêtes HTTP non sécurisées
- WebSockets non chiffrés (ws://)
- Erreurs API exposées dans les réponses
- Données sensibles dans les URLs
- Headers d'autorisation faibles

### Storage
- Cookies sans flag Secure
- Cookies sensibles sans HttpOnly
- Cookies SameSite=None sans Secure
- Données sensibles dans localStorage
- JWT stockés dans localStorage

### Source Maps
- Source maps exposées en production
- Fichiers .map accessibles publiquement

### Dépendances
- Versions obsolètes de bibliothèques
- jQuery version 1.x (vulnérable)
- Bibliothèques avec vulnérabilités connues

### Formulaires
- Formulaires GET avec champs sensibles
- Attributs autocomplete incorrects
- Formulaires sans action explicite

### Trackers et Scripts Tiers
- Trackers analytics détectés
- Scripts tiers chargés
- Trop de domaines tiers
- Risques de chaîne d'approvisionnement

### Commentaires
- Secrets dans les commentaires
- Mots de passe en commentaires
- Tokens dans les commentaires HTML/JS

## Criticité des vulnérabilités

- **Critique** : Vulnérabilité majeure nécessitant une correction immédiate (ex: JWT dans localStorage, cookies SameSite=None sans Secure)
- **Élevée** : Vulnérabilité importante à corriger rapidement (ex: headers manquants, tokens exposés)
- **Moyenne** : Vulnérabilité modérée à corriger (ex: source maps exposées, trackers)
- **Faible** : Amélioration recommandée (ex: autocomplete manquant)
- **Info** : Information utile

## Score de sécurité

Le score de sécurité est calculé sur 100 points en fonction du nombre et de la criticité des vulnérabilités détectées :

- Vulnérabilités critiques : -10 points chacune
- Vulnérabilités élevées : -5 points chacune
- Vulnérabilités moyennes : -2 points chacune
- Vulnérabilités faibles : -1 point chacune

## Fonctionnalités avancées

### Analyse dynamique

Le scanner utilise Playwright pour :
- Charger les pages et exécuter le JavaScript
- Capturer les requêtes réseau en temps réel
- Analyser les cookies et le storage du navigateur
- Détecter les interactions dynamiques

### Explications éducatives

Chaque vulnérabilité dans le rapport HTML inclut une section expliquant :
- Comment un attaquant pourrait exploiter cette vulnérabilité
- Les étapes détaillées d'une attaque potentielle
- L'impact sur la sécurité de l'application

### Système de plugins

Architecture modulaire permettant d'ajouter facilement de nouveaux analyseurs via le système de plugins.

## Contribution

Les contributions sont les bienvenues. Veuillez suivre les conventions de code du projet :
- Code en français pour les noms de variables métier
- Pas de commentaires dans le code
- TypeScript strict activé
- Architecture modulaire

## Licence

MIT
