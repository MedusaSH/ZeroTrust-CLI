import { Criticite, Vulnerabilite, ResultatTokens, TokenDetecte } from "../types/index.js";
import fs from "fs/promises";
import path from "path";

interface PatternToken {
  nom: string;
  regex: RegExp;
  criticite: Criticite;
}

const PATTERNS_TOKENS: PatternToken[] = [
  {
    nom: "JWT",
    regex: /eyJ[A-Za-z0-9-_=]+\.eyJ[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*/g,
    criticite: Criticite.CRITIQUE
  },
  {
    nom: "Clé API",
    regex: /(api[_-]?key|apikey|api_key)\s*[:=]\s*["']([A-Za-z0-9_-]{20,})["']/gi,
    criticite: Criticite.CRITIQUE
  },
  {
    nom: "Token d'accès",
    regex: /(access[_-]?token|access_token)\s*[:=]\s*["']([A-Za-z0-9_-]{20,})["']/gi,
    criticite: Criticite.CRITIQUE
  },
  {
    nom: "Secret",
    regex: /(secret|secret[_-]?key|secret_key)\s*[:=]\s*["']([A-Za-z0-9_-]{16,})["']/gi,
    criticite: Criticite.CRITIQUE
  },
  {
    nom: "Clé AWS",
    regex: /AKIA[0-9A-Z]{16}/g,
    criticite: Criticite.CRITIQUE
  },
  {
    nom: "Clé privée",
    regex: /-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----/gi,
    criticite: Criticite.CRITIQUE
  }
];

export class DetecteurTokens {
  async analyserFichiers(dossier: string, extensions: string[] = [".js", ".jsx", ".ts", ".tsx"]): Promise<ResultatTokens> {
    const vulnerabilites: Vulnerabilite[] = [];
    const tokensDetectes: TokenDetecte[] = [];

    const fichiers = await this.listerFichiers(dossier, extensions);

    for (const fichier of fichiers) {
      try {
        const contenu = await fs.readFile(fichier, "utf-8");
        const resultats = this.analyserFichier(contenu, fichier);
        
        for (const token of resultats) {
          tokensDetectes.push(token);
          vulnerabilites.push({
            id: `token-${token.type}-${tokensDetectes.length}`,
            titre: `Token exposé détecté: ${token.type}`,
            description: `Un token de type ${token.type} a été détecté dans le code source.`,
            criticite: token.type.includes("Clé") || token.type.includes("Secret") ? Criticite.CRITIQUE : Criticite.ELEVEE,
            fichier: token.fichier,
            ligne: token.ligne,
            conseil: "Retirer immédiatement ce token du code source. Utiliser des variables d'environnement ou un gestionnaire de secrets.",
            categorie: "Tokens exposés"
          });
        }
      } catch (erreur) {
      }
    }

    return {
      vulnerabilites,
      tokensDetectes
    };
  }

  analyserContenu(contenu: string, source: string = "code"): TokenDetecte[] {
    const tokens: TokenDetecte[] = [];
    const lignes = contenu.split("\n");

    for (let i = 0; i < lignes.length; i++) {
      const ligne = lignes[i];
      const numeroLigne = i + 1;

      for (const pattern of PATTERNS_TOKENS) {
        const matches = ligne.matchAll(pattern.regex);
        for (const match of matches) {
          if (match[0]) {
            tokens.push({
              type: pattern.nom,
              valeur: this.masquerToken(match[0]),
              fichier: source,
              ligne: numeroLigne,
              pattern: pattern.nom
            });
          }
        }
      }
    }

    return tokens;
  }

  private analyserFichier(contenu: string, cheminFichier: string): TokenDetecte[] {
    return this.analyserContenu(contenu, cheminFichier);
  }

  private async listerFichiers(dossier: string, extensions: string[]): Promise<string[]> {
    const fichiers: string[] = [];

    try {
      const entrees = await fs.readdir(dossier, { withFileTypes: true });

      for (const entree of entrees) {
        const cheminComplet = path.join(dossier, entree.name);

        if (entree.isDirectory()) {
          if (!entree.name.startsWith(".") && entree.name !== "node_modules" && entree.name !== "dist") {
            const sousFichiers = await this.listerFichiers(cheminComplet, extensions);
            fichiers.push(...sousFichiers);
          }
        } else if (entree.isFile()) {
          const ext = path.extname(entree.name);
          if (extensions.includes(ext)) {
            fichiers.push(cheminComplet);
          }
        }
      }
    } catch (erreur) {
    }

    return fichiers;
  }

  private masquerToken(token: string): string {
    if (token.length > 20) {
      return token.substring(0, 8) + "..." + token.substring(token.length - 4);
    }
    return "***";
  }
}

