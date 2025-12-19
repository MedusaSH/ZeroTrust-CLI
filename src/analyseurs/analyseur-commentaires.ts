import { Criticite, Vulnerabilite } from "../types/index.js";

export interface ResultatCommentaires {
  vulnerabilites: Vulnerabilite[];
  commentairesSensibles: CommentaireSensible[];
}

export interface CommentaireSensible {
  contenu: string;
  ligne: number;
  type: string;
}

export class AnalyseurCommentaires {
  analyser(contenu: string, source: string = "code"): ResultatCommentaires {
    const vulnerabilites: Vulnerabilite[] = [];
    const commentairesSensibles: CommentaireSensible[] = [];
    const lignes = contenu.split("\n");

    const patternsSensibles = [
      { pattern: /TODO.*(password|token|secret|key|credential)/i, type: "TODO avec secret" },
      { pattern: /FIXME.*(password|token|secret|key|credential)/i, type: "FIXME avec secret" },
      { pattern: /\/\/.*(password|pwd|passwd)\s*[:=]\s*["']([^"']+)["']/i, type: "Mot de passe en commentaire" },
      { pattern: /\/\/.*(api[_-]?key|apikey)\s*[:=]\s*["']([^"']+)["']/i, type: "Clé API en commentaire" },
      { pattern: /\/\/.*(token|secret)\s*[:=]\s*["']([^"']+)["']/i, type: "Token en commentaire" },
      { pattern: /\/\*.*(password|token|secret|key).*\*\//is, type: "Secret en commentaire multiligne" },
      { pattern: /<!--.*(password|token|secret|key).*-->/i, type: "Secret en commentaire HTML" }
    ];

    for (let i = 0; i < lignes.length; i++) {
      const ligne = lignes[i];
      const numeroLigne = i + 1;

      for (const patternInfo of patternsSensibles) {
        if (patternInfo.pattern.test(ligne)) {
          commentairesSensibles.push({
            contenu: ligne.trim().substring(0, 100),
            ligne: numeroLigne,
            type: patternInfo.type
          });

          vulnerabilites.push({
            id: `commentaire-sensible-${commentairesSensibles.length}`,
            titre: `${patternInfo.type} détecté`,
            description: `Un commentaire contenant des informations potentiellement sensibles a été détecté à la ligne ${numeroLigne}.`,
            criticite: Criticite.ELEVEE,
            fichier: source,
            ligne: numeroLigne,
            conseil: "Retirer immédiatement toutes les informations sensibles des commentaires. Les commentaires sont visibles dans le code source.",
            categorie: "Commentaires"
          });
        }
      }
    }

    return {
      vulnerabilites,
      commentairesSensibles
    };
  }
}

