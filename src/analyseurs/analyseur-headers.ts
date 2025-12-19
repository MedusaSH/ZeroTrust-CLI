import { Criticite, Vulnerabilite, ResultatHeaders } from "../types/index.js";

const HEADERS_SECURITE_REQUIS = [
  "content-security-policy",
  "x-frame-options",
  "strict-transport-security",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy"
];

const HEADERS_SECURITE_RECOMMANDES = [
  "x-xss-protection",
  "cross-origin-embedder-policy",
  "cross-origin-opener-policy",
  "cross-origin-resource-policy"
];

export class AnalyseurHeaders {
  analyser(headers: Record<string, string>): ResultatHeaders {
    const vulnerabilites: Vulnerabilite[] = [];
    const headersPresents: string[] = [];
    const headersManquants: string[] = [];

    const headersLower = Object.keys(headers).reduce((acc, key) => {
      acc[key.toLowerCase()] = headers[key];
      return acc;
    }, {} as Record<string, string>);

    for (const header of HEADERS_SECURITE_REQUIS) {
      if (headersLower[header]) {
        headersPresents.push(header);
        vulnerabilites.push(...this.verifierConfiguration(header, headersLower[header]));
      } else {
        headersManquants.push(header);
        vulnerabilites.push({
          id: `header-manquant-${header}`,
          titre: `Header de sécurité manquant: ${header}`,
          description: `Le header ${header} n'est pas présent dans la réponse HTTP.`,
          criticite: Criticite.ELEVEE,
          conseil: `Ajouter le header ${header} avec une configuration sécurisée.`,
          categorie: "Headers HTTP"
        });
      }
    }

    for (const header of HEADERS_SECURITE_RECOMMANDES) {
      if (!headersLower[header]) {
        vulnerabilites.push({
          id: `header-recommande-${header}`,
          titre: `Header recommandé manquant: ${header}`,
          description: `Le header ${header} est recommandé pour renforcer la sécurité.`,
          criticite: Criticite.MOYENNE,
          conseil: `Considérer l'ajout du header ${header} pour améliorer la sécurité.`,
          categorie: "Headers HTTP"
        });
      } else {
        headersPresents.push(header);
      }
    }

    return {
      vulnerabilites,
      headersPresents,
      headersManquants
    };
  }

  private verifierConfiguration(header: string, valeur: string): Vulnerabilite[] {
    const vulnerabilites: Vulnerabilite[] = [];

    switch (header) {
      case "x-frame-options":
        if (valeur.toLowerCase() !== "deny" && valeur.toLowerCase() !== "sameorigin") {
          vulnerabilites.push({
            id: "x-frame-options-invalide",
            titre: "X-Frame-Options mal configuré",
            description: `X-Frame-Options devrait être "DENY" ou "SAMEORIGIN", actuellement: ${valeur}`,
            criticite: Criticite.ELEVEE,
            conseil: "Configurer X-Frame-Options à 'DENY' ou 'SAMEORIGIN' pour prévenir le clickjacking.",
            categorie: "Headers HTTP"
          });
        }
        break;

      case "strict-transport-security":
        if (!valeur.includes("max-age")) {
          vulnerabilites.push({
            id: "hsts-sans-max-age",
            titre: "HSTS sans max-age",
            description: "Strict-Transport-Security doit inclure max-age avec une valeur suffisante (minimum 31536000).",
            criticite: Criticite.ELEVEE,
            conseil: "Ajouter 'max-age=31536000; includeSubDomains' à Strict-Transport-Security.",
            categorie: "Headers HTTP"
          });
        }
        break;

      case "x-content-type-options":
        if (valeur.toLowerCase() !== "nosniff") {
          vulnerabilites.push({
            id: "x-content-type-options-invalide",
            titre: "X-Content-Type-Options mal configuré",
            description: `X-Content-Type-Options devrait être "nosniff", actuellement: ${valeur}`,
            criticite: Criticite.MOYENNE,
            conseil: "Configurer X-Content-Type-Options à 'nosniff' pour prévenir le MIME sniffing.",
            categorie: "Headers HTTP"
          });
        }
        break;
    }

    return vulnerabilites;
  }
}

