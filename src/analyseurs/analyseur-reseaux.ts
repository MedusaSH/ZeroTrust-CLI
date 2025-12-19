import { Criticite, Vulnerabilite } from "../types/index.js";

export interface RequeteReseau {
  url: string;
  methode: string;
  status?: number;
  type: string;
  headers?: Record<string, string>;
}

export interface ResultatReseaux {
  vulnerabilites: Vulnerabilite[];
  requetes: RequeteReseau[];
  websockets: string[];
  domainesExternes: string[];
}

export class AnalyseurReseaux {
  analyser(requetes: RequeteReseau[]): ResultatReseaux {
    const vulnerabilites: Vulnerabilite[] = [];
    const websockets: string[] = [];
    const domainesExternes = new Set<string>();

    for (const requete of requetes) {
      if (requete.url.startsWith("ws://") || requete.url.startsWith("wss://")) {
        websockets.push(requete.url);
        if (requete.url.startsWith("ws://")) {
          vulnerabilites.push({
            id: `websocket-insecure-${websockets.length}`,
            titre: "WebSocket non sécurisé (ws://) détecté",
            description: `Un WebSocket non chiffré a été détecté: ${requete.url}`,
            criticite: Criticite.ELEVEE,
            conseil: "Utiliser wss:// (WebSocket Secure) pour chiffrer les communications.",
            categorie: "Réseaux"
          });
        }
      }

      try {
        const url = new URL(requete.url);
        if (url.protocol === "http:") {
          vulnerabilites.push({
            id: `http-insecure-${requetes.indexOf(requete)}`,
            titre: "Requête HTTP non sécurisée détectée",
            description: `Une requête HTTP non chiffrée a été détectée: ${requete.url}`,
            criticite: Criticite.ELEVEE,
            conseil: "Utiliser HTTPS pour toutes les requêtes afin de protéger les données en transit.",
            categorie: "Réseaux"
          });
        }

        if (requete.url.includes("api") && requete.status && requete.status >= 400 && requete.status < 500) {
          vulnerabilites.push({
            id: `api-error-exposed-${requetes.indexOf(requete)}`,
            titre: "Erreur API exposée dans la réponse",
            description: `L'endpoint ${requete.url} retourne une erreur ${requete.status} qui pourrait exposer des informations sensibles.`,
            criticite: Criticite.MOYENNE,
            conseil: "Vérifier que les messages d'erreur ne contiennent pas d'informations sensibles (chemins de fichiers, stack traces, etc.).",
            categorie: "Réseaux"
          });
        }

        if (requete.url.includes("password") || requete.url.includes("token") || requete.url.includes("secret")) {
          vulnerabilites.push({
            id: `sensitive-data-url-${requetes.indexOf(requete)}`,
            titre: "Données sensibles dans l'URL",
            description: `L'URL ${requete.url} contient des données potentiellement sensibles.`,
            criticite: Criticite.ELEVEE,
            conseil: "Ne jamais transmettre de données sensibles dans l'URL. Utiliser le body de la requête POST ou des headers sécurisés.",
            categorie: "Réseaux"
          });
        }

        if (requete.headers) {
          for (const [key, value] of Object.entries(requete.headers)) {
            if (key.toLowerCase().includes("authorization") && value.length < 20) {
              vulnerabilites.push({
                id: `weak-auth-header-${requetes.indexOf(requete)}`,
                titre: "Header d'autorisation suspect",
                description: `Le header d'autorisation semble faible ou mal configuré pour ${requete.url}`,
                criticite: Criticite.ELEVEE,
                conseil: "Vérifier que l'authentification utilise des tokens sécurisés et de longueur suffisante.",
                categorie: "Réseaux"
              });
            }
          }
        }
      } catch {
      }
    }

    return {
      vulnerabilites,
      requetes,
      websockets,
      domainesExternes: Array.from(domainesExternes)
    };
  }
}

