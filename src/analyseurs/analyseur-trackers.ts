import { Criticite, Vulnerabilite } from "../types/index.js";

export interface ResultatTrackers {
  vulnerabilites: Vulnerabilite[];
  trackers: TrackerInfo[];
  scriptsTiers: string[];
}

export interface TrackerInfo {
  nom: string;
  domaine: string;
  type: string;
}

export class AnalyseurTrackers {
  private readonly trackersConnus = [
    { nom: "Google Analytics", domaines: ["google-analytics.com", "googletagmanager.com", "googleapis.com"], type: "Analytics" },
    { nom: "Facebook Pixel", domaines: ["facebook.com", "facebook.net"], type: "Social" },
    { nom: "Twitter", domaines: ["twitter.com", "twimg.com"], type: "Social" },
    { nom: "LinkedIn", domaines: ["linkedin.com"], type: "Social" },
    { nom: "Hotjar", domaines: ["hotjar.com"], type: "Analytics" },
    { nom: "Mixpanel", domaines: ["mixpanel.com"], type: "Analytics" },
    { nom: "Segment", domaines: ["segment.com", "segment.io"], type: "Analytics" },
    { nom: "Amplitude", domaines: ["amplitude.com"], type: "Analytics" }
  ];

  analyser(requetes: string[], scripts: string[]): ResultatTrackers {
    const vulnerabilites: Vulnerabilite[] = [];
    const trackers: TrackerInfo[] = [];
    const scriptsTiers: string[] = [];
    const domainesTiers = new Set<string>();

    for (const requete of requetes) {
      try {
        const url = new URL(requete);
        const hostname = url.hostname;

        for (const tracker of this.trackersConnus) {
          if (tracker.domaines.some(d => hostname.includes(d))) {
            trackers.push({
              nom: tracker.nom,
              domaine: hostname,
              type: tracker.type
            });

            if (tracker.type === "Analytics") {
              vulnerabilites.push({
                id: `tracker-analytics-${trackers.length}`,
                titre: `Tracker analytics détecté: ${tracker.nom}`,
                description: `Le tracker ${tracker.nom} a été détecté. Les trackers analytics peuvent collecter des données utilisateur et présenter des risques de confidentialité.`,
                criticite: Criticite.MOYENNE,
                conseil: "Vérifier que la collecte de données respecte le RGPD et que les utilisateurs sont informés. Considérer des alternatives plus respectueuses de la vie privée.",
                categorie: "Trackers"
              });
            }

            domainesTiers.add(hostname);
          }
        }

        if (url.origin !== new URL(requetes[0] || "").origin) {
          domainesTiers.add(hostname);
        }
      } catch {
      }
    }

    for (const script of scripts) {
      try {
        const url = new URL(script);
        if (!url.hostname.includes(window?.location?.hostname || "")) {
          scriptsTiers.push(script);
          domainesTiers.add(url.hostname);

          vulnerabilites.push({
            id: `script-tier-${scriptsTiers.length}`,
            titre: `Script tiers chargé: ${url.hostname}`,
            description: `Un script est chargé depuis un domaine tiers: ${url.hostname}. Les scripts tiers peuvent présenter des risques de sécurité (XSS, compromission de la chaîne d'approvisionnement).`,
            criticite: Criticite.MOYENNE,
            conseil: "Vérifier l'intégrité des scripts tiers avec Subresource Integrity (SRI). Considérer l'hébergement local des scripts critiques.",
            categorie: "Trackers"
          });
        }
      } catch {
        if (typeof script === "string" && (script.includes("http://") || script.includes("https://"))) {
          scriptsTiers.push(script);
        }
      }
    }

    if (domainesTiers.size > 10) {
      vulnerabilites.push({
        id: "too-many-third-parties",
        titre: "Trop de domaines tiers",
        description: `${domainesTiers.size} domaines tiers différents ont été détectés. Cela augmente la surface d'attaque et les risques de sécurité.`,
        criticite: Criticite.MOYENNE,
        conseil: "Réduire le nombre de domaines tiers et utiliser Subresource Integrity (SRI) pour tous les scripts externes.",
        categorie: "Trackers"
      });
    }

    return {
      vulnerabilites,
      trackers,
      scriptsTiers: Array.from(scriptsTiers)
    };
  }
}

