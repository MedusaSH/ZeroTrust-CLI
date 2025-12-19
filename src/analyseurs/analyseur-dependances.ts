import { Criticite, Vulnerabilite } from "../types/index.js";

export interface ResultatDependances {
  vulnerabilites: Vulnerabilite[];
  dependances: string[];
  versionsAnciennes: string[];
}

export class AnalyseurDependances {
  private readonly versionsAnciennes = [
    "react@16", "react@15", "react@14",
    "jquery@1", "jquery@2",
    "angular@1", "angular@2",
    "vue@1", "vue@2"
  ];

  analyser(contenu: string): ResultatDependances {
    const vulnerabilites: Vulnerabilite[] = [];
    const dependances: string[] = [];
    const versionsAnciennes: string[] = [];

    const cdnRegex = /https?:\/\/(cdn|unpkg|jsdelivr|cdnjs)\.([^"'\s]+)/gi;

    let match;
    while ((match = cdnRegex.exec(contenu)) !== null) {
      dependances.push(match[0]);
    }

    for (const dep of dependances) {
      for (const versionAncienne of this.versionsAnciennes) {
        if (dep.includes(versionAncienne.split("@")[0])) {
          const versionMatch = dep.match(/@(\d+\.\d+)/);
          if (versionMatch) {
            const version = versionMatch[1];
            const versionAncienneNum = versionAncienne.split("@")[1];
            if (parseFloat(version) < parseFloat(versionAncienneNum) + 1) {
              versionsAnciennes.push(dep);
              vulnerabilites.push({
                id: `deprecated-version-${dependances.indexOf(dep)}`,
                titre: `Version obsolète de dépendance détectée`,
                description: `Une version obsolète de ${versionAncienne.split("@")[0]} a été détectée: ${dep}. Les versions anciennes peuvent contenir des vulnérabilités de sécurité connues.`,
                criticite: Criticite.ELEVEE,
                conseil: "Mettre à jour toutes les dépendances vers les dernières versions stables pour bénéficier des correctifs de sécurité.",
                categorie: "Dépendances"
              });
            }
          }
        }
      }
    }

    if (dependances.some(d => d.includes("jquery") && d.includes("1."))) {
      vulnerabilites.push({
        id: "jquery-v1-vulnerable",
        titre: "jQuery version 1.x détectée",
        description: "jQuery version 1.x est obsolète et contient de nombreuses vulnérabilités de sécurité connues.",
        criticite: Criticite.CRITIQUE,
        conseil: "Mettre à jour jQuery vers la version 3.x ou supprimer cette dépendance si possible.",
        categorie: "Dépendances"
      });
    }

    return {
      vulnerabilites,
      dependances,
      versionsAnciennes
    };
  }
}

