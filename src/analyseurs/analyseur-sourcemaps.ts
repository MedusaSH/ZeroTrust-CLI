import { Criticite, Vulnerabilite } from "../types/index.js";

export interface ResultatSourceMaps {
  vulnerabilites: Vulnerabilite[];
  sourceMaps: string[];
}

export class AnalyseurSourceMaps {
  analyser(contenu: string, _url: string): ResultatSourceMaps {
    const vulnerabilites: Vulnerabilite[] = [];
    const sourceMaps: string[] = [];

    const sourceMapRegex = /\/\/# sourceMappingURL=([^\s]+)/g;
    const sourceMapCommentRegex = /\/\*# sourceMappingURL=([^\s*]+)\*\//g;

    let match;
    while ((match = sourceMapRegex.exec(contenu)) !== null) {
      sourceMaps.push(match[1]);
    }

    while ((match = sourceMapCommentRegex.exec(contenu)) !== null) {
      sourceMaps.push(match[1]);
    }

    if (sourceMaps.length > 0) {
      vulnerabilites.push({
        id: "sourcemaps-exposed",
        titre: "Source maps exposées en production",
        description: `${sourceMaps.length} source map(s) détectée(s). Les source maps peuvent exposer le code source original, les chemins de fichiers, et d'autres informations sensibles.`,
        criticite: Criticite.MOYENNE,
        conseil: "Ne pas exposer les source maps en production. Les retirer du build de production ou les servir uniquement en développement.",
        categorie: "Source Maps"
      });

      for (const sourceMap of sourceMaps) {
        if (sourceMap.includes(".map")) {
          vulnerabilites.push({
            id: `sourcemap-file-${sourceMaps.indexOf(sourceMap)}`,
            titre: `Fichier source map accessible: ${sourceMap}`,
            description: `Le fichier source map ${sourceMap} est accessible publiquement et peut révéler la structure du code source.`,
            criticite: Criticite.MOYENNE,
            conseil: "Vérifier que les fichiers .map ne sont pas accessibles publiquement ou qu'ils ne contiennent pas d'informations sensibles.",
            categorie: "Source Maps"
          });
        }
      }
    }

    return {
      vulnerabilites,
      sourceMaps
    };
  }
}

