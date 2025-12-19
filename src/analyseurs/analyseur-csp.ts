import { Criticite, Vulnerabilite, ResultatCSP } from "../types/index.js";

export class AnalyseurCSP {
  analyser(cspHeader: string | null): ResultatCSP {
    const vulnerabilites: Vulnerabilite[] = [];
    const directives: Record<string, string[]> = {};
    const reglesPermissives: string[] = [];

    if (!cspHeader) {
      vulnerabilites.push({
        id: "csp-manquant",
        titre: "Content-Security-Policy manquant",
        description: "Aucune Content-Security-Policy n'est définie dans les headers HTTP.",
        criticite: Criticite.CRITIQUE,
        conseil: "Implémenter une Content-Security-Policy stricte pour prévenir les attaques XSS et l'injection de code.",
        categorie: "CSP"
      });

      return {
        vulnerabilites,
        politiquePresente: false,
        directives: {},
        reglesPermissives: []
      };
    }

    const directivesCSP = this.parserDirectives(cspHeader);
    
    for (const [directive, sources] of Object.entries(directivesCSP)) {
      directives[directive] = sources;

      if (sources.includes("'unsafe-inline'")) {
        reglesPermissives.push(directive);
        vulnerabilites.push({
          id: `csp-unsafe-inline-${directive}`,
          titre: `CSP: 'unsafe-inline' dans ${directive}`,
          description: `La directive ${directive} autorise 'unsafe-inline', ce qui réduit la protection contre XSS.`,
          criticite: Criticite.ELEVEE,
          conseil: `Remplacer 'unsafe-inline' par des nonces ou hashes pour ${directive}.`,
          categorie: "CSP"
        });
      }

      if (sources.includes("'unsafe-eval'")) {
        reglesPermissives.push(directive);
        vulnerabilites.push({
          id: `csp-unsafe-eval-${directive}`,
          titre: `CSP: 'unsafe-eval' dans ${directive}`,
          description: `La directive ${directive} autorise 'unsafe-eval', ce qui permet l'exécution de code dynamique.`,
          criticite: Criticite.ELEVEE,
          conseil: `Éviter 'unsafe-eval' dans ${directive}. Utiliser des alternatives plus sécurisées.`,
          categorie: "CSP"
        });
      }

      if (sources.includes("*")) {
        reglesPermissives.push(directive);
        vulnerabilites.push({
          id: `csp-wildcard-${directive}`,
          titre: `CSP: wildcard (*) dans ${directive}`,
          description: `La directive ${directive} autorise toutes les sources (*), ce qui est très permissif.`,
          criticite: Criticite.CRITIQUE,
          conseil: `Restreindre ${directive} à des sources spécifiques et de confiance.`,
          categorie: "CSP"
        });
      }
    }

    if (!directives["default-src"]) {
      vulnerabilites.push({
        id: "csp-sans-default-src",
        titre: "CSP sans default-src",
        description: "La CSP devrait inclure une directive default-src comme fallback.",
        criticite: Criticite.MOYENNE,
        conseil: "Ajouter une directive default-src pour définir le comportement par défaut.",
        categorie: "CSP"
      });
    }

    if (!directives["script-src"]) {
      vulnerabilites.push({
        id: "csp-sans-script-src",
        titre: "CSP sans script-src explicite",
        description: "La directive script-src n'est pas définie, ce qui peut être risqué.",
        criticite: Criticite.ELEVEE,
        conseil: "Définir explicitement script-src pour contrôler l'exécution de scripts.",
        categorie: "CSP"
      });
    }

    return {
      vulnerabilites,
      politiquePresente: true,
      directives,
      reglesPermissives
    };
  }

  private parserDirectives(cspHeader: string): Record<string, string[]> {
    const directives: Record<string, string[]> = {};
    const parties = cspHeader.split(";").map(p => p.trim()).filter(p => p);

    for (const partie of parties) {
      const [directive, ...sources] = partie.split(/\s+/);
      if (directive && sources.length > 0) {
        directives[directive.toLowerCase()] = sources;
      }
    }

    return directives;
  }
}

