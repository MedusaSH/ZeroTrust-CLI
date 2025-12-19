import { Criticite, Vulnerabilite, ResultatEndpoints, EndpointDetecte } from "../types/index.js";
import { parse } from "@babel/parser";
import traverse from "@babel/traverse";
import * as t from "@babel/types";

export class ScannerEndpoints {
  analyserCode(contenu: string, source: string = "code"): ResultatEndpoints {
    const vulnerabilites: Vulnerabilite[] = [];
    const endpoints: EndpointDetecte[] = [];

    try {
      const ast = parse(contenu, {
        sourceType: "module",
        plugins: ["jsx", "typescript", "decorators-legacy"]
      });

      traverse(ast, {
        CallExpression: (chemin) => {
          const noeud = chemin.node;
          
          if (t.isMemberExpression(noeud.callee)) {
            const objet = noeud.callee.object;
            const propriete = noeud.callee.property;

            if (t.isIdentifier(objet) && objet.name === "fetch") {
              const endpoint = extraireEndpoint(noeud.arguments[0]);
              if (endpoint) {
                const methode = extraireMethode(noeud);
                const exposeDonnees = detecterExpositionDonnees(noeud);

                endpoints.push({
                  url: endpoint,
                  methode: methode || "GET",
                  source,
                  exposeDonnees
                });

                if (exposeDonnees) {
                  vulnerabilites.push({
                    id: `endpoint-expose-donnees-${endpoints.length}`,
                    titre: "Endpoint potentiellement exposé avec données sensibles",
                    description: `L'endpoint ${endpoint} pourrait exposer des données sensibles dans l'URL ou les logs.`,
                    criticite: Criticite.MOYENNE,
                    fichier: source,
                    conseil: "Vérifier que les données sensibles ne sont pas transmises dans l'URL. Utiliser POST avec body pour les données sensibles.",
                    categorie: "Endpoints"
                  });
                }
              }
            }

            if (t.isMemberExpression(objet) && t.isIdentifier(propriete)) {
              const nomMethode = propriete.name.toLowerCase();
              if (nomMethode === "get" || nomMethode === "post" || nomMethode === "put" || nomMethode === "delete") {
                const endpoint = extraireEndpoint(noeud.arguments[0]);
                if (endpoint) {
                  endpoints.push({
                    url: endpoint,
                    methode: propriete.name.toUpperCase(),
                    source,
                    exposeDonnees: false
                  });
                }
              }
            }
          }
        }
      });
    } catch (erreur) {
    }

    return {
      vulnerabilites,
      endpoints
    };
  }
}

function extraireEndpoint(argument: t.Node | null | undefined): string | null {
  if (!argument) return null;

  if (t.isStringLiteral(argument)) {
    return argument.value;
  }

  if (t.isTemplateLiteral(argument)) {
    return argument.quasis.map(q => q.value.cooked).join("");
  }

  if (t.isBinaryExpression(argument) && argument.operator === "+") {
    const gauche = extraireEndpoint(argument.left);
    const droite = extraireEndpoint(argument.right);
    if (gauche && droite) {
      return gauche + droite;
    }
  }

  return null;
}

function extraireMethode(noeud: t.CallExpression): string | null {
  if (noeud.arguments.length > 1 && t.isObjectExpression(noeud.arguments[1])) {
    const options = noeud.arguments[1];
    for (const prop of options.properties) {
      if (t.isObjectProperty(prop) && t.isIdentifier(prop.key) && prop.key.name === "method") {
        if (t.isStringLiteral(prop.value)) {
          return prop.value.value.toUpperCase();
        }
      }
    }
  }
  return null;
}

function detecterExpositionDonnees(noeud: t.CallExpression): boolean {
  if (noeud.arguments.length > 0 && t.isStringLiteral(noeud.arguments[0])) {
    const url = noeud.arguments[0].value;
    const patternsSensibles = [
      /password/i,
      /token/i,
      /secret/i,
      /key/i,
      /api[_-]?key/i
    ];
    return patternsSensibles.some(pattern => pattern.test(url));
  }
  return false;
}
