import { Criticite, Vulnerabilite } from "../types/index.js";
import { parse } from "@babel/parser";
import traverse from "@babel/traverse";
import * as t from "@babel/types";

export class DetecteurErreursReact {
  analyserCode(contenu: string, source: string = "code"): Vulnerabilite[] {
    const vulnerabilites: Vulnerabilite[] = [];

    try {
      const ast = parse(contenu, {
        sourceType: "module",
        plugins: ["jsx", "typescript", "decorators-legacy"]
      });

      vulnerabilites.push(...this.detecterClesManquantes(ast, source));
      vulnerabilites.push(...this.detecterStateExpose(ast, source));
      vulnerabilites.push(...this.detecterDangerouslySetInnerHTML(ast, source));
      vulnerabilites.push(...this.detecterPropsNonValidees(ast, source));

    } catch (erreur) {
    }

    return vulnerabilites;
  }

  private detecterClesManquantes(ast: t.File, source: string): Vulnerabilite[] {
    const vulnerabilites: Vulnerabilite[] = [];

    traverse(ast, {
      JSXElement(chemin) {
        const noeud = chemin.node;
        const parent = chemin.parent;

        if (t.isJSXExpressionContainer(parent) || t.isArrayExpression(chemin.parent)) {
          const aCle = noeud.openingElement.attributes.some(attr => 
            t.isJSXAttribute(attr) && t.isJSXIdentifier(attr.name) && attr.name.name === "key"
          );

          if (!aCle) {
            vulnerabilites.push({
              id: `react-cle-manquante-${vulnerabilites.length}`,
              titre: "Clé manquante dans une liste React",
              description: "Un élément JSX dans une liste n'a pas de prop 'key' unique.",
              criticite: Criticite.MOYENNE,
              fichier: source,
              conseil: "Ajouter une prop 'key' unique et stable à chaque élément de liste pour optimiser le rendu et éviter les bugs.",
              categorie: "Erreurs React"
            });
          }
        }
      }
    });

    return vulnerabilites;
  }

  private detecterStateExpose(ast: t.File, source: string): Vulnerabilite[] {
    const vulnerabilites: Vulnerabilite[] = [];

    traverse(ast, {
      JSXExpressionContainer(chemin) {
        const noeud = chemin.node;
        
        if (t.isMemberExpression(noeud.expression)) {
          const objet = noeud.expression.object;
          const propriete = noeud.expression.property;

          if (t.isIdentifier(objet) && objet.name === "state" && t.isIdentifier(propriete)) {
            const nomPropriete = propriete.name.toLowerCase();
            const proprietesSensibles = ["password", "token", "secret", "key", "api", "credential"];

            if (proprietesSensibles.some(sensible => nomPropriete.includes(sensible))) {
              vulnerabilites.push({
                id: `react-state-expose-${vulnerabilites.length}`,
                titre: "Données sensibles potentiellement exposées dans le state",
                description: `La propriété state.${propriete.name} pourrait contenir des données sensibles exposées dans le DOM.`,
                criticite: Criticite.ELEVEE,
                fichier: source,
                conseil: "Éviter de stocker des données sensibles dans le state React. Utiliser des variables locales ou un gestionnaire de secrets.",
                categorie: "Erreurs React"
              });
            }
          }
        }
      }
    });

    return vulnerabilites;
  }

  private detecterDangerouslySetInnerHTML(ast: t.File, source: string): Vulnerabilite[] {
    const vulnerabilites: Vulnerabilite[] = [];

    traverse(ast, {
      JSXAttribute(chemin) {
        const noeud = chemin.node;
        
        if (t.isJSXIdentifier(noeud.name) && noeud.name.name === "dangerouslySetInnerHTML") {
          vulnerabilites.push({
            id: `react-dangerously-set-inner-html-${vulnerabilites.length}`,
            titre: "Utilisation de dangerouslySetInnerHTML détectée",
            description: "dangerouslySetInnerHTML peut introduire des vulnérabilités XSS si le contenu n'est pas correctement sanitized.",
            criticite: Criticite.ELEVEE,
            fichier: source,
            conseil: "Éviter dangerouslySetInnerHTML. Si nécessaire, sanitizer le contenu avec DOMPurify ou une bibliothèque similaire avant injection.",
            categorie: "Erreurs React"
          });
        }
      }
    });

    return vulnerabilites;
  }

  private detecterPropsNonValidees(ast: t.File, source: string): Vulnerabilite[] {
    const vulnerabilites: Vulnerabilite[] = [];

    traverse(ast, {
      FunctionDeclaration(chemin) {
        const noeud = chemin.node;
        const nomFonction = noeud.id?.name;

        if (nomFonction && /^[A-Z]/.test(nomFonction)) {
          const parametres = noeud.params;
          const aProps = parametres.some(param => 
            t.isIdentifier(param) && param.name === "props"
          );

          if (aProps) {
            const utiliseProps = verifierUtilisationProps(chemin);
            if (utiliseProps && !aValidationProps(chemin)) {
              vulnerabilites.push({
                id: `react-props-non-validees-${vulnerabilites.length}`,
                titre: "Props non validées dans un composant React",
                description: `Le composant ${nomFonction} utilise des props sans validation explicite.`,
                criticite: Criticite.MOYENNE,
                fichier: source,
                conseil: "Valider les props avec PropTypes, TypeScript, ou Zod pour éviter les erreurs et améliorer la sécurité.",
                categorie: "Erreurs React"
              });
            }
          }
        }
      }
    });

    return vulnerabilites;
  }
}

function verifierUtilisationProps(chemin: any): boolean {
  let utiliseProps = false;

  chemin.traverse({
    MemberExpression(cheminInterne: any) {
      if (t.isIdentifier(cheminInterne.node.object) && cheminInterne.node.object.name === "props") {
        utiliseProps = true;
      }
    }
  });

  return utiliseProps;
}

function aValidationProps(chemin: any): boolean {
  let aValidation = false;

  chemin.traverse({
    MemberExpression(cheminInterne: any) {
      if (t.isIdentifier(cheminInterne.node.object) && 
          cheminInterne.node.object.name === "PropTypes") {
        aValidation = true;
      }
    },
    Identifier(cheminInterne: any) {
      if (cheminInterne.node.name === "zod" || cheminInterne.node.name === "Zod") {
        aValidation = true;
      }
    }
  });

  return aValidation;
}
