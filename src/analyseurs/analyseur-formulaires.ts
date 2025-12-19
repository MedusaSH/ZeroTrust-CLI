import { Criticite, Vulnerabilite } from "../types/index.js";

export interface ResultatFormulaires {
  vulnerabilites: Vulnerabilite[];
  formulaires: FormulaireInfo[];
}

export interface FormulaireInfo {
  action?: string;
  method: string;
  champs: ChampInfo[];
}

export interface ChampInfo {
  nom: string;
  type: string;
  required?: boolean;
  autocomplete?: string;
}

export class AnalyseurFormulaires {
  analyser(formulaires: FormulaireInfo[]): ResultatFormulaires {
    const vulnerabilites: Vulnerabilite[] = [];

    for (const formulaire of formulaires) {
      if (formulaire.method.toLowerCase() === "get") {
        const aChampSensible = formulaire.champs.some(c => 
          c.nom.toLowerCase().includes("password") || 
          c.nom.toLowerCase().includes("token") ||
          c.nom.toLowerCase().includes("secret")
        );

        if (aChampSensible) {
          vulnerabilites.push({
            id: `form-get-sensitive-${formulaires.indexOf(formulaire)}`,
            titre: "Formulaire GET avec champs sensibles",
            description: `Un formulaire utilise la méthode GET avec des champs potentiellement sensibles. Les données seront exposées dans l'URL.`,
            criticite: Criticite.CRITIQUE,
            conseil: "Utiliser la méthode POST pour tous les formulaires contenant des données sensibles.",
            categorie: "Formulaires"
          });
        }
      }

      const champsPassword = formulaire.champs.filter(c => c.type === "password");
      for (const champ of champsPassword) {
        if (champ.autocomplete && champ.autocomplete !== "current-password" && champ.autocomplete !== "new-password") {
          vulnerabilites.push({
            id: `password-autocomplete-${formulaires.indexOf(formulaire)}-${champ.nom}`,
            titre: `Autocomplete incorrect pour champ mot de passe: ${champ.nom}`,
            description: `Le champ mot de passe ${champ.nom} a un attribut autocomplete incorrect: ${champ.autocomplete}`,
            criticite: Criticite.MOYENNE,
            conseil: "Utiliser autocomplete='current-password' ou 'new-password' pour les champs de mot de passe.",
            categorie: "Formulaires"
          });
        }

        if (!champ.autocomplete) {
          vulnerabilites.push({
            id: `password-no-autocomplete-${formulaires.indexOf(formulaire)}-${champ.nom}`,
            titre: `Champ mot de passe sans autocomplete: ${champ.nom}`,
            description: `Le champ mot de passe ${champ.nom} n'a pas d'attribut autocomplete, ce qui peut affecter l'expérience utilisateur et la sécurité.`,
            criticite: Criticite.FAIBLE,
            conseil: "Ajouter autocomplete='current-password' ou 'new-password' selon le contexte.",
            categorie: "Formulaires"
          });
        }
      }

      if (!formulaire.action || formulaire.action === "") {
        vulnerabilites.push({
          id: `form-no-action-${formulaires.indexOf(formulaire)}`,
          titre: "Formulaire sans action explicite",
          description: "Un formulaire n'a pas d'attribut action défini, ce qui peut être une vulnérabilité si la soumission n'est pas correctement gérée.",
          criticite: Criticite.MOYENNE,
          conseil: "Toujours définir explicitement l'attribut action des formulaires pour éviter les soumissions vers des endpoints inattendus.",
          categorie: "Formulaires"
        });
      }
    }

    return {
      vulnerabilites,
      formulaires
    };
  }
}

