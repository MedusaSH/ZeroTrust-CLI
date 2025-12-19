import { Plugin } from "./base-plugin.js";
import { Vulnerabilite, ResultatScan } from "../types/index.js";

export class ChargeurPlugins {
  private plugins: Plugin[] = [];

  charger(plugin: Plugin): void {
    this.plugins.push(plugin);
  }

  async executerTous(resultat: ResultatScan): Promise<Vulnerabilite[]> {
    const toutesVulnerabilites: Vulnerabilite[] = [];

    for (const plugin of this.plugins) {
      try {
        const vulnerabilites = await plugin.analyser(resultat);
        toutesVulnerabilites.push(...vulnerabilites);
      } catch (erreur) {
        console.log(`Erreur lors de l'exécution du plugin ${plugin.nom}: ${erreur}`);
      }
    }

    return toutesVulnerabilites;
  }

  obtenirPlugins(): Plugin[] {
    return [...this.plugins];
  }
}

