import { Vulnerabilite, ResultatScan } from "../types/index.js";

export interface Plugin {
  nom: string;
  version: string;
  analyser(resultat: ResultatScan): Promise<Vulnerabilite[]>;
}

export abstract class BasePlugin implements Plugin {
  abstract nom: string;
  abstract version: string;

  abstract analyser(resultat: ResultatScan): Promise<Vulnerabilite[]>;
}

