export enum Criticite {
  CRITIQUE = "critique",
  ELEVEE = "elevee",
  MOYENNE = "moyenne",
  FAIBLE = "faible",
  INFO = "info"
}

export interface Vulnerabilite {
  id: string;
  titre: string;
  description: string;
  criticite: Criticite;
  fichier?: string;
  ligne?: number;
  conseil: string;
  categorie: string;
}

export interface ResultatScan {
  url: string;
  dateScan: Date;
  headers: ResultatHeaders;
  csp: ResultatCSP;
  tokens: ResultatTokens;
  endpoints: ResultatEndpoints;
  erreursReact: Vulnerabilite[];
  reseaux?: any;
  storage?: any;
  sourceMaps?: any;
  dependances?: any;
  formulaires?: any;
  trackers?: any;
  commentaires?: any;
  resume: ResumeScan;
}

export interface ResultatHeaders {
  vulnerabilites: Vulnerabilite[];
  headersPresents: string[];
  headersManquants: string[];
}

export interface ResultatCSP {
  vulnerabilites: Vulnerabilite[];
  politiquePresente: boolean;
  directives: Record<string, string[]>;
  reglesPermissives: string[];
}

export interface ResultatTokens {
  vulnerabilites: Vulnerabilite[];
  tokensDetectes: TokenDetecte[];
}

export interface TokenDetecte {
  type: string;
  valeur: string;
  fichier: string;
  ligne: number;
  pattern: string;
}

export interface ResultatEndpoints {
  vulnerabilites: Vulnerabilite[];
  endpoints: EndpointDetecte[];
}

export interface EndpointDetecte {
  url: string;
  methode: string;
  source: string;
  exposeDonnees: boolean;
}

export interface ResumeScan {
  totalVulnerabilites: number;
  parCriticite: Record<Criticite, number>;
  scoreSecurite: number;
}

export interface OptionsScan {
  url: string;
  profondeur?: number;
  timeout?: number;
  output?: string;
  format?: "html" | "markdown";
  plugins?: string[];
}

