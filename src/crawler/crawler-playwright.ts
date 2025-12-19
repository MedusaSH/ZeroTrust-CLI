import { chromium, Browser } from "playwright";
import { AnalyseurHeaders } from "../analyseurs/analyseur-headers.js";
import { AnalyseurCSP } from "../analyseurs/analyseur-csp.js";
import { DetecteurTokens } from "../analyseurs/detecteur-tokens.js";
import { ScannerEndpoints } from "../analyseurs/scanner-endpoints.js";
import { DetecteurErreursReact } from "../analyseurs/detecteur-erreurs-react.js";
import { AnalyseurReseaux, RequeteReseau } from "../analyseurs/analyseur-reseaux.js";
import { AnalyseurStorage } from "../analyseurs/analyseur-storage.js";
import { AnalyseurSourceMaps } from "../analyseurs/analyseur-sourcemaps.js";
import { AnalyseurDependances } from "../analyseurs/analyseur-dependances.js";
import { AnalyseurFormulaires } from "../analyseurs/analyseur-formulaires.js";
import { AnalyseurTrackers } from "../analyseurs/analyseur-trackers.js";
import { AnalyseurCommentaires } from "../analyseurs/analyseur-commentaires.js";
import { ResultatScan, OptionsScan, Criticite } from "../types/index.js";

export class CrawlerPlaywright {
  private navigateur: Browser | null = null;
  private analyseurHeaders: AnalyseurHeaders;
  private analyseurCSP: AnalyseurCSP;
  private detecteurTokens: DetecteurTokens;
  private scannerEndpoints: ScannerEndpoints;
  private detecteurErreursReact: DetecteurErreursReact;
  private analyseurReseaux: AnalyseurReseaux;
  private analyseurStorage: AnalyseurStorage;
  private analyseurSourceMaps: AnalyseurSourceMaps;
  private analyseurDependances: AnalyseurDependances;
  private analyseurFormulaires: AnalyseurFormulaires;
  private analyseurTrackers: AnalyseurTrackers;
  private analyseurCommentaires: AnalyseurCommentaires;
  private requetesReseau: RequeteReseau[] = [];

  constructor() {
    this.analyseurHeaders = new AnalyseurHeaders();
    this.analyseurCSP = new AnalyseurCSP();
    this.detecteurTokens = new DetecteurTokens();
    this.scannerEndpoints = new ScannerEndpoints();
    this.detecteurErreursReact = new DetecteurErreursReact();
    this.analyseurReseaux = new AnalyseurReseaux();
    this.analyseurStorage = new AnalyseurStorage();
    this.analyseurSourceMaps = new AnalyseurSourceMaps();
    this.analyseurDependances = new AnalyseurDependances();
    this.analyseurFormulaires = new AnalyseurFormulaires();
    this.analyseurTrackers = new AnalyseurTrackers();
    this.analyseurCommentaires = new AnalyseurCommentaires();
  }

  async initialiser(): Promise<void> {
    this.navigateur = await chromium.launch({
      headless: true
    });
  }

  async scanner(options: OptionsScan): Promise<ResultatScan> {
    if (!this.navigateur) {
      await this.initialiser();
    }

    const page = await this.navigateur!.newPage();
    this.requetesReseau = [];

    page.on("request", (request) => {
      this.requetesReseau.push({
        url: request.url(),
        methode: request.method(),
        type: request.resourceType(),
        headers: request.headers()
      });
    });

    page.on("response", (response) => {
      const index = this.requetesReseau.findIndex(r => r.url === response.url());
      if (index !== -1) {
        this.requetesReseau[index].status = response.status();
      }
    });

    const resultat: ResultatScan = {
      url: options.url,
      dateScan: new Date(),
      headers: { vulnerabilites: [], headersPresents: [], headersManquants: [] },
      csp: { vulnerabilites: [], politiquePresente: false, directives: {}, reglesPermissives: [] },
      tokens: { vulnerabilites: [], tokensDetectes: [] },
      endpoints: { vulnerabilites: [], endpoints: [] },
      erreursReact: [],
      resume: {
        totalVulnerabilites: 0,
        parCriticite: {
          critique: 0,
          elevee: 0,
          moyenne: 0,
          faible: 0,
          info: 0
        },
        scoreSecurite: 0
      }
    };

    try {
      const response = await page.goto(options.url, {
        waitUntil: "networkidle",
        timeout: options.timeout || 30000
      });

      if (response) {
        const headers = response.headers();
        resultat.headers = this.analyseurHeaders.analyser(headers);
        
        const cspHeader = headers["content-security-policy"] || headers["Content-Security-Policy"];
        resultat.csp = this.analyseurCSP.analyser(cspHeader || null);
      }

      await page.waitForTimeout(2000);

      const contenuPage = await page.content();
      const scripts = await page.evaluate(() => {
        const scripts = Array.from(document.querySelectorAll("script"));
        return scripts.map(script => script.textContent || "").join("\n");
      });

      const scriptsSrc = await page.evaluate(() => {
        const scripts = Array.from(document.querySelectorAll("script[src]"));
        return scripts.map(script => (script as HTMLScriptElement).src);
      });

      const codeComplet = scripts + "\n" + contenuPage;

      resultat.tokens = {
        vulnerabilites: this.detecteurTokens.analyserContenu(codeComplet, options.url).map(t => ({
          id: `token-${t.type}-${Date.now()}-${Math.random()}`,
          titre: `Token exposé détecté: ${t.type}`,
          description: `Un token de type ${t.type} a été détecté dans le code source.`,
          criticite: t.type.includes("Clé") || t.type.includes("Secret") ? Criticite.CRITIQUE : Criticite.ELEVEE,
          fichier: t.fichier,
          ligne: t.ligne,
          conseil: "Retirer immédiatement ce token du code source. Utiliser des variables d'environnement ou un gestionnaire de secrets.",
          categorie: "Tokens exposés"
        })),
        tokensDetectes: this.detecteurTokens.analyserContenu(codeComplet, options.url)
      };

      resultat.endpoints = this.scannerEndpoints.analyserCode(codeComplet, options.url);
      resultat.erreursReact = this.detecteurErreursReact.analyserCode(codeComplet, options.url);

      resultat.reseaux = this.analyseurReseaux.analyser(this.requetesReseau);

      const cookies = await page.context().cookies();
      const cookiesInfo = cookies.map(c => ({
        nom: c.name,
        secure: c.secure || false,
        httpOnly: c.httpOnly || false,
        sameSite: c.sameSite,
        domain: c.domain
      }));

      const storage = await page.evaluate(() => {
        const localStorage: Array<{cle: string, valeur: string}> = [];
        const sessionStorage: Array<{cle: string, valeur: string}> = [];
        
        try {
          for (let i = 0; i < window.localStorage.length; i++) {
            const cle = window.localStorage.key(i);
            if (cle) {
              localStorage.push({ cle, valeur: window.localStorage.getItem(cle) || "" });
            }
          }
        } catch {}

        try {
          for (let i = 0; i < window.sessionStorage.length; i++) {
            const cle = window.sessionStorage.key(i);
            if (cle) {
              sessionStorage.push({ cle, valeur: window.sessionStorage.getItem(cle) || "" });
            }
          }
        } catch {}

        return { localStorage, sessionStorage };
      });

      resultat.storage = this.analyseurStorage.analyser(
        cookiesInfo,
        storage.localStorage,
        storage.sessionStorage
      );

      resultat.sourceMaps = this.analyseurSourceMaps.analyser(codeComplet, options.url);

      resultat.dependances = this.analyseurDependances.analyser(codeComplet);

      const formulaires = await page.evaluate(() => {
        const forms = Array.from(document.querySelectorAll("form"));
        return forms.map(form => {
          const champs = Array.from(form.querySelectorAll("input, textarea, select")).map(input => {
            const el = input as HTMLInputElement;
            return {
              nom: el.name || el.id || "",
              type: el.type || "text",
              required: el.required || false,
              autocomplete: el.autocomplete || undefined
            };
          });
          return {
            action: (form as HTMLFormElement).action || undefined,
            method: (form as HTMLFormElement).method || "get",
            champs
          };
        });
      });

      resultat.formulaires = this.analyseurFormulaires.analyser(formulaires);

      resultat.trackers = this.analyseurTrackers.analyser(
        this.requetesReseau.map(r => r.url),
        scriptsSrc
      );

      resultat.commentaires = this.analyseurCommentaires.analyser(codeComplet, options.url);

      if (options.profondeur && options.profondeur > 1) {
        const liens = await page.$$eval("a[href]", (elements) => 
          elements.map(el => (el as HTMLAnchorElement).href)
        );

        const liensInternes = liens
          .filter(lien => {
            try {
              return new URL(lien).origin === new URL(options.url).origin;
            } catch {
              return false;
            }
          })
          .slice(0, options.profondeur - 1);

        for (const lien of liensInternes) {
          try {
            await page.goto(lien, { waitUntil: "networkidle", timeout: 10000 });
            const contenuLien = await page.content();
            const scriptsLien = await page.evaluate(() => {
              const scripts = Array.from(document.querySelectorAll("script"));
              return scripts.map(script => script.textContent || "").join("\n");
            });

            const codeLien = scriptsLien + "\n" + contenuLien;
            const tokensLien = this.detecteurTokens.analyserContenu(codeLien, lien);
            resultat.tokens.tokensDetectes.push(...tokensLien);
            resultat.tokens.vulnerabilites.push(...tokensLien.map(t => ({
              id: `token-${t.type}-${Date.now()}-${Math.random()}`,
              titre: `Token exposé détecté: ${t.type}`,
              description: `Un token de type ${t.type} a été détecté.`,
              criticite: t.type.includes("Clé") || t.type.includes("Secret") ? Criticite.CRITIQUE : Criticite.ELEVEE,
              fichier: t.fichier,
              ligne: t.ligne,
              conseil: "Retirer immédiatement ce token du code source.",
              categorie: "Tokens exposés"
            })));

            const endpointsLien = this.scannerEndpoints.analyserCode(codeLien, lien);
            resultat.endpoints.endpoints.push(...endpointsLien.endpoints);
            resultat.endpoints.vulnerabilites.push(...endpointsLien.vulnerabilites);

            const erreursLien = this.detecteurErreursReact.analyserCode(codeLien, lien);
            resultat.erreursReact.push(...erreursLien);
          } catch (erreur) {
          }
        }
      }

      resultat.resume = this.calculerResume(resultat);

    } catch (erreur) {
      throw erreur;
    } finally {
      await page.close();
    }

    return resultat;
  }

  private calculerResume(resultat: ResultatScan): ResultatScan["resume"] {
    const toutesVulnerabilites = [
      ...resultat.headers.vulnerabilites,
      ...resultat.csp.vulnerabilites,
      ...resultat.tokens.vulnerabilites,
      ...resultat.endpoints.vulnerabilites,
      ...resultat.erreursReact,
      ...(resultat.reseaux?.vulnerabilites || []),
      ...(resultat.storage?.vulnerabilites || []),
      ...(resultat.sourceMaps?.vulnerabilites || []),
      ...(resultat.dependances?.vulnerabilites || []),
      ...(resultat.formulaires?.vulnerabilites || []),
      ...(resultat.trackers?.vulnerabilites || []),
      ...(resultat.commentaires?.vulnerabilites || [])
    ];

    const parCriticite: Record<Criticite, number> = {
      [Criticite.CRITIQUE]: 0,
      [Criticite.ELEVEE]: 0,
      [Criticite.MOYENNE]: 0,
      [Criticite.FAIBLE]: 0,
      [Criticite.INFO]: 0
    };

    for (const vuln of toutesVulnerabilites) {
      const criticite = vuln.criticite as Criticite;
      parCriticite[criticite] = (parCriticite[criticite] || 0) + 1;
    }

    const total = toutesVulnerabilites.length;
    const pointsCritiques = parCriticite[Criticite.CRITIQUE] * 10;
    const pointsEleves = parCriticite[Criticite.ELEVEE] * 5;
    const pointsMoyens = parCriticite[Criticite.MOYENNE] * 2;
    const pointsFaibles = parCriticite[Criticite.FAIBLE] * 1;

    const scoreMax = Math.max(total * 10, 1);
    const scoreActuel = pointsCritiques + pointsEleves + pointsMoyens + pointsFaibles;
    const scoreSecurite = Math.max(0, Math.round(100 - (scoreActuel / scoreMax) * 100));

    return {
      totalVulnerabilites: total,
      parCriticite,
      scoreSecurite
    };
  }

  async fermer(): Promise<void> {
    if (this.navigateur) {
      await this.navigateur.close();
      this.navigateur = null;
    }
  }
}
