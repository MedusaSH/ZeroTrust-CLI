import { Criticite, Vulnerabilite } from "../types/index.js";

export interface ResultatStorage {
  vulnerabilites: Vulnerabilite[];
  cookies: CookieInfo[];
  localStorage: StorageItem[];
  sessionStorage: StorageItem[];
}

export interface CookieInfo {
  nom: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite?: string;
  domain?: string;
}

export interface StorageItem {
  cle: string;
  valeur: string;
}

export class AnalyseurStorage {
  analyserCookies(cookies: CookieInfo[]): Vulnerabilite[] {
    const vulnerabilites: Vulnerabilite[] = [];

    for (const cookie of cookies) {
      if (!cookie.secure) {
        vulnerabilites.push({
          id: `cookie-insecure-${cookie.nom}`,
          titre: `Cookie sans flag Secure: ${cookie.nom}`,
          description: `Le cookie ${cookie.nom} n'a pas le flag Secure, il peut être transmis via HTTP non sécurisé.`,
          criticite: Criticite.ELEVEE,
          conseil: "Ajouter le flag Secure à tous les cookies contenant des données sensibles.",
          categorie: "Storage"
        });
      }

      if (!cookie.httpOnly && (cookie.nom.toLowerCase().includes("session") || cookie.nom.toLowerCase().includes("token") || cookie.nom.toLowerCase().includes("auth"))) {
        vulnerabilites.push({
          id: `cookie-no-httponly-${cookie.nom}`,
          titre: `Cookie sensible sans flag HttpOnly: ${cookie.nom}`,
          description: `Le cookie ${cookie.nom} semble contenir des données sensibles mais n'a pas le flag HttpOnly, ce qui le rend accessible via JavaScript.`,
          criticite: Criticite.ELEVEE,
          conseil: "Ajouter le flag HttpOnly aux cookies contenant des tokens ou des identifiants de session.",
          categorie: "Storage"
        });
      }

      if (cookie.sameSite && cookie.sameSite.toLowerCase() === "none" && !cookie.secure) {
        vulnerabilites.push({
          id: `cookie-samesite-none-insecure-${cookie.nom}`,
          titre: `Cookie SameSite=None sans Secure: ${cookie.nom}`,
          description: `Le cookie ${cookie.nom} a SameSite=None mais n'est pas sécurisé, ce qui est invalide.`,
          criticite: Criticite.CRITIQUE,
          conseil: "Les cookies avec SameSite=None doivent obligatoirement avoir le flag Secure.",
          categorie: "Storage"
        });
      }
    }

    return vulnerabilites;
  }

  analyserLocalStorage(items: StorageItem[]): Vulnerabilite[] {
    const vulnerabilites: Vulnerabilite[] = [];

    for (const item of items) {
      const cleLower = item.cle.toLowerCase();
      const valeurLower = item.valeur.toLowerCase();

      if (cleLower.includes("token") || cleLower.includes("password") || cleLower.includes("secret") || cleLower.includes("key")) {
        vulnerabilites.push({
          id: `localstorage-sensitive-${item.cle}`,
          titre: `Données sensibles dans localStorage: ${item.cle}`,
          description: `Le localStorage contient des données potentiellement sensibles sous la clé ${item.cle}.`,
          criticite: Criticite.ELEVEE,
          conseil: "Ne jamais stocker de tokens, mots de passe ou secrets dans localStorage. Utiliser des cookies HttpOnly ou un gestionnaire de secrets sécurisé.",
          categorie: "Storage"
        });
      }

      if (valeurLower.match(/eyJ[A-Za-z0-9-_=]+\.eyJ[A-Za-z0-9-_=]+/)) {
        vulnerabilites.push({
          id: `localstorage-jwt-${item.cle}`,
          titre: `JWT stocké dans localStorage: ${item.cle}`,
          description: `Un JWT a été détecté dans le localStorage sous la clé ${item.cle}.`,
          criticite: Criticite.CRITIQUE,
          conseil: "Les JWT ne doivent jamais être stockés dans localStorage car ils sont accessibles via JavaScript et vulnérables aux attaques XSS. Utiliser des cookies HttpOnly.",
          categorie: "Storage"
        });
      }
    }

    return vulnerabilites;
  }

  analyser(cookies: CookieInfo[], localStorage: StorageItem[], sessionStorage: StorageItem[]): ResultatStorage {
    const vulnerabilites = [
      ...this.analyserCookies(cookies),
      ...this.analyserLocalStorage(localStorage)
    ];

    return {
      vulnerabilites,
      cookies,
      localStorage,
      sessionStorage
    };
  }
}

