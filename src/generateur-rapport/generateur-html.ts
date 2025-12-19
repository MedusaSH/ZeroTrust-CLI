import { ResultatScan } from "../types/index.js";

export class GenerateurRapportHTML {
  generer(resultat: ResultatScan): string {
    const html = `
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Rapport de sécurité - ${resultat.url}</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', 'Inter', 'Helvetica Neue', sans-serif;
            line-height: 1.5;
            color: #1a1a1a;
            background: #fafafa;
            padding: 0;
        }
        .container {
            max-width: 1400px;
            margin: 0 auto;
            background: #ffffff;
            min-height: 100vh;
        }
        .header {
            border-bottom: 2px solid #000000;
            padding: 48px 64px;
            background: #ffffff;
        }
        .header h1 {
            font-size: 32px;
            font-weight: 600;
            letter-spacing: -0.5px;
            margin-bottom: 16px;
            color: #000000;
        }
        .meta {
            display: flex;
            gap: 32px;
            font-size: 14px;
            color: #666666;
            font-weight: 400;
        }
        .meta-item {
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .score-container {
            padding: 48px 64px;
            border-bottom: 1px solid #e5e5e5;
            background: #ffffff;
        }
        .score-box {
            display: inline-block;
            border: 2px solid #000000;
            padding: 24px 32px;
            background: #ffffff;
        }
        .score-label {
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 1px;
            color: #666666;
            margin-bottom: 8px;
            font-weight: 500;
        }
        .score-value {
            font-size: 48px;
            font-weight: 600;
            color: #000000;
            line-height: 1;
        }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 0;
            border-top: 1px solid #e5e5e5;
            border-bottom: 1px solid #e5e5e5;
        }
        .stat-box {
            padding: 32px;
            border-right: 1px solid #e5e5e5;
            background: #ffffff;
        }
        .stat-box:last-child {
            border-right: none;
        }
        .stat-header {
            display: flex;
            align-items: center;
            gap: 12px;
            margin-bottom: 16px;
        }
        .stat-icon {
            width: 20px;
            height: 20px;
            stroke: #000000;
            flex-shrink: 0;
        }
        .stat-label {
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 1px;
            color: #666666;
            font-weight: 500;
        }
        .stat-value {
            font-size: 36px;
            font-weight: 600;
            color: #000000;
            line-height: 1;
        }
        .content {
            padding: 64px;
        }
        .section {
            margin-bottom: 64px;
        }
        .section-header {
            display: flex;
            align-items: center;
            gap: 16px;
            margin-bottom: 32px;
            padding-bottom: 16px;
            border-bottom: 2px solid #000000;
        }
        .section-icon {
            width: 24px;
            height: 24px;
            stroke: #000000;
            flex-shrink: 0;
        }
        .section-title {
            font-size: 24px;
            font-weight: 600;
            color: #000000;
            letter-spacing: -0.3px;
        }
        .section-count {
            font-size: 14px;
            color: #666666;
            font-weight: 400;
            margin-left: auto;
        }
        .empty-state {
            padding: 48px;
            text-align: center;
            color: #999999;
            font-size: 14px;
            border: 1px solid #e5e5e5;
            background: #fafafa;
        }
        .vulnerabilite {
            border: 1px solid #e5e5e5;
            border-left: 4px solid #000000;
            padding: 24px;
            margin-bottom: 16px;
            background: #ffffff;
        }
        .vulnerabilite-header {
            display: flex;
            align-items: center;
            gap: 12px;
            margin-bottom: 12px;
        }
        .badge {
            display: inline-flex;
            align-items: center;
            padding: 4px 12px;
            border: 1px solid #000000;
            background: #ffffff;
            font-size: 11px;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            color: #000000;
        }
        .vulnerabilite-title {
            font-size: 16px;
            font-weight: 600;
            color: #000000;
            flex: 1;
        }
        .vulnerabilite-description {
            color: #666666;
            font-size: 14px;
            line-height: 1.6;
            margin-bottom: 16px;
        }
        .conseil-box {
            border: 1px solid #e5e5e5;
            padding: 16px;
            background: #fafafa;
            margin-top: 16px;
        }
        .conseil-label {
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 1px;
            color: #666666;
            font-weight: 600;
            margin-bottom: 8px;
        }
        .conseil-text {
            font-size: 14px;
            color: #1a1a1a;
            line-height: 1.6;
        }
        .fichier-info {
            display: flex;
            align-items: center;
            gap: 8px;
            margin-top: 16px;
            padding-top: 16px;
            border-top: 1px solid #e5e5e5;
            font-size: 12px;
            color: #666666;
            font-family: 'SF Mono', 'Monaco', 'Consolas', monospace;
        }
        .file-icon {
            width: 14px;
            height: 14px;
            stroke: #666666;
            flex-shrink: 0;
        }
        .attaque-box {
            border: 1px solid #000000;
            padding: 20px;
            background: #fafafa;
            margin-top: 16px;
        }
        .attaque-header {
            display: flex;
            align-items: center;
            gap: 8px;
            margin-bottom: 12px;
        }
        .attaque-icon {
            width: 18px;
            height: 18px;
            stroke: #000000;
            flex-shrink: 0;
        }
        .attaque-label {
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 1px;
            color: #000000;
            font-weight: 600;
        }
        .attaque-content {
            font-size: 13px;
            color: #1a1a1a;
            line-height: 1.7;
        }
        .attaque-step {
            margin-bottom: 12px;
            padding-left: 20px;
            position: relative;
        }
        .attaque-step:before {
            content: "→";
            position: absolute;
            left: 0;
            color: #666666;
            font-weight: bold;
        }
        .attaque-step:last-child {
            margin-bottom: 0;
        }
        @media (max-width: 768px) {
            .header, .score-container, .content {
                padding: 32px 24px;
            }
            .stats-grid {
                grid-template-columns: repeat(2, 1fr);
            }
            .stat-box {
                border-right: none;
                border-bottom: 1px solid #e5e5e5;
            }
            .stat-box:nth-child(2n) {
                border-right: 1px solid #e5e5e5;
            }
            .stat-box:nth-last-child(-n+2) {
                border-bottom: none;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Rapport de sécurité</h1>
            <div class="meta">
                <div class="meta-item">
                    <svg class="stat-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13.828 10.172a4 4 0 00-5.656 0l-4 4a4 4 0 105.656 5.656l1.102-1.101m-.758-4.899a4 4 0 005.656 0l4-4a4 4 0 00-5.656-5.656l-1.1 1.1"/>
                    </svg>
                    <span>${resultat.url}</span>
                </div>
                <div class="meta-item">
                    <svg class="stat-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 7V3m8 4V3m-9 8h10M5 21h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z"/>
                    </svg>
                    <span>${resultat.dateScan.toLocaleString("fr-FR")}</span>
                </div>
            </div>
        </div>
        
        <div class="score-container">
            <div class="score-box">
                <div class="score-label">Score de sécurité</div>
                <div class="score-value">${resultat.resume.scoreSecurite}/100</div>
            </div>
        </div>

        <div class="stats-grid">
            <div class="stat-box">
                <div class="stat-header">
                    <svg class="stat-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"/>
                    </svg>
                    <span class="stat-label">Critiques</span>
                </div>
                <div class="stat-value">${resultat.resume.parCriticite.critique}</div>
            </div>
            <div class="stat-box">
                <div class="stat-header">
                    <svg class="stat-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/>
                    </svg>
                    <span class="stat-label">Élevées</span>
                </div>
                <div class="stat-value">${resultat.resume.parCriticite.elevee}</div>
            </div>
            <div class="stat-box">
                <div class="stat-header">
                    <svg class="stat-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"/>
                    </svg>
                    <span class="stat-label">Moyennes</span>
                </div>
                <div class="stat-value">${resultat.resume.parCriticite.moyenne}</div>
            </div>
            <div class="stat-box">
                <div class="stat-header">
                    <svg class="stat-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"/>
                    </svg>
                    <span class="stat-label">Faibles</span>
                </div>
                <div class="stat-value">${resultat.resume.parCriticite.faible}</div>
            </div>
        </div>

        <div class="content">
            ${this.genererSection("Headers HTTP", this.getIconHeaders(), resultat.headers.vulnerabilites)}
            ${this.genererSection("Content Security Policy", this.getIconCSP(), resultat.csp.vulnerabilites)}
            ${this.genererSection("Tokens exposés", this.getIconTokens(), resultat.tokens.vulnerabilites)}
            ${this.genererSection("Endpoints", this.getIconEndpoints(), resultat.endpoints.vulnerabilites)}
            ${this.genererSection("Erreurs React/Vite/Next", this.getIconReact(), resultat.erreursReact)}
            ${resultat.reseaux ? this.genererSection("Réseaux", this.getIconReseaux(), resultat.reseaux.vulnerabilites) : ""}
            ${resultat.storage ? this.genererSection("Storage", this.getIconStorage(), resultat.storage.vulnerabilites) : ""}
            ${resultat.sourceMaps ? this.genererSection("Source Maps", this.getIconSourceMaps(), resultat.sourceMaps.vulnerabilites) : ""}
            ${resultat.dependances ? this.genererSection("Dépendances", this.getIconDependances(), resultat.dependances.vulnerabilites) : ""}
            ${resultat.formulaires ? this.genererSection("Formulaires", this.getIconFormulaires(), resultat.formulaires.vulnerabilites) : ""}
            ${resultat.trackers ? this.genererSection("Trackers et Scripts Tiers", this.getIconTrackers(), resultat.trackers.vulnerabilites) : ""}
            ${resultat.commentaires ? this.genererSection("Commentaires", this.getIconCommentaires(), resultat.commentaires.vulnerabilites) : ""}
        </div>
    </div>
</body>
</html>`;

    return html;
  }

  private genererSection(titre: string, icone: string, vulnerabilites: any[]): string {
    if (vulnerabilites.length === 0) {
      return `
        <div class="section">
            <div class="section-header">
                ${icone}
                <span class="section-title">${titre}</span>
            </div>
            <div class="empty-state">
                Aucune vulnérabilité détectée dans cette catégorie.
            </div>
        </div>`;
    }

    const vulnerabilitesHTML = vulnerabilites.map(v => `
        <div class="vulnerabilite">
            <div class="vulnerabilite-header">
                <span class="badge">${v.criticite}</span>
                <span class="vulnerabilite-title">${v.titre}</span>
            </div>
            <div class="vulnerabilite-description">${v.description}</div>
            ${this.genererExplicationAttaque(v)}
            <div class="conseil-box">
                <div class="conseil-label">Conseil</div>
                <div class="conseil-text">${v.conseil}</div>
            </div>
            ${v.fichier ? `
            <div class="fichier-info">
                <svg class="file-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"/>
                </svg>
                <span>${v.fichier}${v.ligne ? ` (ligne ${v.ligne})` : ""}</span>
            </div>
            ` : ""}
        </div>
    `).join("");

    return `
        <div class="section">
            <div class="section-header">
                ${icone}
                <span class="section-title">${titre}</span>
                <span class="section-count">${vulnerabilites.length}</span>
            </div>
            ${vulnerabilitesHTML}
        </div>`;
  }

  private getIconHeaders(): string {
    return `<svg class="section-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"/>
    </svg>`;
  }

  private getIconCSP(): string {
    return `<svg class="section-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"/>
    </svg>`;
  }

  private getIconTokens(): string {
    return `<svg class="section-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z"/>
    </svg>`;
  }

  private getIconEndpoints(): string {
    return `<svg class="section-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13.828 10.172a4 4 0 00-5.656 0l-4 4a4 4 0 105.656 5.656l1.102-1.101m-.758-4.899a4 4 0 005.656 0l4-4a4 4 0 00-5.656-5.656l-1.1 1.1"/>
    </svg>`;
  }

  private getIconReact(): string {
    return `<svg class="section-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10 20l4-16m4 4l4 4-4 4M6 16l-4-4 4-4"/>
    </svg>`;
  }

  private genererExplicationAttaque(vulnerabilite: any): string {
    const explications: Record<string, string> = {
      "Headers HTTP": this.getExplicationHeaders(vulnerabilite),
      "CSP": this.getExplicationCSP(vulnerabilite),
      "Tokens exposés": this.getExplicationTokens(vulnerabilite),
      "Endpoints": this.getExplicationEndpoints(vulnerabilite),
      "Erreurs React": this.getExplicationReact(vulnerabilite)
    };

    const explication = explications[vulnerabilite.categorie] || "";
    if (!explication) return "";

    return `
            <div class="attaque-box">
                <div class="attaque-header">
                    <svg class="attaque-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"/>
                    </svg>
                    <span class="attaque-label">Comment un attaquant pourrait exploiter cette vulnérabilité</span>
                </div>
                <div class="attaque-content">
                    ${explication}
                </div>
            </div>`;
  }

  private getExplicationHeaders(v: any): string {
    if (v.id.includes("x-frame-options")) {
      return `
        <div class="attaque-step">L'attaquant crée une page web malveillante qui inclut votre site dans une iframe</div>
        <div class="attaque-step">Il superpose des éléments interactifs transparents sur votre contenu</div>
        <div class="attaque-step">L'utilisateur pense cliquer sur votre site mais interagit avec les éléments malveillants</div>
        <div class="attaque-step">L'attaquant peut voler des informations, rediriger vers des sites de phishing, ou déclencher des actions non autorisées</div>`;
    }
    if (v.id.includes("hsts") || v.id.includes("strict-transport-security")) {
      return `
        <div class="attaque-step">L'attaquant intercepte le trafic réseau (via un hotspot WiFi public, par exemple)</div>
        <div class="attaque-step">Il force une connexion HTTP non sécurisée au lieu de HTTPS</div>
        <div class="attaque-step">Il peut modifier le contenu en transit, injecter du code malveillant, ou voler les identifiants</div>
        <div class="attaque-step">L'utilisateur ne se rend pas compte que la connexion n'est pas sécurisée</div>`;
    }
    if (v.id.includes("content-type-options")) {
      return `
        <div class="attaque-step">L'attaquant héberge un fichier malveillant avec un type MIME incorrect (ex: image/jpeg pour du JavaScript)</div>
        <div class="attaque-step">Le navigateur exécute le fichier comme du JavaScript au lieu de l'afficher comme une image</div>
        <div class="attaque-step">Le code malveillant s'exécute dans le contexte de votre site</div>
        <div class="attaque-step">L'attaquant peut voler des cookies, des tokens, ou effectuer des actions au nom de l'utilisateur</div>`;
    }
    return `
      <div class="attaque-step">L'attaquant analyse les headers manquants pour identifier les faiblesses de sécurité</div>
      <div class="attaque-step">Il exploite les protections manquantes pour contourner les défenses de votre application</div>
      <div class="attaque-step">Les attaques varient selon le header manquant : clickjacking, MIME sniffing, ou interception de trafic</div>`;
  }

  private getExplicationCSP(v: any): string {
    if (v.id.includes("unsafe-inline")) {
      return `
        <div class="attaque-step">L'attaquant trouve un point d'injection (champ de formulaire, paramètre URL, etc.)</div>
        <div class="attaque-step">Il injecte du code JavaScript malveillant directement dans le HTML</div>
        <div class="attaque-step">Avec 'unsafe-inline', le navigateur exécute ce code sans restriction</div>
        <div class="attaque-step">Le code peut voler des données sensibles, rediriger vers des sites malveillants, ou prendre le contrôle de la session</div>`;
    }
    if (v.id.includes("unsafe-eval")) {
      return `
        <div class="attaque-step">L'attaquant exploite une fonction qui utilise eval(), Function(), ou setTimeout() avec du code dynamique</div>
        <div class="attaque-step">Il injecte du code malveillant qui sera exécuté via ces fonctions</div>
        <div class="attaque-step">Avec 'unsafe-eval', le navigateur autorise l'exécution de code dynamique</div>
        <div class="attaque-step">Le code malveillant s'exécute avec les mêmes privilèges que votre application</div>`;
    }
    if (v.id.includes("wildcard")) {
      return `
        <div class="attaque-step">L'attaquant peut charger des ressources depuis n'importe quel domaine</div>
        <div class="attaque-step">Il héberge du code malveillant sur son propre serveur</div>
        <div class="attaque-step">Votre site charge et exécute ce code malveillant</div>
        <div class="attaque-step">L'attaquant a un contrôle total sur le code exécuté dans le contexte de votre application</div>`;
    }
    return `
      <div class="attaque-step">Sans CSP stricte, l'attaquant peut injecter et exécuter du code JavaScript arbitraire</div>
      <div class="attaque-step">Il exploite les vulnérabilités XSS pour voler des données, modifier le contenu, ou prendre le contrôle de sessions</div>
      <div class="attaque-step">Les règles permissives permettent de contourner les protections CSP</div>`;
  }

  private getExplicationTokens(_v: any): string {
    return `
      <div class="attaque-step">L'attaquant inspecte le code source de votre application (via les outils de développement du navigateur)</div>
      <div class="attaque-step">Il trouve les tokens, clés API, ou secrets hardcodés dans le JavaScript</div>
      <div class="attaque-step">Il extrait ces identifiants et les utilise pour accéder directement à vos APIs</div>
      <div class="attaque-step">Il peut lire des données sensibles, modifier des ressources, ou effectuer des actions non autorisées</div>
      <div class="attaque-step">Ces tokens peuvent également être utilisés pour accéder à d'autres services tiers associés</div>`;
  }

  private getExplicationEndpoints(_v: any): string {
    return `
      <div class="attaque-step">L'attaquant analyse le code JavaScript pour découvrir les endpoints API</div>
      <div class="attaque-step">Il teste ces endpoints avec différentes méthodes HTTP et paramètres</div>
      <div class="attaque-step">Il identifie les endpoints qui exposent des données sensibles ou qui manquent d'authentification</div>
      <div class="attaque-step">Il exploite ces endpoints pour extraire des informations, modifier des données, ou escalader ses privilèges</div>
      <div class="attaque-step">Les données sensibles dans les URLs peuvent être loggées et exposées dans les journaux serveur</div>`;
  }

  private getExplicationReact(v: any): string {
    if (v.id.includes("dangerouslySetInnerHTML")) {
      return `
        <div class="attaque-step">L'attaquant trouve un point d'injection de contenu HTML (commentaire, message utilisateur, etc.)</div>
        <div class="attaque-step">Il injecte du code JavaScript malveillant dans le HTML</div>
        <div class="attaque-step">dangerouslySetInnerHTML insère ce HTML directement dans le DOM sans sanitization</div>
        <div class="attaque-step">Le navigateur exécute le code JavaScript, permettant à l'attaquant de voler des données ou de prendre le contrôle</div>`;
    }
    if (v.id.includes("state-expose")) {
      return `
        <div class="attaque-step">L'attaquant inspecte le DOM de votre application avec les outils de développement</div>
        <div class="attaque-step">Il trouve les données sensibles exposées dans le state React</div>
        <div class="attaque-step">Il extrait ces informations (tokens, mots de passe, données personnelles)</div>
        <div class="attaque-step">Il utilise ces données pour accéder à des comptes, voler des identités, ou effectuer des actions frauduleuses</div>`;
    }
    if (v.id.includes("cle-manquante")) {
      return `
        <div class="attaque-step">Sans clés stables, React peut réutiliser incorrectement les composants lors des mises à jour</div>
        <div class="attaque-step">L'attaquant peut manipuler l'ordre des éléments pour provoquer des bugs</div>
        <div class="attaque-step">Ces bugs peuvent exposer des données ou permettre des actions non autorisées</div>`;
    }
    return `
      <div class="attaque-step">Les erreurs React peuvent créer des vulnérabilités qui permettent l'injection de code</div>
      <div class="attaque-step">L'attaquant exploite ces faiblesses pour contourner les protections de l'application</div>
      <div class="attaque-step">Il peut voler des données, modifier le comportement de l'application, ou prendre le contrôle de sessions</div>`;
  }

  private getIconReseaux(): string {
    return `<svg class="section-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M21 12a9 9 0 01-9 9m9-9a9 9 0 00-9-9m9 9H3m9 9a9 9 0 01-9-9m9 9c1.657 0 3-4.03 3-9s-1.343-9-3-9m0 18c-1.657 0-3-4.03-3-9s1.343-9 3-9m-9 9a9 9 0 019-9"/>
    </svg>`;
  }

  private getIconStorage(): string {
    return `<svg class="section-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 12h14M5 12a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v4a2 2 0 01-2 2M5 12a2 2 0 00-2 2v4a2 2 0 002 2h14a2 2 0 002-2v-4a2 2 0 00-2-2m-2-4h.01M17 16h.01"/>
    </svg>`;
  }

  private getIconSourceMaps(): string {
    return `<svg class="section-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 20l-5.447-2.724A1 1 0 013 16.382V5.618a1 1 0 011.447-.894L9 7m0 13l6-3m-6 3V7m6 10l4.553 2.276A1 1 0 0021 18.382V7.618a1 1 0 00-.553-.894L15 4m0 13V4m0 0L9 7"/>
    </svg>`;
  }

  private getIconDependances(): string {
    return `<svg class="section-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 11H5m14 0a2 2 0 012 2v6a2 2 0 01-2 2H5a2 2 0 01-2-2v-6a2 2 0 012-2m14 0V9a2 2 0 00-2-2M5 11V9a2 2 0 012-2m0 0V5a2 2 0 012-2h6a2 2 0 012 2v2M7 7h10"/>
    </svg>`;
  }

  private getIconFormulaires(): string {
    return `<svg class="section-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"/>
    </svg>`;
  }

  private getIconTrackers(): string {
    return `<svg class="section-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/>
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"/>
    </svg>`;
  }

  private getIconCommentaires(): string {
    return `<svg class="section-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 12h.01M12 12h.01M16 12h.01M21 12c0 4.418-4.03 8-9 8a9.863 9.863 0 01-4.255-.949L3 20l1.395-3.72C3.512 15.042 3 13.574 3 12c0-4.418 4.03-8 9-8s9 3.582 9 8z"/>
    </svg>`;
  }
}
