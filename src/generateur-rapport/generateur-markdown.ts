import { ResultatScan } from "../types/index.js";

export class GenerateurRapportMarkdown {
  generer(resultat: ResultatScan): string {
    let markdown = `# Rapport de sécurité\n\n`;
    markdown += `**URL:** ${resultat.url}\n`;
    markdown += `**Date du scan:** ${resultat.dateScan.toLocaleString("fr-FR")}\n\n`;
    markdown += `## Score de sécurité: ${resultat.resume.scoreSecurite}/100\n\n`;

    markdown += `### Résumé\n\n`;
    markdown += `| Criticité | Nombre |\n`;
    markdown += `|-----------|--------|\n`;
    markdown += `| Critique | ${resultat.resume.parCriticite.critique} |\n`;
    markdown += `| Élevée | ${resultat.resume.parCriticite.elevee} |\n`;
    markdown += `| Moyenne | ${resultat.resume.parCriticite.moyenne} |\n`;
    markdown += `| Faible | ${resultat.resume.parCriticite.faible} |\n`;
    markdown += `| Info | ${resultat.resume.parCriticite.info} |\n\n`;
    markdown += `**Total:** ${resultat.resume.totalVulnerabilites} vulnérabilités détectées\n\n`;

    markdown += this.genererSection("Headers HTTP", resultat.headers.vulnerabilites);
    markdown += this.genererSection("Content Security Policy", resultat.csp.vulnerabilites);
    markdown += this.genererSection("Tokens exposés", resultat.tokens.vulnerabilites);
    markdown += this.genererSection("Endpoints", resultat.endpoints.vulnerabilites);
    markdown += this.genererSection("Erreurs React/Vite/Next", resultat.erreursReact);

    return markdown;
  }

  private genererSection(titre: string, vulnerabilites: any[]): string {
    let section = `## ${titre}\n\n`;

    if (vulnerabilites.length === 0) {
      section += `Aucune vulnérabilité détectée dans cette catégorie.\n\n`;
      return section;
    }

    section += `**Nombre de vulnérabilités:** ${vulnerabilites.length}\n\n`;

    for (const vuln of vulnerabilites) {
      section += `### ${vuln.titre}\n\n`;
      section += `**Criticité:** ${vuln.criticite.toUpperCase()}\n\n`;
      section += `**Description:** ${vuln.description}\n\n`;
      section += `**Conseil:** ${vuln.conseil}\n\n`;
      
      if (vuln.fichier) {
        section += `**Fichier:** \`${vuln.fichier}\`${vuln.ligne ? ` (ligne ${vuln.ligne})` : ""}\n\n`;
      }
      
      section += `---\n\n`;
    }

    return section;
  }
}

