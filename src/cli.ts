#!/usr/bin/env node

import { Command } from "commander";
import inquirer from "inquirer";
import ora from "ora";
import chalk from "chalk";
import { CrawlerPlaywright } from "./crawler/crawler-playwright.js";
import { GenerateurRapportHTML } from "./generateur-rapport/generateur-html.js";
import { GenerateurRapportMarkdown } from "./generateur-rapport/generateur-markdown.js";
import { OptionsScan } from "./types/index.js";
import fs from "fs/promises";

const programme = new Command();

programme
  .name("zerotrust-scan")
  .description("Scanner de sécurité frontend pour React, Vite et Next.js")
  .version("1.0.0")
  .argument("[url]", "URL à scanner")
  .option("-p, --profondeur <nombre>", "Profondeur de crawl")
  .option("-t, --timeout <ms>", "Timeout en millisecondes")
  .option("-o, --output <fichier>", "Fichier de sortie")
  .option("-f, --format <format>", "Format du rapport (html|markdown)")
  .option("-i, --interactive", "Mode interactif")
  .action(async (url: string | undefined, options: any) => {
    try {
      let optionsScan: OptionsScan;

      if (options.interactive || !url) {
        optionsScan = await modeInteractif(url);
      } else {
        optionsScan = {
          url,
          profondeur: options.profondeur ? parseInt(options.profondeur) : 1,
          timeout: options.timeout ? parseInt(options.timeout) : 30000,
          output: options.output || "rapport-securite",
          format: (options.format || "html") as "html" | "markdown"
        };
      }

      await executerScan(optionsScan);

    } catch (erreur: any) {
      if (erreur.isTtyError) {
        console.error(chalk.red("\n✖ L'environnement ne supporte pas le mode interactif"));
      } else {
        console.error(chalk.red(`\n✖ Erreur: ${erreur.message || erreur}`));
      }
      process.exit(1);
    }
  });

if (!process.argv.slice(2).length) {
  programme.parse(["", "", "--interactive"]);
} else {
  programme.parse();
}

async function modeInteractif(urlInitial?: string): Promise<OptionsScan> {
  const reponses = await inquirer.prompt([
    {
      type: "input",
      name: "url",
      message: "URL à scanner",
      default: urlInitial,
      validate: (input: string) => {
        if (!input) return "L'URL est requise";
        try {
          new URL(input);
          return true;
        } catch {
          return "URL invalide";
        }
      }
    },
    {
      type: "number",
      name: "profondeur",
      message: "Profondeur de crawl",
      default: 1,
      validate: (input: number) => {
        if (input < 1 || input > 10) {
          return "La profondeur doit être entre 1 et 10";
        }
        return true;
      }
    },
    {
      type: "number",
      name: "timeout",
      message: "Timeout (ms)",
      default: 30000,
      validate: (input: number) => {
        if (input < 1000) {
          return "Le timeout doit être d'au moins 1000ms";
        }
        return true;
      }
    },
    {
      type: "list",
      name: "format",
      message: "Format du rapport",
      choices: [
        { name: "HTML (recommandé)", value: "html" },
        { name: "Markdown", value: "markdown" }
      ],
      default: "html"
    },
    {
      type: "input",
      name: "output",
      message: "Nom du fichier de sortie",
      default: "rapport-securite"
    }
  ]);

  return {
    url: reponses.url,
    profondeur: reponses.profondeur,
    timeout: reponses.timeout,
    format: reponses.format,
    output: reponses.output
  };
}

async function executerScan(options: OptionsScan): Promise<void> {
  const spinner = ora({
    text: "Initialisation du scanner",
    color: "blue"
  }).start();

  const crawler = new CrawlerPlaywright();
  
  try {
    spinner.text = "Démarrage du navigateur";
    await crawler.initialiser();

    spinner.text = `Analyse de ${options.url}`;
    spinner.color = "yellow";
    
    const resultat = await crawler.scanner(options);
    
    spinner.text = "Fermeture du navigateur";
    await crawler.fermer();

    spinner.succeed("Scan terminé");

    const generateurSpinner = ora({
      text: "Génération du rapport",
      color: "blue"
    }).start();

    let contenuRapport: string;
    let extension: string;

    if (options.format === "markdown") {
      const generateur = new GenerateurRapportMarkdown();
      contenuRapport = generateur.generer(resultat);
      extension = ".md";
    } else {
      const generateur = new GenerateurRapportHTML();
      contenuRapport = generateur.generer(resultat);
      extension = ".html";
    }

    const nomFichier = `${options.output}${extension}`;
    await fs.writeFile(nomFichier, contenuRapport, "utf-8");

    generateurSpinner.succeed(`Rapport généré: ${nomFichier}`);

  } catch (erreur) {
    spinner.fail("Erreur lors du scan");
    throw erreur;
  }
}

