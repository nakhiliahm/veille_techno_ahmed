# TP 4 – Du CSPM au CWPP : protéger un stockage infonuagique

420-E05-UC – Veille technologique en cybersécurité · Évaluation 4 · Microsoft Azure

**Environnement :** groupe de ressources `rg-cwpp-AN` (Canada Central), compte de stockage `cwppan`, conteneur `depot-fournisseurs`.

---

## Partie A – Mettre en place la protection

### Q1. Paramètres de Defender for Storage

Defender for Storage est activé **sur le compte de stockage `cwppan` seulement** (« Enabled on storage account »), avec l'analyse des maliciels au chargement (On-upload malware scanning) activée. La détection des données sensibles est désactivée, et l'option « Override Defender for Storage subscription-level settings » est à Off.

![État de la protection](captures/q1-defender-storage-active.jpeg)

![Paramètres de Defender for Storage](captures/q1-parametres-defender.jpeg)

**Écart à signaler :** la capture montre une limite d'analyse de **10 Go par mois**, et non la limite de 1 Go demandée dans l'énoncé. La consigne n'a donc pas été respectée sur ce point. Le risque financier est resté très faible : 10 Go × 0,15 $/Go donnent un maximum théorique de 1,50 $, et le volume réellement analysé était de quelques dizaines d'octets (fichiers de 69 et 33 octets).

### Q2. Pourquoi une seule ressource? Et dans une vraie PME?

Dans ce TP, le service est payant (environ 10 $ par compte et par mois, plus 0,15 $ par Go analysé, selon la page des plans Defender). Activer la protection au niveau de l'abonnement l'appliquerait à tous les comptes de stockage de l'abonnement, qui seraient tous facturés, même ceux qui n'ont rien à voir avec l'expérience. Se limiter à un seul compte garde donc le coût sous contrôle.

Dans une vraie PME, je n'activerais pas automatiquement la protection sur tout l'abonnement. Je l'activerais sur les comptes qui reçoivent des fichiers de l'extérieur (comme le dépôt des fournisseurs) ou qui contiennent des données importantes. Si la PME n'a que peu de comptes de stockage et que tous contiennent des données utiles, l'activation au niveau de l'abonnement devient plus simple et plus sûre, puisqu'un compte créé plus tard serait protégé d'office. Le choix dépend donc du nombre de comptes et du budget.

---

## Partie B – Simuler une menace et détecter l'alerte

### B1. Dépôt des fichiers

Le fichier EICAR (`facture-fournisseur.txt`) et un fichier sain (`facture-saine.txt`) ont été créés dans Cloud Shell, puis téléversés dans le conteneur `depot-fournisseurs` avec `az storage blob upload`.

![Création du fichier EICAR et téléversement](captures/b1-cloudshell-eicar.png)

![Fin du téléversement](captures/b1-cloudshell-televersement.png)

### Q3. Résultat de l'analyse

| Fichier | Balise « Malware Scanning scan result » | Heure d'analyse (UTC) |
|---|---|---|
| `facture-fournisseur.txt` (EICAR) | **Malicious** | 2026-11-21 00:46:23Z |
| `facture-saine.txt` | **No threats found** | 2026-11-21 00:47:28Z |

![Balises du fichier EICAR](captures/q3-balises-eicar.jpeg)

![Balises du fichier sain (pour comparaison)](captures/q3-balises-fichier-sain.jpeg)

### Q4. Tableau de l'alerte

| Élément | Votre réponse |
|---|---|
| Titre de l'alerte | Malicious blob uploaded to storage account |
| Gravité | Élevée (High) |
| Ressource touchée | Compte de stockage `cwppan` (groupe de ressources `rg-cwpp-AN`, Azure subscription 1) |
| Heure de détection | 20 novembre 2026, 19 h 46 (heure locale), soit 2026-11-21 00:46 UTC |
| Tactique MITRE ATT&CK indiquée | Lateral Movement (mouvement latéral) |
| Actions recommandées par Defender | Consulter les journaux de la ressource; isoler le blob infecté (le déplacer ou le supprimer) et envisager une réponse automatisée; soumettre le blob pour analyse en cas de faux positif; tracer l'origine du dépôt avec les journaux de diagnostic, bloquer l'entité compromise et faire la rotation des clés du compte de stockage |

Le type de maliciel détecté est `Virus:DOS/EICAR_Test_File`.

![Alerte : détails](captures/q4-alerte-details.jpeg)

![Alerte : actions recommandées](captures/q4-alerte-actions.jpeg)

### Q5. Délai entre le téléversement et l'alerte

Selon les détails de l'alerte, le blob a été téléversé à 00:46:21Z et analysé à 00:46:23Z, soit environ **2 secondes**. L'heure d'activité de l'alerte (19 h 46 locale, soit 00 h 46 UTC) tombe dans la même minute.

Pour une PME, ce délai est très acceptable : l'alerte arrive pratiquement tout de suite, bien avant qu'un employé ait le temps d'ouvrir une facture déposée par un fournisseur. Ce qui compte pour la PME, c'est que quelqu'un lise l'alerte à temps; il faut donc des notifications par courriel.

### B4. Réaction

Le fichier `facture-fournisseur.txt` a été supprimé du conteneur, et l'alerte a été passée à l'état **Résolu** (voir la capture ci-dessous et les deux entrées « Resolve Alert » du journal d'activité en Q12).

![Alerte à l'état Résolu](captures/b4-alerte-resolue.jpeg)

### Q6. Deux autres actions dans une vraie entreprise

1. **Contacter le fournisseur** : l'informer que son poste ou son compte est probablement infecté, lui demander de le nettoyer, et vérifier si d'autres fichiers venant de lui sont suspects. On changerait aussi ses accès au dépôt (clés ou jetons) et on ferait la rotation des clés du compte de stockage, comme Defender le recommande.
2. **Automatiser la réponse** : configurer une réponse automatique (automatisation de flux de travail ou application logique) qui met en quarantaine ou supprime tout blob jugé malveillant, et envoyer des notifications par courriel au technicien, pour ne pas dépendre d'une personne qui regarde le portail.

---

## Partie C – Faire la veille

### Q7. Technique MITRE ATT&CK

**Technique : Taint Shared Content (T1080)**, de la tactique *Lateral Movement*.

Dans cette technique, un attaquant dépose du contenu malveillant dans un espace partagé (dossier réseau, stockage infonuagique, dépôt) pour que d'autres personnes l'ouvrent et soient infectées à leur tour. Elle correspond au scénario parce que le conteneur `depot-fournisseurs` est un espace partagé : un fichier malveillant déposé par un fournisseur infecté atteindrait les employés qui l'ouvrent, et Defender classe d'ailleurs l'alerte sous *Lateral Movement*.

### Q8. Menace réelle

Le Centre canadien pour la cybersécurité a publié le 28 janvier 2026 sa *Perspective de la menace des rançongiciels 2025-2027* : les rançongiciels verrouillent les fichiers ou les appareils jusqu'au paiement d'une rançon, ils se propagent souvent par hameçonnage ou faux téléchargements, et les cybercriminels commencent à utiliser l'IA pour concevoir des maliciels. Ils visent les organisations canadiennes de toutes tailles, donc aussi les PME comme celle du scénario. Defender for Storage aurait pu aider si le fichier piégé avait été déposé dans un stockage Azure (analyse au chargement et alerte), mais il n'aurait pas bloqué l'hameçonnage par courriel ni protégé les postes.

*Source :* Centre canadien pour la cybersécurité, « Cyber Centre releases Ransomware Threat Outlook 2025 to 2027 », communiqué du 28 janvier 2026, et rapport *Ransomware Threat Outlook 2025-2027*.

### Q9. Limite d'une détection par signature ou réputation

Une détection fondée sur les signatures ne reconnaît que ce qui est déjà connu : un maliciel nouveau (jour zéro), modifié ou obscurci pour changer sa signature, ou caché dans une archive protégée par mot de passe, peut passer sans alerte. Le fichier EICAR, lui, est connu de tous les antivirus, donc facile à détecter, ce qui n'est pas représentatif d'une vraie attaque.

---

## Partie D – Comparer et recommander

### Q10. Tableau comparatif

Solution libre choisie : **Wazuh** (documentation officielle consultée, aucune installation).

| Critère | Defender for Storage | Wazuh (solution libre) |
|---|---|---|
| Ce qui est protégé | Les comptes de stockage Azure (ici, le conteneur de dépôt), surveillés au niveau de la ressource | Surtout des postes et des serveurs munis d'un agent, plus la collecte de journaux de services infonuagiques, dont Azure Storage (module de la documentation) |
| Fonctions de détection | Surveillance de l'activité, analyse des maliciels au chargement et à la demande, balises d'index sur chaque fichier, alertes avec lien vers MITRE ATT&CK (vérifié dans mon essai) | Surveillance de l'intégrité des fichiers, règles de détection, intégration VirusTotal (comparaison du hachage d'un fichier) et collecte des journaux de ClamAV. La documentation consultée ne décrit pas d'analyse du contenu des blobs au chargement |
| Coût (licence et exploitation) | 10 $ par compte et par mois, plus 0,15 $ par Go analysé, avec limite mensuelle possible (page des plans Defender et paramètres vus dans mon essai) | Aucune licence, mais il faut héberger et entretenir un serveur Wazuh (coût d'infrastructure et de temps) |
| Effort d'installation et d'entretien | Très faible : activation en quelques clics, entretien assuré par Microsoft | Élevé : installation des composants (serveur, indexeur, tableau de bord), déploiement d'agents, réglage des règles, mises à jour |
| Intégration avec Azure | Native : alertes dans Defender for Cloud, balises d'index, sorties possibles vers Log Analytics et Event Grid | Possible par des modules de collecte (Azure Log Analytics, Azure Storage), à configurer soi-même |
| Compétences requises dans l'équipe | Administration de base d'Azure | Administration Linux, notions de SIEM, écriture et réglage de règles |

### Q11. Recommandation (225 mots)

Madame, Monsieur,

Je recommande d'activer Microsoft Defender for Storage, avec l'analyse des maliciels au chargement, uniquement sur le compte de stockage qui reçoit les fichiers des fournisseurs. Lors de mon essai, le fichier de test a été jugé malveillant deux secondes après son dépôt, et une alerte de gravité élevée est apparue avec des actions recommandées claires. Pour une PME de 25 employés avec un seul technicien, cette détection automatique, sans serveur à installer, est précieuse : personne n'a à surveiller les dépôts à la main.

Le coût est prévisible : environ 10 $ par mois par compte, plus 0,15 $ par Go analysé. Avec quelques factures par semaine, le volume est faible, et une limite mensuelle d'analyse plafonne la dépense. Une solution libre comme Wazuh n'a pas de licence à payer, mais elle exige un serveur, de la configuration et un entretien régulier qu'un seul technicien aurait de la peine à assumer, et sa documentation ne décrit pas d'analyse du contenu des fichiers au chargement. Je la garderais comme option future pour surveiller les postes.

J'ajouterais l'envoi d'alertes par courriel et, plus tard, une réponse automatisée qui met le fichier en quarantaine.

Limite : l'analyse repose surtout sur des signatures et de la réputation; un maliciel inédit pourrait passer. Cette protection doit donc s'accompagner de la formation des employés et d'un contrôle des accès.

---

## Nettoyage

### Q12. Preuve de suppression

Le journal d'activité montre l'opération **Delete Storage Account** à l'état *Succeeded*, et la liste des groupes de ressources ne contient plus `rg-cwpp-AN` (il ne reste que `RG-SiteWeb-Azure`, qui n'appartient pas à ce TP). Dans les paramètres d'environnement, aucun plan Defender n'est activé au niveau de l'abonnement (tous à Off, sauf Foundational CSPM, qui est gratuit).

![Journal d'activité](captures/q12-journal-activite.jpeg)

![Groupes de ressources](captures/q12-groupes-ressources.jpeg)

![Plans Defender désactivés](captures/q12-plans-defender-desactives.jpeg)

---

## Sources

| Source | Date de consultation |
|---|---|
| Centre canadien pour la cybersécurité, communiqué « Cyber Centre releases Ransomware Threat Outlook 2025 to 2027 » (28 janvier 2026) – https://www.canada.ca/en/communications-security/news/2025/12/cyber-centre-releases-ransomware-threat-outlook-2025-to-2027.html | 4 décembre 2026 |
| Centre canadien pour la cybersécurité, *Ransomware Threat Outlook 2025-2027* – https://www.cyber.gc.ca/en/guidance/ransomware-threat-outlook-2025-2027 | 4 décembre 2026 |
| MITRE ATT&CK, technique T1080 *Taint Shared Content* – https://attack.mitre.org/techniques/T1080/ | 4 décembre 2026 |
| Wazuh, documentation : *VirusTotal integration* – https://documentation.wazuh.com/current/user-manual/capabilities/virustotal-scan/integration.html | 4 décembre 2026 |
| Wazuh, documentation : liste des capacités (FIM, collecte des journaux ClamAV, module Azure Storage) – https://documentation.wazuh.com/current/user-manual/capabilities/ | 4 décembre 2026 |
| Portail Azure : page des plans Defender (prix de Defender for Storage) et paramètres vus lors de l'essai | 20 novembre 2026 |
