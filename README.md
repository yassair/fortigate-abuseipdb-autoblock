\# Automatisation SOAR : Threat Intelligence (AbuseIPDB) vers FortiGate



Script Python d'automatisation réseau et cybersécurité permettant d'analyser automatiquement une liste d'adresses IP suspectes via l'API \*\*AbuseIPDB\*\* et de bloquer dynamiquement celles dépassant un seuil de risque sur un pare-feu \*\*FortiGate\*\* via son API REST (CMDB).



\## Architecture et fonctionnement



1\. \*\*Lecture des indicateurs (IoC) :\*\* Récupération des adresses IP depuis `ips\_suspectes.txt`.

2\. \*\*Enrichissement Threat Intel :\*\* Interrogation de l'API AbuseIPDB v2 (`GET /api/v2/check`) pour obtenir le score de confiance (`abuseConfidenceScore`) et le pays d'origine.

3\. \*\*Remédiation automatisée :\*\* Si le score est >= 50% :

&#x20;  - Création de l'objet adresse sur FortiOS (`POST /api/v2/cmdb/firewall/address`).

&#x20;  - Lecture des membres actuels du groupe de blocage (`GET /api/v2/cmdb/firewall/addrgrp/{groupe}`) pour éviter tout écrasement.

&#x20;  - Mise à jour du groupe sans perte de données (`PUT /api/v2/cmdb/firewall/addrgrp/{groupe}`).



\## Installation et utilisation (pour les utilisateurs du dépôt)



1\. Cloner le dépôt et installer les dépendances :

&#x20;  `pip install -r requirements.txt`

2\. Copier `.env.example` en `.env` et renseigner vos clés API (`ABUSE\_KEY`, `FORTI\_IP`, `FORTI\_TOKEN`).

3\. Lancer le script :

&#x20;  `python auto\_block\_fortigate.py`

