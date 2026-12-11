import os
import requests
import urllib3
from dotenv import load_dotenv

# Désactiver les alertes liées au certificat SSL auto-signé du FortiGate EVE-NG
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# 1. Charger les variables d'environnement depuis le fichier .env
load_dotenv()
ABUSE_KEY = os.getenv("ABUSE_KEY")
FORTI_IP = os.getenv("FORTI_IP")
FORTI_TOKEN = os.getenv("FORTI_TOKEN")

# Paramètres globaux du pare-feu
FORTI_BASE_URL = f"https://{FORTI_IP}/api/v2/cmdb"
FORTI_HEADERS = {
    "Authorization": f"Bearer {FORTI_TOKEN}",
    "Content-Type": "application/json"
}
GROUPE_CIBLE = "Grp_Blocklist_SecOps"
SCORE_SEUIL = 50


def verifier_ip_abuseipdb(ip):
    """Interroge l'API AbuseIPDB et retourne le score de confiance et le pays."""
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": ABUSE_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}

    reponse = requests.get(url, headers=headers, params=params, timeout=10)
    reponse.raise_for_status()
    data = reponse.json()["data"]
    return data["abuseConfidenceScore"], data.get("countryCode", "Inconnu")


def creer_et_ajouter_au_groupe_fortigate(ip, score):
    """Crée l'objet adresse sur le FortiGate et l'ajoute au groupe sans écraser l'existant."""
    nom_objet = f"AutoBlock_{ip}"

    # Étape A : Créer l'objet adresse (POST)
    url_address = f"{FORTI_BASE_URL}/firewall/address"
    payload_address = {
        "name": nom_objet,
        "type": "ipmask",
        "subnet": f"{ip} 255.255.255.255",
        "comment": f"Bloque auto via Python (Score AbuseIPDB: {score}%)"
    }

    res_post = requests.post(
        url_address, headers=FORTI_HEADERS, json=payload_address, verify=False, timeout=10
    )

    if res_post.status_code == 200:
        print(f"  [+] Objet '{nom_objet}' créé sur le FortiGate.")
    elif res_post.status_code in [424, 500]:
        print(f"  [!] L'objet '{nom_objet}' existe déjà sur le FortiGate.")
    else:
        print(f"  [X] Erreur création objet ({res_post.status_code}) : {res_post.text}")
        return

    # Étape B : Lire les membres actuels du groupe (GET)
    url_groupe = f"{FORTI_BASE_URL}/firewall/addrgrp/{GROUPE_CIBLE}"
    res_get = requests.get(url_groupe, headers=FORTI_HEADERS, verify=False, timeout=10)
    res_get.raise_for_status()

    membres_actuels = res_get.json()["results"][0]["member"]
    noms_membres = [m["name"] for m in membres_actuels]

    if nom_objet in noms_membres:
        print(f"  [=] '{nom_objet}' est déjà membre de {GROUPE_CIBLE}.")
        return

    # Étape C : Ajouter le nouvel objet et mettre à jour le groupe (PUT)
    membres_actuels.append({"name": nom_objet})
    payload_put = {"member": membres_actuels}

    res_put = requests.put(
        url_groupe, headers=FORTI_HEADERS, json=payload_put, verify=False, timeout=10
    )

    if res_put.status_code == 200:
        print(f"  [+] '{nom_objet}' ajouté avec succès au groupe '{GROUPE_CIBLE}'.")
    else:
        print(f"  [X] Erreur mise à jour du groupe ({res_put.status_code}) : {res_put.text}")


# 4. Boucle principale d'exécution
if __name__ == "__main__":
    # Vérification rapide que les variables .env sont bien chargées
    if not all([ABUSE_KEY, FORTI_IP, FORTI_TOKEN]):
        print("[X] Erreur : Une ou plusieurs variables manquent dans le fichier .env.")
        exit(1)

    try:
        with open("ips_suspectes.txt", "r", encoding="utf-8") as fichier:
            ips = [ligne.strip() for ligne in fichier if ligne.strip()]
    except FileNotFoundError:
        print("[X] Erreur : Le fichier 'ips_suspectes.txt' est introuvable.")
        exit(1)

    print(f"Démarrage de l'analyse de {len(ips)} adresse(s) IP...\n" + "-" * 50)

    for ip in ips:
        print(f"[*] Analyse de {ip}...")
        try:
            score, pays = verifier_ip_abuseipdb(ip)
            print(f"  -> Score AbuseIPDB : {score}% | Pays : {pays}")

            if score >= SCORE_SEUIL:
                print(f"  -> Seuil atteint (>= {SCORE_SEUIL}%). Blocage en cours...")
                creer_et_ajouter_au_groupe_fortigate(ip, score)
            else:
                print(f"  -> IP jugée saine (< {SCORE_SEUIL}%). Aucune action.")

        except requests.exceptions.ConnectionError:
            print(f"[X] Erreur réseau : Impossible de joindre l'API (vérifie ta connexion Internet ou l'IP du FortiGate).")
            break
        except Exception as e:
            print(f"[X] Erreur lors du traitement de {ip} : {e}")

        print("-" * 50)