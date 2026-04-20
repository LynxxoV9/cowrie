import json
import time
import requests
import os
from elasticsearch import Elasticsearch
from google import genai
from google.genai.types import HttpOptions

# --- 1. CONFIGURATION VISUELLE ET API ---
G, C, R, Y, W, B = '\033[92m', '\033[96m', '\033[91m', '\033[93m', '\033[0m', '\033[1m'

# Setup Gemini Client & ElasticSearch
gemini_client = genai.Client(
    api_key="AIzaSyCZbLVycsJ7h9cB9l6uhTYTDnnj5XTd2M0",
    http_options=HttpOptions(api_version="v1") 
)

es = Elasticsearch(
    "https://honeypotcowrielastviewer-e3f246.es.us-central1.gcp.elastic.cloud:443",
    api_key="M2FsOEw1MEJKR09POVFneUstUks6TjB0YUEtOGpOQkV5T19lZUNlektvdw=="
)

# --- 2. GESTION DE LA MÉMOIRE ET ANALYSE ---
sessions_history = {}

def analyze_attack_intent(session_id, command, event_id):
    """Analyse intelligente de l'intention via Gemini."""
    if "cowrie.login" in event_id:
        return "Brute Force Attempt"
    if not command:
        return "Connection Activity"

    if session_id not in sessions_history:
        sessions_history[session_id] = []
    
    sessions_history[session_id].append(command)

    triggers = ["sudo", "etc/", "uname", "whoami", "wget", "curl", "chmod", "python", "gcc", "rm -rf"]
    is_suspicious = any(t in command.lower() for t in triggers)

    if is_suspicious or len(sessions_history[session_id]) >= 5:
        context = " -> ".join(sessions_history[session_id])
        prompt = f"""As a SOC Analyst, categorize the intent of this command sequence in a honeypot.
        Give a short 2-3 words category (e.g. 'Privilege Escalation', 'System Recon', 'Malware Download').
        Sequence: {context}
        Intent:"""
        
        try:
            response = gemini_client.models.generate_content(
                model="gemini-2.5-flash-lite", 
                contents=prompt
            )
            return response.text.strip().replace('"', '')
        except:
            return "Suspicious Activity"

    return "Initial Exploration"


def enrich_geo(ip):
    """Récupère les coordonnées GPS et l'origine de l'IP."""

    # FIX : remplacer localhost par une IP publique fictive
    if ip in ["127.0.0.1", "0.0.0.0"] or ip is None:
        ip = "8.8.8.8"

    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=3).json()

        if r.get("status") == "success":
            return { 
                "country": r.get("country"),
                "city": r.get("city"),
                "location": { 
                    "lat": r.get("lat"),
                    "lon": r.get("lon") 
                }
            }
    except:
        pass

    # fallback 
    return {
        "country": "Unknown",
        "city": "Unknown",
        "location": {
            "lat": 0,
            "lon": 0
        }
    }



def generate_banner():
    os.system('clear' if os.name == 'posix' else 'cls')
    banner = f"""{C}###########################################################################{W}
{C}#{G}   _____ _____ _____ _____ _____                                         {C}#{W}
{C}#{G}  / ____|_   _/ ____/ ____|____ |                                        {C}#{W}
{C}#{G} | (___   | || |   | |        / /           {R}AI-POWERED INGESTION{W}         {C}#{W}
{C}#{G}  \___ \  | || |   | |        \ \                                        {C}#{W}
{C}#{G}  ____) |_| || |___| |____ ____) |          {Y}SICC3 - ESA{W}                  {C}#{W}
{C}#{G} |_____/|_____\_____\_____|_____/           {R}V 1.0.2-STABLE{W}               {C}#{W}
{C}###########################################################################{W}"""
    print(banner)
    print(f"{C}{'-' * 75}{W}")

# --- 3. BOUCLE PRINCIPALE ---
if __name__ == "__main__":
    generate_banner()
    LOG_FILE = "var/log/cowrie/cowrie.json"

    if not os.path.exists(LOG_FILE):
        print(f"{R}[!] Erreur: {LOG_FILE} introuvable.{W}")
        exit()

    if not es.ping():
        print(f"{R}[!] Erreur: Connexion Elastic Cloud échouée.{W}")
        exit()

    print(f"{G}[*] Monitoring en cours...{W}\n")

    with open(LOG_FILE, "r") as f:
        f.seek(0, 2) 
        
        try:
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.5)
                    continue

                try:
                    raw = json.loads(line)
                    session_id = raw.get("session")
                    event_id = raw.get("eventid")
                    cmd = raw.get("input", "")
                    ip_addr = raw.get("src_ip")

                    # Nettoyage mémoire session close
                    if event_id == "cowrie.session.closed":
                        if session_id in sessions_history:
                            del sessions_history[session_id]
                        print(f"{Y}[*] Session {session_id} closed - Memory released.{W}")
                        continue

                    # Analyse et Géolocalisation
                    attack_type = analyze_attack_intent(session_id, cmd, event_id)
                    geo_data = enrich_geo(ip_addr) if ip_addr else {}

                    # Préparation du document
                    doc = {
                        "timestamp": raw.get("timestamp"),
                        "src_ip": ip_addr,
                        "event_type": event_id,
                        "attack_type": attack_type,
                        "command": cmd,
                        "username": raw.get("username"),
                        "password": raw.get("password"),
                        "session": session_id,
                        "geo_localisation": geo_data  # Variable envoyée à Elastic
                    }

                    # Envoi vers ElasticSearch
                    es.index(index="cowrie-live", document=doc)
                    
                    # Affichage Terminal
                    ts = doc["timestamp"].replace("T", " ").split(".")[0]
                    print(f"{C}[{ts}]{W} IP: {Y}{ip_addr}{W} | {R}Intent: {attack_type}{W}")
                    if cmd: 
                        print(f"   {G}└─ Command: {W}{cmd}")

                except Exception as e:
                    continue

        except KeyboardInterrupt:
            print(f"\n{Y}[*] Arrêt du monitoring SICC3. Nettoyage...{W}")
