import os
import json
import time
import pandas as pd
import requests
from flask import Flask, render_template, request, jsonify
from nfstream import NFStreamer
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # Limit 50MB

# Upewnij się, że folder istnieje
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Cache dla geolokalizacji (prosty słownik w pamięci)
GEO_CACHE = {}

def get_location_cached(ip):
    """Zwraca współrzędne [lon, lat] dla IP."""
    if ip.startswith(('192.168.', '10.', '127.', '172.')):
        return None # Ignoruj lokalne
    
    if ip in GEO_CACHE:
        return GEO_CACHE[ip]
    
    try:
        # Używamy API ip-api.com (limit 45/min!)
        # W produkcji użyj lokalnej bazy GeoLite2
        url = f"http://ip-api.com/json/{ip}"
        resp = requests.get(url, timeout=2)
        data = resp.json()
        if data['status'] == 'success':
            coords = [data['lon'], data['lat']]
            GEO_CACHE[ip] = coords
            time.sleep(0.1) # Opóźnienie dla API
            return coords
    except Exception as e:
        print(f"Geo error: {e}")
    
    return None

def process_pcap(filepath):
    """Przetwarza PCAP i zwraca listę zdarzeń z czasem i lokalizacją."""
    print(f"Analizuję: {filepath}")
    try:
        streamer = NFStreamer(source=filepath, statistical_analysis=True).to_pandas()
    except Exception as e:
        return {"error": str(e)}

    # Sortujemy po czasie startu
    if 'bidirectional_first_seen_ms' in streamer.columns:
        streamer = streamer.sort_values('bidirectional_first_seen_ms')
        # Normalizacja czasu do startu od 0 (dla suwaka)
        start_time = streamer['bidirectional_first_seen_ms'].min()
        streamer['relative_time'] = (streamer['bidirectional_first_seen_ms'] - start_time) / 1000 # sekundy
    else:
        return []

    events = []
    # Optymalizacja: Bierzemy np. max 500 wpisów, żeby nie zabić API geo
    # W pełnej wersji użyj bazy GeoLite2 lokalnie!
    sample_df = streamer.head(200) 

    for _, row in sample_df.iterrows():
        src_ip = row['src_ip']
        # dst_ip = row['dst_ip'] # Opcjonalnie cel
        
        loc = get_location_cached(src_ip)
        if loc:
            events.append({
                "time": int(row['relative_time']),
                "src_ip": src_ip,
                "coords": loc,
                "bytes": int(row['bidirectional_bytes']),
                # Tutaj dodaj wynik Twojego modelu ML, jeśli masz
                "is_malware": 1 if row['bidirectional_bytes'] > 10000 else 0 # PRZYKŁAD!
            })
            
    return events

@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")

@app.route("/dashboard", methods=["GET", "POST"])
def dashboard():
    if request.method == "POST":
        if 'pcap_file' not in request.files:
            return "No file part", 400
        file = request.files['pcap_file']
        if file.filename == '':
            return "No selected file", 400
            
        if file:
            filename = secure_filename(file.filename)
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(filepath)
            
            # Przetwarzamy plik
            attack_data = process_pcap(filepath)
            
            # Usuwamy plik po przetworzeniu (opcjonalnie)
            # os.remove(filepath)
            
            return render_template("dashboard.html", attack_data=json.dumps(attack_data))

    # Domyślny widok bez danych
    return render_template("dashboard.html", attack_data="[]")

if __name__ == "__main__":
    app.run(debug=True, port=5000)
