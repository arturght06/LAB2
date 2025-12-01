from flask import Flask, render_template_string, request, render_template, redirect, url_for
import os
from werkzeug.utils import secure_filename
from analyzer import analyze_traffic
from sigma_rules import detect_with_sigma
from nfstream import NFStreamer
from visualizer import generate_charts
from map_utils import get_ip_location
from collections import Counter
import pandas as pd

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
results_cache = {}

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/upload', methods=['POST'])
def upload():
    if 'file' not in request.files:
        return redirect(url_for('index'))
    
    file = request.files['file']
    if file.filename == '' or not file.filename.endswith('.pcap'):
        return redirect(url_for('index'))
    
    filename = secure_filename(file.filename)
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    file.save(filepath)
    
    streamer = NFStreamer(source=filepath, decode_tunnels=True)
    df_before = streamer.to_pandas()
    
    alerts_df = analyze_traffic(filepath)
    sigma_alerts, df_after = detect_with_sigma(df=df_before, rule_file="ymls/net_dns_pua_cryptocoin_mining_xmr.yml")
    charts = generate_charts(df_before, df_after)
    
    country_stats = Counter()
    map_data = []
    
    if not alerts_df.empty and 'src_ip' in alerts_df.columns:
        for ip in alerts_df['src_ip'].unique():
            loc = get_ip_location(ip)
            if loc and isinstance(loc, dict) and loc.get('kraj'):
                country_stats[loc['kraj']] += 1
        
        map_data = [[k, v] for k, v in country_stats.items()]
    print(map_data)
    
    results_cache.update({
        'alerts': alerts_df,
        'filename': filename,
        'charts': charts,
        'map_data': map_data,
        'country_stats': dict(country_stats)
    })
    
    return redirect(url_for('results'))

@app.route('/results')
def results():
    alerts_df = results_cache.get('alerts', pd.DataFrame())
    filename = results_cache.get('filename', 'Unknown')
    charts = results_cache.get('charts', {})
    map_data = results_cache.get('map_data', [])
    country_stats = results_cache.get('country_stats', {})
    
    alerts_html = alerts_df.to_html(classes='table', index=False) if not alerts_df.empty else "<p>Brak alertów</p>"
    stats = {}
    
    if not alerts_df.empty:
        stats = {
            'total': len(alerts_df),
            'mitre': alerts_df.get('mitre_id', pd.Series()).value_counts().to_dict()
        }
    
    return render_template('results.html', 
                         alerts=alerts_html, 
                         filename=filename,
                         stats=stats,
                         charts=charts,
                         map_data=map_data,
                         country_stats=country_stats)

@app.route('/render_map', methods=['POST'])
def render_map_endpoint():
    """
    Endpoint przyjmuje JSON: {"Poland": 100, "Germany": 50}
    Zwraca: HTML z mapą Google GeoChart.
    """
    input_data = request.json 
    
    if not input_data:
        return "Błąd: Brak danych JSON", 400

    # Konwersja słownika na format Google Charts: [['Country', 'Count'], ...]
    chart_data = [['Country', 'Value']]
    for country, count in input_data.items():
        chart_data.append([country, count])
    
    return render_template_string('map.html', chart_data=chart_data)


if __name__ == '__main__':
    app.run(debug=True)
