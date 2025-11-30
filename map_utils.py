from flask import render_template_string
import json
import uuid
import requests


def get_ip_location(ip):
    if ip.startswith('192.168.') or ip.startswith('10.') or ip.startswith('127.'):
        return "LAN/Local"

    response = requests.get(f"http://ip-api.com/json/{ip}")
    data = response.json()
    if data['status'] == 'success':
        return {
            'kraj': data.get('country'),
            'miasto': data.get('city'),
            'dostawca_usług_internetowych': data.get('isp')
        }
    else:
        return None


def create_google_map_component(data_list, title="Cyber Attacks Map", container_id=None):
    """
    Tworzy gotowy komponent HTML z mapą.
    
    Args:
        data_list (list): Lista list, np. [['Country', 'Incidents'], ['Poland', 100], ...]
                          lub lista surowa słowników.
        title (str): Tytuł (opcjonalnie używany w logice).
        container_id (str): Unikalne ID diva. Jeśli None, wygeneruje losowe.
        
    Returns:
        str: Kod HTML/JS do wstawienia w szablon (użyj | safe).
    """
    
    # Generujemy unikalne ID, żeby można było mieć kilka map na jednej stronie
    if not container_id:
        container_id = f"map_{uuid.uuid4().hex[:8]}"
    
    # Konwersja danych do formatu JSON
    chart_data_json = json.dumps(data_list)

    template = """
    <div class="card shadow-sm mb-4">
        <div class="card-header bg-dark text-white">
            <h5 class="m-0">{{ title }}</h5>
        </div>
        <div class="card-body p-0">
            <div id="{{ container_id }}" style="width: 100%; height: 500px;"></div>
        </div>
    </div>

    <script type="text/javascript">
      // Funkcja rysująca zamykamy w scope, żeby nie nadpisywała innych map
      (function() {
        google.charts.setOnLoadCallback(draw{{ container_id }});

        function draw{{ container_id }}() {
            var data = google.visualization.arrayToDataTable({{ chart_data | safe }});

            var options = {
                colorAxis: {colors: ['#e0f3f8', '#000066']}, // Od jasnego do ciemnego granatu
                backgroundColor: '#ffffff',
                datalessRegionColor: '#f5f5f5',
                defaultColor: '#f5f5f5',
                legend: {textStyle: {color: 'black', fontSize: 12}}
            };

            var chart = new google.visualization.GeoChart(document.getElementById('{{ container_id }}'));
            chart.draw(data, options);
            
            // Responsywność
            window.addEventListener('resize', function() {
                chart.draw(data, options);
            });
        }
      })();
    </script>
    """
    
    return render_template_string(template, 
                                  container_id=container_id, 
                                  chart_data=chart_data_json,
                                  title=title)
