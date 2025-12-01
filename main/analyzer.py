import pandas as pd
from nfstream import NFStreamer
import detection_rules
from sigma_rules import detect_with_sigma
from ml_analyzer import analyze_with_ml_model

# Konfiguracja wyświetlania (żeby tabelki były ładne)
pd.set_option('display.max_columns', None)
pd.set_option('display.width', 1000)

def analyze_traffic(pcap_path):
    print(f"\n{'='*50}")
    print(f"[*] ROZPOCZYNAM ANALIZĘ PLIKU: {pcap_path}")
    print(f"{'='*50}\n")

    # --- KROK 1: Wczytywanie PCAP (NFStream) ---
    try:
        # decode_tunnels=True pozwala widzieć prawdziwe IP wewnątrz tuneli (np. GTP/GRE)
        streamer = NFStreamer(source=pcap_path, decode_tunnels=True)
        df = streamer.to_pandas()
    except FileNotFoundError:
        print("BŁĄD: Nie znaleziono pliku PCAP!")
        return []
    except Exception as e:
        print(f"BŁĄD KRYTYCZNY: {e}")
        return []

    print(f"[INFO] Przetworzono {len(df)} przepływów (flows).\n")

    # --- KROK 2: Definicja listy reguł do sprawdzenia ---
    # Tutaj wpisujemy nasze 3 Super-Reguły z pliku detection_rules.py
    active_rules = [
        detection_rules.detect_critical_services,
        detection_rules.detect_data_anomalies,
        detection_rules.detect_behavioral_patterns
    ]

    detected_alerts = []

    # --- KROK 3: Pętla detekcyjna ---
    print(f"[*] Uruchamiam {len(active_rules)} silniki detekcji...\n")

    for index, flow in df.iterrows():
        # Dla każdego przepływu sprawdzamy każdą regułę
        for rule_func in active_rules:
            # Rozpakowujemy wynik (Czy wykryto, Wiadomość, MITRE ID)
            is_threat, msg, mitre_id = rule_func(flow)

            if is_threat:
                print(f"[ALERT] [{mitre_id}] {msg}")
                print(f"        Src: {flow['src_ip']} -> Dst: {flow['dst_ip']}")

                detected_alerts.append({
                    "timestamp": flow.get("bidirectional_first_seen_ms"),
                    "src_ip": flow["src_ip"],
                    "dst_ip": flow["dst_ip"],
                    "dst_port": flow["dst_port"],
                    "mitre_id": mitre_id,
                    "alert_msg": msg,
                    "rule_engine": rule_func.__name__
                })

    # Sigma alerts
    sigma_alerts, df_clean = detect_with_sigma(df, "ymls/net_dns_pua_cryptocoin_mining_xmr.yml")

    if not sigma_alerts.empty:
        print(f"Wykryto {len(sigma_alerts)} alertów Sigma")
        detected_alerts.extend(sigma_alerts.to_dict('records'))
    else:
        print("Nie wykryto alertów Sigma")

    df = df_clean

    # --- DODATKOWY KROK: Analiza ML ---
    print(f"\n{'='*50}")
    print(f"PODSUMOWANIE DETEKCJI ML")
    print(f"{'='*50}")
    df = analyze_with_ml_model(df)
    

    # --- KROK 4: Podsumowanie ---
    print(f"\n{'='*50}")
    print(f"PODSUMOWANIE DETEKCJI REGUŁOWYCH")
    print(f"{'='*50}")

    if detected_alerts:
        print(f"Wykryto łącznie: {len(detected_alerts)} zagrożeń")

        # Tworzymy DataFrame z alertów dla łatwiejszego raportowania/wykresów
        alerts_df = pd.DataFrame(detected_alerts)

        # Wyświetlamy statystykę wg MITRE ATT&CK (Super do raportu!)
        print("\nRozkład wg taktyk MITRE ATT&CK:")
        print(alerts_df['mitre_id'].value_counts())

        return alerts_df
    else:
        print("System czysty. Nie wykryto żadnych zagrożeń.")
        return pd.DataFrame()

if __name__ == "__main__":
    # Domyślnie szuka pliku testowego
    analyze_traffic("test_vectors.pcap")