import joblib
import pandas as pd

def analyze_with_ml_model(df, model_path='pkl/decision_tree_model.pkl', features_path='model_features.pkl'):
    print(f"[*] Uruchamiam analizę ML (Decision Tree)...")
    
    try:
        # 1. Wczytanie modelu i listy cech
        model = joblib.load(model_path)
        training_features = joblib.load(features_path)
        
        # 2. Przygotowanie danych wejściowych
        for col in training_features:
            if col not in df.columns:
                df[col] = 0
                
        X_input = df[training_features]
        
        # 3. Predykcja
        predictions = model.predict(X_input)
        
        # 4. Dodanie wyników do DataFrame
        df['is_malware_ml'] = predictions
        
        malware_count = df['is_malware_ml'].sum()
        print(f"[ML] Przeanalizowano {len(df)} przepływów.")
        print(f"[ML] Wykryto potencjalnych zagrożeń (ML): {malware_count}")
        
        return df
        
    except FileNotFoundError:
        print("[!] Nie znaleziono pliku modelu (.pkl). Pomiń analizę ML lub wytrenuj model.")
        return df
    except Exception as e:
        print(f"[!] Błąd podczas analizy ML: {e}")
        return df
