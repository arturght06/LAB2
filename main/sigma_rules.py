from sigma.collection import SigmaCollection
from sigma.backends.pd_df import PandasDataFramePythonBackend
from sigma.processing.pipeline import ProcessingPipeline, ProcessingItem
from sigma.processing.transformations import FieldMappingTransformation
import pandas as pd


def detect_with_sigma(df, rule_file="sigma_rules/network_rule.yml"):
    pipeline = ProcessingPipeline(
        items=[
            ProcessingItem(
                transformation=FieldMappingTransformation({
                    "source.ip": "src_ip",
                    "destination.ip": "dst_ip",
                    "destination.port": "dst_port",
                    "network.protocol": "protocol",
                    "network.bytes": "bidirectional_bytes"
                })
            )
        ]
    )
    
    backend = PandasDataFramePythonBackend(processing_pipeline=pipeline)
    rules = SigmaCollection.load_ruleset([rule_file])
    
    all_matched_indices = set()
    sigma_alerts = []
    
    for rule in rules.rules:
        try:
            query = backend.convert_rule(rule)[0]
            matches = df.query(query)
            
            if not matches.empty:
                print(f"[SIGMA] {rule.title}")
                
                for idx, flow in matches.iterrows():
                    all_matched_indices.add(idx)
                    sigma_alerts.append({
                        "timestamp": flow.get("bidirectional_first_seen_ms"),
                        "src_ip": flow["src_ip"],
                        "dst_ip": flow["dst_ip"],
                        "dst_port": flow["dst_port"],
                        "alert_msg": rule.title,
                        "rule_engine": "sigma",
                        "severity": rule.level
                    })
        except Exception as e:
            print(f"[WARN] Pominięto regułę {rule.title}: {e}")
    
    detected_df = pd.DataFrame(sigma_alerts) if sigma_alerts else pd.DataFrame()
    cleaned_df = df.drop(index=list(all_matched_indices))
    
    return (detected_df, cleaned_df)
