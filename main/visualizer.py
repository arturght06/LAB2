import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns
import pandas as pd
import base64
from io import BytesIO

def generate_charts(df_before, df_after):
    charts = {}
    
    mal_flows = df_before
    normal_flows = df_after
    
    if mal_flows.empty or normal_flows.empty:
        return charts
    
    # Port distribution
    fig, ax = plt.subplots(figsize=(10, 4))
    max_mal_port = mal_flows['dst_port'].quantile(0.98)
    max_norm_port = normal_flows['dst_port'].quantile(0.98)
    sns.histplot(mal_flows[mal_flows['dst_port'] <= max_mal_port]['dst_port'], bins=50, kde=False, label='Before', alpha=0.6, ax=ax)
    sns.histplot(normal_flows[normal_flows['dst_port'] <= max_norm_port]['dst_port'], bins=50, kde=False, color='green', label='After', alpha=0.6, ax=ax)
    ax.set_title("Rozkład portów docelowych")
    ax.set_xlabel("Port")
    ax.set_ylabel("Liczba flowów")
    ax.legend()
    charts['ports'] = fig_to_base64(fig)
    plt.close()
    
    # Duration
    fig, ax = plt.subplots(figsize=(10, 4))
    max_dur = mal_flows['bidirectional_duration_ms'].quantile(0.99)
    sns.histplot(mal_flows[mal_flows['bidirectional_duration_ms'] <= max_dur]['bidirectional_duration_ms'], bins=50, kde=False, label='Before', alpha=0.6, ax=ax)
    sns.histplot(normal_flows[normal_flows['bidirectional_duration_ms'] <= max_dur]['bidirectional_duration_ms'], bins=50, kde=False, color='green', label='After', alpha=0.6, ax=ax)
    ax.set_title("Czas trwania przepływów (ms)")
    ax.set_xlabel("Czas [ms]")
    ax.set_ylabel("Liczba flowów")
    ax.legend()
    charts['duration'] = fig_to_base64(fig)
    plt.close()
    
    # Packets
    fig, ax = plt.subplots(figsize=(10, 4))
    sns.histplot(mal_flows['bidirectional_packets'], bins=50, kde=False, label='Before', alpha=0.6, ax=ax)
    sns.histplot(normal_flows['bidirectional_packets'], bins=50, kde=False, color='green', label='After', alpha=0.6, ax=ax)
    ax.set_yscale("log")
    ax.set_title("Liczba pakietów")
    ax.set_xlabel("Pakiety")
    ax.set_ylabel("Liczba flowów (log)")
    ax.legend()
    charts['packets'] = fig_to_base64(fig)
    plt.close()
    
    # Bytes
    fig, ax = plt.subplots(figsize=(10, 4))
    max_bytes = mal_flows['bidirectional_bytes'].quantile(0.99)
    sns.histplot(mal_flows[mal_flows['bidirectional_bytes'] <= max_bytes]['bidirectional_bytes'], bins=50, kde=False, label='Before', alpha=0.6, ax=ax)
    sns.histplot(normal_flows[normal_flows['bidirectional_bytes'] <= max_bytes]['bidirectional_bytes'], bins=50, kde=False, color='green', label='After', alpha=0.6, ax=ax)
    ax.set_yscale("log")
    ax.set_title("Wielkość przepływu (bytes)")
    ax.set_xlabel("Bajty")
    ax.set_ylabel("Liczba flowów (log)")
    ax.legend()
    charts['bytes'] = fig_to_base64(fig)
    plt.close()
    
    return charts

def fig_to_base64(fig):
    buf = BytesIO()
    fig.savefig(buf, format='png', bbox_inches='tight')
    buf.seek(0)
    return base64.b64encode(buf.read()).decode('utf-8')
