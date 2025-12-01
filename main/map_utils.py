from flask import render_template_string
import json
import uuid
import requests
import time


def get_ip_location(ip):
    if ip.startswith('192.168.') or ip.startswith('10.') or ip.startswith('127.'):
        return "LAN/Local"
    
    try:
        time.sleep(0.2)
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        
        if response.status_code != 200:
            return None
        
        data = response.json()
        
        if data.get('status') == 'success':
            return {
                'kraj': data.get('country', 'Unknown'),
                'miasto': data.get('city', 'Unknown'),
                'dostawca_usług_internetowych': data.get('isp', 'Unknown')
            }
        else:
            return None
    except (requests.exceptions.JSONDecodeError, 
            requests.exceptions.RequestException,
            Exception) as e:
        print(f"[WARN] Nie można zlokalizować IP {ip}: {e}")
        return None

