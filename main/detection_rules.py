def detect_critical_services(flow):

    suspicious_ports = {
        # Cleartext / Credential Access
        21:   {"msg": "Nieszyfrowany FTP", "mitre": "T1040"},
        23:   {"msg": "Nieszyfrowany Telnet", "mitre": "T1040"},
        80:   {"msg": "Ruch HTTP (Cleartext)", "mitre": "T1040"},

        # Databases / Discovery
        3306: {"msg": "Wyciek MySQL DB", "mitre": "T1046"},
        5432: {"msg": "Wyciek PostgreSQL", "mitre": "T1046"},

        # Remote Services / Lateral Movement
        3389: {"msg": "Ruch RDP (Remote Desktop)", "mitre": "T1021.001"},
        5900: {"msg": "Ruch VNC", "mitre": "T1021"},

        # Hacker / Backdoors
        1337: {"msg": "Port niestandardowy (1337)", "mitre": "T1046"},
        4444: {"msg": "Metasploit Shell", "mitre": "T1095"},
        6667: {"msg": "IRC Botnet", "mitre": "T1071"}
    }

    dst_port = flow['dst_port']

    if dst_port in suspicious_ports:
        info = suspicious_ports[dst_port]
        return True, f"[PORT] {info['msg']} wykryty na {flow['dst_ip']}", info['mitre']

    return False, None, None

def detect_data_anomalies(flow):

    bytes_count = flow['bidirectional_bytes']
    dst_port = flow['dst_port']
    protocol = flow['protocol'] # 1=ICMP, 6=TCP, 17=UDP

    # Warunek 1: DNS Tunneling (Port 53 + duży ruch)
    if dst_port == 53 and bytes_count > 5000:
        return True, f"Podejrzenie tunelowania DNS ({bytes_count} B)", "T1071.004"

    # Warunek 2: ICMP Tunneling (Protokół ICMP + duży ruch)
    if protocol == 1 and bytes_count > 1000:
        return True, f"Podejrzenie tunelowania ICMP ({bytes_count} B)", "T1095"

    # Warunek 3: Ogólna kradzież danych (Exfiltration) - np. > 10MB
    if bytes_count > 10_000_000:
        mb_size = bytes_count / 1_000_000
        return True, f"Masowy transfer danych ({mb_size:.1f} MB)", "T1048"

    return False, None, None

def detect_behavioral_patterns(flow):

    packets = flow['bidirectional_packets']
    duration = flow['bidirectional_duration_ms']
    dst_port = flow['dst_port']

    # Warunek 1: Skanowanie portów (Bardzo krótki czas, mało pakietów - np. tylko SYN/RST)
    if packets <= 3 and duration < 1:
        return True, "Podejrzenie skanowania portów (SYN Scan)", "T1046"

    # Warunek 2: SSH Brute Force (Port 22, dużo pakietów, ale małe payloady)
    if dst_port == 22 and packets > 60:
        # Obliczamy średnią wielkość pakietu
        avg_size = flow['bidirectional_bytes'] / packets
        if avg_size < 150: # Pakiety autoryzacji są małe
            return True, "Podejrzenie ataku Brute Force na SSH", "T1110"

    # Warunek 3: Długotrwałe połączenia (C2 Beaconing / Persistence)
    if duration > 3_600_000: # 1 godzina
        return True, "Nietypowo długie połączenie (możliwy kanał C2)", "T1102"

    return False, None, None