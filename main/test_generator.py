from scapy.all import wrpcap, Ether, IP, TCP, UDP, Raw

output_file = "test_vectors.pcap"
packets = []

print("Generowanie wektorów ataku...")


# Uruchomienie reguły opartej na portach.
# Wysyłamy pakiet na port 4444 (Metasploit Shell).
print("1. Generowanie ruchu 'Hacker Port' (TCP/4444)...")
pkt1 = Ether() / IP(src="192.168.1.100", dst="10.0.0.5") / TCP(dport=4444) / Raw(load="Metasploit_Bind_Shell_Test")
packets.append(pkt1)


# Uruchomienie reguły wolumetrycznej (ilość danych).
# Tunel DNS. Wysyłamy pakiet UDP na port 53 o wielkości > 5000 bajtów.
print("2. Generowanie ruchu 'DNS Tunneling' (UDP/53 + duży payload)...")
# Tworzymy sztuczny payload o wielkości 6000 bajtów
payload_data = "X" * 6000
pkt2 = Ether() / IP(src="192.168.1.100", dst="8.8.8.8") / UDP(dport=53) / Raw(load=payload_data)
packets.append(pkt2)


# Uruchomienie reguły skanowania (mało pakietów, krótki czas).
# Pojedynczy pakiet SYN (początek skanowania), bez kontynuacji.
# NFStream potraktuje pojedynczy pakiet jako flow o czasie trwania 0 ms.
print("3. Generowanie ruchu 'Port Scanning' (Single SYN)...")
pkt3 = Ether() / IP(src="192.168.1.100", dst="10.0.0.5") / TCP(dport=80, flags="S")
packets.append(pkt3)

# Zapis do pliku
wrpcap(output_file, packets)
print(f"\n[SUKCES] Zapisano plik: {output_file}")