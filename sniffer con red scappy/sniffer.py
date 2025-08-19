from scapy.all import sniff, TCP, IP
import logging
import os

# Crear directorio de logs si no existe
if not os.path.exists('logs'):
    os.makedirs('logs')

# Configuración del registro de log
logging.basicConfig(filename='logs/network_logs.log', level=logging.INFO, format='%(asctime)s - %(message)s')

# Lista de puertos adicionales a monitorear
additional_ports = [22, 21, 23, 25, 53, 110, 143, 3306]  # Puedes agregar más puertos aquí

# Función para procesar los paquetes capturados
def packet_callback(packet):
    if packet.haslayer(TCP) and packet.haslayer(IP):
        ip_src = packet[IP].src
        ip_dst = packet[IP].dst
        dport = packet[TCP].dport
        
        # Filtrar tráfico HTTP/S
        if dport == 80 or dport == 443:
            logging.info(f"HTTP/S Packet: {ip_src} -> {ip_dst}, Port: {dport}")
        
        # Monitorear puertos adicionales
        if dport in additional_ports:
            logging.info(f"Additional Port Packet: {ip_src} -> {ip_dst}, Port: {dport}")
        
        # Detectar intentos de escaneo de puertos
        if packet[TCP].flags == "S":
            logging.info(f"Port Scan Attempt: {ip_src} -> {ip_dst}, Port: {dport}")

# Capturar paquetes en tiempo real
sniff(prn=packet_callback, store=0)