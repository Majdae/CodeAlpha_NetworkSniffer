# ============================================================
#   Basic Network Sniffer — CodeAlpha Internship Task 1
#   Plateforme : Kali Linux
# ============================================================

from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from datetime import datetime

packet_count = 0

def analyser_paquet(paquet):
    global packet_count
    packet_count += 1

    heure = datetime.now().strftime("%H:%M:%S")
    print(f"\n{'='*55}")
    print(f"  📦 Paquet #{packet_count}  |  🕐 {heure}")
    print(f"{'='*55}")

    if paquet.haslayer(IP):
        ip = paquet[IP]
        print(f"  🌐 IP Source      : {ip.src}")
        print(f"  🌐 IP Destination : {ip.dst}")
        print(f"  🔢 TTL            : {ip.ttl}")

        if paquet.haslayer(TCP):
            tcp = paquet[TCP]
            print(f"  📡 Protocole      : TCP")
            print(f"  🔌 Port Source    : {tcp.sport}")
            print(f"  🔌 Port Dest      : {tcp.dport}")
            print(f"  🏳️  Flags TCP      : {tcp.flags}")

        elif paquet.haslayer(UDP):
            udp = paquet[UDP]
            print(f"  📡 Protocole      : UDP")
            print(f"  🔌 Port Source    : {udp.sport}")
            print(f"  🔌 Port Dest      : {udp.dport}")

        elif paquet.haslayer(ICMP):
            print(f"  📡 Protocole      : ICMP (Ping)")

        else:
            print(f"  📡 Protocole      : Autre ({ip.proto})")

    if paquet.haslayer(Raw):
        payload = paquet[Raw].load
        try:
            texte = payload.decode("utf-8", errors="ignore")
            if texte.strip():
                print(f"  📄 Payload        : {texte[:80]}")
        except:
            print(f"  📄 Payload (hex)  : {payload[:20].hex()}")


def lancer_sniffer():
    print("\n" + "🔍 " * 18)
    print("   BASIC NETWORK SNIFFER — CodeAlpha")
    print("🔍 " * 18)
    print(f"\n  ⚡ Capture en cours sur eth0...")
    print(f"  ⚠️  CTRL+C pour arrêter\n")

    try:
        sniff(
            iface="eth0",           # ← Interface Kali VM
            prn=analyser_paquet,
            count=0,                # 0 = capture infinie
            store=False
        )
    except KeyboardInterrupt:
        print(f"\n\n  ⛔ Arrêté. Total paquets : {packet_count}\n")


if __name__ == "__main__":
    lancer_sniffer()
