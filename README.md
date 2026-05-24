# 🔍 Basic Network Sniffer — CodeAlpha Task 1

## 📋 Description
Programme Python qui capture et analyse les paquets réseau
en temps réel à l'aide de la bibliothèque Scapy.

## ✅ Fonctionnalités
- Capture des paquets TCP, UDP, ICMP en temps réel
- Affichage des IP source et destination
- Affichage des ports et protocoles
- Détection du handshake TCP (flags SYN, ACK...)
- Extraction du payload (données brutes)
- Sauvegarde dans un fichier log

## 🛠️ Installation
pip install -r requirements.txt

## ▶️ Utilisation
sudo python3 sniffer.py

## 💾 Sauvegarder dans un fichier
sudo python3 sniffer.py | tee capture.log

## 🖥️ Plateforme
- Kali Linux (recommandé)
- Python 3.x
- Scapy

## ⚠️ Avertissement
Utiliser uniquement sur votre propre réseau.
Le sniffing non autorisé est illégal.

## 👩‍💻 Auteur
Majda — CodeAlpha Cybersecurity Internship

