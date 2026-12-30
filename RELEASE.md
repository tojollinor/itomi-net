## IToMi-Net 0.2.0

- Geführte, lesende OPNsense-/Device-Monitor-Integration mit TLS-Prüfung, Firmware-Erkennung, ACL-Hinweisen und Importvorschau.
- Optionale Dnsmasq-Reservierungen und DHCP-Leases, automatische Synchronisierung, MAC-basierte Geräteidentität und Adresshistorie.
- Vorhandene manuelle Zuordnungen bleiben erhalten. Keine Änderung an der Firewall.
- Container: `ghcr.io/tojollinor/itomi-net:stable` oder `:0.2.0`.
- Geprüft mit automatisierten Tests und simulierten API-Antworten; Live-Test gegen reale OPNsense-Installation steht aus. IPv4/RFC1918; keine automatische Zusammenführung mehrdeutiger MACs. Zugangsdaten lokal in geschützter Datei (0600), nicht verschlüsselt.
