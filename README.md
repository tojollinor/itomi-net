# IToMi-Net

Self-hosted IPAM, IPv4 Discovery und Geräteinventar für das Homelab. Version 0.1.0 (erste Entwicklungsfassung).

## Start (Linux / Proxmox-VM)

Docker Engine mit Compose v2 vorausgesetzt. Für lokale ARP-Erkennung ist Host-Netzwerkbetrieb auf Linux vorgesehen. Kein privilegierter Container; NET_RAW ist für die Erkennung erforderlich.

```sh
cp .env.example .env
nano .env
docker compose pull
docker compose up -d
```

In `.env` ein eigenes Passwort (mind. 12 Zeichen) einstellen. Standard: `http://127.0.0.1:8787`, Benutzer `admin`. Für Zugriff vom LAN `ITOMI_BIND` passend setzen und HTTPS über einen Reverse Proxy nutzen. Basic-Auth ohne TLS verschlüsselt Zugangsdaten nicht. Keine WAN-Freigabe. Die Standard-Compose-Datei bezieht das fertige Image `ghcr.io/tojollinor/itomi-net:latest` (Linux/amd64). Der GitHub-Actions-Workflow baut und veröffentlicht das Image bei Pushes auf `main`. Falls das GHCR-Paket privat ist, muss der Betreiber es öffentlich stellen oder sich mit einem berechtigten Token bei GHCR anmelden. Im Betrieb werden keine externen Logo-CDNs benötigt.

## Aktualisieren

```sh
docker compose pull
docker compose up -d
```

Das Volume `itomi-data` bleibt erhalten. Für lokale Entwicklung: `docker compose -f compose.yaml -f compose.build.yaml up -d --build`.

## Funktionen

- Dashboard, IP-Adressbaum, gruppiertes Inventar, Dark/Light, Geräte-CRUD im Dialog.
- Standardplan 10.0.0.0/8 mit Haupt- und Untergruppen 0–9, einschließlich bisherigem DHCP-Bereich 0.25; Gruppen können ergänzt und umbenannt werden. Es werden keine realen Geräte vorausgefüllt.
- Ist-/Ziel-IP, MAC, Hersteller, Notizen und Konfliktanzeige. Namentliche/produktbasierte Vorschläge für Geräteklassen und inventarbasiert freie Ziel-IP. Vorschläge vor tatsächlicher Vergabe prüfen; keine DHCP-Reservierung oder automatische Geräteänderung.
- Nmap-Hosterkennung, optional begrenzte TCP-Dienstprüfung, Scanverlauf und wiederkehrende Scanprofile. Nur ausdrücklich gewählte RFC1918-Netze, je Auftrag maximal 4096 Adressen. Der aktuelle DHCP-Bereich ist lediglich als Eingabestartwert vorhanden; kein automatischer Scan beim Start.
- Gruppierte logische Topologie und separat dokumentierte Eltern-Kind-Verbindungen. Keine automatisch ermittelte physische Verkabelung, kein LLDP/SNMP-Import. Erreichbarkeit und Herstellererkennung sind insbesondere über Router/VLAN-Grenzen eingeschränkt. Fehlende Antworten bedeuten nicht automatisch offline.
- Lokale Logos aus Simple Icons (Fallback auf Gerätesymbol, falls Logo fehlt). Marken gehören ihren jeweiligen Inhabern; die Zuordnung kann falsch sein und ist editierbar.
- JSON-/CSV-Export, Geräteimport aus JSON (ergänzt Zeilen, keine vollständige Wiederherstellung; keine Links importiert).

## Daten

SQLite im Volume `itomi-data`. Vor einem Backup den Container anhalten, um SQLite-WAL konsistent zu sichern. `.env` nicht veröffentlichen. Keine Netzwerkkonfiguration im Repository speichern.

## Entwicklungsprüfung

```sh
python -m unittest discover -s tests -v
node --check static/app.js
```

Python 3.13, keine zusätzlichen Python-Pakete erforderlich. Live-Nmap/Container-Build sind separat in der Zielumgebung zu prüfen. Keine direkten API-Anbindungen an OPNsense, UniFi oder Proxmox in dieser Fassung. Kein Traffic-Monitoring, kein Mehrbenutzer-Rollenmodell.
