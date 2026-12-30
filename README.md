# IToMi-Net

Self-hosted IPAM, IPv4 Discovery und Geräteinventar für das Homelab. Version 0.2.0.

## Start (Linux / Proxmox-VM)

Docker Engine mit Compose v2 vorausgesetzt. Für lokale ARP-Erkennung ist Host-Netzwerkbetrieb auf Linux vorgesehen. Kein privilegierter Container; NET_RAW ist für die Erkennung erforderlich.

```sh
cp .env.example .env
nano .env
docker compose pull
docker compose up -d
```

In `.env` ein eigenes Passwort (mind. 12 Zeichen) einstellen. Standard: `http://127.0.0.1:8787`, Benutzer `admin`. Für Zugriff vom LAN `ITOMI_BIND` passend setzen und HTTPS über einen Reverse Proxy nutzen. Basic-Auth ohne TLS verschlüsselt Zugangsdaten nicht. Keine WAN-Freigabe. Die Standard-Compose-Datei bezieht das fertige Image `ghcr.io/tojollinor/itomi-net:stable` (Linux/amd64); `latest` ist der Entwicklungsstand auf main. Stable-Images werden bei Freigabe auf dem Branch `stable` nach CI-Tests veröffentlicht. Falls das GHCR-Paket privat ist, muss der Betreiber es öffentlich stellen oder sich mit einem berechtigten Token bei GHCR anmelden. Im Betrieb werden keine externen Logo-CDNs benötigt.

## Aktualisieren

```sh
docker compose pull
docker compose up -d
```

Das Volume `itomi-data` bleibt erhalten. Für lokale Entwicklung: `docker compose -f compose.yaml -f compose.build.yaml up -d --build`.

## OPNsense / Device Monitor

Unter **Integrationen → + Integration** den Assistenten starten. Private IPv4-Adresse oder DNS-Namen und HTTPS-Port eingeben. Bei nicht vertrauenswürdigem Zertifikat SHA-256-Fingerabdruck unabhängig vergleichen und bestätigen. Die Firmware wird soweit möglich vor Anmeldung und erneut nach Anmeldung ermittelt. Device Monitor erfordert laut dessen Projekt OPNsense 26.1.5 oder neuer.

In OPNsense einen eigenen Benutzer erstellen, keine Administratorgruppe. Rechte (alphabetisch):

- `Lobby: Dashboard`
- `Services: Device Monitor (read only)`
- `Services: Dnsmasq DNS/DHCP: Settings` (nur optional für Dnsmasq)
- `System: Deny config write`

API-Key und Secret erzeugen und im Assistenten eintragen. Der Assistent testet einzelne lesende Schnittstellen und zeigt vor Speicherung eine Importvorschau. Der Schreibschutz wird vom Benutzer bestätigt, nicht durch einen mutierenden API-Test geprüft.

Import alle 30 Sekunden (änderbar), Identität anhand eindeutiger MAC-Adresse. Mehrdeutige vorhandene MACs werden übersprungen; keine automatische Zuordnung allein anhand einer IP. Manuelle Gruppen, Ziel-IP, Namen, Notizen und Verbindungen bleiben erhalten. Automatisch verwaltete Namen werden aktualisiert. Quellen, bisher beobachtete Adressen, Reservierungen und letzte Sichtung sind in den Gerätedetails sichtbar. Fehlt die Quelle, bleiben Daten erhalten; fehlende Sichtung bedeutet nicht nachgewiesen offline. IPv6 und nicht-private IPv4-Adressen werden nicht importiert.

Die Integration ändert keine OPNsense-Konfiguration. Der Assistent unterstützt aktuell optional Dnsmasq, nicht Kea oder ISC. Zugangsdaten werden erst beim Speichern in separaten Dateien im Datenvolume mit Modus 0600 gespeichert (nicht verschlüsselt); sie sind nicht Teil des JSON-/CSV-Exports. Datenvolume und Backups schützen. Browserzugriff über HTTPS empfohlen.

Quellen: [Device Monitor ACL und API](https://github.com/hacesoft/opnsense-devicemonitor), [OPNsense API](https://docs.opnsense.org/development/api.html).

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
node --check static/integrations.js
```

Python 3.13, keine zusätzlichen Python-Pakete erforderlich. Live-Nmap/Container-Build sind separat in der Zielumgebung zu prüfen. OPNsense-Integration vorhanden; keine direkten UniFi-/Proxmox-Anbindungen. Live-Test gegen OPNsense steht aus. Kein Traffic-Monitoring, kein Mehrbenutzer-Rollenmodell.
