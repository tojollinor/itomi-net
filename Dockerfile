FROM node:22-bookworm-slim AS logos
WORKDIR /build
RUN npm install --ignore-scripts --no-audit --no-fund simple-icons@14.15.0 && mkdir /logos && for i in opnsense ubiquiti proxmox synology nextcloud vaultwarden paperlessngx grafana homeassistant shelly esphome frigate reolink android playstation sonos; do if [ -f "node_modules/simple-icons/icons/$i.svg" ]; then cp "node_modules/simple-icons/icons/$i.svg" /logos/; fi; done && cp node_modules/simple-icons/LICENSE.md /logos/SIMPLE-ICONS-LICENSE.md
FROM python:3.13-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends nmap && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY server.py integrations.py /app/
COPY static /app/static
COPY --from=logos /logos /app/static/logos
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 ITOMI_DB=/data/itomi.db ITOMI_BIND=127.0.0.1 ITOMI_PORT=8787
VOLUME ["/data"]
CMD ["python","server.py"]
