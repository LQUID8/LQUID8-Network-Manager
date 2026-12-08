FROM node:22-alpine

# Install network discovery, DHCP (optional), DNS diagnostics, and timezone tools
RUN apk add --no-cache \
    nmap \
    iproute2 \
    iputils \
    dnsmasq \
    unbound \
    speedtest-cli \
    net-snmp-tools \
    traceroute \
    whois \
    bind-tools \
    tzdata \
    ca-certificates \
    curl

WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev && npm cache clean --force

COPY server ./server
COPY public ./public
COPY bin ./bin

RUN chmod +x /app/bin/lquid8-cli.js && \
    ln -sf /app/bin/lquid8-cli.js /usr/local/bin/lquid8 && \
    mkdir -p /config /data

ENV NODE_ENV=production \
    PORT=8080 \
    DNS_PORT=53 \
    CONFIG_DIR=/config \
    DATA_DIR=/data \
    TZ=UTC

EXPOSE 53/udp 53/tcp 8080/tcp 67/udp

VOLUME ["/config", "/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- "http://127.0.0.1:${PORT:-8080}/api/health" || exit 1

CMD ["node", "--no-warnings", "server/index.js"]
