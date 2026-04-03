FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y \
    bird2 \
    iproute2 \
    dnsutils \
    && rm -rf /var/lib/apt/lists/*

COPY bird.conf /etc/bird/bird.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
