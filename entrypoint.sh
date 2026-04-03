#!/bin/sh
set -e

ROUTER_ID=$(ip -4 addr show scope global | awk '/inet /{print $2}' | cut -d/ -f1 | head -1)
[ -z "$ROUTER_ID" ] && { echo "ERROR: no global IPv4 address for router ID" >&2; exit 1; }
echo "Router ID: $ROUTER_ID"

sed -i "s/ROUTER_ID/$ROUTER_ID/g" /etc/bird/bird.conf

mkdir -p /var/run/bird
exec bird -f -c /etc/bird/bird.conf -s /var/run/bird/bird.ctl
