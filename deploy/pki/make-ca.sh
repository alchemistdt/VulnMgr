#!/usr/bin/env bash
# Creates a private CA (once) and a server certificate for the VulnMgr VM.
#   ./make-ca.sh vulnmgr.lab.local 10.0.0.10
# Output in deploy/pki/out/:
#   ca.crt      embedded into every agent download (agents trust ONLY this CA)
#   ca.key      keep offline after issuing; anyone with it can impersonate the server to agents
#   server.crt / server.key   used by Caddy
set -euo pipefail
NAME="${1:?usage: make-ca.sh <server-dns-name> [server-ip]}"
IP="${2:-}"
OUT="$(cd "$(dirname "$0")" && pwd)/out"
mkdir -p "$OUT"
cd "$OUT"
umask 077

if [ ! -f ca.crt ]; then
  echo "Creating private CA"
  openssl ecparam -name prime256v1 -genkey -noout -out ca.key
  openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj "/CN=VulnMgr Private CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.crt
elif [ ! -f ca.key ]; then
  echo "ca.key is not here (kept offline?). Put it back temporarily to issue a new server certificate." >&2
  exit 1
fi

SAN="DNS:${NAME}"
if [ -n "$IP" ]; then SAN="${SAN},IP:${IP}"; fi
echo "Issuing server certificate for ${SAN}"
openssl ecparam -name prime256v1 -genkey -noout -out server.key
openssl req -new -key server.key -subj "/CN=${NAME}" -out server.csr
printf "subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n" "$SAN" > server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 825 -sha256 -extfile server.ext -out server-leaf.crt
# Caddy serves leaf + CA, so clients that pin the CA (the install script) can build the chain
# without the CA being in their Windows trust store.
cat server-leaf.crt ca.crt > server.crt
rm -f server.csr server.ext server-leaf.crt
chmod 644 ca.crt server.crt
echo "Done. Import out/ca.crt into the Trusted Root store of admin workstations to open the panel without warnings."
