#!/bin/sh
set -eu
umask 077
dir="${1:-certs}"
mkdir -p "$dir"
cd "$dir"
for f in ca.key ca.crt server.key server.crt server.csr; do
  if [ -e "$f" ]; then echo "Refusing to overwrite $f" >&2; exit 1; fi
done
openssl req -x509 -newkey rsa:3072 -nodes -days 30 -subj '/CN=osiServ development CA' \
  -keyout ca.key -out ca.crt -addext 'basicConstraints=critical,CA:TRUE'
openssl req -newkey rsa:2048 -nodes -subj '/CN=localhost' -keyout server.key -out server.csr
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 14 \
  -out server.crt -extfile /dev/stdin <<'EOF'
subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1
extendedKeyUsage=serverAuth
basicConstraints=critical,CA:FALSE
EOF
openssl verify -verify_hostname localhost -CAfile ca.crt server.crt
