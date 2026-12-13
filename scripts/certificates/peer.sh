#!/bin/sh
set -eu
umask 077
dir="${1:?output directory required}"
shift
[ "$#" -gt 0 ] || exit 1
mkdir "$dir"
cd "$dir"
openssl req -x509 -newkey rsa:3072 -nodes -days 30 -subj '/CN=osiServ peer CA' \
  -keyout ca.key -out ca.crt -addext 'basicConstraints=critical,CA:TRUE'
for node do
  case "$node" in ''|-*|*[!a-z0-9-]*) echo "Invalid node name" >&2; exit 1;; esac
  [ "$node" != ca ] && [ ! -e "$node.key" ] || exit 1
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$node" -keyout "$node.key" -out "$node.csr"
  openssl x509 -req -in "$node.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 14 \
    -out "$node.crt" -extfile /dev/stdin <<EOF
subjectAltName=DNS:$node
extendedKeyUsage=serverAuth,clientAuth
basicConstraints=critical,CA:FALSE
EOF
  openssl verify -verify_hostname "$node" -CAfile ca.crt "$node.crt"
done
