#!/bin/sh
# Regenerates the TLS test fixtures. Test-only: these keys protect nothing.
# A throwaway CA and a server certificate for "localhost" signed by it,
# valid for 100 years so the tests do not start failing.
set -eu
cd "$(dirname "$0")"
openssl req -x509 -newkey rsa:2048 -nodes -days 36500 \
  -subj "/CN=stuntmaster test CA" \
  -keyout ca-key.pem -out ca.pem
openssl req -newkey rsa:2048 -nodes \
  -subj "/CN=localhost" \
  -keyout server-key.pem -out server.csr
printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca-key.pem \
  -CAcreateserial -days 36500 -extfile server.ext -out server.pem
rm -f server.csr server.ext ca.srl ca-key.pem
