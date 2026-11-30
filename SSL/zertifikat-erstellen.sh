#!/bin/sh
# Alternative mit OpenSSL (Linux/macOS/Git-Bash). Ergebnis wie zertifikat-erstellen.ps1.
set -e
openssl req -x509 -newkey rsa:2048 -sha256 -days 730 -nodes \
  -keyout server.key -out server.pem -subj "/CN=ChatServer" \
  -addext "subjectAltName=DNS:ChatServer,DNS:localhost,IP:127.0.0.1" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth"
# PFX mit 3DES/SHA1 verschlüsseln, damit auch ältere Windows-Versionen sie öffnen können
openssl pkcs12 -export -in server.pem -inkey server.key -out server.p12 -name ChatServer \
  -passout pass:Chat2026! -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1
openssl x509 -in server.pem -outform DER -out server.crt
rm server.key server.pem
echo "Fertig: server.p12 und server.crt erstellt."
