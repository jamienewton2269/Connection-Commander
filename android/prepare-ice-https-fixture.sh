#!/usr/bin/env bash
# Disposable CI credentials only. Never install a system trust anchor.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
umask 077
lab=${RUNNER_TEMP:?}/cc-ice-https
mkdir "$lab"
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 2 \
    -subj '/CN=Connection Commander disposable test CA' \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$lab/ca.key" -out "$lab/ca.pem" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=127.0.0.1' \
    -keyout "$lab/server.key" -out "$lab/server.csr" >/dev/null 2>&1
cat > "$lab/server.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1
EOF
openssl x509 -req -in "$lab/server.csr" -CA "$lab/ca.pem" -CAkey "$lab/ca.key" \
    -CAcreateserial -days 2 -sha256 -extfile "$lab/server.ext" -out "$lab/server.pem" >/dev/null 2>&1
openssl verify -CAfile "$lab/ca.pem" "$lab/server.pem"
rm "$lab/ca.key" "$lab/server.csr" "$lab/ca.srl" "$lab/server.ext"
mkdir -p android/app/src/androidTest/assets
cp "$lab/ca.pem" android/app/src/androidTest/assets/cc-lab-ca.pem
