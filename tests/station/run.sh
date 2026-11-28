#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Xose Pérez
# SPDX-License-Identifier: BSD-3-Clause
#
# End-to-end test with Basic Station itself as the client. It builds the
# fork's Linux station with its simulated radio, points it at this server,
# and checks what the station stored and ran:
#
#   A  CUPS URI, network-server URI and both credential sets (client
#      certificate), then a second check-in that must get nothing;
#   B  token authentication, a token credential set and a signed image,
#      which upstream's own code verifies and runs;
#   C  the same image with its signature corrupted, which it must refuse.
#
# usage: tests/station/run.sh
#
# Environment:
#   BASICSTATION_REPO    git URL or local clone of the fork (default: GitHub)
#   BASICSTATION_COMMIT  commit to build (default: 30504cd, the fork commit
#                        this server was last checked against)
#   WORK                 scratch folder (default: target/station-test)
#   PORT                 port for the server (default: 16041)
#
# Needs git, make, a C compiler, openssl and python3, and network access the
# first time: the station's build clones mbedTLS and lora_gateway. The
# station writes its update to /tmp/update.bin, so runs must not overlap.

set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT=$PWD
REPO=${BASICSTATION_REPO:-https://github.com/xoseperez/basicstation.git}
COMMIT=${BASICSTATION_COMMIT:-30504cd}
WORK=${WORK:-$ROOT/target/station-test}
PORT=${PORT:-16041}
mkdir -p "$WORK"
WORK=$(cd "$WORK" && pwd)

red() { printf '\033[31m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }
fail() { red "FAIL: $*"; exit 1; }

# --- Build the station once per commit, and the server ----------------------
SRC=$WORK/basicstation-$COMMIT
STATION=$SRC/build-linux-testsim/bin/station
if [ ! -x "$STATION" ]; then
    echo "Building Basic Station $COMMIT (linux/testsim)..."
    rm -rf "$SRC"
    git clone -q "$REPO" "$SRC"
    git -C "$SRC" checkout -q "$COMMIT"
    # The station's build uses the host compiler only when its target name
    # matches what gcc reports, which differs between distributions. Its
    # top-level makefile isn't safe to run in parallel.
    make -C "$SRC" platform=linux variant=testsim ARCH="$(gcc -dumpmachine)" \
        >"$WORK/station-build.log" 2>&1 ||
        { tail -40 "$WORK/station-build.log"; fail "station build (log: $WORK/station-build.log)"; }
fi
cargo build --quiet --locked
SERVER=$ROOT/target/debug/cups-server

# --- Keys and certificates, new for each run --------------------------------
PKI=$WORK/pki
rm -rf "$PKI" && mkdir -p "$PKI"
ossl() { openssl "$@" >/dev/null 2>&1; }
newkey() { ossl ecparam -name prime256v1 -genkey -noout -out "$1"; }
newkey "$PKI/ca.key"
ossl req -x509 -new -key "$PKI/ca.key" -subj "/CN=Station Test Server CA" -days 2 -out "$PKI/ca.crt"
newkey "$PKI/server.key"
ossl req -new -key "$PKI/server.key" -subj "/CN=localhost" -out "$PKI/server.csr"
printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n' >"$PKI/server.ext"
ossl x509 -req -in "$PKI/server.csr" -CA "$PKI/ca.crt" -CAkey "$PKI/ca.key" -CAcreateserial -days 2 \
    -extfile "$PKI/server.ext" -out "$PKI/server.crt"
newkey "$PKI/gwca.key"
ossl req -x509 -new -key "$PKI/gwca.key" -subj "/CN=Station Test Gateway CA" -days 2 -out "$PKI/gwca.crt"
newkey "$PKI/gw.key"
ossl req -new -key "$PKI/gw.key" -subj "/CN=0000000000000001" -out "$PKI/gw.csr"
printf 'extendedKeyUsage=clientAuth\n' >"$PKI/gw.ext"
ossl x509 -req -in "$PKI/gw.csr" -CA "$PKI/gwca.crt" -CAkey "$PKI/gwca.key" -CAcreateserial -days 2 \
    -extfile "$PKI/gw.ext" -out "$PKI/gw.crt"
GW_CERT_SHA256=$(openssl x509 -in "$PKI/gw.crt" -outform DER | sha256sum | cut -c1-64)
TOKEN=NNSXS.STATION-TEST
TOKEN_SHA256=$(printf %s "$TOKEN" | sha256sum | cut -c1-64)
printf 'Authorization: Bearer %s\n' "$TOKEN" >"$PKI/gw.token"
printf 'Authorization: Bearer NNSXS.FOR-THE-NETWORK-SERVER\n' >"$PKI/tc.token"

# Firmware signing in the format Basic Station verifies: ECDSA P-256 over the
# SHA-512 of the image; the station holds the raw 64-byte public key, and the
# signature file is that key's CRC-32 (little-endian) and the DER signature.
newkey "$PKI/sig.pem"
openssl ec -in "$PKI/sig.pem" -pubout -outform DER 2>/dev/null | tail -c 64 >"$PKI/sig-0.key"
MARKER=$WORK/update-ran
cat >"$PKI/update.bin" <<EOF
#!/bin/sh
echo "update.bin ran" > "$MARKER"
EOF
openssl dgst -sha512 -sign "$PKI/sig.pem" "$PKI/update.bin" >"$PKI/update.der"
python3 -c '
import sys, zlib, struct
key, der, out = sys.argv[1:]
crc = zlib.crc32(open(key, "rb").read()) & 0xFFFFFFFF
open(out, "wb").write(struct.pack("<I", crc) + open(der, "rb").read())
' "$PKI/sig-0.key" "$PKI/update.der" "$PKI/update.sig"

# --- Running one scenario ----------------------------------------------------
SPID= STPID=
stop() {
    [ -n "$STPID" ] && kill "$STPID" 2>/dev/null && wait "$STPID" 2>/dev/null || true
    [ -n "$SPID" ] && kill "$SPID" 2>/dev/null && wait "$SPID" 2>/dev/null || true
    SPID= STPID=
}
trap 'stop; rm -f /tmp/update.bin /tmp/update.bi_' EXIT

# setup <name> <server [test] section>: fresh folders for the server and the
# station; the caller then writes the gateway and station files.
setup() {
    stop
    DIR=$WORK/$1
    rm -rf "$DIR" /tmp/update.bin /tmp/update.bi_ "$MARKER"
    mkdir -p "$DIR/server/gateways" "$DIR/server/releases" "$DIR/home"
    cat >"$DIR/server/server.toml" <<EOF
listen = "127.0.0.1:$PORT"
cert = "$PKI/server.crt"
key = "$PKI/server.key"
client_ca = "$PKI/gwca.crt"
log_level = "debug"
$2
EOF
    cat >"$DIR/home/station.conf" <<'EOF'
{
    "SX1301_conf": {
        "lorawan_public": true, "clksrc": 1, "device": "spidev",
        "radio_0": { "type": "SX1257", "rssi_offset": -166.0, "tx_enable": true },
        "radio_1": { "type": "SX1257", "rssi_offset": -166.0, "tx_enable": false }
    },
    "station_conf": {
        "routerid": "::1",
        "euiprefix": "::0",
        "log_level": "DEBUG",
        "TC_TIMEOUT": "2s",
        "CUPS_CONN_TIMEOUT": "3s",
        "CUPS_OKSYNC_INTV": "4s",
        "CUPS_RESYNC_INTV": "4s"
    }
}
EOF
    echo "0.9.0" >"$DIR/home/version.txt"
    echo "https://localhost:$PORT" >"$DIR/home/cups.uri"
    cp "$PKI/ca.crt" "$DIR/home/cups.trust"
}

start() {
    "$SERVER" -c "$DIR/server/server.toml" >"$DIR/server.log" 2>&1 &
    SPID=$!
    sleep 0.5
    (cd "$DIR/home" && exec "$STATION" --home "$DIR/home" --temp "$DIR/home" -L "$DIR/station.log") &
    STPID=$!
}

# wait_for <seconds> <file> <extended regex>
wait_for() {
    local n=$(($1 * 10))
    while ((n-- > 0)); do
        grep -Eq "$3" "$2" 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}

check() { if eval "$2"; then green "  ok: $1"; else fail "$1 (logs in $DIR)"; fi; }

# --- A: URIs and credential sets, then no rewrite ----------------------------
echo "A: CUPS and network-server URIs and credentials"
setup a ""
cp "$PKI/gw.crt" "$DIR/home/cups.crt"
cp "$PKI/gw.key" "$DIR/home/cups.key"
# A new CUPS URI for the same server: a different string, the same host.
# (Not 127.0.0.1: the station's mbedTLS 2.28 can't check a certificate
# against an IP address. Host names compare without case.)
cat >"$DIR/server/gateways/0000000000000001.toml" <<EOF
cups_uri = "https://LOCALHOST:$PORT"
tc_uri = "wss://localhost:1"
[auth]
cert_sha256 = "$GW_CERT_SHA256"
[cups_cred]
trust = "$PKI/ca.crt"
crt = "$PKI/gw.crt"
key = "$PKI/gw.key"
[tc_cred]
trust = "$PKI/ca.crt"
crt = "$PKI/gw.crt"
key = "$PKI/gw.key"
EOF
start
# Wait on the station, not the server: the server logs its empty answer as it
# sends it, and stopping then can kill the station before it logs the outcome.
wait_for 30 "$DIR/station.log" "Interaction with CUPS done \(no updates\)" || true
stop
check "the first check-in got all four segments" \
    'grep -q "sent cups_uri tc_uri cups_cred(.*) tc_cred(.*) (" "$DIR/server.log"'
check "the station stored the URIs" \
    '[ "$(cat "$DIR/home/cups.uri")" = "https://LOCALHOST:$PORT" ] && [ "$(cat "$DIR/home/tc.uri")" = "wss://localhost:1" ]'
check "the station stored the trust as DER" \
    'cmp -s "$DIR/home/tc.trust" <(openssl x509 -in "$PKI/ca.crt" -outform DER)'
check "the station reconnected with the stored CUPS credentials" \
    'grep -q "CUPS provided CUPS updates" "$DIR/station.log"'
check "the next check-in got nothing (no rewrite)" \
    'grep -q "sent nothing" "$DIR/server.log" && grep -q "Interaction with CUPS done (no updates)" "$DIR/station.log"'

# --- B: token, token credential set and a signed image -----------------------
echo "B: token authentication and a signed image"
setup b ""
printf 'Authorization: Bearer %s\r\n' "$TOKEN" >"$DIR/home/cups.key"
cp "$PKI/sig-0.key" "$DIR/home/sig-0.key"
cat >"$DIR/server/gateways/0000000000000001.toml" <<EOF
tc_uri = "wss://localhost:1"
release = "fw"
[auth]
token_sha256 = "$TOKEN_SHA256"
[tc_cred]
trust = "$PKI/ca.crt"
token = "$PKI/tc.token"
EOF
cat >"$DIR/server/releases/fw.toml" <<EOF
model = "linux"
version = "1.0.0"
image = "$PKI/update.bin"
signature = "$PKI/update.sig"
from_versions = ["0.9.*"]
EOF
start
wait_for 30 "$MARKER" "ran" || true
stop
check "the image and its signature were sent" 'grep -q "signature(key .*) image(fw 1.0.0" "$DIR/server.log"'
check "upstream verified the signature" 'grep -q "ECDSA key#0 -> VERIFIED" "$DIR/station.log"'
check "the update ran" '[ -f "$MARKER" ]'
check "the station stored the network-server token" \
    '[ "$(cat "$DIR/home/tc.key")" = "$(printf "Authorization: Bearer NNSXS.FOR-THE-NETWORK-SERVER\r")" ]'

# --- C: corrupted signature ---------------------------------------------------
echo "C: a corrupted signature"
setup c "[test]
corrupt_signature = true"
printf 'Authorization: Bearer %s\r\n' "$TOKEN" >"$DIR/home/cups.key"
cp "$PKI/sig-0.key" "$DIR/home/sig-0.key"
cp "$WORK/b/server/gateways/0000000000000001.toml" "$DIR/server/gateways/"
cp "$WORK/b/server/releases/fw.toml" "$DIR/server/releases/"
start
wait_for 30 "$DIR/station.log" "Aborting update" || true
stop
check "the server warned that a test fault is on" 'grep -q "test faults active" "$DIR/server.log"'
check "upstream refused the signature" 'grep -q "No key could verify signature" "$DIR/station.log"'
check "the update did not run" '[ ! -f "$MARKER" ]'

green "station integration test passed"
