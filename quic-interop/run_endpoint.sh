#!/usr/bin/env bash
set -euo pipefail

# Unsupported cases must be reported before network setup, file access or binding.
case "${ROLE:-}" in client|server) ;; *) exit 127 ;; esac
case "${TESTCASE:-}" in
  handshake|transfer|retry|chacha20|keyupdate|multiconnect|resumption|zerortt|http3|rebind-port|rebind-addr|connectionmigration|v2|ecn) ;;
  *) exit 127 ;;
esac
if [[ $ROLE == server && $TESTCASE == keyupdate ]]; then exit 127; fi

# Only direct container smoke tests bypass the simulator's routing contract.
if [[ ${MICROPROXY_INTEROP_SKIP_SETUP:-0} != 1 ]]; then
  /setup.sh
  if [[ $ROLE == client ]]; then
    echo "Waiting up to 30s for sim:57832" >&2
    timeout 30 bash -c 'until (echo -n >/dev/tcp/sim/57832) >/dev/null 2>&1; do sleep 0.02; done'
  fi
fi
echo "MicroProxy QUIC interop revision ${MICROPROXY_SOURCE_REVISION:-working-tree}"
exec java --enable-native-access=ALL-UNNAMED -Xms16m -Xmx512m -jar /opt/microproxy/quic-interop.jar
