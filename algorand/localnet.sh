#!/usr/bin/env bash
# Start (or stop) the pinned localnet and build the Falcon helper. Localnet only: no real network.
# Files go in and out with `docker cp`, not bind mounts, so Docker needs no access to this folder.
set -euo pipefail
cd "$(dirname "$0")"

ALGOD=algorand/algod@sha256:6b42341b5b426cf68083a7292fd17e95dd4d14026918d6b8703c4f980018d0d5 # 5.1.2-stable
GOLANG=golang@sha256:ded31c68586d2e49e760acc2e65a884b23d032e9bbbed0ae0c55abd3fcaf4452       # 1.27.0-bookworm
NAME=pqaa-algod
TOKEN=$(printf 'a%.0s' {1..64}) # public test token; the port is bound to loopback

# Both images are Debian 12, so the cgo binary built in one runs in the other.
helper() {
  local c
  c=$(docker create -w /src "$GOLANG" sh -c "$1")
  docker cp -q falcon-vectors/. "$c:/src"
  docker start -a "$c" || { docker rm -f "$c" >/dev/null; return 1; }
  docker cp -q "$c:$2" "$3"
  docker rm "$c" >/dev/null
}

case "${1:-}" in
stop) docker rm -f "$NAME" >/dev/null; exit ;;
tidy) helper 'go mod tidy' /src/go.sum falcon-vectors/go.sum; exit ;;
start) ;;
*) echo "usage: localnet.sh start | stop | tidy" >&2; exit 2 ;;
esac

mkdir -p falcon-vectors/bin
helper 'go vet ./... && go test ./... && go build -trimpath -o /falcon-vectors .' \
  /falcon-vectors falcon-vectors/bin/falcon-vectors

docker rm -f "$NAME" >/dev/null 2>&1 || true
docker create --name "$NAME" -p 127.0.0.1:4101:8080 -e TOKEN="$TOKEN" "$ALGOD" >/dev/null
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/algorand"
cp localnet/template.json localnet/config.json "$tmp/algorand/"
chmod -R a+rX "$tmp/algorand"
docker cp -q "$tmp/algorand" "$NAME:/etc/"
docker cp -q falcon-vectors/bin/falcon-vectors "$NAME:/usr/local/bin/falcon-vectors"
docker start "$NAME" >/dev/null
for _ in $(seq 240); do
  if curl -sf http://127.0.0.1:4101/ready >/dev/null; then
    echo "localnet ready on 127.0.0.1:4101"
    exit
  fi
  sleep 0.25
done
docker logs --tail 40 "$NAME" >&2
exit 1
