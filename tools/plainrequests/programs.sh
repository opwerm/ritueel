# shellcheck shell=bash
# The real programs for record.sh and whole.sh: OpenBao in its development mode (memory only), and
# cert-manager's controller against an etcd and a Kubernetes API server that are plain processes of this
# run. No root, no container, no node.
#
# A script sources this as its first lines, with its own arguments. It starts again with an empty
# environment and a home of its own, so it reads no token, no kubeconfig and no settings of the person.
# Every server listens on 127.0.0.1, on a port that was free. The run stops exactly the processes that it
# started, by their ids, and removes their data. It needs nix, ss and the network (to fetch the packages,
# cert-manager's source and its modules).

if [ "${RITUEEL_CLEAN_ENV:-}" != 1 ]; then
  [ $# -eq 1 ] || { echo "usage: $0 WORK-FOLDER" >&2; exit 2; }
  mkdir -p "$1/home"
  work=$(cd "$1" && pwd)
  nixdir=$(dirname "$(command -v nix)")
  ssdir=$(dirname "$(command -v ss)")
  exec env -i RITUEEL_CLEAN_ENV=1 HOME="$work/home" PATH="$nixdir:$ssdir:/usr/bin:/bin" LANG=C.UTF-8 \
    bash "$(readlink -f "$0")" "$work"
fi

umask 077
work=$1
# shellcheck disable=SC2034 # read by the script that sources this file
repo=$(cd "$(dirname "$0")/../.." && pwd)

# The pins: the nixpkgs revision gives OpenBao, Kubernetes, etcd, Go and OpenSSL; cert-manager is built from its tag,
# which must still name the commit below.
nixpkgs=github:NixOS/nixpkgs/23bf3288d87fd6d46b0f2ef6e7050b770839f5d6
cm_tag=v1.22.0
cm_pin=33474b711d73750e9b912e0a4f5daf22cb9aff4d

package() { nix --extra-experimental-features 'nix-command flakes' build "$nixpkgs#$1^$2" --no-link --print-out-paths; }
bao=$(package openbao out)/bin/bao
kube=$(package kubernetes out)/bin
kubectl=$(package kubectl out)/bin/kubectl
etcd=$(package etcd out)/bin/etcd
go=$(package go out)/bin/go
openssl=$(package openssl bin)/bin/openssl
git=$(package git out)/bin/git

run=$(mktemp -d "$work/run.XXXXXX")
mkdir -p "$work/bin"
# shellcheck disable=SC2034
day=$(date -u +%F)

started=()
stop_all() {
  local i pid
  for ((i = ${#started[@]} - 1; i >= 0; i--)); do
    pid=${started[i]}
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 100); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null || true
    echo "stopped $pid"
  done
  started=()
  # The data of the servers holds throw-away keys. The logs stay.
  rm -rf "$run/etcd" "$run/certs" "$run/sa.key" "$run/sa.pub" "$run/tokens.csv" "$run/kubeconfig"
}
trap stop_all EXIT
trap 'exit 130' INT TERM

free_port() {
  local p
  while :; do
    p=$((20000 + RANDOM % 9000))
    ss -Hltn | awk '{print $4}' | grep -qE ":($p|$((p + 1)))\$" || { echo "$p"; return; }
  done
}

# Waits until the process that we started is the one that listens on the port: never talk to another server.
listening() { # pid port log
  for _ in $(seq 600); do
    kill -0 "$1" 2>/dev/null || { echo "the process ended:" >&2; tail -30 "$3" >&2; exit 1; }
    ss -Hltnp | grep -F "127.0.0.1:$2 " | grep -qF "pid=$1," && return 0
    sleep 0.2
  done
  echo "nothing of ours listens on port $2" >&2
  tail -30 "$3" >&2
  exit 1
}

# Every socket of a process that we started is on the loopback address.
loopback_only() {
  local other
  other=$(ss -Hltnup | grep -F "pid=$1," | awk '{print $5}' | grep -vE '^(127\.0\.0\.1|\[::1\]):' || true)
  [ -z "$other" ] || { echo "process $1 listens outside the loopback address: $other" >&2; exit 1; }
}

secret() { "$openssl" rand -hex 24; }

# Sets BAO_ADDR, BAO_TOKEN and bao_version.
start_openbao() {
  local port token pid
  port=$(free_port)
  token=$(secret)
  "$bao" server -dev -dev-no-store-token -dev-root-token-id="$token" \
    -dev-listen-address="127.0.0.1:$port" >"$run/openbao.log" 2>&1 &
  pid=$!
  started+=("$pid")
  listening "$pid" "$port" "$run/openbao.log"
  loopback_only "$pid"
  echo "OpenBao: process $pid on 127.0.0.1:$port"
  export BAO_ADDR="http://127.0.0.1:$port" BAO_TOKEN="$token"
  # shellcheck disable=SC2034
  bao_version=$("$bao" version | awk '{print $2}')
}

k() { "$kubectl" --kubeconfig="$KUBECONFIG" "$@"; }

# Sets KUBECONFIG, cm_commit and kube_version.
start_cluster() {
  if [ ! -x "$work/bin/cert-manager-controller-$cm_tag" ]; then
    "$git" clone --quiet --depth 1 --branch "$cm_tag" https://github.com/cert-manager/cert-manager "$work/cert-manager"
  fi
  # Before anything is built from the source, and also for a controller that an earlier run built from it.
  cm_commit=$("$git" -C "$work/cert-manager" rev-parse HEAD)
  if [ "$cm_commit" != "$cm_pin" ]; then
    echo "cert-manager in $work/cert-manager is at commit $cm_commit, not at $cm_pin of $cm_tag: nothing is built or recorded from it" >&2
    exit 1
  fi
  if [ ! -x "$work/bin/cert-manager-controller-$cm_tag" ]; then
    (cd "$work/cert-manager/cmd/controller" &&
      GOPATH=$work/gopath GOCACHE=/var/tmp/ritueel-gocache GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOWORK=off CGO_ENABLED=0 \
        "$go" build -p 4 -o "$work/bin/cert-manager-controller-$cm_tag" .)
  fi
  local controller=$work/bin/cert-manager-controller-$cm_tag
  local etcd_port peer_port etcd_pid api_port api_token api_pid metrics_port health_port cm_pid

  etcd_port=$(free_port)
  peer_port=$(free_port)
  "$etcd" --data-dir "$run/etcd" --unsafe-no-fsync \
    --listen-client-urls "http://127.0.0.1:$etcd_port" --advertise-client-urls "http://127.0.0.1:$etcd_port" \
    --listen-peer-urls "http://127.0.0.1:$peer_port" --initial-advertise-peer-urls "http://127.0.0.1:$peer_port" \
    --initial-cluster "default=http://127.0.0.1:$peer_port" >"$run/etcd.log" 2>&1 &
  etcd_pid=$!
  started+=("$etcd_pid")
  listening "$etcd_pid" "$etcd_port" "$run/etcd.log"
  loopback_only "$etcd_pid"
  echo "etcd: process $etcd_pid on 127.0.0.1:$etcd_port"

  api_port=$(free_port)
  api_token=$(secret)
  echo "$api_token,record,record,system:masters" >"$run/tokens.csv"
  "$openssl" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$run/sa.key" 2>/dev/null
  "$openssl" pkey -in "$run/sa.key" -pubout -out "$run/sa.pub"
  "$kube/kube-apiserver" --etcd-servers="http://127.0.0.1:$etcd_port" \
    --bind-address=127.0.0.1 --advertise-address=127.0.0.1 --secure-port="$api_port" --cert-dir="$run/certs" \
    --token-auth-file="$run/tokens.csv" --authorization-mode=RBAC --endpoint-reconciler-type=none \
    --service-account-key-file="$run/sa.pub" --service-account-signing-key-file="$run/sa.key" \
    --service-account-issuer=https://kubernetes.default.svc --service-cluster-ip-range=10.255.255.0/24 \
    >"$run/apiserver.log" 2>&1 &
  api_pid=$!
  started+=("$api_pid")
  listening "$api_pid" "$api_port" "$run/apiserver.log"
  loopback_only "$api_pid"
  echo "kube-apiserver: process $api_pid on 127.0.0.1:$api_port"

  export KUBECONFIG=$run/kubeconfig
  cat >"$KUBECONFIG" <<EOF
apiVersion: v1
kind: Config
clusters:
  - name: thrown-away
    cluster: {server: "https://127.0.0.1:$api_port", certificate-authority: "$run/certs/apiserver.crt"}
users:
  - name: record
    user: {token: "$api_token"}
contexts:
  - name: thrown-away
    context: {cluster: thrown-away, user: record, namespace: default}
current-context: thrown-away
EOF
  for _ in $(seq 300); do k get --raw /readyz >/dev/null 2>&1 && break; sleep 0.2; done
  # shellcheck disable=SC2034
  kube_version=$("$kube/kube-apiserver" --version | awk '{print $2}')
  k apply --server-side -f "$work/cert-manager/deploy/crds" >/dev/null
  k wait --for=condition=Established --timeout=60s crd --all >/dev/null

  metrics_port=$(free_port)
  health_port=$(free_port)
  # The flag of the health server is hidden from --help; without it the controller listens on every address.
  "$controller" --kubeconfig="$KUBECONFIG" --leader-elect=false --cluster-resource-namespace=default \
    --metrics-listen-address="127.0.0.1:$metrics_port" --internal-healthz-listen-address="127.0.0.1:$health_port" \
    --feature-gates=NameConstraints=true \
    >"$run/controller.log" 2>&1 &
  cm_pid=$!
  started+=("$cm_pid")
  listening "$cm_pid" "$metrics_port" "$run/controller.log"
  loopback_only "$cm_pid"
  echo "cert-manager controller: process $cm_pid"
}
