#!/usr/bin/env bash
# Makes the requests of testdata/hand-off/plain/real with the real programs, on this computer only:
# OpenBao in its development mode (memory only), and cert-manager's controller against an etcd and a
# Kubernetes API server that are plain processes of this run. No root, no container, no node.
#
# It starts with an empty environment and a home of its own, so it reads no token, no kubeconfig and no
# settings of the person. Every server listens on 127.0.0.1, on a port that was free. It stops exactly
# the processes that it started, by their ids, and removes their data.
#
# It needs nix, ss and the network (to fetch the packages, cert-manager's source and its modules).
#
# usage: bash tools/plainrequests/record.sh WORK-FOLDER  (a new or empty folder, or one of an earlier run)
set -euo pipefail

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
repo=$(cd "$(dirname "$0")/../.." && pwd)
out=$repo/testdata/hand-off/plain/real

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
made=$run/made
mkdir -p "$made" "$out" "$work/bin"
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

# ---- OpenBao ----

bao_port=$(free_port)
bao_token=$(secret)
"$bao" server -dev -dev-no-store-token -dev-root-token-id="$bao_token" \
  -dev-listen-address="127.0.0.1:$bao_port" >"$run/openbao.log" 2>&1 &
bao_pid=$!
started+=("$bao_pid")
listening "$bao_pid" "$bao_port" "$run/openbao.log"
loopback_only "$bao_pid"
echo "OpenBao: process $bao_pid on 127.0.0.1:$bao_port"
export BAO_ADDR="http://127.0.0.1:$bao_port" BAO_TOKEN="$bao_token"
bao_version=$("$bao" version | awk '{print $2}')
"$bao" secrets enable pki >/dev/null

# The command of the guide of the app, then the same with something added or left out. In a folder of its own,
# because the command writes its file where it stands.
bao_request() { # id options...
  local id=$1
  shift
  (cd "$run" && "$bao" write -field=csr pki/intermediate/generate/internal common_name="Example Secrets Intermediate" "$@" >"$out/$id.csr.pem")
  local shown="bao write -field=csr pki/intermediate/generate/internal common_name=\"Example Secrets Intermediate\""
  [ $# -eq 0 ] || shown="$shown $*"
  echo "$shown >request.csr.pem" >"$made/$id.made-by"
  echo "OpenBao $bao_version" >"$made/$id.version"
}
bao_request openbao-guide key_type=ec key_bits=384
bao_request openbao-basic-constraints key_type=ec key_bits=384 add_basic_constraints=true
bao_request openbao-names key_type=ec key_bits=384 organization=Example alt_names=secrets.example.org ip_sans=192.0.2.10 uri_sans=https://secrets.example.org/ca
bao_request openbao-default-type

# What OpenBao shows about the key afterwards: the person has to compare a fingerprint (record 0024, rule 10).
"$bao" write -format=json pki/intermediate/generate/internal common_name=Example key_type=ec key_bits=384 >"$run/openbao-generate.json"
key_id=$(sed -n 's/.*"key_id": "\([^"]*\)".*/\1/p' "$run/openbao-generate.json")
{ echo "members of the answer of generate:"; grep -oE '^    "[a-z_]+"' "$run/openbao-generate.json"
  echo "bao read pki/key/ID:"; "$bao" read "pki/key/$key_id" | sed 's/-----BEGIN.*/(PEM)/'; } >"$run/openbao-shows.txt" 2>&1 || true
unset BAO_ADDR BAO_TOKEN

# ---- cert-manager ----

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
controller=$work/bin/cert-manager-controller-$cm_tag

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
k() { "$kubectl" --kubeconfig="$KUBECONFIG" "$@"; }
for _ in $(seq 300); do k get --raw /readyz >/dev/null 2>&1 && break; sleep 0.2; done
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

# A Certificate for a CA, whose issuer is one that nothing serves: cert-manager makes the key and the
# CertificateRequest, and the request waits. What it waits with is the file.
cm_request() { # id, then more lines of the spec
  local id=$1 more=${2:-} request=
  cat >"$run/$id.yaml" <<EOF
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: $id
  namespace: default
spec:
  isCA: true
  commonName: Example Cluster Intermediate
  secretName: $id
  issuerRef: {name: outside, kind: Issuer, group: ritueel.example.org}
$more
EOF
  k apply -f "$run/$id.yaml" >/dev/null
  for _ in $(seq 300); do
    request=$(k get certificaterequests -o jsonpath="{.items[?(@.metadata.annotations.cert-manager\.io/certificate-name==\"$id\")].spec.request}")
    [ -n "$request" ] && break
    sleep 0.2
  done
  [ -n "$request" ] || { echo "cert-manager made no request for $id" >&2; tail -30 "$run/controller.log" >&2; exit 1; }
  base64 -d <<<"$request" >"$out/$id.csr.pem"
  { echo "CertificateRequest.spec.request of this Certificate, with the feature gate NameConstraints on:"
    sed -n '/^spec:/,$p' "$run/$id.yaml" | grep -v '^$'; } >"$made/$id.made-by"
  echo "cert-manager $cm_tag (commit $cm_commit), Kubernetes $kube_version" >"$made/$id.version"
}
cm_request cert-manager-p384 '  privateKey: {algorithm: ECDSA, size: 384}'
cm_request cert-manager-usages '  privateKey: {algorithm: ECDSA, size: 384}
  usages: ["cert sign", "crl sign", "server auth", "client auth"]'
cm_request cert-manager-names '  privateKey: {algorithm: ECDSA, size: 384}
  subject: {organizations: [Example]}
  dnsNames: [cluster.example.org]'
cm_request cert-manager-name-constraints '  privateKey: {algorithm: ECDSA, size: 384}
  nameConstraints: {critical: true, permitted: {dnsDomains: [example.org]}}'
cm_request cert-manager-default-key

# Where the private key is while the request waits: the person would need it beside the answer.
{ k get certificate cert-manager-p384 -o jsonpath='next private key secret: {.status.nextPrivateKeySecretName}{"\n"}'
  k get secrets -o name; } >"$run/cert-manager-shows.txt" 2>&1 || true

stop_all

GOCACHE=/var/tmp/ritueel-gocache GOPATH=$work/gopath GOTOOLCHAIN=local GOFLAGS=-mod=readonly CGO_ENABLED=0 \
  "$go" -C "$repo" run -p 4 ./tools/plainrequests -dir "$out" -made "$made" -day "$day"
chmod 644 "$out"/*
echo "logs: $run"
