#!/usr/bin/env bash
# Makes the requests of testdata/hand-off/plain/real with the real programs, on this computer only:
# OpenBao in its development mode (memory only), and cert-manager's controller against an etcd and a
# Kubernetes API server that are plain processes of this run. No root, no container, no node.
#
# The programs and how they are started and stopped: programs.sh.
#
# usage: bash tools/plainrequests/record.sh WORK-FOLDER  (a new or empty folder, or one of an earlier run)
set -euo pipefail
# shellcheck source=tools/plainrequests/programs.sh
. "$(dirname "$(readlink -f "$0")")/programs.sh"

made=$run/made
out=$repo/testdata/hand-off/plain/real
mkdir -p "$made" "$out"

# ---- OpenBao ----

start_openbao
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

start_cluster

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
