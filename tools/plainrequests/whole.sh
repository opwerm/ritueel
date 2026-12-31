#!/usr/bin/env bash
# The whole way of an intermediate with the real programs (record 0024, rule 15): OpenBao and cert-manager
# make a request, ritueel signs it, the answer is installed, the program makes a certificate for a server
# below it, and OpenSSL checks the chain against the root. A name outside the limits must fail that check.
# Each then brings a new request over the same key, ritueel renews the intermediate, and below the renewed one
# a certificate for an address inside the range of the delegation is accepted by OpenSSL and Go, and one for an
# address outside is not.
#
# The root is a company's root on two simulated root cards with test keys, as the tests of internal/cli make
# it (TestTheWholeWayOfAnIntermediate runs `ritueel apply` in the process of the test). No card and no real
# key is used. The programs and how they are started and stopped: programs.sh.
#
# The commands that a person is shown for OpenBao and cert-manager (internal/guide/requests.go) are read from
# ui/src/guide/lists.json and run as they stand there, with the words in capitals filled in. Every command is
# printed before it runs, into WORK-FOLDER/run.*/way/commands.log.
#
# usage: bash tools/plainrequests/whole.sh WORK-FOLDER  (a new or empty folder, or one of an earlier run)
set -euo pipefail
# shellcheck source=tools/plainrequests/programs.sh
. "$(dirname "$(readlink -f "$0")")/programs.sh"

jq=$(package jq bin)/bin/jq
PATH=$(dirname "$bao"):$(dirname "$kubectl"):$(dirname "$openssl"):$PATH
way=$run/way
mkdir -p "$way/requests" "$way/openbao" "$way/cluster"
log=$way/commands.log

say() { printf '\n## %s\n' "$*" | tee -a "$log"; }
# t runs a command as a person types it, and it must succeed.
t() { printf '$ %s\n' "$1" | tee -a "$log"; eval "$1" 2>&1 | tee -a "$log"; }
# no runs a command that must fail.
no() {
  printf '$ %s\n' "$1" | tee -a "$log"
  if eval "$1" >"$run/no.out" 2>&1; then
    tee -a "$log" <"$run/no.out"
    echo "this had to fail and did not" >&2
    exit 1
  fi
  tee -a "$log" <"$run/no.out"
  echo "(refused, as it must be)" | tee -a "$log"
}
waitfor() { # command
  for _ in $(seq 300); do eval "$1" >/dev/null 2>&1 && return 0; sleep 0.2; done
  echo "never true: $1" >&2
  tail -30 "$run/controller.log" >&2
  exit 1
}

# shown ID get|install N WORD=VALUE...: the N-th command that the guide shows, with the words in capitals filled in, the longer words first.
shown() {
  local command pair
  # shellcheck disable=SC2016 # the filter is for jq
  command=$("$jq" -er --arg id "$1" --arg which "$2" --argjson n "$3" '.requests[] | select(.id == $id) | .[$which].type[$n]' "$repo/ui/src/guide/lists.json")
  shift 3
  for pair; do command=${command//${pair%%=*}/"${pair#*=}"}; done
  printf '%s' "$command"
}

start_openbao
start_cluster
say "versions"
t 'bao version'
t "echo cert-manager $cm_tag, commit $cm_commit, Kubernetes $kube_version"
t 'kubectl version --client'
t 'openssl version'

# ---- the requests ----

cd "$way/openbao"
say "OpenBao: the request, and the identifier of its key, as the guide shows them"
t "$(shown openbao get 0)"
t "$(shown openbao get 1 KEYNAME=secrets-2026 'NAME=Example Secrets Intermediate')"
t "$(shown openbao get 2 KEYNAME=secrets-2026); echo"
bao read -field=subject_key_id pki/key/secrets-2026 >"$way/openbao.ski"
t 'cp request.csr.pem ../requests/openbao.csr.pem'
say "OpenBao: the next intermediate in the same place, a year later"
t "$(shown openbao get 1 KEYNAME=secrets-2027 'NAME=Example Secrets Intermediate 2')"
t 'cp request.csr.pem ../requests/openbao-next.csr.pem'
say "OpenBao: one more, in a second engine, to give it the root file too"
t 'bao secrets enable -path=pki2 pki'
t 'bao write -field=csr pki2/intermediate/generate/internal common_name="Example Second Intermediate" key_type=ec key_bits=384 >../requests/openbao-root.csr.pem'

cd "$way/cluster"
say "cert-manager: (b) the request, as the guide shows it"
for name in outside-intermediate chain-intermediate; do
  t "$(shown cert-manager get 0 NAMESPACE=default NAME=$name)"
  waitfor "[ -n \"\$(kubectl get certificaterequests -o jsonpath='{.items[?(@.metadata.annotations.cert-manager\\.io/certificate-name==\"$name\")].spec.request}')\" ]"
  t "$(shown cert-manager get 1 NAMESPACE=default NAME=$name)"
  t "$(shown cert-manager get 2)"
  t "cp request.csr.pem ../requests/$name.csr.pem"
  kubectl get certificaterequests -o jsonpath="{.items[?(@.metadata.annotations.cert-manager\.io/certificate-name==\"$name\")].metadata.name}" >"$name.cr"
done
t "kubectl get certificate outside-intermediate -o jsonpath='{.status.nextPrivateKeySecretName}{\"\\n\"}'"

say "cert-manager: (a) a key made outside the cluster"
t 'openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -noenc -sha384 -subj "/CN=Example Outside Intermediate" -keyout outside-key.pem -out ../requests/outside-key.csr.pem'

# ---- ritueel ----

say "ritueel signs: two simulated root cards, test keys (go test -run TestTheWholeWayOfAnIntermediate ./internal/cli)"
gotest_env() { env GOCACHE=/var/tmp/go-build-shared GOPATH="${RITUEEL_GOPATH:-$work/gopath}" GOTOOLCHAIN=local GOFLAGS=-mod=readonly CGO_ENABLED=0 "$@"; }

# The test signs the requests and then waits, with its simulated cards, for the requests of the renewals. It runs beside this script.
gotest_env RITUEEL_WHOLE_WAY="$way" "$go" -C "$repo" test -p 2 -count=1 -timeout 40m -v -run '^TestTheWholeWayOfAnIntermediate$' ./internal/cli >"$run/go.log" 2>&1 &
gotest=$!
# A script that ends early tells the test to end, and waits for it.
end_all() {
  if [ -n "$gotest" ]; then
    : >"$way/stop"
    wait "$gotest" 2>/dev/null || true
    gotest=
  fi
  stop_all
}
trap end_all EXIT
while [ ! -e "$way/answered" ]; do
  kill -0 "$gotest" 2>/dev/null || { cat "$run/go.log" >&2; exit 1; }
  sleep 1
done
mkdir -p "$way/requests-renewal" "$way/leaves"
ls "$way/answers"
t "grep -F -e \"$(cat "$way/openbao.ski")\" ../ritueel.log" >/dev/null || { echo "ritueel does not show the identifier that OpenBao shows" >&2; exit 1; }
echo "ritueel shows the same key identifier as OpenBao: $(cat "$way/openbao.ski")" | tee -a "$log"

# The file that a person has: the certificates of the newest trust set.
bundle=$(find "$way/trust" -name '*ca-bundle.pem' | sort -V | tail -1)

# verify_below root intermediate leaf
verify_below() {
  t "openssl verify -x509_strict -purpose sslserver -no-CApath -no-CAstore -CAfile $1 -untrusted $2 $3"
}
refuse_below() {
  no "openssl verify -x509_strict -purpose sslserver -no-CApath -no-CAstore -CAfile $1 -untrusted $2 $3"
}

# ---- OpenBao installs ----

cd "$way/openbao"
cp "$bundle" root-certificate.pem
say "OpenBao: what is in the root file and in the answer"
t 'grep -c "BEGIN CERTIFICATE" root-certificate.pem ../answers/openbao.cert.pem'
t 'cp ../answers/openbao.cert.pem answer.cert.pem'
t 'openssl x509 -in answer.cert.pem -noout -subject -issuer -enddate -ext basicConstraints,keyUsage,extendedKeyUsage,nameConstraints'

say "OpenBao: the answer alone, as the guide shows it"
t "$(shown openbao install 0)"
t 'bao list pki/issuers'
t 'bao read -field=default pki/config/issuers; echo'
t 'bao read -field=ca_chain pki/cert/ca_chain | openssl crl2pkcs7 -nocrl -certfile /dev/stdin | openssl pkcs7 -print_certs -noout'
t 'bao write pki/roles/server allowed_domains=example.org allow_subdomains=true key_type=ec key_bits=384 client_flag=false ttl=240h'
t 'bao write -format=json pki/issue/server common_name=app.example.org >issued.json'
t 'bao write -field=certificate pki/issue/server common_name=app.example.org >leaf.pem'
t "sed -n 's/.*\"ca_chain\": \\[/ca_chain: [/p; s/.*\"issuing_ca\".*/issuing_ca: present/p' issued.json"
t 'grep -o "BEGIN CERTIFICATE" issued.json | wc -l'
verify_below root-certificate.pem answer.cert.pem leaf.pem
t 'openssl x509 -in leaf.pem -noout -subject -enddate -ext subjectAltName'

say "OpenBao: a name outside the limits"
t 'bao write pki/roles/any allow_any_name=true key_type=ec key_bits=384 client_flag=false ttl=240h'
printf '$ %s\n' 'bao write -field=certificate pki/issue/any common_name=app.example.net >outside.pem' | tee -a "$log"
if bao write -field=certificate pki/issue/any common_name=app.example.net >outside.pem 2>"$run/outside.err"; then
  echo "(OpenBao makes it)" | tee -a "$log"
  refuse_below root-certificate.pem answer.cert.pem outside.pem
else
  tee -a "$log" <"$run/outside.err"
  echo "(OpenBao refuses it itself)" | tee -a "$log"
fi

say "OpenBao: the next intermediate in the same place, a year later"
t 'cp ../answers/openbao-next.cert.pem answer.cert.pem'
t "$(shown openbao install 0) | tee imported.txt"
issuer_id=$(sed -n 's/^imported_issuers *\[\([0-9a-f-]*\)\]$/\1/p' imported.txt)
t 'bao write -field=certificate pki/issue/server common_name=app.example.org >leaf-before.pem'
t 'openssl x509 -in leaf-before.pem -noout -issuer'
t "$(shown openbao install 1 "ISSUER=$issuer_id")"
t 'bao write -field=certificate pki/issue/server common_name=app.example.org >leaf-after.pem'
t 'openssl x509 -in leaf-after.pem -noout -issuer'
verify_below root-certificate.pem answer.cert.pem leaf-after.pem

say "OpenBao: the answer and the root file together, in the second engine"
t 'cat ../answers/openbao-root.cert.pem root-certificate.pem >answer-with-root.pem'
t 'bao write pki2/intermediate/set-signed certificate=@answer-with-root.pem'
t 'bao list pki2/issuers'
t 'bao write pki2/roles/server allowed_domains=example.org allow_subdomains=true key_type=ec key_bits=384 client_flag=false ttl=240h'
t 'bao write -format=json pki2/issue/server common_name=app.example.org >issued2.json'
t 'grep -o "BEGIN CERTIFICATE" issued2.json | wc -l'
t 'bao read -field=ca_chain pki2/cert/ca_chain | openssl crl2pkcs7 -nocrl -certfile /dev/stdin | openssl pkcs7 -print_certs -noout'
t 'bao write -field=certificate pki2/issue/server common_name=app.example.org >leaf2.pem'
verify_below root-certificate.pem ../answers/openbao-root.cert.pem leaf2.pem

# ---- cert-manager installs ----

cd "$way/cluster"
cp "$bundle" ca-bundle.pem

say "which of the two roots signed an answer (the bundle holds both)"
t "awk '/BEGIN CERTIFICATE/{n++} {print >(\"root-\" n \".pem\")}' ca-bundle.pem"

# signer ANSWER: copies the one root of the bundle that signed it to root-certificate.pem.
signer() {
  local root
  for root in root-1.pem root-2.pem; do
    if openssl verify -no-CApath -no-CAstore -CAfile "$root" "$1" >/dev/null 2>&1; then
      t "openssl verify -no-CApath -no-CAstore -CAfile $root $1"
      t "cp $root root-certificate.pem"
      return 0
    fi
  done
  echo "no root of the bundle signed $1" >&2
  exit 1
}

# member NAME FILE: one step of a JSON patch that adds a member of the status from a file, as it stands inside the quoted patch.
# shellcheck disable=SC2016 # the text is for the shell that runs the patch
member() { printf '{"op":"add","path":"/status/%s","value":"'\''"$(base64 <%s | tr -d '\''\\n'\'')"'\''"},' "$1" "$2"; }

# give NAME ANSWER [MEMBER]: the answer goes into the status of the waiting CertificateRequest. The condition is added after those that are there:
# cert-manager's webhook refuses a change that takes the condition Approved away, and a merge patch would take it away. The webhook does not
# run here, because it listens on every address.
give() {
  local cr
  cr=$(cat "$1.cr")
  say "cert-manager: (b) give the answer back to $1"
  waitfor "kubectl wait --for=condition=Approved --timeout=1s certificaterequest/$cr"
  t "$(shown cert-manager install 0 NAMESPACE=default)"
  t "cp $2 answer.cert.pem"
  local command start="-p '["
  command=$(shown cert-manager install 1 NAMESPACE=default REQUEST="$cr")
  # With a third argument, the same patch adds the one root in status.ca too.
  [ -z "${3:-}" ] || command=${command/"$start"/"$start$3"}
  t "$command"
  waitfor "kubectl wait --for=condition=Ready --timeout=1s certificate/$1"
  t "kubectl get certificaterequest $cr -o jsonpath='{range .status.conditions[*]}{.type}={.status}{\"\\n\"}{end}'"
  t "kubectl get certificate $1 -o wide"
  t "kubectl get secret $1 -o jsonpath='{.data.tls\\.crt}' | base64 -d | grep -c 'BEGIN CERTIFICATE'"
}

# issuer NAME SECRET: an Issuer of the kind ca.
issuer() {
  cat >"$1-issuer.yaml" <<EOF
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: $1
  namespace: default
spec:
  ca:
    secretName: $2
EOF
  t "cat $1-issuer.yaml"
  t "kubectl apply -f $1-issuer.yaml"
  waitfor "kubectl wait --for=condition=Ready --timeout=1s issuer/$1"
  t "kubectl get issuers $1 -n default -o wide"
}

# leaf_file NAME ISSUER DNS-NAME [ADDRESS]: asks for a certificate for a server.
leaf_file() {
  local addresses=
  [ -z "${4:-}" ] || addresses="  ipAddresses: [$4]"$'\n'
  cat >"$1.yaml" <<EOF
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: $1
  namespace: default
spec:
  secretName: $1
  dnsNames: [$3]
${addresses}  duration: 240h
  usages: ["server auth"]
  privateKey: {algorithm: ECDSA, size: 384}
  issuerRef: {name: $2, kind: Issuer}
EOF
  t "cat $1.yaml"
  t "kubectl apply -f $1.yaml"
}

# leaf NAME ISSUER DNS-NAME [ADDRESS]: and its secret in files.
leaf() {
  leaf_file "$@"
  waitfor "kubectl wait --for=condition=Ready --timeout=1s certificate/$1"
  t "kubectl get secret $1 -o jsonpath='{.data.tls\\.crt}' | base64 -d >$1.tls.crt"
  t "kubectl get secret $1 -o jsonpath='{.data.ca\\.crt}' | base64 -d >$1.ca.crt"
  t "openssl crl2pkcs7 -nocrl -certfile $1.tls.crt | openssl pkcs7 -print_certs -noout"
  t "openssl crl2pkcs7 -nocrl -certfile $1.ca.crt | openssl pkcs7 -print_certs -noout"
}

signer ../answers/outside-intermediate.cert.pem
give outside-intermediate ../answers/outside-intermediate.cert.pem
t 'kubectl auth can-i patch certificaterequests --subresource=status'
t "$(shown cert-manager install 2 ISSUER=inside NAMESPACE=default NAME=outside-intermediate)"
waitfor "kubectl wait --for=condition=Ready --timeout=1s issuer/inside"
t "$(shown cert-manager install 3 ISSUER=inside NAMESPACE=default)"
leaf app inside app.example.org
verify_below ca-bundle.pem app.tls.crt app.tls.crt
verify_below root-certificate.pem app.tls.crt app.tls.crt
leaf stranger inside app.example.net
refuse_below ca-bundle.pem stranger.tls.crt stranger.tls.crt

say "cert-manager: (b) the same with the one root that signed, in status.ca"
signer ../answers/chain-intermediate.cert.pem
give chain-intermediate ../answers/chain-intermediate.cert.pem "$(member ca root-certificate.pem)"
issuer chained chain-intermediate
leaf app-chained chained app.example.org
verify_below app-chained.ca.crt app-chained.tls.crt app-chained.tls.crt

say "cert-manager: (a) the answer and the key made outside, in a secret for a CA issuer"
t 'cp ../answers/outside-key.cert.pem tls.crt'
t 'kubectl create secret tls outside-key -n default --cert=tls.crt --key=outside-key.pem'
issuer by-hand outside-key
leaf app-by-hand by-hand app.example.org
verify_below ca-bundle.pem app-by-hand.tls.crt app-by-hand.tls.crt

say "cert-manager: (a) with the whole bundle of both roots after the answer: it must not work"
t 'cat ../answers/outside-key.cert.pem ca-bundle.pem >tls-with-bundle.crt'
t 'kubectl create secret tls with-bundle -n default --cert=tls-with-bundle.crt --key=outside-key.pem'
issuer by-bundle with-bundle
leaf_file app-by-bundle by-bundle app.example.org
waitfor "grep 'resource_name=\"app-by-bundle-1\"' $run/controller.log | grep -q 'certificate chain is malformed'"
sleep 2
t 'kubectl get certificate app-by-bundle -o wide'
t "kubectl get certificaterequest app-by-bundle-1 -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].message}{\"\\n\"}'"

say "cert-manager: a ClusterIssuer reads the secret from the namespace of --cluster-resource-namespace (here: default)"
cat >cluster-issuer.yaml <<EOF
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: everywhere
spec:
  ca:
    secretName: outside-intermediate
EOF
t "cat cluster-issuer.yaml"
t "kubectl apply -f cluster-issuer.yaml"
waitfor "kubectl wait --for=condition=Ready --timeout=1s clusterissuer/everywhere"
leaf_file app-everywhere everywhere app.example.org
t "sed -i 's/kind: Issuer}/kind: ClusterIssuer}/' app-everywhere.yaml && kubectl apply -f app-everywhere.yaml"
waitfor "kubectl wait --for=condition=Ready --timeout=1s certificate/app-everywhere"
t 'kubectl get certificate app-everywhere -o wide'

say "cert-manager: (b) a renewal that is due while nothing serves the issuer"
t "kubectl get certificate outside-intermediate -o jsonpath='notAfter {.status.notAfter}, renewalTime {.status.renewalTime}{\"\\n\"}'"
t "kubectl get secret outside-intermediate -o jsonpath='{.data.tls\\.crt}' >before.b64"
# cert-manager does this by itself on the day of renewalTime. Here the same condition is set by hand, as `cmctl renew` does.
t "kubectl patch certificate outside-intermediate --subresource=status --type=merge -p '{\"status\":{\"conditions\":[{\"type\":\"Issuing\",\"status\":\"True\",\"reason\":\"ManuallyTriggered\",\"message\":\"renewal by hand\"}]}}'"
waitfor "kubectl get certificaterequest outside-intermediate-2"
sleep 3
t 'kubectl get certificaterequests -o wide'
t "kubectl get certificate outside-intermediate -o wide"
t "kubectl get secret outside-intermediate -o jsonpath='{.data.tls\\.crt}' | cmp - before.b64 && echo the secret is unchanged"
leaf app-meanwhile inside meanwhile.example.org

# ---- the renewals over the same key ----

# cert-manager's new request waits. The guide's Certificate says rotationPolicy Never, so the request has the key of the first one.
say "cert-manager: the request of the renewal has the same key"
spki() { openssl req -in "$1" -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256; }
# cert-manager removes the request of before (revisionHistoryLimit), so the first one is read from the file that ritueel signed.
t "kubectl get certificaterequest outside-intermediate-2 -o jsonpath='{.spec.request}' | base64 -d >request-2.csr.pem"
[ "$(spki ../requests/outside-intermediate.csr.pem)" = "$(spki request-2.csr.pem)" ] || { echo "cert-manager made a new key for the renewal" >&2; exit 1; }
spki request-2.csr.pem | tee -a "$log"
t 'cp request-2.csr.pem ../requests-renewal/outside-intermediate.csr.pem'

cd "$way/openbao"
say "OpenBao: a new request over the key of the first intermediate"
t 'bao write -field=csr pki/intermediate/generate/existing common_name="Example Secrets Intermediate" key_ref=secrets-2026 >../requests-renewal/openbao.csr.pem'

say "ritueel signs the renewals"
: >"$way/renewals.ready"
wait "$gotest" || { gotest=; cat "$run/go.log" >&2; exit 1; }
gotest=
tee -a "$log" <"$run/go.log"
ls "$way/answers"

say "OpenBao: the renewed intermediate is installed, as the guide shows it"
t 'cp ../answers/openbao-renewed.cert.pem answer.cert.pem'
t 'openssl x509 -in answer.cert.pem -noout -subject -issuer -enddate -ext basicConstraints,nameConstraints'
# the root that signed this one may be the other of the two
for root in "$way"/trust/*ca-bundle.pem; do
  awk '/BEGIN CERTIFICATE/{n++} {print >("renewal-root-" n ".pem")}' "$root"
  for one in renewal-root-1.pem renewal-root-2.pem; do
    openssl verify -no-CApath -no-CAstore -CAfile "$one" answer.cert.pem >/dev/null 2>&1 && cp "$one" root-certificate.pem
  done
done
t 'openssl verify -x509_strict -no-CApath -no-CAstore -CAfile root-certificate.pem answer.cert.pem'
t "$(shown openbao install 0) | tee imported.txt"
issuer_id=$(sed -n 's/^imported_issuers *\[\([0-9a-f-]*\)\]$/\1/p' imported.txt)
t "$(shown openbao install 1 "ISSUER=$issuer_id")"

# chain NAME LEAF INTERMEDIATE ROOT: the files that the check with Go reads.
chain() { cat "$2" <(echo) "$3" >"$way/leaves/$1.chain.pem" && cp "$4" "$way/leaves/$1.root.pem"; }

say "OpenBao: certificates for addresses inside and outside the range 192.0.2.0/24"
t 'bao write -field=certificate pki/issue/server common_name=app.example.org ip_sans=192.0.2.7 >leaf-inside.pem'
t 'openssl x509 -in leaf-inside.pem -noout -issuer -ext subjectAltName'
verify_below root-certificate.pem answer.cert.pem leaf-inside.pem
chain inside-openbao leaf-inside.pem answer.cert.pem root-certificate.pem
printf '$ %s\n' 'bao write -field=certificate pki/issue/server common_name=app.example.org ip_sans=198.51.100.7 >leaf-outside.pem' | tee -a "$log"
if bao write -field=certificate pki/issue/server common_name=app.example.org ip_sans=198.51.100.7 >leaf-outside.pem 2>"$run/outside.err"; then
  echo "(OpenBao makes it)" | tee -a "$log"
  refuse_below root-certificate.pem answer.cert.pem leaf-outside.pem
  chain outside-openbao leaf-outside.pem answer.cert.pem root-certificate.pem
else
  tee -a "$log" <"$run/outside.err"
  echo "(OpenBao refuses it itself)" | tee -a "$log"
fi

cd "$way/cluster"
for root in "$way"/trust/*ca-bundle.pem; do
  awk '/BEGIN CERTIFICATE/{n++} {print >("renewal-root-" n ".pem")}' "$root"
  for one in renewal-root-1.pem renewal-root-2.pem; do
    openssl verify -no-CApath -no-CAstore -CAfile "$one" ../answers/outside-intermediate-renewed.cert.pem >/dev/null 2>&1 && cp "$one" root-certificate.pem
  done
done
echo outside-intermediate-2 >outside-intermediate.cr
give outside-intermediate ../answers/outside-intermediate-renewed.cert.pem
waitfor "[ \"\$(kubectl get secret outside-intermediate -o jsonpath='{.data.tls\\.crt}')\" != \"\$(cat before.b64)\" ]"
t "kubectl get secret outside-intermediate -o jsonpath='{.data.tls\\.crt}' | base64 -d >renewed.tls.crt"
t 'openssl x509 -in renewed.tls.crt -noout -serial -enddate -ext nameConstraints'
[ "$(openssl x509 -in renewed.tls.crt -noout -serial)" = "$(openssl x509 -in answer.cert.pem -noout -serial)" ] ||
  { echo "the secret does not hold the renewed certificate" >&2; exit 1; }

say "cert-manager: certificates for addresses inside and outside the range 192.0.2.0/24, below the renewed intermediate"
leaf app-inside inside app.example.org 192.0.2.7
verify_below root-certificate.pem app-inside.tls.crt app-inside.tls.crt
chain inside-cert-manager app-inside.tls.crt /dev/null root-certificate.pem
leaf app-outside inside app.example.org 198.51.100.7
refuse_below root-certificate.pem app-outside.tls.crt app-outside.tls.crt
chain outside-cert-manager app-outside.tls.crt /dev/null root-certificate.pem

say "the same certificates for addresses, checked by Go"
gotest_env RITUEEL_WHOLE_WAY_LEAVES="$way/leaves" "$go" -C "$repo" test -p 2 -count=1 -v -run '^TestTheLeavesOfTheWholeWay$' ./internal/cli 2>&1 | tee -a "$log"

stop_all
echo "all commands and their output: $log"
