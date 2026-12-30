---
title: An intermediate signed by ritueel worked in OpenBao 2.7.3 and in cert-manager 1.22.0, from the request to a server certificate (2026-12-30)
description: The whole way of a plain request with the real programs, which commands worked, and which instructions were wrong.
sidebar:
  order: 28
---

## Question

Can a person go the whole way with OpenBao or cert-manager: make the request, have ritueel sign it, install the answer, make a certificate for a server below it, and verify the chain against the root ([record 0024](../decisions/0024-ritueel-also-signs-a-plain-request.md), rules 12 and 15)? Does OpenBao want the root certificate in the same file? Which of two ways with cert-manager should a person be shown?

## When

2026-12-30, between about 20:20 and 21:10 UTC.

## Verdict

**Yes for both programs, with test keys and simulated root cards. OpenBao needs no root certificate in the file. For cert-manager the shown way is a `Certificate` with `isCA: true` that waits, whose `CertificateRequest` gets the answer: the key never leaves the cluster.** A certificate for a name outside the limits was made by both programs and refused by OpenSSL.

Parts of the instructions that ritueel showed were wrong or missing:

- "Your root certificate may follow it" (cert-manager, `tls.crt`): the file of a person holds **both** roots, and with both after the intermediate the Issuer says it is ready and then signs nothing: `certificate chain is malformed or broken`.
- "Make a key with the tool that your team uses": cert-manager makes the key and the request itself.
- OpenBao signs on with the **old** intermediate after `set-signed` of a new one in the same place, until the new one is made the default.
- There was no command to see the key identifier in OpenBao.

The corrected instructions are the ones that ran (`internal/guide/requests.go`).

## Method

| What | Version |
|---|---|
| OpenBao | 2.7.3, development mode, in memory |
| cert-manager | 1.22.0, commit `33474b71`, its controller built from source, feature gate `NameConstraints` on |
| Kubernetes API server and `kubectl` | 1.37.4 |
| OpenSSL | 3.5.9 |
| Go | 1.27.4 |
| ritueel | commit `cbdd611c` and the changes of this page |
| nixpkgs | revision `23bf3288` |

`bash tools/plainrequests/whole.sh WORK-FOLDER` runs all of it. It starts the servers as plain processes on 127.0.0.1, reads the commands of the guide from `ui/src/guide/lists.json`, fills in the words in capitals, runs them, and stops the processes that it started. Every command and its output go into one file.

ritueel's part is `TestTheWholeWayOfAnIntermediate` in `internal/cli`: the birth of a company's root on two **simulated** root cards with test keys, then `ritueel apply` for each request in the process of the test, at the clock of the computer. The wanted file of each service allows a plain request, for servers, under `example.org`. The released program and a card were not used.

### The commands of OpenBao

The request, and the identifier of its key:

```sh
bao secrets enable pki
bao write -field=csr pki/intermediate/generate/internal common_name="NAME" key_name=KEYNAME key_type=ec key_bits=384 >request.csr.pem
bao read -field=subject_key_id pki/key/KEYNAME
```

ritueel showed the same 20 octets in its plan. The answer:

```sh
bao write pki/intermediate/set-signed certificate=@answer.cert.pem
bao write pki/config/issuers default=ISSUER   # only where an intermediate stood there before
```

To make a certificate and check it (the roles are the person's own):

```sh
bao write pki/roles/server allowed_domains=example.org allow_subdomains=true key_type=ec key_bits=384 client_flag=false ttl=240h
bao write -field=certificate pki/issue/server common_name=app.example.org >leaf.pem
openssl verify -x509_strict -purpose sslserver -no-CApath -no-CAstore -CAfile root-certificate.pem -untrusted answer.cert.pem leaf.pem
bao write pki/roles/any allow_any_name=true key_type=ec key_bits=384 client_flag=false ttl=240h
bao write -field=certificate pki/issue/any common_name=app.example.net >outside.pem
openssl verify -x509_strict -purpose sslserver -no-CApath -no-CAstore -CAfile root-certificate.pem -untrusted answer.cert.pem outside.pem
```

`root-certificate.pem` is `ca-bundle.pem` of the newest trust set.

### The commands of cert-manager

The request:

```sh
echo '{"apiVersion":"cert-manager.io/v1","kind":"Certificate","metadata":{"name":"NAME","namespace":"NAMESPACE"},"spec":{"isCA":true,"commonName":"NAME","secretName":"NAME","issuerRef":{"name":"outside","kind":"Issuer","group":"ritueel.id"},"privateKey":{"algorithm":"ECDSA","size":384}}}' | kubectl apply -f -
kubectl get certificaterequests -n NAMESPACE -o jsonpath="{.items[?(@.metadata.annotations.cert-manager\.io/certificate-name==\"NAME\")].spec.request}" | base64 -d >request.csr.pem
openssl req -in request.csr.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256
```

The answer:

```sh
kubectl get certificaterequests -n NAMESPACE
kubectl patch certificaterequest REQUEST -n NAMESPACE --subresource=status --type=json -p '[{"op":"add","path":"/status/certificate","value":"'"$(base64 <answer.cert.pem | tr -d '\n')"'"},{"op":"add","path":"/status/conditions/-","value":{"type":"Ready","status":"True","reason":"Issued","message":"signed with ritueel"}}]'
echo '{"apiVersion":"cert-manager.io/v1","kind":"Issuer","metadata":{"name":"ISSUER","namespace":"NAMESPACE"},"spec":{"ca":{"secretName":"NAME"}}}' | kubectl apply -f -
kubectl get issuers ISSUER -n NAMESPACE -o wide
```

Then a `Certificate` for `app.example.org` and one for `app.example.net` from that Issuer, their `tls.crt` taken from the secrets, and the same `openssl verify` with `-untrusted` the `tls.crt`.

The other way, a key made outside:

```sh
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -noenc -sha384 -subj "/CN=NAME" -keyout outside-key.pem -out request.csr.pem
kubectl create secret tls NAME -n NAMESPACE --cert=tls.crt --key=outside-key.pem   # tls.crt is the answer
```

## What the setup over- and under-counts

- **No cluster.** There is no node, no container and no other controller of Kubernetes. A real cluster has its own rights and admission rules, which can refuse more.
- **No webhook of cert-manager.** It listens on every address of the computer, so the script does not start it. A real cluster checks more. Its rule that the condition `Approved` may not be changed was read in the source (`internal/apis/certmanager/validation/certificaterequest.go`), not run: a `merge` patch of the status, which worked here, takes the condition away, so the shown patch adds to the list instead. `kubectl get` showed `Approved=True` and `Ready=True` afterwards.
- **The rights are those of an administrator.** The person needs to patch `certificaterequests/status`, which many people in a company may not.
- **OpenBao in development mode**, with its root token.
- **Simulated cards, test keys**, ritueel run inside its own test.

## Numbers

| What was tried | Result |
|---|---|
| OpenBao, `set-signed` with the answer alone | Imported; a server certificate verified against the root file |
| OpenBao, answer and `ca-bundle.pem` in one file | Imported as three issuers, two without a key; its `ca_chain` holds the intermediate and its root; a server certificate verified |
| OpenBao, a role that allows any name | Made `app.example.net`; OpenSSL: `permitted subtree violation` |
| OpenBao, a second intermediate in the same place | Signed on with the old one; with the new one after `pki/config/issuers` |
| cert-manager, the answer in `status.certificate` alone | Secret made, Issuer ready, server certificate verified; `ca.crt` of that certificate holds the intermediate |
| cert-manager, also the one signing root in `status.ca` | Works; `ca.crt` holds the root |
| cert-manager, the whole bundle in `status.ca` or after the answer in `tls.crt` | Issuer ready, every certificate fails: `certificate chain is malformed or broken` |
| cert-manager, a `ClusterIssuer` over the same secret | Works, with the secret in the namespace of `--cluster-resource-namespace` |
| cert-manager, `app.example.net` | Made; OpenSSL: `permitted subtree violation` |
| cert-manager, a key made outside, in a secret | Works |
| cert-manager, renewal of the intermediate, set off by hand | A new request with a new key waits; the secret and the Issuer go on as before |

The roots of the bundle signed in turns, A and B, one card each time. A person who needs the one root of an answer finds it with `openssl verify -CAfile` on each certificate of the bundle.

cert-manager gave the signed intermediate of 13 months the renewal time of about nine months after.

## Which way for cert-manager

| | The waiting `CertificateRequest` | A key made outside |
|---|---|---|
| Where the key is | Made and kept in the cluster | On a person's computer, then in the cluster |
| Commands for a person | 7, all above | 4 |
| Rights in the cluster | Patch the status of a request | Make a secret |
| Next year | cert-manager makes a new request and waits | The person starts again |

The first is the shown way: the key is never in a file of a person.

## Roads not taken

- **The webhook in the run.** It would listen on every address.
- **A cluster with nodes** (kind, k3s). Nothing was installed on the computer, and the earlier record of the requests used no cluster either.
- **`kubectl patch --type=merge`** as the shown command. Shorter, and it worked without the webhook, but it takes `Approved` away.
- **`status.ca` in the shown way.** The person would first have to cut the one root out of the bundle.

## Open questions

1. **ritueel cannot renew an intermediate.** For the same name it says that a later version builds it, so next year's request is signed as a new service. (a) Build the renewal (recommended: record 0024 allows three years for one key, and cert-manager makes a new key each time, which asks for its own rule). (b) Keep it and say it in the steps, as now.
2. **The root file of a person holds both roots.** (a) Also write the certificate of each root alone into the trust set, or give with the answer the root that signed it (recommended). (b) Leave it, as the shown steps do not need it.
3. **sluis was not tried.** Its mark stays.
4. **The written guide** "Sign an intermediate" (another branch) says that no install command was tried, and that a CA issuer wants the whole chain in `tls.crt`. Both need the commands of this page.

## Changes made

Processes on 127.0.0.1 only, each stopped by its process id at the end of its run; their data removed. Nix packages fetched into the store. Nothing installed, no account, no device.

## Raw logs

`run.*/way/commands.log` in the work folder of the script, on the computer that ran it. It is not kept in the repository.
