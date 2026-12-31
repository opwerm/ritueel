# Sign an intermediate

## In short

| | |
|---|---|
| You get | A certificate for a key that a service keeps. The service then makes its own certificates. |
| You need | A certificate root, one of its root cards, and a request file. |
| Time | Not measured. |
| Afterwards | Give the service its certificate. It is valid for 13 months. |

ritueel never makes or holds the key of the service.

## Where is this?

| Where | How |
|---|---|
| In the app | "Sign an intermediate" <span data-until="next-release">Not in 0.2.0.</span> |
| One command | `ritueel keys sign intermediate` <span data-until="next-release">Not in 0.2.0.</span> |
| The full way | `ritueel apply` <span data-until="next-release">Not in 0.2.0.</span> |
| Try it | [With made-up cards](/try/) |

ritueel is early: an unsigned pre-release for Linux, reviewed by nobody outside. The app and `ritueel keys sign intermediate` sign with test keys on test cards only. Signing was tried with simulated cards only, not with a real card.

| Your request | Signing it |
|---|---|
| With a proof file | Built <span data-until="next-release">Not in 0.2.0.</span> |
| Plain, from OpenBao or cert-manager | Built <span data-until="next-release">Not in 0.2.0.</span> |

A second certificate for a service that has one already (a renewal) is **Not in this version**.

<div data-switches></div>

<div data-place="cards">

Make your root first: [Make a certificate root](make-a-certificate-root.md). `ROOT` below is its folder.

## Make the request

The key stays where it is made. It must be ECDSA P-384. `NAME` is your short name for the service. Put your own words where you see capitals. Pick your case.

## From OpenBao

OpenBao writes a plain request: it has no proof. `pki` is the place of the intermediate in OpenBao. Yours may have another name.

```sh
bao secrets enable pki
bao write -field=csr pki/intermediate/generate/internal common_name="NAME" key_name=KEYNAME key_type=ec key_bits=384 >request.csr.pem
bao read -field=subject_key_id pki/key/KEYNAME
```

- The first line is for a new place only.
- `KEYNAME` is a name for the key that is not in use there.
- Without the key type OpenBao makes an RSA key, which ritueel refuses.
- The last command shows the **identifier** of the key. Write it down.

## From cert-manager

cert-manager makes the key and the request in the cluster, and the key stays there. Ask for a CA certificate from an issuer that nothing serves. cert-manager then waits. `NAMESPACE` is the namespace of your Issuer.

```yaml
# intermediate.yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: NAME
  namespace: NAMESPACE
spec:
  isCA: true
  commonName: NAME
  secretName: NAME
  issuerRef:
    name: outside
    kind: Issuer
    group: ritueel.id
  privateKey:
    algorithm: ECDSA
    size: 384
```

```sh
kubectl apply -f intermediate.yaml
kubectl get certificaterequests -n NAMESPACE -o jsonpath="{.items[?(@.metadata.annotations.cert-manager\.io/certificate-name==\"NAME\")].spec.request}" | base64 -d >request.csr.pem
openssl req -in request.csr.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256
```

The last command shows the **fingerprint** of the key. Write it down. Without `privateKey`, cert-manager makes an RSA key, which ritueel refuses.

## From a key of your own

A system that can prove where its key lives sends two files: `NAME.csr.pem` and `NAME.proof.json`. The [hand-off contract](../reference/hand-off-contract.md) says what goes in each. Its request states the names and the use itself. The app shows the commands for sluis. They were not tried with the real program.

## From a cloud key service

A key in AWS KMS has a proof like any other. Reading such a key reads your AWS account. <span data-until="next-release">Not in 0.2.0.</span> It was never run against the real service.

## Sign it

<div data-way="app">

## In the app

<span data-until="next-release">Not in 0.2.0.</span>

<!-- picture: walk-sign 10-compare | Compare the fingerprint before the root signs. -->

**What to prepare:** the request file, named after the service (`NAME.csr.pem`), and its proof file if there is one. One root card and its PIN. For a plain request, the names that the service may sign for. The app signs with the certificate root that it or `ritueel keys make root` made. It asks for test keys on test cards only.

**What happens:**

1. You press "Sign an intermediate". You say which program holds the key: sluis, OpenBao or cert-manager. The app marks all three "Not tried yet".
2. The app shows how to get the request. Then you open the file.
3. For a plain request you set the limits: the names, and servers, clients or both.
4. You compare the fingerprint with the one that you wrote down.
5. The root signs: one root card, its PIN and four touches.
6. You save the answer. The app shows how to install it.
7. You put the card back.

For cert-manager, use the steps on this page to make the request and to install the answer. The app shows shorter ones.

**Afterwards:** take the answer to the service.

**When it stops:** if the fingerprint differs, nothing is signed. Make a new request and compare again.

</div>

<div data-way="cli">

## On the command line

The guided command asks one thing at a time. It does the same as the app, with test keys on test cards only. <span data-until="next-release">Not in 0.2.0.</span>

```sh
ritueel keys sign intermediate
```

The other way is by hand, with `apply`. <span data-until="next-release">Not in 0.2.0.</span>

**For a plain request:**

1. Copy `request.csr.pem` to `ROOT/requests/NAME/NAME.csr.pem`.
2. Say what the service may sign for. This example is for server certificates. `certificates_for` may also be `clients` or `both`.

   ```yaml
   # ROOT/want/delegations/NAME.yaml
   version: 1
   type: x509-intermediate
   root: x509
   plain_request: true
   certificates_for: servers
   permitted_dns_names: [example.org]
   ```

**For a request with a proof:**

1. Put both files into `ROOT/requests/NAME/`.
2. Say what the service may sign for. The root file is the one of your certificate root.

   ```yaml
   # ROOT/want/delegations/NAME.yaml
   version: 1
   type: x509-intermediate
   root: x509
   permitted_dns_names: [example.org]
   ```

3. Check the request. You see nine checks. It signs nothing and writes nothing.

   ```sh
   ritueel --dir ROOT check request NAME --delegation NAME
   ```

The policy in `ROOT/ritueel.yaml` must allow the place that the proof names.

**Then sign:**

1. **Read the plan.** You see the names, the end date and the touches. For a plain request you see the fingerprint and the identifier of the key.

   ```sh
   ritueel --dir ROOT apply --plan-only
   ```

2. **Compare** the key in the plan with what you wrote down. If one character differs, do not say yes.

3. **Sign.** One root card. Type the first eight characters of the plan and its PIN. Touch it four times for a certificate root, five times for a company root with a GPG key for releases. The same plan renews the root.

   ```sh
   ritueel --dir ROOT apply
   ```

4. **Take the answer** from `ROOT/requests/NAME/`: `NAME.cert.pem`, and `NAME.result.json` for a request with a proof.

5. **Check.** `check history` has no finding.

   ```sh
   ritueel --dir ROOT check history
   ```

One run signs one intermediate. Run `apply` again for the next one.

</div>

</div>

<div data-place="cloud">

## A root key in a cloud key service

For a company root in AWS KMS, `apply` signs from both kinds of request. It was never run against the real AWS KMS, so try it in a test account first. <span data-until="next-release">Not in 0.2.0.</span> Prepare the roles first: [Prepare the cloud root](prepare-the-cloud-root.md).

```sh
ritueel --dir ROOT apply --ceremony-profile NAME
```

Signing with a root in a cloud key service in the app, or with `ritueel keys sign intermediate`, is **Not in this version**.

</div>

<div data-place="file">

## A root key in a locked file

Signing under a real root in a locked file is **Not in this version**.

</div>

## Give the service its certificate

Copy the answer, `NAME.cert.pem`, to the machine where you use the service, as `answer.cert.pem`. A service with a proof installs it with its own tool.

Your root certificate file is the `ca-bundle.pem` in the newest folder of `ROOT/trust/`. Give it to every machine that must trust these certificates.

## Give it to OpenBao

```sh
bao write pki/intermediate/set-signed certificate=@answer.cert.pem
```

The answer alone is enough: OpenBao does not need your root certificate here. If an intermediate stood in this place before, OpenBao goes on signing with the old one. Make the new one the default. `ISSUER` is the identifier in the line of the imported issuers that the first command printed.

```sh
bao write pki/config/issuers default=ISSUER
```

## Give it to cert-manager

1. Find the name of the waiting request. That is `REQUEST`.

   ```sh
   kubectl get certificaterequests -n NAMESPACE
   ```

2. Give it the answer. You need the right to patch the status of a request.

   ```sh
   kubectl patch certificaterequest REQUEST -n NAMESPACE --subresource=status --type=json -p '[{"op":"add","path":"/status/certificate","value":"'"$(base64 <answer.cert.pem | tr -d '\n')"'"},{"op":"add","path":"/status/conditions/-","value":{"type":"Ready","status":"True","reason":"Issued","message":"signed with ritueel"}}]'
   ```

3. cert-manager puts the certificate and the key into the secret `NAME`. Make an Issuer that reads it. Here `ISSUER` is the name of your Issuer.

   ```yaml
   # issuer.yaml
   apiVersion: cert-manager.io/v1
   kind: Issuer
   metadata:
     name: ISSUER
     namespace: NAMESPACE
   spec:
     ca:
       secretName: NAME
   ```

   ```sh
   kubectl apply -f issuer.yaml
   kubectl get issuers ISSUER -n NAMESPACE -o wide
   ```

Do not add your root certificate file after the answer: it holds both roots, and then the Issuer says it is ready but signs nothing. The file `ca.crt` that cert-manager writes holds the intermediate, not your root.

A ClusterIssuer reads the secret from the namespace `cert-manager`, unless yours is set up otherwise. Then use that namespace in every step.

## Next year

cert-manager cannot renew this certificate by itself. It sets its renewal time at about nine months. Then it makes a new request and waits, while the old certificate goes on working.

A root signs one key once. Renewing an intermediate over the same key is **Not in this version**. Make a new key and a new request, and give it a new name, for example `NAME-2027`. ritueel treats it as a new service.

By default cert-manager makes a new key each time, which is what you want here. With `rotationPolicy: Never` under `privateKey`, it keeps the old key, and ritueel refuses the request. We read this in the cert-manager 1.22.0 source: not tried. A second request from OpenBao was not tried either.

## What the certificates below may be

Your service makes these leaf certificates, not ritueel. In a cluster that is cert-manager's job.

| The intermediate fixes | So a leaf |
|---|---|
| An end after 13 months | Cannot outlive it |
| The permitted names | Has names inside them |
| No CA below it | Is no CA |
| Servers, clients or both | Is for those uses only |

Your choice: P-256 or P-384 keys, lifetimes of days and not years, and every name in the subject alternative name. [More advice on leaf keys](leaf-keys.md).

## If it stops

A plan that stopped may leave an answer file in `ROOT/requests/NAME/`. It is no answer: take it out. Then close the plan and run it again.

```sh
ritueel --dir ROOT status
ritueel --dir ROOT close CEREMONY --reason "why"
```

| What you see | Help |
|---|---|
| The request did not pass a check. | [file-refused](../help.md#file-refused) |
| The touch came too late. | [touch-late](../help.md#touch-late) |
| A card was unplugged. | [card-unplugged](../help.md#card-unplugged) |
| Wrong PIN. | [pin-wrong](../help.md#pin-wrong) |
| A plan is open. | [plan-open](../help.md#plan-open) |

## Sources

- Signing from a request with a proof: tests with simulated cards and test keys only. Not in a release. No real card.
- Plain requests, from the request to a server certificate: [run on 2026-12-30](../research/an-intermediate-with-openbao-and-cert-manager-2026-12-30.md) with OpenBao 2.7.3 and cert-manager 1.22.0. Test keys, simulated cards, no real cluster with nodes, and cert-manager's webhook did not run. ritueel ran inside its own test, not as a released program.
- The app and `ritueel keys sign intermediate`: tested on simulated cards only. They mark sluis, OpenBao and cert-manager as not tried.
- Not tried: AWS KMS, a real root, another card model.
- The rules: records [0007](../decisions/0007-changing-and-losing-a-root.md), [0022](../decisions/0022-the-commands-follow-the-goals.md) and [0024](../decisions/0024-ritueel-also-signs-a-plain-request.md).

Checked against the repository: 2026-12-31.
