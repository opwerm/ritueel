# Sign an intermediate

## In short

| | |
|---|---|
| You get | A certificate for a key that a service keeps. The service then makes its own certificates. |
| You need | A certificate root, one of its root cards, and a request file. |
| Time | Not measured. |
| Afterwards | Give the service its certificate. Sign again each year. |

ritueel never makes or holds the key of the service.

## Where is this?

| Where | How |
|---|---|
| In the app <b data-until="app">Not built</b> | "Sign an intermediate" |
| One command <b data-until="goal-commands">Not built</b> | `ritueel keys sign intermediate` |
| Try it | [With made-up cards](/try/) |

ritueel is early: an unsigned pre-release for Linux, reviewed by nobody outside. **No release signs an intermediate yet** <b data-until="intermediate">Not built</b>. You can prepare the request today, and check a request that has a proof.

| Your request | Signing it |
|---|---|
| With a proof file | <b data-until="intermediate">Not built</b>, tried with simulated cards only |
| Plain, from OpenBao or cert-manager | <b data-until="plain-request">Not built</b> |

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

## Put a plain request in place <b data-until="plain-request">Not built</b>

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

Before the root signs, compare the key in the plan with what you wrote down. The plan shows the fingerprint and the identifier. If one character differs, do not say yes.

## From a key of your own

A system that can prove where its key lives sends two files: `NAME.csr.pem` and `NAME.proof.json`. The [hand-off contract](../reference/hand-off-contract.md) says what goes in each. Its request states the names and the use itself.

1. **Put the files in place:** both into `ROOT/requests/NAME/`.

2. **Say what the service may sign for.** The root file is the one of your certificate root.

   ```yaml
   # ROOT/want/delegations/NAME.yaml
   version: 1
   type: x509-intermediate
   root: x509
   permitted_dns_names: [example.org]
   ```

3. **Check the request.** You see nine checks. It signs nothing and writes nothing.

   ```sh
   ritueel --dir ROOT check request NAME --delegation NAME
   ```

The policy in `ROOT/ritueel.yaml` must allow the place that the proof names.

## From a cloud key service

A key in AWS KMS has a proof like any other. ritueel 0.2.0 cannot read such a key, so the check stops. Reading it is <b data-until="cloud-check">Not built</b>, and was never run against the real service.

## Sign it

<div data-way="app">

## In the app <b data-until="app">Not built</b>

<!-- picture: walk-sign 10-compare | Compare the fingerprint before the root signs. -->

**What to prepare:** the request file, one root card and its PIN. For a plain request, the names that the service may sign for.

**What happens:** ritueel shows the fingerprint of the key. You compare it with what the service shows. Then you read the plan and say yes.

**Afterwards:** take the certificate to the service, and the card back to its place.

**When it stops:** a "no" to the fingerprint signs nothing. Make a new request and compare again.

</div>

<div data-way="cli">

## On the command line <b data-until="intermediate">Not built</b>

These steps do not sign an intermediate yet. Until then, `apply` does only what else is due.

1. **Read the plan.** You see the names, the end date and five touches.

   ```sh
   ritueel --dir ROOT apply --plan-only
   ```

2. **Sign.** One root card. Type the first eight characters of the plan, its PIN, and touch it five times. The same plan renews the root.

   ```sh
   ritueel --dir ROOT apply
   ```

3. **Take the answer** from `ROOT/requests/NAME/`: `NAME.cert.pem`, and `NAME.result.json` for a request with a proof.

4. **Check.** `check history` has no finding.

   ```sh
   ritueel --dir ROOT check history
   ```

</div>

</div>

<div data-place="cloud">

## A root key in a cloud key service

Signing under a root in a cloud key service is **Not built**.

</div>

<div data-place="file">

## A root key in a locked file

Signing under a real root in a locked file is **Not built**.

</div>

## Give the service its certificate

Copy the answer, `NAME.cert.pem`, to the machine where you use the service, as `answer.cert.pem`. A service with a proof installs it with its own tool.

Your root certificate file is the `ca-bundle.pem` in the newest folder of `ROOT/trust/`. Give it to every machine that must trust these certificates.

## Give it to OpenBao <b data-until="plain-request">Not built</b>

```sh
bao write pki/intermediate/set-signed certificate=@answer.cert.pem
```

The answer alone is enough: OpenBao does not need your root certificate here. If an intermediate stood in this place before, OpenBao goes on signing with the old one. Make the new one the default. `ISSUER` is the identifier in the line of the imported issuers that the first command printed.

```sh
bao write pki/config/issuers default=ISSUER
```

## Give it to cert-manager <b data-until="plain-request">Not built</b>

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

- **The same key.** A new request for the same key goes into a new folder, for example `ROOT/requests/NAME-2027/NAME-2027.csr.pem`. The wanted file stays. ritueel signs a plain key for at most three years. <b data-until="intermediate">Not built</b>
- **A new key.** Declare a new delegation with a new name.

By default cert-manager makes a new key each time. With `rotationPolicy: Never` under `privateKey`, it makes the next request with the key in its secret. We read this in the cert-manager 1.22.0 source: **not tried**. A new request from OpenBao for the same key was not tried either.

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
- Not tried: AWS KMS, a real root, another card model.
- The rules: records [0007](../decisions/0007-changing-and-losing-a-root.md), [0022](../decisions/0022-the-commands-follow-the-goals.md) and [0024](../decisions/0024-ritueel-also-signs-a-plain-request.md).

Checked against the repository: 2026-12-30.
