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

The key stays where it is made. It must be ECDSA P-384. Pick your case.

## From OpenBao

OpenBao writes a plain request: it has no proof. Name the key type. Without it OpenBao makes an RSA key, which ritueel refuses.

```sh
bao secrets enable pki
bao write -field=csr pki/intermediate/generate/internal common_name="Example Secrets Intermediate" key_type=ec key_bits=384 >request.csr.pem
```

The first line is for a new secrets engine only.

## From cert-manager

Ask for a CA certificate from an issuer that nothing serves. cert-manager makes the key and waits. Without `privateKey`, it makes an RSA key, which ritueel refuses.

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: outside-intermediate
  namespace: default
spec:
  isCA: true
  commonName: Example Cluster Intermediate
  secretName: outside-intermediate
  issuerRef: {name: outside, kind: Issuer, group: ritueel.example.org}
  privateKey: {algorithm: ECDSA, size: 384}
```

```sh
kubectl get certificaterequests -o jsonpath="{.items[?(@.metadata.annotations.cert-manager\.io/certificate-name==\"outside-intermediate\")].spec.request}" | base64 -d >request.csr.pem
kubectl get certificate outside-intermediate -o jsonpath='{.status.nextPrivateKeySecretName}'
```

The second command names the secret that holds the key. Keep that secret.

## From a key of your own

A system that can prove where its key lives sends two files: `NAME.csr.pem` and `NAME.proof.json`. The [hand-off contract](../reference/hand-off-contract.md) says what goes in each. Its request states the names and the use itself.

`NAME` is your short name for the service.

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

For a request with a proof. These steps do not sign an intermediate yet. Until then, `apply` does only what else is due.

1. **Read the plan.** You see the names, the end date and five touches.

   ```sh
   ritueel --dir ROOT apply --plan-only
   ```

2. **Sign.** One root card. Type the first eight characters of the plan, its PIN, and touch it five times. The same plan renews the root.

   ```sh
   ritueel --dir ROOT apply
   ```

3. **Take the answer** from `ROOT/requests/NAME/`: `NAME.cert.pem` and `NAME.result.json`.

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

The answer is the certificate. The root certificate comes from the newest folder of `ROOT/trust/`.

- A cert-manager CA issuer wants the whole chain in `tls.crt`: the intermediate first, then the root.
- cert-manager does not renew this certificate. Sign again each year.
- No install command for OpenBao or cert-manager was tried yet.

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
- The requests of OpenBao 2.7.3 and cert-manager 1.22.0 were made with the real programs on 2026-12-30, not in a real cluster. Signing them and installing the answer were not tried.
- The CA issuer: [what was read about other programs](../research/after-the-ceremony-consumers-2026-11-11.md), 2026-11-11.
- Not tried: AWS KMS, a real root, another card model.
- The rules: records [0007](../decisions/0007-changing-and-losing-a-root.md), [0022](../decisions/0022-the-commands-follow-the-goals.md) and [0024](../decisions/0024-ritueel-also-signs-a-plain-request.md).

Checked against the repository: 2026-12-30.
