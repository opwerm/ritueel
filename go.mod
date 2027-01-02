module ritueel.id/ritueel

go 1.27.0

require (
	atoom.id/common v0.48.0 // pinned exactly: the call context of the key port client, in process (record 0012, rule 1; its contract is v1alpha1)
	atoom.id/key v0.48.0 // pinned exactly: the key port, its purposes and its Signer (record 0012, rule 1; its contract is v1alpha1)
	atoom.id/key/awskms v0.48.0 // pinned exactly: the cloud driver, which signs with a root key of the cloud key service (record 0012, rule 2)
	atoom.id/key/pivattest v0.48.0 // pinned exactly: the check of the attestation of a key born on a card (record 0012, rules 1 and 2)
	atoom.id/key/software v0.48.0 // pinned exactly: the software driver for the keys of a test root (record 0012, rule 2)
	atoom.id/key/usbccid v0.48.0 // pinned exactly: the direct USB transport of the card, with its CCID reader (record 0012, rules 2 and 5; record 0008, rule 13)
	atoom.id/key/usbhid v0.48.0 // pinned exactly: the passkey side of a card, which makes it blink and says which one was touched (record 0012, rules 2 and 5)
	atoom.id/key/yubikey v0.48.0 // pinned exactly: the calls that set up and use a root card (record 0012, rules 1 and 2)
	atoom.id/socket v0.48.0 // pinned exactly: the in-process link of a driver, with no socket and no port (record 0012, rule 1)
	connectrpc.com/connect v1.21.1 // pinned exactly: the generated client of the key port is built on it (record 0012, rule 1)
	filippo.io/age v1.4.0 // pinned exactly: an upgrade is a reviewed change with its key file tests (record 0002, rules 22 and 28)
	github.com/ProtonMail/go-crypto v1.5.2 // pinned exactly: an upgrade is a reviewed change with its signer test (record 0010, rule 20)
	github.com/aws/aws-sdk-go-v2 v1.48.0 // pinned exactly, at the version that the cloud driver asks for (record 0012, rule 2)
	github.com/aws/aws-sdk-go-v2/config v1.33.20 // pinned exactly, at the version that the cloud driver asks for: the caller's own credentials (record 0012, rule 2)
	github.com/aws/aws-sdk-go-v2/service/kms v1.63.0 // pinned exactly: the calls of the cloud key service that ritueel makes itself (record 0012, rule 2)
	github.com/aws/aws-sdk-go-v2/service/sts v1.52.0 // pinned exactly: whose session it is (record 0012, rule 2)
	github.com/aws/smithy-go v1.28.9 // pinned exactly: the error codes of the service (record 0012, rule 2)
	github.com/urfave/cli/v3 v3.14.0
	go.yaml.in/yaml/v3 v3.0.6
	golang.org/x/sys v0.50.0
)

require (
	atoom.id/driver v0.48.0 // indirect
	atoom.id/key/pinrelease v0.48.0 // indirect
	atoom.id/key/slotplan v0.48.0 // indirect
	atoom.id/source v0.48.0 // indirect
	atoom.id/store v0.48.0 // indirect
	atoom.id/strictjson v0.48.0 // indirect
	filippo.io/hpke v0.4.0 // indirect
	github.com/aws/aws-sdk-go-v2/credentials v1.21.2 // indirect
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.20.9 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.12 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.12 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.5.12 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.25 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.14.12 // indirect
	github.com/aws/aws-sdk-go-v2/service/signin v1.14.0 // indirect
	github.com/aws/aws-sdk-go-v2/service/sso v1.39.5 // indirect
	github.com/aws/aws-sdk-go-v2/service/ssooidc v1.44.5 // indirect
	github.com/cloudflare/circl v1.6.3 // indirect
	golang.org/x/crypto v0.55.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
