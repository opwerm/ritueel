module ritueel.id/ritueel

go 1.27.0

require (
	atoom.id/common v0.30.0 // pinned exactly: the call context of the key port client, in process (record 0012, rule 1; its contract is v1alpha1)
	atoom.id/key v0.30.0 // pinned exactly: the key port, its purposes and its Signer (record 0012, rule 1; its contract is v1alpha1)
	atoom.id/key/pivattest v0.30.0 // pinned exactly: the check of the attestation of a key born on a card (record 0012, rules 1 and 2)
	atoom.id/key/software v0.30.0 // pinned exactly: the software driver for the keys of a test root (record 0012, rule 2)
	atoom.id/key/usbccid v0.30.0 // pinned exactly: the direct USB transport of the card, with its CCID reader (record 0012, rules 2 and 5; record 0008, rule 13)
	atoom.id/key/yubikey v0.30.0 // pinned exactly: the calls that set up and use a root card (record 0012, rules 1 and 2)
	atoom.id/socket v0.30.0 // pinned exactly: the in-process link of a driver, with no socket and no port (record 0012, rule 1)
	connectrpc.com/connect v1.21.1 // pinned exactly: the generated client of the key port is built on it (record 0012, rule 1)
	filippo.io/age v1.3.2 // pinned exactly: an upgrade is a reviewed change with its key file tests (record 0002, rules 22 and 28)
	github.com/ProtonMail/go-crypto v1.5.2 // pinned exactly: an upgrade is a reviewed change with its signer test (record 0010, rule 20)
	github.com/urfave/cli/v3 v3.14.0
	go.yaml.in/yaml/v3 v3.0.6
	golang.org/x/sys v0.50.0
)

require (
	atoom.id/driver v0.30.0 // indirect
	atoom.id/key/slotplan v0.30.0 // indirect
	atoom.id/source v0.30.0 // indirect
	atoom.id/store v0.30.0 // indirect
	atoom.id/strictjson v0.30.0 // indirect
	filippo.io/hpke v0.4.0 // indirect
	github.com/cloudflare/circl v1.6.3 // indirect
	golang.org/x/crypto v0.55.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
