package guide

// The guide of each goal, as its path under docs without the ending. This is the one place to change when a guide is renamed: a test checks that each
// page exists. The pages of the single steps are in texts.go.
const (
	guideMakeGPG          = "guides/make-a-gpg-key"
	guideMakeRoot         = "guides/make-a-certificate-root"
	guideMakeSoftware     = "guides/openpgp-sign-releases"
	guideAddCard          = "guides/add-a-card"
	guideSignIntermediate = "guides/sign-an-intermediate"
	guideRenew            = "guides/renew"
	guideReplace          = "guides/replace-a-key"
	guideEnd              = "guides/end-a-key"
	guidePublish          = "guides/publish-your-key"
	guideLostCard         = "guides/a-lost-card"
	guidePractise         = "guides/practise"
)
