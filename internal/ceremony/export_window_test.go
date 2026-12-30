package ceremony

// StepButton is what the button of the window says for a plan that signs nothing, and "" for a plan that needs a typed name.
func StepButton(p *PlanOut) string {
	_, button := stepWords(p)
	return button
}
