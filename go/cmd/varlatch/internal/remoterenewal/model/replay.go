// SPDX-License-Identifier: Apache-2.0

package model

import "fmt"

// Apply takes the transition labelled label from s, the first one when
// several share it; an error when s has none.
func Apply(s State, o Options, label string) (State, error) {
	for _, t := range Succ(s, o) {
		if t.Label == label {
			return t.To, nil
		}
	}
	var have []string
	for _, t := range Succ(s, o) {
		have = append(have, t.Label)
	}
	return s, fmt.Errorf("no transition %q from %s (have %q)", label, Describe(s), have)
}

// RunCLI runs the CLI process until it is idle, with the environment
// frozen and no crash: the rest of the command it is in.
func RunCLI(s State, o Options) (State, error) {
	for steps := 0; s.PC != PCIdle; steps++ {
		next, ok := cliStep(s, o)
		if !ok || steps > 50 {
			return s, fmt.Errorf("the CLI is stuck at %s", Describe(s))
		}
		s = next
	}
	return s, nil
}

// EndRoute is the model's end route on s (Decision 10), for a fake server
// that answers as the model does.
func (s *State) EndRoute(bearers uint8) string { return s.endRoute(bearers) }
