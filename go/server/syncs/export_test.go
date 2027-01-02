// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs

// SetAfterAllowanceAudience sets the hook between an allowance check's
// audience scan and its second read of the allowance; the returned
// function unsets it.
func SetAfterAllowanceAudience(f func()) func() {
	afterAllowanceAudience = f
	return func() { afterAllowanceAudience = nil }
}

// SetBeforeAllowanceConsume sets the hook right before a handover's
// conditional consume of its allowance; the returned function unsets it.
func SetBeforeAllowanceConsume(f func()) func() {
	beforeAllowanceConsume = f
	return func() { beforeAllowanceConsume = nil }
}

// SetBeforeHandoverOutcome sets the hook right after a handover's final
// job compared everything, before the approval's full check and the
// outcome's writes; the returned function unsets it.
func SetBeforeHandoverOutcome(f func()) func() {
	beforeHandoverOutcome = f
	return func() { beforeHandoverOutcome = nil }
}

// SetBeforeUndoItems sets the hook after an Undo's revoking job, before
// its per-item jobs; the returned function unsets it.
func SetBeforeUndoItems(f func()) func() {
	beforeUndoItems = f
	return func() { beforeUndoItems = nil }
}

// SetBeforeEnvironmentRemoval sets the hook after a move environment
// removal's first check, before the job that checks again and removes it;
// the returned function unsets it.
func SetBeforeEnvironmentRemoval(f func()) func() {
	beforeEnvironmentRemoval = f
	return func() { beforeEnvironmentRemoval = nil }
}
