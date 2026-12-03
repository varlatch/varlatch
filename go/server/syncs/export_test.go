// SPDX-License-Identifier: AGPL-3.0-or-later

package syncs

// SetAfterAllowanceAudience sets the hook between an allowance check's
// audience scan and its second read of the allowance; the returned
// function unsets it.
func SetAfterAllowanceAudience(f func()) func() {
	afterAllowanceAudience = f
	return func() { afterAllowanceAudience = nil }
}
