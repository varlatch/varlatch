// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build g6fixture && !g6unsafe

package db

// CompatibleFrom: G6's fixture step is rollback-safe, so a varlatchd of
// the released schema may still open the database (version_g6fixture.go).
// It is the released schema itself: that is at or above its own
// compatibility (schema 13, a marker, keeps 11's, as schema 12, invitation
// groups, did), and compatibility never goes down from one step to the
// next.
const CompatibleFrom = releaseVersion
