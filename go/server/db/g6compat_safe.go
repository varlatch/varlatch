// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build g6fixture && !g6unsafe

package db

// CompatibleFrom: G6's fixture step is rollback-safe, so a varlatchd of
// the released schema may still open the database (version_g6fixture.go).
// It is the released schema's own: schema 11 (the viewer role) is not
// rollback-safe, and compatibility never goes down from one step to the
// next.
const CompatibleFrom = releaseVersion
