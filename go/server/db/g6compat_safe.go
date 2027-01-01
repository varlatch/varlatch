// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build g6fixture && !g6unsafe

package db

// CompatibleFrom: G6's fixture step is rollback-safe, so a varlatchd of
// the released schema may still open the database (version_g6fixture.go).
// It is the released schema itself: that is at or above its own
// compatibility (schemas 14 to 17, moving an app in and notification
// URLs, are compatible from 13, the marker; schema 18, remote renewal,
// schema 19, organization Root KEK indexes, schema 20, remote renewal's
// ML-DSA-65 keys, schema 21, approvals for Sync Targets, schema 22,
// machine names, schema 23, destination names, schema 24, apps that ask
// for values, schema 25, remembered machines, and schema 26, phone
// notifications, are compatible from 18), and compatibility never goes down from one step to the next.
const CompatibleFrom = releaseVersion
