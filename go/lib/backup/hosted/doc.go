// SPDX-License-Identifier: Apache-2.0

// Package hosted is the client of the hosted backup service, protocol v1
// (ADR-0040): the decoding contract of its answers, the control transport,
// the Delivery Credential's file and pairing and unpairing on the host.
// varlatchd delivers with it; the varlatch CLI uses it on a bare machine.
package hosted
