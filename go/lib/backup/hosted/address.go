// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// The address check of a bare machine ("Restore on a bare machine").
// varlatchd checks a storage or provider connection with its outbound address
// classes and the entry's storageAllow (go/server/outbound). The varlatch CLI
// on a bare machine has the same class table (below, kept equal to outbound's
// by a test) and no configuration: it refuses every address that is not
// public, and the operator may open prefixes for a lab service with
// --storage-allow (CIDR prefixes, comma separated), as outbound_allow's CIDR
// entries open them. The check runs on the address actually dialled, as
// varlatchd's does.

// AddressClassRow is one row of the address class table.
type AddressClassRow struct {
	CIDR  string
	Class string
	Label string
}

// The classes, as go/server/outbound names them.
const (
	ClassNever    = "never"
	ClassHostOnly = "host-only"
	ClassPrivate  = "private"
	ClassPublic   = "public"
)

// AddressClassTable is go/server/outbound's ClassTable (ADR-0057
// Decision 2), copied row for row so the varlatch CLI (Apache-2.0) can
// hold it: a test in go/server/backups fails the build when the two
// differ. The most specific matching range decides; an address no range
// matches is public.
var AddressClassTable = []AddressClassRow{
	{"0.0.0.0/8", ClassNever, "unspecified"},
	{"::/128", ClassNever, "unspecified"},
	{"224.0.0.0/4", ClassNever, "multicast"},
	{"ff00::/8", ClassNever, "multicast"},
	{"240.0.0.0/4", ClassNever, "reserved and broadcast"},
	{"100::/64", ClassNever, "discard"},
	{"127.0.0.0/8", ClassHostOnly, "loopback"},
	{"::1/128", ClassHostOnly, "loopback"},
	{"169.254.0.0/16", ClassHostOnly, "link-local (cloud metadata)"},
	{"fe80::/10", ClassHostOnly, "link-local"},
	{"100.100.100.200/32", ClassHostOnly, "metadata service"},
	{"fd00:ec2::254/128", ClassHostOnly, "metadata service"},
	{"168.63.129.16/32", ClassHostOnly, "platform services"},
	{"fec0::/10", ClassHostOnly, "deprecated site-local"},
	{"192.0.0.0/24", ClassHostOnly, "protocol assignments"},
	{"2001::/23", ClassHostOnly, "protocol assignments"},
	{"2002::/16", ClassHostOnly, "6to4"},
	{"192.88.99.0/24", ClassHostOnly, "6to4 relay"},
	{"64:ff9b:1::/48", ClassHostOnly, "NAT64 local-use"},
	{"192.0.2.0/24", ClassHostOnly, "documentation"},
	{"198.51.100.0/24", ClassHostOnly, "documentation"},
	{"203.0.113.0/24", ClassHostOnly, "documentation"},
	{"2001:db8::/32", ClassHostOnly, "documentation"},
	{"3fff::/20", ClassHostOnly, "documentation"},
	{"198.18.0.0/15", ClassHostOnly, "benchmarking"},
	{"5f00::/16", ClassHostOnly, "SRv6 segment identifiers"},
	{"10.0.0.0/8", ClassPrivate, "private network"},
	{"172.16.0.0/12", ClassPrivate, "private network"},
	{"192.168.0.0/16", ClassPrivate, "private network"},
	{"100.64.0.0/10", ClassPrivate, "carrier-grade NAT (Tailscale)"},
	{"fc00::/7", ClassPrivate, "unique-local (Tailscale)"},
}

type classPrefix struct {
	class  string
	prefix netip.Prefix
}

var (
	classPrefixes = func() []classPrefix {
		out := make([]classPrefix, 0, len(AddressClassTable))
		for _, row := range AddressClassTable {
			out = append(out, classPrefix{row.Class, netip.MustParsePrefix(row.CIDR)})
		}
		return out
	}()
	nat64      = netip.MustParsePrefix("64:ff9b::/96")
	compatible = netip.MustParsePrefix("::/96")
)

// effectiveAddr is the address a connection to ip really reaches, as far
// as classes go (outbound's effective): IPv4-mapped, IPv4-compatible
// (but :: and ::1) and NAT64 well-known addresses carry an IPv4 address
// and are classified by it.
func effectiveAddr(ip netip.Addr) netip.Addr {
	ip = ip.WithZone("")
	if !ip.Is6() {
		return ip
	}
	if ip.Is4In6() {
		return ip.Unmap()
	}
	b := ip.As16()
	if nat64.Contains(ip) || compatible.Contains(ip) && ip != netip.IPv6Unspecified() && ip != netip.IPv6Loopback() {
		return netip.AddrFrom4([4]byte(b[12:]))
	}
	return ip
}

// ClassOfAddr is ip's class, and the range that decided it (invalid for
// a public address): outbound's classifyIP.
func ClassOfAddr(ip netip.Addr) (string, netip.Prefix) {
	target := effectiveAddr(ip)
	best := -1
	for i, c := range classPrefixes {
		if c.prefix.Contains(target) && (best < 0 || c.prefix.Bits() > classPrefixes[best].prefix.Bits()) {
			best = i
		}
	}
	if best < 0 {
		return ClassPublic, netip.Prefix{}
	}
	return classPrefixes[best].class, classPrefixes[best].prefix
}

// Public is whether ip is a public address (its class).
func Public(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	c, _ := ClassOfAddr(ip)
	return c == ClassPublic
}

// ParseAllowPrefixes reads --storage-allow: CIDR prefixes, comma
// separated; "" is none.
func ParseAllowPrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	for _, part := range strings.Split(s, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(part))
		if err != nil {
			return nil, fmt.Errorf("%q is not a CIDR prefix", strings.TrimSpace(part))
		}
		// A prefix of IPv4-mapped addresses is one of the IPv4 addresses
		// they carry, as outbound_allow reads it.
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// PublicCheck is the bare machine's address check, varlatchd's rules
// (go/server/outbound) with --storage-allow as its CIDR entries: a public
// address; a private one inside a prefix of allow; a host-only one inside
// a prefix of allow that itself lies inside a host-only range (as an
// outbound_allow CIDR entry opens one); never one of the never class.
func PublicCheck(allow []netip.Prefix) AddressCheck {
	return func(_ string, _ int, ip netip.Addr) error {
		if !ip.IsValid() {
			return errors.New("not an address")
		}
		class, _ := ClassOfAddr(ip)
		target := effectiveAddr(ip)
		switch class {
		case ClassPublic:
			return nil
		case ClassNever:
			return errors.New("an address that is never allowed")
		}
		for _, p := range allow {
			if !p.Contains(target) {
				continue
			}
			if class == ClassPrivate || withinHostOnly(p) {
				return nil
			}
		}
		return errors.New("not a public address")
	}
}

// withinHostOnly is whether every address of p lies in one host-only
// range.
func withinHostOnly(p netip.Prefix) bool {
	for _, c := range classPrefixes {
		if c.class == ClassHostOnly && c.prefix.Bits() <= p.Bits() && c.prefix.Contains(p.Masked().Addr()) {
			return true
		}
	}
	return false
}
