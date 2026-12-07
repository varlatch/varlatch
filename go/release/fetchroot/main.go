// SPDX-License-Identifier: Apache-2.0

// Command fetchroot downloads Sigstore's current trusted_root.json via its
// TUF repository (go/lib/release.LiveTrustedRoot) so the release workflow
// can bake offline trusted material into the container image (ADR-0076 L1).
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/varlatch/varlatch/go/lib/release"
)

func main() {
	outPath := flag.String("out", "", "path to write trusted_root.json (required)")
	timeout := flag.Duration("timeout", 60*time.Second, "TUF fetch timeout")
	flag.Parse()
	if *outPath == "" {
		fmt.Fprintln(os.Stderr, "usage: fetchroot --out <path>")
		os.Exit(64)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	tr, err := release.LiveTrustedRoot(ctx, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "fetchroot: %v\n", err)
		os.Exit(1)
	}
	raw, err := tr.MarshalJSON()
	if err != nil {
		fmt.Fprintf(os.Stderr, "fetchroot: marshalling trusted root: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outPath, raw, 0o444); err != nil {
		fmt.Fprintf(os.Stderr, "fetchroot: writing %s: %v\n", *outPath, err)
		os.Exit(1)
	}
}
