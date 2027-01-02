// SPDX-License-Identifier: Apache-2.0

package releasetest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// TUFRepo is an in-memory, runtime-generated TUF repository for testing
// offline TUF updates, root rotations, version rollbacks, and expiry checks
// without any static key-shaped literals.
type TUFRepo struct {
	rootKeys     []*ecdsa.PrivateKey
	timestampKey *ecdsa.PrivateKey
	snapshotKey  *ecdsa.PrivateKey
	targetsKey   *ecdsa.PrivateKey

	rootVersion      int64
	timestampVersion int64
	snapshotVersion  int64
	targetsVersion   int64

	roots           map[int64][]byte // version -> raw root.json bytes
	timestampJSON   []byte
	snapshotJSON    []byte
	targetsJSON     []byte
	trustedRootJSON []byte
	targetHashName  string // <sha256>.trusted_root.json or <sha512>.trusted_root.json
	consistent      bool
}

func mustECDSAKey() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func mustSigner(k *ecdsa.PrivateKey) signature.Signer {
	s, err := signature.LoadECDSASignerVerifier(k, crypto.SHA256)
	if err != nil {
		panic(err)
	}
	return s
}

func mustTUFKey(k *ecdsa.PrivateKey) *metadata.Key {
	tk, err := metadata.KeyFromPublicKey(k.Public())
	if err != nil {
		panic(err)
	}
	return tk
}

// NewTUF creates a fresh runtime TUF repository (consistent_snapshot=true)
// starting at root v1 with trustedRootJSON published as target
// "trusted_root.json".
func NewTUF(trustedRootJSON []byte, now time.Time) *TUFRepo {
	r := &TUFRepo{
		rootKeys:     []*ecdsa.PrivateKey{mustECDSAKey()},
		timestampKey: mustECDSAKey(),
		snapshotKey:  mustECDSAKey(),
		targetsKey:   mustECDSAKey(),
		roots:        map[int64][]byte{},
		consistent:   true,
	}
	r.rootVersion = 1
	r.signRoot(now.UTC().Add(365*24*time.Hour), nil)
	r.PublishTrustedRoot(trustedRootJSON, now)
	return r
}

// RootV1 returns the initial root v1 JSON bytes (for WithRoot).
func (r *TUFRepo) RootV1() []byte {
	return append([]byte(nil), r.roots[1]...)
}

// RootVersion returns the current root metadata version.
func (r *TUFRepo) RootVersion() int { return int(r.rootVersion) }

// CurrentRootJSON returns the latest root metadata JSON bytes.
func (r *TUFRepo) CurrentRootJSON() []byte {
	return append([]byte(nil), r.roots[r.rootVersion]...)
}

// RotateRoot rotates the root key to a fresh key, increments the root version,
// signs the new root with BOTH the previous root key and the new root key (per
// TUF root rotation rules), and republishes snapshot/timestamp.
func (r *TUFRepo) RotateRoot(now time.Time) {
	prevKey := r.rootKeys[len(r.rootKeys)-1]
	newKey := mustECDSAKey()
	r.rootKeys = append(r.rootKeys, newKey)
	r.rootVersion++
	r.signRoot(now.UTC().Add(365*24*time.Hour), prevKey)
	r.resignMetadata(now.UTC().Add(30*24*time.Hour), now.UTC().Add(30*24*time.Hour), now.UTC().Add(7*24*time.Hour))
}

// RotateRootWithExpiry is RotateRoot with explicit root and timestamp expiries.
func (r *TUFRepo) RotateRootWithExpiry(rootExp, tsExp time.Time) {
	prevKey := r.rootKeys[len(r.rootKeys)-1]
	newKey := mustECDSAKey()
	r.rootKeys = append(r.rootKeys, newKey)
	r.rootVersion++
	r.signRoot(rootExp.UTC(), prevKey)
	r.resignMetadata(rootExp.UTC(), rootExp.UTC(), tsExp.UTC())
}

// RotateRootUntrusted creates a new root version signed ONLY by a brand-new
// unchained key (NOT signed by the previous root), for negative testing.
func (r *TUFRepo) RotateRootUntrusted(now time.Time) {
	newKey := mustECDSAKey()
	r.rootKeys = append(r.rootKeys, newKey)
	r.rootVersion++
	r.signRoot(now.UTC().Add(365*24*time.Hour), nil)
	r.resignMetadata(now.UTC().Add(30*24*time.Hour), now.UTC().Add(30*24*time.Hour), now.UTC().Add(7*24*time.Hour))
}

// PublishTrustedRoot updates the targets, snapshot, and timestamp metadata to
// serve trustedRootJSON as "trusted_root.json".
func (r *TUFRepo) PublishTrustedRoot(trustedRootJSON []byte, now time.Time) {
	r.trustedRootJSON = append([]byte(nil), trustedRootJSON...)
	r.resignMetadata(now.UTC().Add(30*24*time.Hour), now.UTC().Add(30*24*time.Hour), now.UTC().Add(7*24*time.Hour))
}

// SetMetadataExpiries re-signs targets, snapshot, and timestamp with explicit
// expiries (e.g., to build expired metadata for negative tests).
func (r *TUFRepo) SetMetadataExpiries(targetsExp, snapshotExp, timestampExp time.Time) {
	r.resignMetadata(targetsExp.UTC(), snapshotExp.UTC(), timestampExp.UTC())
}

func (r *TUFRepo) signRoot(expires time.Time, prevKey *ecdsa.PrivateKey) {
	curKey := r.rootKeys[len(r.rootKeys)-1]
	rm := metadata.Root(expires.UTC().Truncate(time.Second))
	rm.Signed.Version = r.rootVersion
	rm.Signed.ConsistentSnapshot = r.consistent
	if err := rm.Signed.AddKey(mustTUFKey(curKey), "root"); err != nil {
		panic(err)
	}
	if err := rm.Signed.AddKey(mustTUFKey(r.timestampKey), "timestamp"); err != nil {
		panic(err)
	}
	if err := rm.Signed.AddKey(mustTUFKey(r.snapshotKey), "snapshot"); err != nil {
		panic(err)
	}
	if err := rm.Signed.AddKey(mustTUFKey(r.targetsKey), "targets"); err != nil {
		panic(err)
	}
	if prevKey != nil {
		if _, err := rm.Sign(mustSigner(prevKey)); err != nil {
			panic(err)
		}
	}
	if _, err := rm.Sign(mustSigner(curKey)); err != nil {
		panic(err)
	}
	b, err := json.Marshal(rm)
	if err != nil {
		panic(err)
	}
	r.roots[r.rootVersion] = b
}

func (r *TUFRepo) resignMetadata(targetsExp, snapshotExp, timestampExp time.Time) {
	r.targetsVersion++
	tm := metadata.Targets(targetsExp.UTC().Truncate(time.Second))
	tm.Signed.Version = r.targetsVersion
	tf, err := metadata.TargetFile().FromBytes("trusted_root.json", r.trustedRootJSON, "sha256", "sha512")
	if err != nil {
		panic(err)
	}
	tm.Signed.Targets["trusted_root.json"] = tf
	if _, err := tm.Sign(mustSigner(r.targetsKey)); err != nil {
		panic(err)
	}
	tb, err := json.Marshal(tm)
	if err != nil {
		panic(err)
	}
	r.targetsJSON = tb

	// go-tuf consistent snapshot prefixes targets with the first hash in
	// deterministic key order ("sha256" < "sha512"); also record sha512 alias
	// if needed. Compute sha256 & sha512 hashes.
	h256 := sha256.Sum256(r.trustedRootJSON)
	h512 := sha512.Sum512(r.trustedRootJSON)
	_ = h512
	r.targetHashName = hex.EncodeToString(h256[:]) + ".trusted_root.json"

	r.snapshotVersion++
	sm := metadata.Snapshot(snapshotExp.UTC().Truncate(time.Second))
	sm.Signed.Version = r.snapshotVersion
	tMeta := metadata.MetaFile(r.targetsVersion)
	tMeta.Length = int64(len(tb))
	tHash256 := sha256.Sum256(tb)
	tMeta.Hashes = metadata.Hashes{"sha256": tHash256[:]}
	sm.Signed.Meta["targets.json"] = tMeta
	if _, err := sm.Sign(mustSigner(r.snapshotKey)); err != nil {
		panic(err)
	}
	sb, err := json.Marshal(sm)
	if err != nil {
		panic(err)
	}
	r.snapshotJSON = sb

	r.timestampVersion++
	tsm := metadata.Timestamp(timestampExp.UTC().Truncate(time.Second))
	tsm.Signed.Version = r.timestampVersion
	sMeta := metadata.MetaFile(r.snapshotVersion)
	sMeta.Length = int64(len(sb))
	sHash256 := sha256.Sum256(sb)
	sMeta.Hashes = metadata.Hashes{"sha256": sHash256[:]}
	tsm.Signed.Meta["snapshot.json"] = sMeta
	if _, err := tsm.Sign(mustSigner(r.timestampKey)); err != nil {
		panic(err)
	}
	tsb, err := json.Marshal(tsm)
	if err != nil {
		panic(err)
	}
	r.timestampJSON = tsb
}

// Files returns the flat staged TUF file map suitable for writing into
// upgrade-staging/<id>/tuf/ (every root version >= 1, timestamp, versioned
// snapshot & targets, and hash-prefixed trusted_root.json).
func (r *TUFRepo) Files() map[string][]byte {
	out := map[string][]byte{
		"timestamp.json": append([]byte(nil), r.timestampJSON...),
		fmt.Sprintf("%d.snapshot.json", r.snapshotVersion): append([]byte(nil), r.snapshotJSON...),
		fmt.Sprintf("%d.targets.json", r.targetsVersion):   append([]byte(nil), r.targetsJSON...),
		r.targetHashName: append([]byte(nil), r.trustedRootJSON...),
	}
	// Also include sha512-prefixed target if go-tuf requests sha512 first.
	h512 := sha512.Sum512(r.trustedRootJSON)
	out[hex.EncodeToString(h512[:])+".trusted_root.json"] = append([]byte(nil), r.trustedRootJSON...)
	for v, b := range r.roots {
		out[fmt.Sprintf("%d.root.json", v)] = append([]byte(nil), b...)
	}
	return out
}

// HTTPHandler serves the TUF repository over HTTP (/<meta> and /targets/<target>)
// for testing FetchTUFBundle and StageRelease under an outbound policy.
func (r *TUFRepo) HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		p := strings.TrimPrefix(req.URL.Path, "/")
		p = strings.TrimPrefix(p, "targets/")
		files := r.Files()
		b, ok := files[p]
		if !ok {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	})
}
