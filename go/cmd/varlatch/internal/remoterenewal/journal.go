// SPDX-License-Identifier: Apache-2.0

package remoterenewal

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
)

// Journal is a server's journal (ADR-0074 Decision 5): the outstanding
// renewal, the pending chain ends (Decision 10) and non-secret history. It
// holds bearers: it has the key file's protections.
type Journal struct {
	Version int    `json:"version"`
	Server  string `json:"server"`
	// Renewal is the outstanding renewal, nil when none.
	Renewal *Renewal `json:"renewal"`
	// ChainEnds are the pending chain ends, one per chain.
	ChainEnds []ChainEnd `json:"chainEnds"`
	// History is the last outcome per source credential id (Decision 9).
	History map[string]Outcome `json:"history,omitempty"`
	// RetryAfter is the server's last retryAfter, "" when none.
	RetryAfter string `json:"retryAfter,omitempty"`
	// Ask is the last answer to CheckCanAsk, nil when never asked.
	Ask *AskAnswer `json:"ask,omitempty"`
	// MachineName is what the machine was called in the chain a sign-in
	// replaced: the next enrollment proposes it instead of the host name.
	MachineName string `json:"machineName,omitempty"`
}

// Outcome is a cleared renewal's outcome.
type Outcome struct {
	Outcome string `json:"outcome"`
	At      string `json:"at"`
	Rule    string `json:"rule,omitempty"`
}

// Renewal is an outstanding renewal: everything needed to finish it.
type Renewal struct {
	// Source is the source's whole store entry (token, credentialId,
	// issuedAt, expiresAt, signInMethod, ...), as stored.
	Source json.RawMessage `json:"source"`
	// ChainID is the chain the key file named when the renewal started.
	ChainID     string `json:"chainId"`
	OperationID string `json:"operationId"`
	// Body is the create's body exactly as sent, resent unchanged.
	Body        string `json:"body"`
	FirstSentAt string `json:"firstSentAt"`
	RequestID   string `json:"requestId,omitempty"`
	RequestedAt string `json:"requestedAt,omitempty"`
	// ExpiresAt is when the pending request expires.
	ExpiresAt string `json:"expiresAt,omitempty"`
	// Candidate is the new token; its hash is in Body.
	Candidate string `json:"candidate"`
	// Successor is the approved credential, once the status named it.
	Successor *Successor `json:"successor,omitempty"`
}

// Successor is an approved request's new credential.
type Successor struct {
	ID        string `json:"id"`
	IssuedAt  string `json:"issuedAt"`
	ExpiresAt string `json:"expiresAt"`
}

// SourceToken is the source entry's token.
func (r *Renewal) SourceToken() string {
	var e struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(r.Source, &e)
	return e.Token
}

// sourceField is a string field of the source entry, "" when none.
func (r *Renewal) sourceField(name string) string {
	var m map[string]any
	_ = json.Unmarshal(r.Source, &m)
	s, _ := m[name].(string)
	return s
}

// ChainEnd is a pending chain end (Decision 10), written before anything
// drops a chain's credentials locally.
type ChainEnd struct {
	// ChainID, or for a staged enrollment EnrollmentOperationID, names the
	// chain.
	ChainID               string `json:"chainId,omitempty"`
	EnrollmentOperationID string `json:"enrollmentOperationId,omitempty"`
	// Bearers are every credential to present to the end route.
	Bearers []string `json:"bearers"`
	// OldTokenHash and NewTokenHash are the expected store transition:
	// what the entry held and what replaces it ("" for nothing).
	OldTokenHash string `json:"oldTokenHash,omitempty"`
	NewTokenHash string `json:"newTokenHash,omitempty"`
	// Renewal is the outstanding renewal the record cleared, put back
	// when the commit condition drops the record.
	Renewal *Renewal `json:"renewal,omitempty"`
	// LastExpiry is the latest expiry among the bearers, for messages.
	LastExpiry string `json:"lastExpiry,omitempty"`
}

// tokens is every token of the chain the record holds: its bearers and
// the kept renewal's source and candidate.
func (e ChainEnd) tokens() []string {
	out := slices.Clone(e.Bearers)
	if e.Renewal != nil {
		out = append(out, e.Renewal.SourceToken(), e.Renewal.Candidate)
	}
	return out
}

// Key is a key file: a staged enrollment (ChainID empty, .staged) or a
// confirmed key (.key).
type Key struct {
	Server string `json:"server"`
	// CredentialID is the credential the key was enrolled with, and
	// after each completed renewal the chain's credential the store holds.
	CredentialID          string `json:"credentialId"`
	EnrollmentOperationID string `json:"enrollmentOperationId"`
	// EnrollmentBody is the enrollment create's body exactly as sent.
	EnrollmentBody string `json:"enrollmentBody"`
	PublicKey      string `json:"publicKey"`
	// PrivateKey is the Ed25519 seed, base64url without padding.
	PrivateKey string `json:"privateKey"`
	// PrivateKeyMLDSA65 is the ML-DSA-65 seed, base64url without padding:
	// empty for a key enrolled without one (an older CLI or server).
	PrivateKeyMLDSA65 string `json:"privateKeyMldsa65,omitempty"`

	ChainID     string `json:"chainId,omitempty"`
	Fingerprint string `json:"keyFingerprint,omitempty"`
	CreatedAt   string `json:"createdAt"`
	ConfirmURL  string `json:"confirmUrl,omitempty"`
	// DisabledAt is when this machine learned that remote renewal was
	// turned off for the key's chain (disable here, or the server's rule
	// disabled after the dashboard's switch). The server has no way to
	// turn it on again for the chain: only a new sign-in, with a new
	// chain and key, does.
	DisabledAt string `json:"disabledAt,omitempty"`
}

// Signer is what signs a machine's proofs: its Ed25519 key, and its
// ML-DSA-65 key when it enrolled one (nil otherwise).
type Signer struct {
	Ed25519 ed25519.PrivateKey
	MLDSA65 *mldsa.PrivateKey
}

var errKeyDamaged = errors.New("the machine key file is damaged")

// Signer is the key's private keys.
func (k *Key) Signer() (Signer, error) {
	seed, err := base64.RawURLEncoding.DecodeString(k.PrivateKey)
	if err != nil || len(seed) != ed25519.SeedSize {
		return Signer{}, errKeyDamaged
	}
	s := Signer{Ed25519: ed25519.NewKeyFromSeed(seed)}
	if k.PrivateKeyMLDSA65 != "" {
		seed, err := base64.RawURLEncoding.DecodeString(k.PrivateKeyMLDSA65)
		if err != nil {
			return Signer{}, errKeyDamaged
		}
		if s.MLDSA65, err = mldsa.NewPrivateKey(mldsa.MLDSA65(), seed); err != nil {
			return Signer{}, errKeyDamaged
		}
	}
	return s, nil
}

// Fingerprint is a public key's fingerprint: the hex SHA-256 of its bytes.
func Fingerprint(publicKey string) string {
	b, _ := base64.RawURLEncoding.DecodeString(publicKey)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// TokenHash is a token's hex SHA-256, as the server stores it.
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Files are one server's remote renewal files.
type Files struct {
	env    clientctx.Env
	server string
}

// FilesOf are server's files.
func FilesOf(env clientctx.Env, server string) Files {
	return Files{env: env, server: clientctx.StoredServerKey(server)}
}

// Journal reads the journal, empty when there is none.
func (f Files) Journal() (*Journal, error) {
	p, err := path(f.env, f.server, ".json")
	if err != nil {
		return nil, err
	}
	j := &Journal{}
	if _, err := readJSON(f.env, p, j); err != nil {
		return nil, err
	}
	j.Version, j.Server = 1, f.server
	return j, nil
}

// Exists is whether any remote renewal file exists for the server: a
// cheap check before a command contacts it.
func (f Files) Exists() bool {
	for _, ext := range []string{".json", ".key", ".staged"} {
		p, err := path(f.env, f.server, ext)
		if err != nil {
			return false
		}
		if _, err := statFile(p); err == nil {
			return true
		}
	}
	return false
}

// WriteJournal writes the journal durably; an empty one is removed.
func (f Files) WriteJournal(j *Journal) error {
	p, err := path(f.env, f.server, ".json")
	if err != nil {
		return err
	}
	if j.Renewal == nil && len(j.ChainEnds) == 0 && len(j.History) == 0 && j.RetryAfter == "" && j.Ask == nil && j.MachineName == "" {
		return remove(p)
	}
	j.Version, j.Server = 1, f.server
	if j.ChainEnds == nil {
		j.ChainEnds = []ChainEnd{}
	}
	return writeJSON(f.env, p, j)
}

// Key reads the confirmed key, nil when none.
func (f Files) Key() (*Key, error) { return f.readKey(".key") }

// Staged reads the staged enrollment, nil when none.
func (f Files) Staged() (*Key, error) { return f.readKey(".staged") }

func (f Files) readKey(ext string) (*Key, error) {
	p, err := path(f.env, f.server, ext)
	if err != nil {
		return nil, err
	}
	k := &Key{}
	ok, err := readJSON(f.env, p, k)
	if err != nil || !ok {
		return nil, err
	}
	return k, nil
}

// WriteStaged writes the staged enrollment durably.
func (f Files) WriteStaged(k *Key) error {
	p, err := path(f.env, f.server, ".staged")
	if err != nil {
		return err
	}
	k.Server = f.server
	return writeJSON(f.env, p, k)
}

// WriteKey writes the confirmed key durably (after each completed renewal,
// to name the chain's current credential).
func (f Files) WriteKey(k *Key) error {
	p, err := path(f.env, f.server, ".key")
	if err != nil {
		return err
	}
	k.Server = f.server
	return writeJSON(f.env, p, k)
}

// Confirm turns the staged enrollment into the confirmed key: the chain id
// and fingerprint written into the staged file, synced, then renamed over
// <file key>.key and the directory synced (Decision 1). A crash before the
// rename leaves the staged file; after it, the key carries its chain id.
func (f Files) Confirm(k *Key, chainID, fingerprint string) error {
	staged, err := path(f.env, f.server, ".staged")
	if err != nil {
		return err
	}
	key, err := path(f.env, f.server, ".key")
	if err != nil {
		return err
	}
	k.ChainID, k.Fingerprint = chainID, fingerprint
	if err := f.WriteStaged(k); err != nil {
		return err
	}
	if err := renameFile(staged, key); err != nil {
		return err
	}
	return syncParent(key)
}

// DeleteKeyOf deletes the confirmed key only if it is chain's, and the
// staged one only if it is enrollment's: a key a newer enrollment wrote
// stays (Decision 5).
func (f Files) DeleteKeyOf(chainID, enrollmentOp string) error {
	if chainID != "" {
		if k, err := f.Key(); err != nil {
			return err
		} else if k != nil && k.ChainID == chainID {
			p, _ := path(f.env, f.server, ".key")
			if err := remove(p); err != nil {
				return err
			}
		}
	}
	if enrollmentOp != "" {
		if k, err := f.Staged(); err != nil {
			return err
		} else if k != nil && k.EnrollmentOperationID == enrollmentOp {
			p, _ := path(f.env, f.server, ".staged")
			if err := remove(p); err != nil {
				return err
			}
		}
	}
	return nil
}

// DeleteAllKeys removes both key files (logout --forget-chain).
func (f Files) DeleteAllKeys() error {
	for _, ext := range []string{".key", ".staged"} {
		p, err := path(f.env, f.server, ext)
		if err != nil {
			return err
		}
		if err := remove(p); err != nil {
			return err
		}
	}
	return nil
}
