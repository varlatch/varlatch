// SPDX-License-Identifier: Apache-2.0

// Package webpush makes web push requests: a message encrypted for one
// browser (RFC 8291, with the aes128gcm coding of RFC 8188) and signed with
// the sender's key (VAPID, RFC 8292). It sends nothing.
package webpush

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// MaxPlaintext is the longest message: a push service need not take a body
// over 4,096 bytes, and the coding adds 103.
const MaxPlaintext = 3993

// recordSize is the coding's record size: every message is one record.
const recordSize = 4096

var b64 = base64.RawURLEncoding

// Subscription is a browser's push subscription.
type Subscription struct {
	Endpoint string `json:"endpoint"`
	P256dh   string `json:"p256dh"`
	Auth     string `json:"auth"`
}

// Validate checks the keys (not the endpoint): an uncompressed P-256 point
// and 16 bytes.
func (s Subscription) Validate() error {
	_, _, err := s.keys()
	return err
}

func (s Subscription) keys() (*ecdh.PublicKey, []byte, error) {
	raw, err := b64.DecodeString(s.P256dh)
	if err != nil {
		return nil, nil, errors.New("webpush: p256dh is not base64url")
	}
	pub, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		return nil, nil, errors.New("webpush: p256dh is not a P-256 public key")
	}
	auth, err := b64.DecodeString(s.Auth)
	if err != nil || len(auth) != 16 {
		return nil, nil, errors.New("webpush: auth is not 16 bytes of base64url")
	}
	return pub, auth, nil
}

// Key is a sender's signing key.
type Key struct{ key *ecdsa.PrivateKey }

// GenerateKey makes a key.
func GenerateKey() (Key, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return Key{k}, err
}

// ParseKey reads what Key.Private gave.
func ParseKey(raw []byte) (Key, error) {
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		return Key{}, errors.New("webpush: not a P-256 private key")
	}
	return Key{k}, nil
}

// Private is the key as 32 bytes, to be stored sealed.
func (k Key) Private() ([]byte, error) { return k.key.Bytes() }

// Public is the applicationServerKey a browser subscribes with.
func (k Key) Public() (string, error) {
	raw, err := k.key.PublicKey.Bytes()
	return b64.EncodeToString(raw), err
}

// Options of a message.
type Options struct {
	// TTL is how long the push service keeps it for a browser it cannot
	// reach now.
	TTL time.Duration
	// Subject is who sends it, a https or mailto URL (RFC 8292).
	Subject string
	Now     time.Time
}

// Request is the request that sends plaintext to s, for the caller's own
// client. Urgency is high: the message wakes a sleeping phone.
func Request(k Key, s Subscription, plaintext []byte, o Options) (*http.Request, error) {
	body, err := encrypt(s, plaintext, nil, nil)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(s.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("webpush: the endpoint is not an https URL")
	}
	token, err := k.token("https://"+u.Host, o.Subject, o.Now.Add(12*time.Hour))
	if err != nil {
		return nil, err
	}
	pub, err := k.Public()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, s.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("webpush: the endpoint is not a URL")
	}
	req.Header.Set("Authorization", "vapid t="+token+", k="+pub)
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("TTL", strconv.FormatInt(int64(o.TTL/time.Second), 10))
	req.Header.Set("Urgency", "high")
	return req, nil
}

// token is the ES256 JWT of RFC 8292.
func (k Key) token(audience, subject string, expires time.Time) (string, error) {
	claims, err := json.Marshal(map[string]any{"aud": audience, "exp": expires.Unix(), "sub": subject})
	if err != nil {
		return "", err
	}
	signed := b64.EncodeToString([]byte(`{"typ":"JWT","alg":"ES256"}`)) + "." + b64.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signed))
	r, s, err := ecdsa.Sign(rand.Reader, k.key, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signed + "." + b64.EncodeToString(sig), nil
}

// encrypt is RFC 8291: one aes128gcm record, whose header carries the salt
// and the one-use sender key. Both are random unless a test gives them.
func encrypt(s Subscription, plaintext []byte, sender *ecdh.PrivateKey, salt []byte) ([]byte, error) {
	if len(plaintext) > MaxPlaintext {
		return nil, errors.New("webpush: the message is too long")
	}
	receiver, auth, err := s.keys()
	if err != nil {
		return nil, err
	}
	if sender == nil {
		if sender, err = ecdh.P256().GenerateKey(rand.Reader); err != nil {
			return nil, err
		}
		salt = make([]byte, 16)
		_, _ = rand.Read(salt)
	}
	shared, err := sender.ECDH(receiver)
	if err != nil {
		return nil, err
	}
	pub := sender.PublicKey().Bytes()
	ikm, err := hkdf.Key(sha256.New, shared, auth, "WebPush: info\x00"+string(receiver.Bytes())+string(pub), 32)
	if err != nil {
		return nil, err
	}
	cek, err := hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, err
	}
	nonce, err := hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	out := append([]byte{}, salt...)
	out = binary.BigEndian.AppendUint32(out, recordSize)
	out = append(out, byte(len(pub)))
	out = append(out, pub...)
	// 0x02 ends the last record.
	return gcm.Seal(out, nonce, append(append([]byte{}, plaintext...), 2), nil), nil
}
