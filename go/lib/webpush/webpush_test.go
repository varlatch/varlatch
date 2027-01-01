// SPDX-License-Identifier: Apache-2.0

package webpush

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"
)

// RFC 8291, Section 5 and Appendix A: the exact body of its example.
func TestEncryptIsRFC8291(t *testing.T) {
	dec := func(s string) []byte {
		b, err := b64.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sender, err := ecdh.P256().NewPrivateKey(dec("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
	if err != nil {
		t.Fatal(err)
	}
	s := Subscription{
		P256dh: "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
		Auth:   "BTBZMqHH6r4Tts7J_aSIgg", // gitleaks:allow (the example printed in RFC 8291, Section 5)
	}
	got, err := encrypt(s, []byte("When I grow up, I want to be a watermelon"), sender, dec("DGv6ra1nlYgDCS1FRnbzlw"))
	if err != nil {
		t.Fatal(err)
	}
	const want = "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
	if b64.EncodeToString(got) != want {
		t.Fatalf("body %s", b64.EncodeToString(got))
	}
}

func TestRequest(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := k.Private()
	if err != nil {
		t.Fatal(err)
	}
	if k, err = ParseKey(raw); err != nil {
		t.Fatal(err)
	}
	browser, _ := ecdh.P256().GenerateKey(nil)
	s := Subscription{Endpoint: "https://push.example.com:8443/send/secret", P256dh: b64.EncodeToString(browser.PublicKey().Bytes()), Auth: b64.EncodeToString(make([]byte, 16))}
	now := time.Unix(1_800_000_000, 0)
	req, err := Request(k, s, []byte("hello"), Options{TTL: 10 * time.Minute, Subject: "https://sender.example", Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("TTL") != "600" || req.Header.Get("Urgency") != "high" || req.Header.Get("Content-Encoding") != "aes128gcm" {
		t.Fatalf("headers %v", req.Header)
	}
	token, pub, ok := strings.Cut(strings.TrimPrefix(req.Header.Get("Authorization"), "vapid t="), ", k=")
	if want, _ := k.Public(); !ok || pub != want {
		t.Fatalf("authorization %q", req.Header.Get("Authorization"))
	}
	parts := strings.Split(token, ".")
	claims, _ := b64.DecodeString(parts[1])
	var c struct {
		Aud, Sub string
		Exp      int64
	}
	if err := json.Unmarshal(claims, &c); err != nil || c.Aud != "https://push.example.com:8443" || c.Sub != "https://sender.example" || c.Exp != now.Unix()+12*3600 {
		t.Fatalf("claims %s %v", claims, err)
	}
	point, _ := b64.DecodeString(pub)
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := b64.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(sig) != 64 || !ecdsa.Verify(key, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("the signature does not verify")
	}
	if _, err := Request(k, s, make([]byte, MaxPlaintext+1), Options{Now: now}); err == nil {
		t.Fatal("too long a message")
	}
	for _, bad := range []Subscription{{P256dh: s.P256dh, Auth: "AAAA"}, {P256dh: "AAAA", Auth: s.Auth}, {P256dh: b64.EncodeToString(append([]byte{4}, make([]byte, 64)...)), Auth: s.Auth}} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
