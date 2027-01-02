// SPDX-License-Identifier: AGPL-3.0-or-later

package auth_test

import (
	"crypto/mldsa"
	"encoding/json"
	"testing"

	"github.com/varlatch/varlatch/go/server/auth"
	"github.com/varlatch/varlatch/go/server/auth/authtest"
)

// A post-quantum passkey (ML-DSA-65 or ML-DSA-44): it is offered before the
// classical algorithms, registers, signs in, and signs nothing in with
// another key's signature.
func TestMLDSAPasskey(t *testing.T) {
	for _, c := range []struct {
		alg    int64
		params mldsa.Parameters
	}{{-49, mldsa.MLDSA65()}, {-48, mldsa.MLDSA44()}} {
		e := newEnv(t)
		g, err := e.svc.IssueBootstrapGrant(e.ctx)
		if err != nil {
			t.Fatal(err)
		}
		o, err := e.svc.RegistrationOptions(e.ctx, auth.CSRFBinding(browserCSRF), g.Token, nil)
		if err != nil {
			t.Fatal(err)
		}
		offered, _ := json.Marshal(o.PubKeyCredParams)
		if want := `[{"alg":-49,"type":"public-key"},{"alg":-48,"type":"public-key"},{"alg":-8,"type":"public-key"},{"alg":-7,"type":"public-key"},{"alg":-257,"type":"public-key"}]`; string(offered) != want {
			t.Fatalf("the algorithms offered: %s", offered)
		}
		k := authtest.NewMLDSA(t, c.params)
		e.enroll(k, browserCSRF)
		if _, err := e.signIn(k, browserCSRF); err != nil {
			t.Errorf("signing in with COSE algorithm %d: %v", c.alg, err)
		}
		k.MLDSA = authtest.NewMLDSA(t, c.params).MLDSA
		if _, err := e.signIn(k, browserCSRF); err == nil {
			t.Errorf("COSE algorithm %d: another key signed in", c.alg)
		}
	}
}
