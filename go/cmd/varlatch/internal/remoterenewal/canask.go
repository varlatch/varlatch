// SPDX-License-Identifier: Apache-2.0

package remoterenewal

import (
	"context"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"
	"github.com/varlatch/varlatch/go/lib/jsjson"
)

// AskAnswer is the server's last word on whether the stored session, refused
// as expired, may still ask for a renewal (ADR-0082 Decision 2).
type AskAnswer struct {
	CredentialID string `json:"credentialId"`
	CanAsk       bool   `json:"canAsk"`
	At           string `json:"at"`
}

// CheckCanAsk asks the server, over the signed status read, whether the
// enrolled session it just refused may still ask for a renewal, and keeps the
// answer for status --json. nil when there is nothing to ask (not enrolled,
// turned off, a renewal or a chain end outstanding) or no answer: only the
// server decides, never this machine's clock. It starts no request.
func (m *Machine) CheckCanAsk(ctx context.Context) (*AskAnswer, error) {
	var token, id string
	var signer Signer
	err := m.locked(func(s *step) (bool, error) {
		key, err := s.files.Key()
		if err != nil || key == nil || key.DisabledAt != "" || s.j.Renewal != nil || len(s.j.ChainEnds) > 0 {
			return false, err
		}
		entry, err := s.entry()
		if err != nil {
			return false, err
		}
		if of, _ := entry.Value("credentialId").(string); of == "" || of != key.CredentialID {
			return false, nil
		}
		if signer, err = key.Signer(); err != nil {
			return false, err
		}
		token, id = clientctx.EntryToken(entry), key.CredentialID
		return false, nil
	})
	if err != nil || token == "" {
		return nil, err
	}
	op, err := m.random(18)
	if err != nil {
		return nil, err
	}
	answer := &AskAnswer{CredentialID: id, At: m.nowISO()}
	st, err := m.API.RenewalStatus(ctx, token, signer, op)
	switch {
	case IsKind(err, KindGeneric): // unknown to the server, or past retention
	case err != nil:
		return nil, err
	case st.CanAsk == nil:
		return nil, nil
	default:
		answer.CanAsk = *st.CanAsk
	}
	same := false
	err = m.locked(func(s *step) (bool, error) {
		now, err := s.token()
		if err != nil {
			return false, err
		}
		if same = now == token; same {
			s.j.Ask = answer
		}
		return same, nil
	})
	if err != nil || !same {
		return nil, err // signed in again, or out, meanwhile
	}
	return answer, nil
}

// askOf is the kept answer for the entry's session, nil for another's.
func (j *Journal) askOf(entry any) *AskAnswer {
	o, ok := entry.(jsjson.Object)
	if !ok || j.Ask == nil {
		return nil
	}
	if id, _ := o.Value("credentialId").(string); id != j.Ask.CredentialID {
		return nil
	}
	return j.Ask
}
