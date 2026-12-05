// SPDX-License-Identifier: AGPL-3.0-or-later

package notifyurl

import (
	"context"
	"fmt"
	"time"

	"github.com/varlatch/varlatch/go/server/auth"
)

// The Service is where remote renewal queues its alerts (ADR-0074
// Decision 8): auth calls it once a request commits and once it closes.
var _ auth.RenewalNotifier = (*Service)(nil)

// RenewalRequested queues a committed request's alert to its person's
// notification URL: RenewalMessage, with no token and no secret, opening
// the request's page. A person without a URL gets nothing.
func (s *Service) RenewalRequested(_ context.Context, n auth.RenewalNotice) {
	email := n.Email
	if email == "" {
		email = "your account"
	}
	estimate := time.UnixMicro(n.EstimateExpiresAt).Sub(s.now())
	s.Enqueue(n.IdentityID, n.RequestID, RenewalMessage(n.Machine, about(estimate), email, n.Dashboard, n.Page))
}

// RenewalClosed drops a request's alert: it was approved, denied,
// cancelled, refused, capped, ended with its chain or expired.
func (s *Service) RenewalClosed(requestID string) { s.Drop(requestID) }

// about is a length as an alert says it, rounded: minutes under an hour
// and a half, hours under two days, days after that; at least a minute.
func about(d time.Duration) string {
	d = max(d, time.Minute)
	switch {
	case d < 90*time.Minute:
		return plural(int64(d.Round(time.Minute)/time.Minute), "minute")
	case d < 47*time.Hour+30*time.Minute:
		return plural(int64(d.Round(time.Hour)/time.Hour), "hour")
	}
	return plural(int64(d.Round(24*time.Hour)/(24*time.Hour)), "day")
}

func plural(n int64, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}
