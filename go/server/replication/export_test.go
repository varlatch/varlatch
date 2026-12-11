// SPDX-License-Identifier: AGPL-3.0-or-later

package replication

import (
	"io"
	"time"
)

// Tests run with the first daily base a day after the start: a random time
// of day would sometimes fall within the time a test lets pass.
func init() {
	dailyPhase = func(now time.Time) (time.Duration, error) {
		return now.Sub(now.Truncate(DefaultDailyBaseInterval)), nil
	}
}

func TipMetadataQueryForTest() string {
	return tipMetadataQuery(true)
}

func NextOrgKeyVersionQueryForTest() string {
	return nextOrgKeyVersionQuery
}

func (p *PageCollector) SetCutoverHookAfterSwapForTest(fn func()) {
	p.mu.Lock()
	p.testHookAfterSwap = fn
	p.mu.Unlock()
}

func (p *PageCollector) SetCutoverHookBeforeNotifyForTest(fn func()) {
	p.mu.Lock()
	p.testHookBeforeNotify = fn
	p.mu.Unlock()
}

func SetTipHeadHookForTest(fn func()) {
	testHookAfterTipHead = fn
}

func (s *LeafStore) SetAfterValidateHookForTest(fn func()) {
	s.testHookAfterValidate = fn
}

func (s *LeafStore) SetJournalReaderHookForTest(fn func(io.Reader) io.Reader) {
	s.testWrapJournalReader = fn
}

func (s *LeafStore) SetSkipQuarantineClearForTest(skip bool) {
	s.testSkipQuarantineClearAfterSave = skip
}

func (s *LeafStore) SetBeforeLoadBrokenSaveHookForTest(fn func() error) {
	s.testHookBeforeLoadBrokenSave = fn
}

func (b *BaseBuilder) SetAfterSnapshotHookForTest(fn func() error) {
	b.testHookAfterSnapshot = fn
}

func (b *BaseBuilder) SetBeforeSaveStateHookForTest(fn func() error) {
	b.testHookBeforeSaveState = fn
}

func (s *TickSealer) SetBeforeSaveStateHookForTest(fn func() error) {
	s.testHookBeforeSaveState = fn
}

func (s *Spool) SetBeforeDiscardSaveIndexHookForTest(fn func() error) {
	s.mu.Lock()
	s.testHookBeforeDiscardSaveIndex = fn
	s.mu.Unlock()
}

func (s *Spool) SetAfterFirstEvictUnlinkHookForTest(fn func() error) {
	s.mu.Lock()
	s.testHookAfterFirstEvictUnlink = fn
	s.mu.Unlock()
}

func (s *Service) SetBeforeKEKBreakSaveHookForTest(fn func() error) {
	s.opMu.Lock()
	s.testHookBeforeKEKBreakSave = fn
	s.opMu.Unlock()
}
