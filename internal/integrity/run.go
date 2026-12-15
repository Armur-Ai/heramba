package integrity

import (
	"context"
	"time"
)

// Run drives periodic evaluation: it calls Check once per value received on
// ticks until ctx is cancelled or ticks is closed. The caller supplies the tick
// channel, so production passes a time.Ticker's channel while tests feed ticks
// explicitly — the Monitor itself starts no real timer, keeping periodic
// behaviour testable without wall-clock waits.
//
// onResult, when non-nil, is called with each evaluation and its error (which
// may be an authoriser or source error surfaced as uncertainty). Run never stops
// on a Check error: integrity monitoring is resilient, so a transient source or
// authoriser failure is reported and the loop continues.
func (m *Monitor) Run(ctx context.Context, ticks <-chan time.Time, onResult func(Evaluation, error)) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case _, ok := <-ticks:
			if !ok {
				return nil
			}
			ev, err := m.Check(ctx)
			if onResult != nil {
				onResult(ev, err)
			}
		}
	}
}
