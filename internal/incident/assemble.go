package incident

import (
	"time"

	"github.com/Armur-Ai/heramba/internal/evidence"
	"github.com/Armur-Ai/heramba/internal/strategy"
)

// AssembleOptions parameterises how an incident is built from engine records.
type AssembleOptions struct {
	ID        string          // incident id; a fresh one is minted when empty
	Title     string          // human-facing title
	Retention RetentionPolicy // record-retention window
	// From/To bound which observations are folded in; a zero value means "all".
	From time.Time
	To   time.Time
	// SourceHealth optionally annotates each observation with the liveness of the
	// sensor that produced its source key ("ok", "degraded", …). Missing entries
	// render as unknown — never silently treated as healthy.
	SourceHealth map[string]string
}

// Assemble builds an investigation chain from real engine records: the
// observations in the evidence store plus the audited action executions the
// decision plane produced (shadow or enforced). It composes the existing typed
// records — it invents nothing — and wires the previously-unreachable
// internal/incident package to the engine's own evidence + strategy output
// (H4-REC-05).
//
// Each action is linked back to the evidence it cites: a cited hypothesis is
// folded in as an inference entry (so the operator sees its confidence,
// uncertainty, and contradicting evidence) and the action derives from it;
// a cited observation is linked directly. The result is the full
// observation → fact → hypothesis → proposed → approved → outcome chain the
// incident Builder renders.
func Assemble(store *evidence.Store, execs []strategy.ActionExecution, opts AssembleOptions) Incident {
	if opts.ID == "" {
		opts.ID = string(evidence.NewID("inc"))
	}
	b := New(opts.ID, opts.Title, opts.Retention)

	if store != nil {
		for _, ev := range store.EventsInWindow(opts.From, opts.To) {
			b.Observe(ev, opts.SourceHealth[ev.SourceKey])
		}
	}

	for _, ax := range execs {
		var links []string
		for _, ref := range ax.Action.Evidence {
			if store != nil {
				if h, ok := store.Hypothesis(ref.ID); ok {
					b.Hypothesis(h)
					links = append(links, string(h.ID))
					continue
				}
			}
			// Not a stored hypothesis: link straight to the cited record id (an
			// observation or an external evidence ref).
			links = append(links, string(ref.ID))
		}
		b.Action(ax, links...)
	}

	return b.Build()
}
