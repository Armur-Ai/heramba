package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/Armur-Ai/heramba/internal/incident"
	"github.com/Armur-Ai/heramba/internal/intel"
)

// runIncident builds an investigation chain from a recorded JSONL capture and
// renders an incident report. It lifts the capture into the intelligence plane
// (evidence) exactly as `serve` does, runs the same SHADOW decision path to
// produce the bounded actions Heramba WOULD propose, and assembles the
// observation → … → outcome timeline over both. Nothing is enforced.
//
//	heramba incident events.jsonl                  # Markdown to stdout
//	heramba incident --json --out inc.json events.jsonl
func runIncident(args []string) {
	fs := flag.NewFlagSet("incident", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "render machine-readable JSON instead of Markdown")
	out := fs.String("out", "", "write to this file instead of stdout")
	title := fs.String("title", "incident", "incident title")
	retain := fs.Duration("retention", 90*24*time.Hour, "record-retention window")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: heramba incident [--json] [--out file] [--title t] [--retention d] <events.jsonl|->")
		fmt.Fprintln(os.Stderr, "\nBuilds an observation→fact→hypothesis→action→outcome investigation chain")
		fmt.Fprintln(os.Stderr, "from a capture, with the SHADOW actions the engine would propose (none enforced).")
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)

	src := fs.Arg(0)
	if src == "" {
		fs.Usage()
		os.Exit(2)
	}

	evs, err := readEvents(src)
	if err != nil {
		fmt.Fprintln(os.Stderr, "heramba incident:", err)
		os.Exit(1)
	}

	// Lift the capture into evidence and accumulate the shadow situation, the
	// same wiring serve uses.
	ing := intel.NewIngestor(nil, "edge")
	advisor := newShadowAdvisor()
	for _, e := range evs {
		_ = ing.Emit(e)
		_ = advisor.Emit(e)
	}

	inc := incident.Assemble(ing.Store(), advisor.Propose(), incident.AssembleOptions{
		Title:     *title,
		Retention: incident.RetentionPolicy{MaxAge: *retain},
	})

	var buf bytes.Buffer
	if *asJSON {
		err = inc.WriteJSON(&buf)
	} else {
		err = inc.WriteMarkdown(&buf)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "heramba incident:", err)
		os.Exit(1)
	}

	if *out == "" {
		fmt.Print(buf.String())
		return
	}
	if err := os.WriteFile(*out, buf.Bytes(), 0o644); err != nil { //nolint:gosec
		fmt.Fprintln(os.Stderr, "heramba incident:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "heramba: wrote %s (%d evidence event(s), %d proposed action(s))\n",
		*out, len(evs), len(inc.Actions))
}
