// Command heramba is the CLI for the Heramba active-deception defense engine.
//
// Heramba defends the application/API layer that autonomous attack swarms
// target, by denying the attacker clean ground-truth signal and trapping it in
// deception — rather than matching payloads (WAF) or watching hosts (EDR).
//
// Safety: the engine defaults to OBSERVE mode (detection only, nothing inline).
// Inline PROTECT mode is explicit opt-in.
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		runServe(os.Args[2:])
	case "watch":
		runWatch(os.Args[2:])
	case "dashboard":
		runDashboard(os.Args[2:])
	case "replay":
		runReplay(os.Args[2:])
	case "report":
		runReport(os.Args[2:])
	case "incident":
		runIncident(os.Args[2:])
	case "quickstart":
		runQuickstart(os.Args[2:])
	case "decoys":
		runDecoys(os.Args[2:])
	case "config":
		runConfig(os.Args[2:])
	case "doctor":
		runDoctor(os.Args[2:])
	case "experiment":
		runExperiment(os.Args[2:])
	case "research":
		runResearch(os.Args[2:])
	case "honeypot":
		runHoneypot(os.Args[2:])
	case "trap":
		runTrap(os.Args[2:])
	case "shield":
		runShield(os.Args[2:])
	case "version", "-v", "--version":
		runVersion(os.Args[2:])
	case "help", "-h", "--help":
		usage(os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "heramba: unknown command %q\n\n", os.Args[1])
		usage(os.Stderr)
		os.Exit(2)
	}
}

func usage(w *os.File) {
	fmt.Fprint(w, `heramba — active-deception defense for the app/API layer

usage:
  heramba <command> [flags]

commands:
  serve        run the edge runtime (observe mode by default)
  watch        live attack dashboard (TUI) over the event stream
  dashboard    dark enterprise web dashboard (browser) over the event stream
  replay       feed a recorded JSONL capture through the configured alert sinks
  report       render a shareable incident report (markdown/html) from a capture
  incident     build an investigation chain (evidence + shadow actions) from a capture
  quickstart   detect your stack and generate a tailored .heramba.yml
  decoys       generate and list decoys / canary tokens
  config       create, inspect, or lint configuration
  doctor       check the environment and configuration
  honeypot     serve the stateful deception app behind the edge (no upstream)
  trap         active-defense endpoint: trip-URLs → tarpit + labyrinth + poison
  shield       orchestrate the defensive tool suite (agat, byakugan, sharingan, skillscan) over a target
  experiment   run the reproducible four-baseline defense evaluation
  research     reproducible Phase 2 experiments and protocol manifest
  version      print version
  help         show this help

Heramba starts in OBSERVE mode (detection only). Inline PROTECT mode is opt-in.
Docs: https://github.com/Armur-Ai/heramba
`)
}
