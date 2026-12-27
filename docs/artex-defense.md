# ARTEX defense: how to detect and stop ARTEX attacks

ARTEX is an open source, multi-agent AI penetration-testing framework that threat
actors have also used in real attacks. A planner agent sets goals and worker
agents carry them out with standard offensive tools, retrying and replanning
until they succeed or run out of time.

Heramba is a free, self-hosted defense for the part of that attack that crosses
your web apps and APIs. This page covers what it does, how to turn it on, and
what it does not cover.

## Why deception works against AI agent attacks

IP addresses and user agents are easy for an attacker to change, so blocklists
age quickly. An agent still has to explore, and that is where decoys catch it.

[Microsoft's ARTEX guidance](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
makes the same point: "Defensive honeypots, decoys, tarpits, and fake wins can
pull autonomous AI attacks away from legitimate targets."

## What Heramba does at each stage

| ARTEX-style behavior | Heramba's response | Mode |
|---|---|---|
| Enumerates web paths | [Decoy endpoints](decoys.md) raise an alert on the first hit | observe |
| Hunts for secrets in `.env`, `.git` or `.aws` | Decoy files, plus [canary tokens](decoys.md) that alert when reused | observe |
| Sends automated, scripted traffic | [Behavioral classifier](classifier.md) scores the source without using an LLM | observe |
| Reads responses and chases leads | [Fabricated leads](counter-agent.md) send it to more decoys | protect |
| Retries at machine speed | Tarpit and per-source rate limiting | protect |
| Calls out or exfiltrates through your app | Deny-by-default [egress firewall](enforcement.md) | protect |

## How to detect ARTEX attacks

Start in observe mode, which does not alter legitimate traffic:

```bash
go install github.com/Armur-Ai/heramba/cmd/heramba@latest
heramba config init     # writes .heramba.yml in observe mode
heramba serve --upstream http://127.0.0.1:3000
```

Then request a decoy to confirm that detection works:

```bash
curl -s -o /dev/null http://127.0.0.1:8080/.env
```

Send alerts to your SIEM using the sinks in [metrics & alerting](metrics.md), or
watch them live with [`heramba watch`](dashboards.md).

## How to slow down and stop ARTEX attacks

Once you trust the detections, opt into protect mode:

```bash
heramba serve --mode protect --upstream http://127.0.0.1:3000
```

Some protections have their own settings in `.heramba.yml`. Fabricated leads need
`counter.enabled: true` (see [counter-agent deception](counter-agent.md)), and
the egress firewall needs `egress.enabled: true` plus your `allowed_hosts` (see
[enforcement](enforcement.md)). Rate limiting is off until you set
`rate_limit_rps`. To run a standalone AI agent tarpit
with no upstream, use [`heramba trap`](active-defense.md).

## What Heramba does not cover

- **It is one layer.** Heramba sees HTTP traffic routed through it. It does not
  see port scans, password spraying against your identity provider, or activity
  on hosts and in cloud control planes. Keep patching, MFA, EDR and log
  monitoring in place.
- **It detects behavior, not the ARTEX name.** A decoy hit tells you a source is
  hostile. It does not prove which tool was used.
- **Agents can adapt.** An agent that recognizes or ignores decoys can avoid
  them. Deception raises the attacker's cost and exposes them, but it is not a
  guarantee.
- **It is pre-release.** We have not published results from testing against a
  live ARTEX deployment.

## FAQ

### Is there a free ARTEX defense tool?

Yes. Heramba is free to self-host to protect your own applications.

### Is Heramba an open source ARTEX defense?

The engine's code is public under FSL-1.1-ALv2, which is a source-available
license and not an OSI-approved open source one. Each release becomes Apache-2.0
open source after two years. See the [licensing FAQ](LICENSING_FAQ.md).

### Does it work against other AI pentesting agents?

The decoys and classifier look at behavior and are not tied to ARTEX, so they
apply to any autonomous agent that enumerates your app over HTTP.

### Is Heramba affiliated with ARTEX?

No. Heramba is an independent defensive project by Armur.
