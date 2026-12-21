---
id: ddos-syn-flood
title: SYN flood (DoS) triage and syn_protect response
category: denial_of_service
attack_ids: [T1499.001, T1498]
section_categories:
  response-options: firewall_waf_blocking
  execution-prerequisites: firewall_waf_blocking
  rollback-guidance: remediation
---

## Observed indicators

- ddos_syn_flood: the per-agent Random Forest classifier labels a network window as attack from the SYN half-open signature — a spike in SYN_RECV sockets, kernel SYN cookies being emitted, and the SYN backlog queue overflowing (listen-queue drops) inside the observation window.
- The target is a listening service on the monitored host (for example the vulnerable web service); the inbound SYN rate is far above the host baseline for that port.
- The three-way-handshake completion ratio collapses: many half-open (SYN_RECV) connections relative to very few ESTABLISHED ones.

## Required evidence

- The NET_WINDOW_STATS the agent sampled: SYN_RECV high-water mark, SYN-cookie counter delta, listen-queue drop delta, passive-open delta, and the window length.
- The target port and the model decision (label plus the features that drove it) for that window, so the score is traceable to observed counters rather than to a guess.
- Source address distribution when available; note explicitly when source IPs are absent or appear spoofed (randomised) rather than inferring a single attacker.

## ATT&CK mapping

- T1499.001 Endpoint Denial of Service: Service Exhaustion Flood — exhausting the target's connection/backlog state with half-open SYNs. This is the primary mapping for a single-host SYN flood.
- T1498 Network Denial of Service — use only when the evidence shows the saturation is of the network link rather than of the endpoint's connection state.
- These DoS techniques are not present in the bundled MITRE data set, so the names are not auto-resolved; map them by evidence only, never by assumption.

## Alternative explanations

- Flash crowd / legitimate load spike: a real surge completes handshakes, so the ESTABLISHED count and the completion ratio rise together — unlike a flood, where SYN_RECV rises while ESTABLISHED stays flat.
- benign_with_errors: a misbehaving client or health-check reconnecting rapidly can raise passive opens without the backlog overflow signature.
- A slow or rate-limited SYN probe may look like scanning, not a flood; distinguish by backlog pressure, not by SYN count alone.

## Investigation steps

- Confirm the window counters: SYN_RECV high-water, SYN-cookie delta and listen-queue drops must all move together before calling it a flood.
- Check the handshake completion ratio for the window; a flood keeps it near zero.
- Determine whether sources are few and real or many and spoofed — this decides whether syn_protect can help at all.
- Correlate with the target service's own logs for request completion, to separate connection-state exhaustion from application-layer impact.

## Response options

- syn_protect (semi-auto, admin approval): enables TCP SYN cookies and installs a per-source SYN rate limit on the target port, with a default auto-rollback timer.
- Measured limitation (LARP lab, Random Forest SYN-flood study): syn_protect is effective when the flood comes from a small number of real source addresses — SYN cookies plus per-source limiting restore service. Against a source-spoofed flood (randomised source IPs), SYN cookies still protect the backlog but the per-source rate limit is effectively bypassed, so mitigation at the network edge / upstream (ISP, border device) is required. Do not present syn_protect as a full remedy for spoofed-source floods.
- Always prefer the least-disruptive action that matches the evidence; host isolation is disproportionate for a pure SYN flood and removes the service entirely.

## Execution prerequisites

- An agent online on the target host with the syn_protect capability advertised.
- The target port taken from the incident evidence, not hard-coded.
- A reversible firewall path (dedicated chain) and the current tcp_syncookies value captured so rollback can restore it.

## Operational risks

- A per-source SYN rate limit can throttle a legitimate busy client that shares a source address (NAT); scope the limit to the attack window and the target port.
- Enabling SYN cookies changes TCP option behaviour for new connections during the window; acceptable during an active flood, but note it in the audit trail.
- Against spoofed sources the rate limit gives a false sense of containment; record that upstream blocking is still needed.

## Rollback guidance

- syn_protect.disable() removes the dedicated chain and restores the captured tcp_syncookies value; the default rollback timer also reverts automatically if approval lapses.
- If the agent cannot disable cleanly, remove the chain with a direct firewall command and restore tcp_syncookies by hand, then confirm no syn_protect or syn-demo chain remains.
- Record the before/after tcp_syncookies value and the window counters so the thesis report shows measured effect, not an assumed one.
