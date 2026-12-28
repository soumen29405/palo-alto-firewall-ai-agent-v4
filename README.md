# Palo Alto Firewall AI Agent V4

Offline, deterministic policy hygiene assistant for normalized PAN-OS security rules. Advisory only; no live API, LLM or writes.

## Features
- Duplicate candidates: identical modeled match fields and action.
- Shadow candidates: earlier enabled rule covers later rule across modeled dimensions.
- Zero-hit allow-rule candidates with explicit observation window and reset status.
- Missing telemetry and unsupported match conditions flagged separately.

## Run
```bash
python agent.py sample_rules.csv
python -m unittest discover -s tests
```
Python 3.10+, standard library only.

## Input contract
CSV in effective evaluation order within each device/vsys/rulebase. Fields: `name,device,vsys,rulebase,disabled,from_zone,to_zone,source,destination,application,service,action,advanced_match,hits,observation_days,counter_reset`. Multi-values use semicolons. `advanced_match=none` is an analyst assertion that other dimensions are unrestricted. Missing disabled state is excluded. Scope identifiers are case-sensitive. Use one row per rule; normalize vendor objects consistently. Telemetry is supplied by the analyst, not retrieved. Set reset to yes if counters were reset during the window.

## Limitations
Candidate findings only, not proof. No address/service group expansion, CIDR containment, negation, users, HIP, schedules, URL categories, decryption, dynamic objects, Panorama inheritance, implicit rules, or effective-policy retrieval. Duplicate comparison ignores logging, profiles and other non-match settings. Exact symbolic values only; any is the sole wildcard. Zero hits does not establish safe removal, especially for deny, emergency or periodic rules. Verify HA peers, observation coverage, counter resets and business need. No automated changes. Sample tests only; real PAN-OS exports not tested.
