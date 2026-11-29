# Postmortem: <short title>

- **Date / time (UTC):** <start> – <end> (<duration>)
- **Author:** <name> · **Reviewers:** <names>
- **Severity:** <low | medium | high | critical> · **Status:** <draft | reviewed | actions in progress | closed>
- **Related records:** incident #<id>, problem #<id>, change #<id>, audit entries <seq range>

Blameless: describe what the system and process allowed, not who made a mistake.

## Summary
<Two or three sentences: what happened, who/what was affected, how it was resolved.>

## Impact
- What was affected and for how long (alerts delayed? incidents missed? a key left active?).
- How many incidents/changes/users were involved. Use measured numbers only; write "unknown" if unknown.

## Timeline (UTC)
| Time | Event | Source (audit seq / log / alarm) |
| --- | --- | --- |
| hh:mm | <what happened> | <where it is recorded> |
| hh:mm | Detected by <alarm / analyst> | |
| hh:mm | Mitigated / resolved | |

## Detection
How was it noticed? Could it have been noticed sooner? Did the right rule/chain fire? Was any detection missed (and why: rule gap, event not delivered, parsing)?

## Root cause
<The underlying cause, not the trigger. Use "5 whys" if helpful. Link to the problem record.>

## Resolution and recovery
What was done, by whom, approved by whom (four-eyes), and how recovery was verified.

## What went well / what went badly / where we got lucky
- 
- 
- 

## Action items
| # | Action | Type (prevent / detect / mitigate / process) | Owner | Due | Ticket |
| --- | --- | --- | --- | --- | --- |
| 1 | | | | | |

## Appendix
Relevant log excerpts (redact secrets), queries, screenshots.
