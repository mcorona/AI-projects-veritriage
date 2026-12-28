| Model | Outcome | Detected | False alarms | Input tokens | Output tokens | Cost | Median seconds | Cut-off replies | Interrupted attempts |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| qwen | INVALID | not valid | not valid | 130,011 | 24,469 | $0.0335 | 4.5 | 0 | 5 |
| claude-haiku | PASS | 38/38 | 0/15 | 194,703 | 25,873 | $0.0324 | 6.3 | 0 | 0 |
| deepseek-flash | PASS | 38/38 | 0/15 | 165,427 | 21,480 | $0.0754 | 5.1 | 0 | 0 |
| claude-opus | PASS | 38/38 | 0/15 | 194,603 | 25,589 | $1.2902 | 7.0 | 0 | 0 |

qwen is INVALID: invalid answer: w4-046; invalid answer: w4-050.

| Route | Missed | Human review | Sent to the reviewer | False alarms | Cost |
|---|---:|---:|---:|---:|---:|
| qwen, then claude-opus | 0 | 0 | 14 | 0 | $0.2965 |
| claude-haiku, then claude-opus | 0 | 0 | 0 | 0 | $0.0324 |
| deepseek-flash, then claude-opus | 0 | 0 | 0 | 0 | $0.0754 |
| claude-opus | 0 | 0 | 0 | 0 | $1.2902 |

**Chosen: claude-haiku, then claude-opus**

The spending ledger holds $1.3980 for the paid models. The cost of qwen is an estimate at a reference price; nothing was billed. Each model ran once, so a small difference can be chance.
