---
description: Start a work session on the program, sized to the time and energy the author has today.
---

Start today's session on the VeriTriage program.

1. Read `curriculum/curriculum.yaml`. The current phase is the one with `status: in-progress`; if none
   is in progress, it is the first `planned` phase. If that phase is still `planned`, propose changing
   it to `in-progress` (through a pull request) before anything else.
2. Read the latest entry in `docs/journal/` and run `git status` and `git log --oneline -10` to see
   where the last session stopped.
3. Ask the author one question: how much time and energy they have today. Never assume a fixed number
   of hours; the pace is theirs and changes from day to day. $ARGUMENTS may already answer it.
4. Propose one to three concrete tasks that fit that time, taken from the current phase's labs and
   deliverables, in order. For each: what to do, which file it touches, and how the author will know it
   is done (a test that passes, a check that turns green).
5. Respect the learning contract in `CLAUDE.md`: the author writes the core of each lab. Offer
   explanations, reviews, and tests; build a part in full only when the author says "build it".
6. End with one line: what "done for today" means.
