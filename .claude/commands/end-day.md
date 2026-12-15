---
description: Close the session, record it in the journal, and leave the next step ready.
---

Close today's session on the VeriTriage program.

1. From `git log`, `git diff` and this conversation, list what was done today, what did not work and
   why, and the open question for next time.
2. Find the current week's entry in `docs/journal/` (create it from `docs/templates/weekly-log.md` if it
   does not exist yet, and add its row to `docs/journal/README.md`). Add today's work to it. Report
   hours only if the author gives them; model cost only from the traces.
3. Run `make lint`, `make test` and `make curriculum-check`. Report any failure plainly.
4. Put the journal update on a branch and propose a pull request. Ask before pushing.
5. End with the single next step for the next session.
