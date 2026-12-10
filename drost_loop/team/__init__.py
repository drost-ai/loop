"""The Synthesizer team: readers who establish what must be defended, and engineers who build it.

One engagement is worked in two phases, each a set of Tess Core sessions.

1. Reading. Readers, blind to each other, each read the whole findings bundle and everything
   Sentry says of the target, and write one sourced row for each root cause that needs a
   defence. They then check each other's rows against the bundle. Code lays the rows and the
   answers side by side as the board. Nothing is merged, ranked or decided by a model. The
   board's defence groups are the units of work.
2. Engineering. Engineers start a few at a time, each after the one before has claimed. Each
   claims groups of the board on a shared whiteboard, builds the detection rule and virtual
   patch for them as files, and posts what the others need. The last one starts when the rest
   have finished, and tests the whole set.

What the team leaves in its output folder is then checked by Loop itself, with Sentry's own
matcher over the exact bytes of the bundle Loop holds, before anything is installed. When
Drost Adversarial has validated what was installed, a smaller team revises only the defences
that were bypassed.

The shape is that of the board team in MECS Engineer (readers, their cross-check, a board,
engineers and a whiteboard), with two differences that the material calls for. A finding is
hostile data and a defence is installed on a production gateway, so every check that decides
anything runs on Loop's side of the workbench, from Loop's own copy of the bundle; and the
whiteboard is kept on Loop's side too, where a command run in the workbench cannot write it.
"""
