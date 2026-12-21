# FACTORY

This factory runs a three-seat band: a coordinator, an implementer and a
reviewer. One dispatch starts the loop; the seats then plan, build and
verify without a human in the loop.

- `mandates/` — what each seat runs and why it has that role.
- `room.json` — the full band transcript, exported from the room.
- `stage-<n>/` — each stage ships its own source, Dockerfile and RUN.md,
  so any stage builds and starts with a single command in a clean
  environment.

The coordinator delegates, the implementer writes, the reviewer verifies
independently and reports evidence. Nothing ships until the reviewer's
verdict passes.
