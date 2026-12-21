# Dark Factory — Lynx Team

A three-seat autonomous software factory running on Band. One dispatch
starts the loop; the seats plan, build and verify without a human in the
loop.

- `FACTORY.md` — how the factory works.
- `mandates/` — what each seat runs.
- `room.json` — the band transcript.
- `stage-<n>/` — each stage's service: source, Dockerfile, RUN.md.

To run a stage: read `stage-<n>/RUN.md`. The image builds from a clean
base and the service starts with no manual setup.
