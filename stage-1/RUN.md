# Exposure — stage 1

Build and start the service (no manual setup; state is kept in `/data` inside the container,
which survives a container restart):

```sh
docker build -t exposure-stage-1 stage-1 && docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-1
```

Run from the repository root. `GET /health` answers `200` once the service is ready.

To run without Docker (Python 3.11+, standard library only):

```sh
PORT=8080 DATA_DIR=./data python3 stage-1/app.py
```

## Design notes

- One process, one in-memory state behind a lock. Every request that changes state or
  stores an idempotent response is appended to a write-ahead log (`/data/wal.jsonl`) and
  fsynced before the response is sent; start-up loads `/data/snapshot.json` and replays the
  log after it, so every response already sent stays true after a SIGKILL.
- `POST /_test/reset` and `POST /_test/import` write a fresh snapshot; the log is compacted
  into a snapshot every few thousand records.
- `GET /_test/export` returns the state with a SHA-256 seal; `POST /_test/import` refuses any
  document whose seal does not match (`422`).
- Plans: every open exposure on a deployment in its window that some newer release closes
  is a candidate (one per deployment and package). For each, the release chosen maximises
  the expected weight removed until that deployment's next window (exploit likelihood and
  the overdue factor included) minus the weight of exposures the new version would open.
  Candidates are taken best first up to `slots`, so a plan only leaves slots unused when no
  further upgrade would close an open exposure.
