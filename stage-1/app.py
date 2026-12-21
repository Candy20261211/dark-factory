"""Exposure, stage 1: tracks what deployments run, which advisories they are exposed to,
and plans the day's upgrades.

Standard library only. State lives in memory behind one lock; every request that changes
state (or stores an idempotent response) is appended to a write-ahead log and fsynced before
the response is sent. Start-up loads the latest snapshot and replays the log after it.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

FORMAT = "exposure-export"
FORMAT_VERSION = 1
EXPORT_SECRET = b"exposure-stage-1:export-seal:7f3c9a"
SNAPSHOT_EVERY = 10000         # log records between snapshots

VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
EXPLOITED, OVERDUE = 10, 5


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str = ""):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message or code

    def body(self) -> dict:
        return {"error": {"code": self.code, "message": self.message}}


def invalid(message: str) -> ApiError:
    return ApiError(422, "validation_failed", message)


# --- value checks ------------------------------------------------------------------------

_vcache: dict[str, tuple] = {}


def vkey(text: str) -> tuple:
    got = _vcache.get(text)
    if got is None:
        m = VERSION_RE.fullmatch(text)
        got = tuple(int(p) for p in m.groups())
        _vcache[text] = got
    return got


def is_int(v) -> bool:
    return type(v) is int  # noqa: E721  (bool is not an int here)


def need_obj(v, what: str) -> dict:
    if not isinstance(v, dict):
        raise invalid(f"{what} must be an object")
    return v


def fields(obj: dict, required: set, optional: set = frozenset(), what: str = "body") -> None:
    extra = set(obj) - required - set(optional)
    if extra:
        raise invalid(f"{what}: unknown field(s) {sorted(extra)}")
    missing = required - set(obj)
    if missing:
        raise invalid(f"{what}: missing field(s) {sorted(missing)}")


def need_int(v, lo: int, hi: int | None, what: str) -> int:
    if not is_int(v) or v < lo or (hi is not None and v > hi):
        raise invalid(f"{what} must be an integer from {lo}" + (f" to {hi}" if hi is not None else ""))
    return v


def need_version(v, what: str = "version") -> str:
    if not isinstance(v, str) or not VERSION_RE.fullmatch(v):
        raise invalid(f"{what} is not a version")
    return v


def need_package(v) -> str:
    if not isinstance(v, str) or not PACKAGE_RE.fullmatch(v):
        raise invalid("package is not a valid name")
    return v


def need_id(v, what: str) -> str:
    if not isinstance(v, str) or not ID_RE.fullmatch(v):
        raise invalid(f"{what} is not a valid id")
    return v


def need_token(v, what: str = "token") -> str:
    if not isinstance(v, str) or not v:
        raise invalid(f"{what} must be a non-empty string")
    return v


def need_day(body: dict) -> int:
    return need_int(body.get("day"), 0, None, "day")


def need_windows(v) -> list:
    if not isinstance(v, list) or not v or len(v) > 7:
        raise invalid("windows must be a non-empty list")
    for w in v:
        need_int(w, 0, 6, "window")
    if len(set(v)) != len(v):
        raise invalid("windows must be distinct")
    return list(v)


def inside(version: str, ranges: list) -> bool:
    at = vkey(version)
    for r in ranges:
        lo, hi = r["introduced"], r["fixed"]
        if (lo is None or at >= vkey(lo)) and (hi is None or at < vkey(hi)):
            return True
    return False


def days_to_fix(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


# --- the state ---------------------------------------------------------------------------

class State:  # pylint: disable=too-many-instance-attributes
    def __init__(self):
        self.tokens: dict[str, str] = {}        # token -> caller
        self.holder: dict[str, str] = {}        # caller -> current token
        self.used: set[str] = set()             # every token ever held
        self.teams: list[str] = []
        self.deps: dict[str, dict] = {}
        self.releases: dict[str, dict] = {}     # package -> {version: day}
        self.sorted_rel: dict[str, list] = {}   # package -> [version] oldest first (derived)
        self.advs: dict[str, dict] = {}
        self.by_pkg: dict[str, list] = {}       # package -> [advisory ids] (derived)
        self.exps: dict[tuple, dict] = {}       # (deployment, advisory) -> exposure
        self.max_day = 0
        self.plans: dict[int, dict] = {}
        self.idem: dict[str, dict] = {}         # caller -> key -> [path, body, status, resp]
        self.history: list = []                 # scans, changes and tokens, in order
        self._sorted_exps = None

    # ---- serialisation ----
    def dump(self) -> dict:
        return {
            "teams": self.teams,
            "holder": self.holder,
            "used": sorted(self.used),
            "deployments": self.deps,
            "releases": self.releases,
            "advisories": self.advs,
            "exposures": [[d, a, e] for (d, a), e in sorted(self.exps.items())],
            "max_day": self.max_day,
            "plans": [[d, p] for d, p in sorted(self.plans.items())],
            "idempotency": self.idem,
            "history": self.history,
        }

    @classmethod
    def load(cls, doc: dict) -> "State":
        s = cls()
        s.teams = list(doc["teams"])
        s.holder = dict(doc["holder"])
        s.tokens = {t: c for c, t in s.holder.items()}
        s.used = set(doc["used"])
        s.deps = doc["deployments"]
        for d in s.deps.values():
            if not isinstance(d["packages"], dict):
                raise ValueError("packages")
            for v in d["packages"].values():
                vkey(v)
        s.releases = doc["releases"]
        for pkg, vers in s.releases.items():
            s.sorted_rel[pkg] = sorted(vers, key=vkey)
        s.advs = doc["advisories"]
        for aid in sorted(s.advs):
            s.by_pkg.setdefault(s.advs[aid]["package"], []).append(aid)
        s.exps = {(d, a): e for d, a, e in doc["exposures"]}
        s.max_day = int(doc["max_day"])
        s.plans = {int(d): p for d, p in doc["plans"]}
        s.idem = doc["idempotency"]
        s.history = doc["history"]
        return s

    # ---- helpers ----
    def caller_of(self, token: str | None):
        return self.tokens.get(token) if token else None

    def windowed(self, dep: dict, day: int) -> bool:
        return day % 7 in dep["windows"]

    def dep_view(self, dep_id: str) -> dict:
        d = self.deps[dep_id]
        return {"deployment_id": dep_id, "team_id": d["team_id"],
                "criticality": d["criticality"], "windows": list(d["windows"]),
                "packages": [{"package": p, "version": v} for p, v in sorted(d["packages"].items())],
                "last_scan_day": d["last_scan_day"]}

    def adv_view(self, aid: str) -> dict:
        a = self.advs[aid]
        return {"advisory_id": aid, "package": a["package"],
                "ranges": [dict(r) for r in a["ranges"]], "severity": a["severity"],
                "likelihood": a["likelihood"], "published_day": a["published_day"],
                "exploited_day": a["exploited_day"]}

    def exp_view(self, key: tuple) -> dict:
        e = self.exps[key]
        adv = self.advs[key[1]]
        return {"deployment_id": key[0], "advisory_id": key[1], "package": e["package"],
                "version": e["version"], "opened_day": e["opened_day"], "fix_by": e["fix_by"],
                "exploited": adv["exploited_day"] is not None,
                "overdue": self.max_day > e["fix_by"]}

    def weight(self, key: tuple, day: int) -> int:
        e = self.exps[key]
        adv = self.advs[key[1]]
        crit = self.deps[key[0]]["criticality"]
        w = crit * adv["severity"]
        if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
            w *= EXPLOITED
        if day > e["fix_by"]:
            w *= OVERDUE
        return w

    def sorted_exps(self) -> list:
        if self._sorted_exps is None:
            self._sorted_exps = sorted(self.exps)
        return self._sorted_exps

    def touched(self) -> None:
        self._sorted_exps = None

    def refresh(self, dep_id: str, day: int, only_adv: str | None = None) -> None:
        """Open and close the exposures of one deployment after what it runs changed (or an
        advisory was published)."""
        dep = self.deps[dep_id]
        running = dep["packages"]
        if only_adv is not None:
            adv = self.advs[only_adv]
            v = running.get(adv["package"])
            if v is not None and inside(v, adv["ranges"]) and (dep_id, only_adv) not in self.exps:
                self.exps[(dep_id, only_adv)] = {
                    "package": adv["package"], "version": v, "opened_day": day,
                    "fix_by": day + days_to_fix(adv["severity"])}
                self.touched()
            return
        holding = {}
        for pkg, v in running.items():
            for aid in self.by_pkg.get(pkg, ()):
                if inside(v, self.advs[aid]["ranges"]):
                    holding[aid] = (pkg, v)
        for key in [k for k in self.exps if k[0] == dep_id and k[1] not in holding]:
            del self.exps[key]
        for aid, (pkg, v) in holding.items():
            e = self.exps.get((dep_id, aid))
            if e is not None:
                e["version"] = v
            else:
                self.exps[(dep_id, aid)] = {
                    "package": pkg, "version": v, "opened_day": day,
                    "fix_by": day + days_to_fix(self.advs[aid]["severity"])}
        self.touched()


# --- planning ----------------------------------------------------------------------------

def expected_factor(adv: dict, t: int) -> float:
    """Expected exploitation factor of an advisory on day t, as known now."""
    if adv["exploited_day"] is not None:
        return float(EXPLOITED) if adv["exploited_day"] <= t else 1.0
    age = t - adv["published_day"]
    if age <= 0:
        return 1.0
    p = adv["likelihood"] / 1000.0 * (1.0 - math.exp(-age / 10.0))
    return 1.0 + (EXPLOITED - 1) * p


def horizon(dep: dict, day: int) -> int:
    """Days until the deployment's next window after `day` (1 to 7)."""
    for g in range(1, 8):
        if (day + g) % 7 in dep["windows"]:
            return g
    return 7


def plan(state: State, day: int, slots: int) -> list:
    """Deterministic: iterates in sorted order so a replay of the log gives the same plan."""
    groups: dict[tuple, list] = {}
    for dep_id, aid in state.sorted_exps():
        dep = state.deps[dep_id]
        if state.windowed(dep, day):
            groups.setdefault((dep_id, state.exps[(dep_id, aid)]["package"]), []).append(aid)
    candidates = []
    fcache: dict[tuple, float] = {}
    for (dep_id, pkg) in sorted(groups):
        aids = groups[(dep_id, pkg)]
        dep = state.deps[dep_id]
        running = dep["packages"].get(pkg)
        if running is None:
            continue
        cur = vkey(running)
        newer = [v for v in state.sorted_rel.get(pkg, ()) if vkey(v) > cur]
        if not newer:
            continue
        g = horizon(dep, day)
        crit = dep["criticality"]

        def future(aid, fix_by, _g=g, _crit=crit):
            ck = (aid, fix_by, _g, _crit)
            got = fcache.get(ck)
            if got is not None:
                return got
            adv = state.advs[aid]
            total = 0.0
            for t in range(day, day + _g):
                w = _crit * adv["severity"] * expected_factor(adv, t)
                if t > fix_by:
                    w *= OVERDUE
                total += w
            fcache[ck] = total
            return total

        held_value = {aid: future(aid, state.exps[(dep_id, aid)]["fix_by"]) for aid in aids}
        held = set(aids)
        all_advs = state.by_pkg.get(pkg, ())
        best = None
        for v in newer:
            closed = [a for a in aids if not inside(v, state.advs[a]["ranges"])]
            if not closed:
                continue
            gain = sum(held_value[a] for a in closed)
            opened = [a for a in all_advs if a not in held and inside(v, state.advs[a]["ranges"])]
            loss = sum(future(a, day + days_to_fix(state.advs[a]["severity"])) for a in opened)
            still = len(aids) - len(closed)
            score = (gain - loss, -len(opened), -still)
            if best is None or score > best[0]:
                best = (score, v)
        if best is not None:
            candidates.append((best[0], dep_id, pkg, best[1]))
    candidates.sort(key=lambda c: (-c[0][0], -c[0][1], -c[0][2], c[1], c[2]))
    return [{"deployment_id": d, "package": p, "version": v}
            for _, d, p, v in candidates[:slots]]


# --- requests that change state -------------------------------------------------------------

MUTATIONS = {}


def mutation(name):
    def wrap(fn):
        MUTATIONS[name] = fn
        return fn
    return wrap


@mutation("tokens")
def m_tokens(s: State, caller: str, params: dict, body: dict):
    day = body["day"]
    if "role" in body:
        target = body["role"]
    else:
        if body["team_id"] not in s.teams:
            raise ApiError(404, "not_found", "unknown team")
        target = "team:" + body["team_id"]
    tok = body["token"]
    if tok in s.used:
        raise ApiError(409, "token_taken", "token already used")
    old = s.holder.get(target)
    if old is not None:
        s.tokens.pop(old, None)
    s.holder[target] = tok
    s.tokens[tok] = target
    s.used.add(tok)
    s.history.append({"kind": "token", "day": day, "caller": target})
    out = {"role": body["role"]} if "role" in body else {"team_id": body["team_id"]}
    out["day"] = day
    return 200, {"token": out}


@mutation("releases")
def m_releases(s: State, caller, params, body):
    pkg, ver, day = body["package"], body["version"], body["day"]
    if ver in s.releases.get(pkg, {}):
        raise ApiError(409, "already_released", "already released")
    s.releases.setdefault(pkg, {})[ver] = day
    lst = s.sorted_rel.setdefault(pkg, [])
    lst.append(ver)
    lst.sort(key=vkey)
    return 201, {"release": {"package": pkg, "version": ver, "day": day}}


@mutation("advisories")
def m_advisories(s: State, caller, params, body):
    aid = body["advisory_id"]
    if aid in s.advs:
        raise ApiError(409, "already_exists", "advisory exists")
    day = body["day"]
    s.advs[aid] = {"package": body["package"],
                   "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]}
                              for r in body["ranges"]],
                   "severity": body["severity"], "likelihood": body["likelihood"],
                   "published_day": day, "exploited_day": None}
    lst = s.by_pkg.setdefault(body["package"], [])
    lst.append(aid)
    lst.sort()
    for dep_id in sorted(s.deps):
        if body["package"] in s.deps[dep_id]["packages"]:
            s.refresh(dep_id, day, only_adv=aid)
    return 201, {"advisory": s.adv_view(aid)}


@mutation("exploited")
def m_exploited(s: State, caller, params, body):
    aid = params["advisory_id"]
    adv = s.advs[aid]
    if adv["exploited_day"] is not None:
        raise ApiError(409, "already_exploited", "already flagged")
    adv["exploited_day"] = body["day"]
    return 200, {"advisory": s.adv_view(aid)}


@mutation("scans")
def m_scans(s: State, caller, params, body):
    dep_id = params["deployment_id"]
    for p in body["packages"]:
        if p["version"] not in s.releases.get(p["package"], {}):
            raise ApiError(409, "unknown_release",
                           f"{p['package']} {p['version']} has not been released")
    dep = s.deps[dep_id]
    dep["packages"] = {p["package"]: p["version"] for p in body["packages"]}
    dep["last_scan_day"] = body["day"]
    s.refresh(dep_id, body["day"])
    s.history.append({"kind": "scan", "day": body["day"], "deployment_id": dep_id,
                      "packages": dict(dep["packages"])})
    return 200, {"deployment": s.dep_view(dep_id)}


@mutation("changes")
def m_changes(s: State, caller, params, body):
    dep_id = params["deployment_id"]
    dep = s.deps[dep_id]
    if "criticality" in body:
        dep["criticality"] = body["criticality"]
    if "windows" in body:
        dep["windows"] = list(body["windows"])
    s.history.append({"kind": "change", "day": body["day"], "deployment_id": dep_id,
                      **{k: body[k] for k in ("criticality", "windows") if k in body}})
    return 200, {"deployment": s.dep_view(dep_id)}


@mutation("plans")
def m_plans(s: State, caller, params, body):
    day, slots = body["day"], body["slots"]
    if day in s.plans:
        raise ApiError(409, "already_planned", "this day already has a plan")
    upgrades = params.get("upgrades")        # present when the log is replayed
    if upgrades is None:
        upgrades = plan(s, day, slots)
    p = {"day": day, "slots": slots, "upgrades": upgrades}
    s.plans[day] = p
    return 201, {"plan": p}


def run_mutation(s: State, caller: str, name: str, path: str, params: dict, body: dict,
                 key: str):
    """Steps after validation: repeat (already checked by the caller), stale_time, state.
    Stores the response under the key. Deterministic, so the log can replay it."""
    try:
        if body["day"] < s.max_day:
            raise ApiError(409, "stale_time", "day is before the highest accepted day")
        status, resp = MUTATIONS[name](s, caller, params, body)
        s.max_day = max(s.max_day, body["day"])
    except ApiError as err:
        status, resp = err.status, err.body()
    s.idem.setdefault(caller, {})[key] = [path, canon(body), status, resp]
    return status, resp


# --- body validation ---------------------------------------------------------------------

def v_tokens(body):
    if "role" in body and "team_id" in body:
        raise invalid("name exactly one of role or team_id")
    if "role" in body:
        fields(body, {"role", "token", "day"})
        if body["role"] not in ("feed", "scanner"):
            raise invalid("role must be feed or scanner")
    else:
        fields(body, {"team_id", "token", "day"})
        need_id(body["team_id"], "team_id")
    need_token(body["token"])
    need_day(body)


def v_releases(body):
    fields(body, {"package", "version", "day"})
    need_package(body["package"])
    need_version(body["version"])
    need_day(body)


def v_ranges(ranges):
    if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
        raise invalid("ranges must hold 1 to 10 ranges")
    for r in ranges:
        need_obj(r, "range")
        fields(r, {"introduced", "fixed"}, what="range")
        for k in ("introduced", "fixed"):
            if r[k] is not None:
                need_version(r[k], k)
        if r["introduced"] is not None and r["fixed"] is not None and \
                not vkey(r["introduced"]) < vkey(r["fixed"]):
            raise invalid("introduced must be older than fixed")


def v_advisories(body):
    fields(body, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"})
    need_id(body["advisory_id"], "advisory_id")
    need_package(body["package"])
    v_ranges(body["ranges"])
    need_int(body["severity"], 0, 100, "severity")
    need_int(body["likelihood"], 0, 1000, "likelihood")
    need_day(body)


def v_day_only(body):
    fields(body, {"day"})
    need_day(body)


def v_scans(body):
    fields(body, {"day", "packages"})
    need_day(body)
    pkgs = body["packages"]
    if not isinstance(pkgs, list):
        raise invalid("packages must be a list")
    seen = set()
    for p in pkgs:
        need_obj(p, "package entry")
        fields(p, {"package", "version"}, what="package entry")
        need_package(p["package"])
        need_version(p["version"])
        if p["package"] in seen:
            raise invalid("a package is listed twice")
        seen.add(p["package"])


def v_changes(body):
    fields(body, {"day"}, {"criticality", "windows"})
    need_day(body)
    if "criticality" not in body and "windows" not in body:
        raise invalid("a change needs criticality or windows")
    if "criticality" in body:
        need_int(body["criticality"], 1, 5, "criticality")
    if "windows" in body:
        need_windows(body["windows"])


def v_plans(body):
    fields(body, {"day", "slots"})
    need_day(body)
    need_int(body["slots"], 0, 1000, "slots")


def v_reset(body) -> None:
    need_obj(body, "body")
    fields(body, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"})
    teams, deps = body["teams"], body["deployments"]
    if not isinstance(teams, list) or not isinstance(deps, list):
        raise invalid("teams and deployments must be lists")
    tokens, team_ids, dep_ids = [], set(), set()
    for t in teams:
        need_obj(t, "team")
        fields(t, {"team_id", "token"}, what="team")
        need_id(t["team_id"], "team_id")
        if t["team_id"] in team_ids:
            raise invalid("duplicate team_id")
        team_ids.add(t["team_id"])
        tokens.append(need_token(t["token"]))
    for d in deps:
        need_obj(d, "deployment")
        fields(d, {"deployment_id", "team_id", "criticality", "windows"}, what="deployment")
        need_id(d["deployment_id"], "deployment_id")
        if d["deployment_id"] in dep_ids:
            raise invalid("duplicate deployment_id")
        dep_ids.add(d["deployment_id"])
        if not isinstance(d["team_id"], str) or d["team_id"] not in team_ids:
            raise invalid("deployment's team is not listed")
        need_int(d["criticality"], 1, 5, "criticality")
        need_windows(d["windows"])
    for k in ("feed_token", "scanner_token", "ops_token"):
        tokens.append(need_token(body[k], k))
    if len(set(tokens)) != len(tokens):
        raise invalid("tokens must be unique")


def state_from_reset(body) -> State:
    s = State()
    s.teams = [t["team_id"] for t in body["teams"]]
    for t in body["teams"]:
        s.holder["team:" + t["team_id"]] = t["token"]
    s.holder["feed"] = body["feed_token"]
    s.holder["scanner"] = body["scanner_token"]
    s.holder["ops"] = body["ops_token"]
    s.tokens = {t: c for c, t in s.holder.items()}
    s.used = set(s.tokens)
    for d in body["deployments"]:
        s.deps[d["deployment_id"]] = {"team_id": d["team_id"], "criticality": d["criticality"],
                                      "windows": list(d["windows"]), "packages": {},
                                      "last_scan_day": None}
    return s


# --- durable storage ---------------------------------------------------------------------

class Store:
    def __init__(self, folder: str):
        self.folder = folder
        os.makedirs(folder, exist_ok=True)
        self.snap_path = os.path.join(folder, "snapshot.json")
        self.log_path = os.path.join(folder, "wal.jsonl")
        self.seq = 0
        self.since_snapshot = 0
        self.log = None

    def _fsync_dir(self):
        try:
            fd = os.open(self.folder, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            pass

    def recover(self) -> State:
        state, snap_seq = State(), 0
        if os.path.exists(self.snap_path):
            with open(self.snap_path, "rb") as f:
                doc = json.loads(f.read())
            state, snap_seq = State.load(doc["state"]), doc["seq"]
        self.seq = snap_seq
        if os.path.exists(self.log_path):
            with open(self.log_path, "rb") as f:
                data = f.read()
            good = 0
            for line in data.split(b"\n"):
                if not line:
                    good += 1
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    break           # torn tail: never acknowledged
                good += len(line) + 1
                if rec["seq"] <= snap_seq:
                    continue
                apply_record(state, rec)
                self.seq = rec["seq"]
                self.since_snapshot += 1
            if good < len(data):
                with open(self.log_path, "r+b") as f:
                    f.truncate(min(good, len(data)))
                    f.flush()
                    os.fsync(f.fileno())
        self.log = open(self.log_path, "ab")
        return state

    def append(self, rec: dict) -> None:
        self.seq += 1
        rec["seq"] = self.seq
        self.log.write(canon(rec).encode() + b"\n")
        self.log.flush()
        os.fsync(self.log.fileno())
        self.since_snapshot += 1

    def snapshot(self, state: State) -> None:
        tmp = self.snap_path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(json.dumps({"seq": self.seq, "state": state.dump()},
                               separators=(",", ":")).encode())
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.snap_path)
        self._fsync_dir()
        self.log.close()
        self.log = open(self.log_path, "wb")
        self.log.flush()
        os.fsync(self.log.fileno())
        self._fsync_dir()
        self.since_snapshot = 0


def apply_record(state: State, rec: dict) -> None:
    run_mutation(state, rec["caller"], rec["name"], rec["path"], rec["params"], rec["body"],
                 rec["key"])


# --- the service -------------------------------------------------------------------------

class Service:
    def __init__(self, folder: str):
        self.lock = threading.Lock()
        self.store = Store(folder)
        self.state = self.store.recover()

    # ---- export / import ----
    def export(self) -> dict:
        dumped = self.state.dump()
        payload = canon(dumped)
        seal = hashlib.sha256(EXPORT_SECRET + payload.encode()).hexdigest()
        return {"format": FORMAT, "format_version": FORMAT_VERSION, "state": dumped,
                "seal": seal}

    def import_doc(self, doc) -> None:
        try:
            if not isinstance(doc, dict) or set(doc) != {"format", "format_version", "state", "seal"} \
                    or doc["format"] != FORMAT or doc["format_version"] != FORMAT_VERSION:
                raise ValueError("not an export")
            payload = canon(doc["state"])
            if hashlib.sha256(EXPORT_SECRET + payload.encode()).hexdigest() != doc["seal"]:
                raise ValueError("seal")
            new = State.load(json.loads(payload))
        except Exception as exc:  # pylint: disable=broad-except
            raise invalid(f"not a document this service exported: {exc}") from None
        self.state = new
        self.store.snapshot(new)


ROUTES = [
    ("POST", re.compile(r"/tokens"), "tokens"),
    ("POST", re.compile(r"/releases"), "releases"),
    ("POST", re.compile(r"/advisories"), "advisories"),
    ("POST", re.compile(r"/advisories/([^/]+)/exploited"), "exploited"),
    ("GET", re.compile(r"/advisories/([^/]+)"), "get_advisory"),
    ("POST", re.compile(r"/deployments/([^/]+)/scans"), "scans"),
    ("POST", re.compile(r"/deployments/([^/]+)/changes"), "changes"),
    ("GET", re.compile(r"/deployments/([^/]+)"), "get_deployment"),
    ("GET", re.compile(r"/exposures"), "exposures"),
    ("POST", re.compile(r"/plans"), "plans"),
    ("GET", re.compile(r"/summary"), "summary"),
]

ALLOWED = {
    "tokens": {"ops"}, "releases": {"feed"}, "advisories": {"feed"}, "exploited": {"feed"},
    "get_advisory": {"ops"}, "scans": {"scanner"}, "changes": {"ops"},
    "get_deployment": {"ops", "team"}, "exposures": {"ops", "team"}, "plans": {"ops"},
    "summary": {"ops"},
}

VALIDATORS = {"tokens": v_tokens, "releases": v_releases, "advisories": v_advisories,
              "exploited": v_day_only, "scans": v_scans, "changes": v_changes,
              "plans": v_plans}


def role(caller: str) -> str:
    return "team" if caller.startswith("team:") else caller


def parse_json(raw: bytes):
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise invalid("body is not valid JSON") from None


class App:
    def __init__(self, service: Service):
        self.svc = service

    def handle(self, method: str, target: str, headers, raw: bytes):
        split = urlsplit(target)
        path = split.path
        if path == "/health":
            if method == "GET":
                return 200, {"status": "ok"}
            raise ApiError(405, "method_not_allowed", "use GET")
        if path.startswith("/_test/"):
            return self.test_endpoint(method, path, raw)
        for m, rx, name in ROUTES:
            found = rx.fullmatch(path)
            if found:
                if m != method:
                    continue
                params = [unquote(g) for g in found.groups()]
                return self.api(name, path, params, split.query, headers, raw)
        raise ApiError(404, "not_found", "no such route")

    def test_endpoint(self, method, path, raw):
        svc = self.svc
        if path == "/_test/reset" and method == "POST":
            body = parse_json(raw)
            v_reset(body)
            with svc.lock:
                svc.state = state_from_reset(body)
                svc.store.snapshot(svc.state)
            return 204, None
        if path == "/_test/export" and method == "GET":
            with svc.lock:
                return 200, RawJSON(json.dumps(svc.export(), separators=(",", ":")).encode())
        if path == "/_test/import" and method == "POST":
            body = parse_json(raw)
            with svc.lock:
                svc.import_doc(body)
            return 204, None
        raise ApiError(404, "not_found", "no such route")

    def api(self, name, path, params, query, headers, raw):  # pylint: disable=too-many-arguments,too-many-branches
        svc = self.svc
        auth = headers.get("Authorization") or ""
        token = auth[7:] if auth.startswith("Bearer ") else None
        with svc.lock:
            s = svc.state
            caller = s.caller_of(token)
            if caller is None:
                raise ApiError(401, "unauthenticated", "missing or unknown token")
            if role(caller) not in ALLOWED[name]:
                raise ApiError(403, "forbidden", "this caller may not make this call")
            pmap = {}
            if name in ("exploited", "get_advisory"):
                if params[0] not in s.advs:
                    raise ApiError(404, "not_found", "unknown advisory")
                pmap["advisory_id"] = params[0]
            elif name in ("scans", "changes", "get_deployment"):
                dep = s.deps.get(params[0])
                if dep is None or (role(caller) == "team" and dep["team_id"] != caller[5:]):
                    raise ApiError(404, "not_found", "unknown deployment")
                pmap["deployment_id"] = params[0]

            if name == "get_advisory":
                return 200, {"advisory": s.adv_view(pmap["advisory_id"])}
            if name == "get_deployment":
                return 200, {"deployment": s.dep_view(pmap["deployment_id"])}
            if name == "summary":
                return 200, self.summary(s)
            if name == "exposures":
                return 200, self.exposures(s, caller, query)

            body = parse_json(raw)
            need_obj(body, "body")
            VALIDATORS[name](body)
            key = headers.get("Idempotency-Key")
            if key is None or not 1 <= len(key) <= 200:
                raise invalid("Idempotency-Key header of 1 to 200 characters is required")
            seen = s.idem.get(caller, {}).get(key)
            if seen is not None:
                if seen[0] == path and seen[1] == canon(body):
                    return seen[2], seen[3]
                raise ApiError(409, "idempotency_key_reuse",
                               "this key was used with a different request")
            status, resp = run_mutation(s, caller, name, path, pmap, body, key)
            if name == "plans" and status == 201:
                pmap = dict(pmap, upgrades=resp["plan"]["upgrades"])
            svc.store.append({"caller": caller, "name": name, "path": path, "params": pmap,
                              "body": body, "key": key})
            if svc.store.since_snapshot >= SNAPSHOT_EVERY:
                svc.store.snapshot(s)
            return status, resp

    @staticmethod
    def summary(s: State) -> dict:
        day = s.max_day
        overdue = exploited = risk = 0
        for key, e in s.exps.items():
            if day > e["fix_by"]:
                overdue += 1
            if s.advs[key[1]]["exploited_day"] is not None:
                exploited += 1
            risk += s.weight(key, day)
        return {"day": day, "open_exposures": len(s.exps), "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    @staticmethod
    def exposures(s: State, caller: str, query: str) -> dict:
        q = parse_qs(query, keep_blank_values=True)

        def one(name):
            vals = q.get(name)
            return None if vals is None else vals[-1]

        limit_s, after_s, dep_s = one("limit"), one("after"), one("deployment_id")
        limit = 100
        if limit_s is not None:
            if not re.fullmatch(r"[0-9]{1,6}", limit_s) or not 1 <= int(limit_s) <= 500:
                raise invalid("limit must be from 1 to 500")
            limit = int(limit_s)
        after = None
        if after_s is not None:
            parts = after_s.split("/")
            if len(parts) != 2 or not all(ID_RE.fullmatch(p) for p in parts):
                raise invalid("after must be <deployment_id>/<advisory_id>")
            after = (parts[0], parts[1])
        team = caller[5:] if role(caller) == "team" else None
        if dep_s is not None:
            dep = s.deps.get(dep_s)
            if dep is None or (team is not None and dep["team_id"] != team):
                raise ApiError(404, "not_found", "unknown deployment")
        rows, more = [], False
        for key in s.sorted_exps():
            if after is not None and key <= after:
                continue
            if dep_s is not None and key[0] != dep_s:
                continue
            if team is not None and s.deps[key[0]]["team_id"] != team:
                continue
            if len(rows) == limit:
                more = True
                break
            rows.append(s.exp_view(key))
        return {"exposures": rows, "has_more": more}


class RawJSON:  # pylint: disable=too-few-public-methods
    """A response body already encoded while the state lock was held."""

    def __init__(self, data: bytes):
        self.data = data


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    app: App = None

    def log_message(self, *args):  # quiet
        pass

    def _serve(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length) if length > 0 else b""
        try:
            status, body = self.app.handle(self.command, self.path, self.headers, raw)
        except ApiError as err:
            status, body = err.status, err.body()
        except Exception as exc:  # pylint: disable=broad-except
            import traceback
            traceback.print_exc()
            status, body = 500, {"error": {"code": "internal", "message": str(exc)}}
        if body is None:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        data = body.data if isinstance(body, RawJSON) else \
            json.dumps(body, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _serve


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256
    allow_reuse_address = True


def main():
    port = int(os.environ.get("PORT", "8080"))
    folder = os.environ.get("DATA_DIR", "/data")
    Handler.app = App(Service(folder))
    server = Server(("0.0.0.0", port), Handler)
    print(f"exposure listening on {port}, data in {folder}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    sys.setrecursionlimit(10000)
    main()
