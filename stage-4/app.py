#!/usr/bin/env python3
import copy
import hashlib
import hmac
import json
import logging
import os
import re
import sqlite3
import threading
from functools import cmp_to_key
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit


ECOSYSTEMS = ("plain", "wren", "heron", "crane")
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")
PLAIN_RE = re.compile(r"(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\Z")
NUMBER_RE = r"(?:0|[1-9][0-9]{0,8})"


class ApiError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def error(status, code, message):
    raise ApiError(status, code, message)


def validation(message="The request is invalid."):
    error(422, "validation_failed", message)


def conflict(code, message):
    error(409, code, message)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def require_object(value, fields):
    if not isinstance(value, dict) or set(value) != set(fields):
        validation()
    return value


def require_fields(value, allowed, required):
    if not isinstance(value, dict) or not set(required).issubset(value) or not set(value).issubset(allowed):
        validation()


def require_string(value):
    if not isinstance(value, str) or not value:
        validation()
    return value


def require_day(value):
    if not is_int(value) or value < 0:
        validation("day must be a non-negative integer.")
    return value


def require_int(value, low, high, field):
    if not is_int(value) or value < low or value > high:
        validation(f"{field} is out of range.")
    return value


def require_id(value):
    if not isinstance(value, str) or ID_RE.fullmatch(value) is None:
        validation("id is invalid.")
    return value


def require_package(value):
    if not isinstance(value, str) or PACKAGE_RE.fullmatch(value) is None:
        validation("package is invalid.")
    return value


def require_ecosystem(value):
    ecosystem = value
    if ecosystem not in ECOSYSTEMS:
        validation("ecosystem is invalid.")
    return ecosystem


def cmp_plain(a, b):
    aa = tuple(int(x) for x in a.split("."))
    bb = tuple(int(x) for x in b.split("."))
    return (aa > bb) - (aa < bb)


def parse_wren(text):
    match = re.fullmatch(r"(" + NUMBER_RE + r")\.(" + NUMBER_RE + r")\.(" + NUMBER_RE + r")(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?", text)
    if match is None:
        return None
    prerelease = match.group(4)
    if prerelease:
        for identifier in prerelease.split("."):
            if identifier.isdigit() and not re.fullmatch(NUMBER_RE, identifier):
                return None
    return tuple(int(x) for x in match.group(1, 2, 3)), prerelease


def cmp_wren(a, b):
    ca = parse_wren(a)
    cb = parse_wren(b)
    cc = cmp_plain(".".join(str(x) for x in ca[0]), ".".join(str(x) for x in cb[0]))
    if cc:
        return cc
    pa, pb = ca[1], cb[1]
    if pa is None and pb is None:
        return 0
    if pa is None:
        return 1
    if pb is None:
        return -1
    aa, bb = pa.split("."), pb.split(".")
    for ia, ib in zip(aa, bb):
        an = ia.isdigit()
        bn = ib.isdigit()
        if an and bn:
            ai, bi = int(ia), int(ib)
            if ai != bi:
                return (ai > bi) - (ai < bi)
        elif an:
            return 1
        elif bn:
            return -1
        elif ia != ib:
            return (ia > ib) - (ia < ib)
    return (len(aa) > len(bb)) - (len(aa) < len(bb))


def parse_heron(text):
    match = re.fullmatch(r"(?:(0|[1-9][0-9]{0,8})!)?(" + NUMBER_RE + r"(?:\." + NUMBER_RE + r"){0,4})(?:(\.dev|\.post|a|b|rc)(" + NUMBER_RE + r"))?", text)
    if match is None:
        return None
    epoch = int(match.group(1) or 0)
    release = tuple(int(x) for x in match.group(2).split("."))
    suffix = match.group(3)
    suffix_number = int(match.group(4)) if suffix else 0
    if suffix == ".dev":
        rank = 0
    elif suffix == "a":
        rank = 1
    elif suffix == "b":
        rank = 2
    elif suffix == "rc":
        rank = 3
    elif suffix is None:
        rank = 4
    else:
        rank = 5
    return epoch, release, rank, suffix_number


def cmp_heron(a, b):
    ca, cb = parse_heron(a), parse_heron(b)
    if ca[0] != cb[0]:
        return (ca[0] > cb[0]) - (ca[0] < cb[0])
    n = max(len(ca[1]), len(cb[1]))
    aa = ca[1] + (0,) * (n - len(ca[1]))
    bb = cb[1] + (0,) * (n - len(cb[1]))
    if aa != bb:
        return (aa > bb) - (aa < bb)
    if ca[2] != cb[2]:
        return (ca[2] > cb[2]) - (ca[2] < cb[2])
    if ca[2] != 4:
        if ca[3] != cb[3]:
            return (ca[3] > cb[3]) - (ca[3] < cb[3])
    return 0


def crane_runs(text):
    runs = []
    i = 0
    while i < len(text):
        if text[i].isdigit():
            j = i
            while j < len(text) and text[j].isdigit():
                j += 1
            runs.append(("digit", text[i:j]))
        else:
            j = i
            while j < len(text) and not text[j].isdigit():
                j += 1
            runs.append(("nondigit", text[i:j]))
        i = j
    return runs


def non_digit_rank_char(char):
    if char == "~":
        return -1
    if char.isalpha() and char.isascii():
        return 1 + ord(char)
    if char == ".":
        return 1000
    if char == "+":
        return 1001
    return ord(char)


def cmp_crane_nondigit(a, b):
    n = max(len(a), len(b))
    for i in range(n):
        ca = a[i] if i < len(a) else None
        cb = b[i] if i < len(b) else None
        if ca is None and cb is None:
            continue
        ra = 0 if ca is None else non_digit_rank_char(ca)
        rb = 0 if cb is None else non_digit_rank_char(cb)
        if ra != rb:
            return (ra > rb) - (ra < rb)
    return 0


def cmp_crane_part(a, b):
    aa, bb = crane_runs(a), crane_runs(b)
    n = max(len(aa), len(bb))
    for i in range(n):
        ar = aa[i] if i < len(aa) else None
        br = bb[i] if i < len(bb) else None
        if ar is None:
            if br is None:
                continue
            if br[0] == "digit":
                bi = int(br[1])
                if bi != 0:
                    return -1
                continue
            cc = cmp_crane_nondigit("", br[1])
            if cc:
                return cc
        if br is None:
            if ar[0]=="digit":
                ai = int(ar[1])
                if ai != 0:
                    return 1
                continue
            cc = cmp_crane_nondigit(ar[1], "")
            if cc:
                return cc
        if ar[0] == br[0] == "digit":
            ai, bi = int(ar[1]), int(br[1])
            if ai != bi:
                return (ai > bi) - (ai < bi)
        else:
            sa = ar[1] if ar is not None else ""
            sb = br[1] if br is not None else ""
            cc = cmp_crane_nondigit(sa, sb)
            if cc:
                return cc
    return 0


def parse_crane(text):
    match = re.fullmatch(r"(?:(0|[1-9][0-9]{0,8}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?", text)
    if match is None:
        return None
    for part in (match.group(2), match.group(3) or "0"):
        for run_type, run in crane_runs(part):
            if run_type=="digit" and (len(run)>9 or (len(run)>1 and run.startswith("0"))):
                # Leading zeros are allowed for crane digit runs.
                pass
            if run_type=="digit" and len(run)>9:
                return None
    return int(match.group(1) or 0), match.group(2), match.group(3) or "0"


def cmp_crane(a, b):
    ca, cb = parse_crane(a), parse_crane(b)
    if ca[0] != cb[0]:
        return (ca[0] > cb[0]) - (ca[0] < cb[0])
    cc = cmp_crane_part(ca[1], cb[1])
    if cc:
        return cc
    return cmp_crane_part(ca[2], cb[2])


def parse_version(ecosystem, text):
    if not isinstance(text, str) or len(text) > 64:
        return None
    if ecosystem == "plain":
        return PLAIN_RE.fullmatch(text) is not None
    if ecosystem == "wren":
        return parse_wren(text) is not None
    if ecosystem == "heron":
        return parse_heron(text) is not None
    if ecosystem == "crane":
        return parse_crane(text) is not None
    return False


def cmp_version(ecosystem, a, b):
    if ecosystem == "plain":
        return cmp_plain(a, b)
    if ecosystem == "wren":
        return cmp_wren(a, b)
    if ecosystem == "heron":
        return cmp_heron(a, b)
    return cmp_crane(a, b)


def package_key(ecosystem, package):
    return ecosystem + ":" + package


def split_package_key(key):
    ecosystem, package = key.split(":", 1)
    return ecosystem, package


def empty_state():
    return {
        "teams": {}, "deployments": {}, "tokens": {}, "held_tokens": [],
        "releases": {}, "advisories": {}, "exposures": {}, "exposure_history": [],
        "plans": {}, "freezes": {}, "yanked": {}, "idempotency": {}, "max_day": 0,
        "history": {}, "snapshots": {}, "timeline": [], "knowledge_events": [],
        "acceptances": [], "next_order": 0,
    }


class Store:
    def __init__(self, filename):
        path = Path(filename)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self.db.commit()
        row = self.db.execute("SELECT value FROM state WHERE id=1").fetchone()
        self.state = empty_state() if row is None else json.loads(row[0])
        if row is None:
            self.db.execute("INSERT INTO state(id,value) VALUES(1,?)", (canonical(self.state),))
        secret = self.db.execute("SELECT value FROM metadata WHERE key='export_key'").fetchone()
        if secret is None:
            secret = os.urandom(32).hex()
            self.db.execute("INSERT INTO metadata(key,value) VALUES('export_key',?)", (secret,))
        self.export_key = secret[0].encode()
        self.db.commit()

    def save(self):
        self.db.execute("UPDATE state SET value=? WHERE id=1", (canonical(self.state),))
        self.db.commit()

    def sign(self, state):
        return hmac.new(self.export_key, canonical(state).encode(), hashlib.sha256).hexdigest()


DASHBOARD = """<!doctype html>
<html><head><meta charset="utf-8"><title>Exposure dashboard</title></head>
<body>
<input id="dashboard-token" data-testid="dashboard-token" type="password">
<button id="dashboard-open" data-testid="dashboard-open">Open</button>
<button id="dashboard-refresh" data-testid="dashboard-refresh">Refresh</button>
<div id="dashboard-error" data-testid="dashboard-error" hidden></div>
<div id="summary" hidden>
<span data-testid="summary-day"></span><span data-testid="summary-open-exposures"></span>
<span data-testid="summary-overdue"></span><span data-testid="summary-exploited-open"></span>
<span data-testid="summary-risk"></span>
</div>
<select id="exposures-ecosystem" data-testid="exposures-ecosystem">
<option value="">Every ecosystem</option><option value="plain">plain</option>
<option value="wren">wren</option><option value="heron">heron</option><option value="crane">crane</option>
</select>
<div id="exposures" data-testid="exposures"></div>
<script>
let token="", opened=false;
const err=document.querySelector('[data-testid="dashboard-error"]');
const summary=document.querySelector('#summary');
async function load(){
  err.hidden=true; err.textContent="";
  try{
    const h={'Authorization':'Bearer '+token};
    const s=await fetch('/summary',{headers:h}); const sj=await s.json();
    if(s.status!==200){throw {message:sj.error&&sj.error.message||"Invalid token"}}
    for(const [k,v] of Object.entries(sj)) { const el=document.querySelector('[data-testid="summary-'+({'open_exposures':'open-exposures','exploited_open':'exploited-open'}[k]||k)+'"]'); if(el) el.textContent=v;}
    const eco=document.querySelector('[data-testid="exposures-ecosystem"]').value;
    const u='/exposures?limit=50'+(eco?'&ecosystem='+encodeURIComponent(eco):'');
    const e=await fetch(u,{headers:h}); const ej=await e.json();
    if(e.status!==200) throw {message:ej.error&&ej.error.message||"Invalid token"};
    const box=document.querySelector('[data-testid="exposures"]'); box.innerHTML="";
    for(const x of ej.exposures){
      const id=x.deployment_id+'/'+x.advisory_id;
      const row=document.createElement('div'); row.dataset.testid='exposure-'+id;
      row.innerHTML='<span data-testid="exposure-'+id+'-package">'+x.ecosystem+' '+x.package+'</span>'+
        '<span data-testid="exposure-'+id+'-version">'+x.version+'</span>'+
        '<span data-testid="exposure-'+id+'-due">'+x.fix_by+'</span>'+
        '<span data-testid="exposure-'+id+'-state">'+(x.exploited?'exploited':(x.overdue?'overdue':'open'))+'</span>';
      box.appendChild(row);
    }
    summary.hidden=false; opened=true;
  }catch(e){summary.hidden=true; boxClear(); err.textContent=e.message||"Invalid token"; err.hidden=false;}
}
function boxClear(){const b=document.querySelector('[data-testid="exposures"]'); if(b)b.innerHTML=""}
document.querySelector('[data-testid="dashboard-open"]').onclick=()=>{token=document.querySelector('[data-testid="dashboard-token"]').value;load()};
document.querySelector('[data-testid="dashboard-refresh"]').onclick=()=>load();
document.querySelector('[data-testid="exposures-ecosystem"]').onchange=()=>{if(opened)load()};
</script></body></html>"""


class ExposureService:
    def __init__(self, db_path):
        self.store = Store(db_path)
        self.state = self.store.state
        self.lock = threading.RLock()

    def handle(self, method, target, headers, raw=b""):
        with self.lock:
            try:
                status, body = self._dispatch(method.upper(), target, headers, raw)
            except ApiError as exc:
                status, body = exc.status, {"error": {"code": exc.code, "message": exc.message}}
            self.store.state = self.state
            return status, copy.deepcopy(body)

    def _dispatch(self, method, target, headers, raw):
        parsed = urlsplit(target)
        path, query = parsed.path, parsed.query
        if path == "/health" and method == "GET":
            return 200, {"status": "ok"}
        if path == "/dashboard" and method == "GET":
            return 200, DASHBOARD
        if path.startswith("/_test/"):
            return self._test(method, path, raw)

        route, params, allowed = self._route(method, path)
        identity = self._authenticate(headers)
        if route is None:
            error(404, "not_found", "The requested resource was not found.")
        if identity["kind"] not in allowed:
            error(403, "forbidden", "This caller is not allowed to make the request.")

        if route in ("deployment_get", "deployment_scan", "deployment_change"):
            deployment_id = require_id(unquote(params["deployment_id"]))
            deployment = self.state["deployments"].get(deployment_id)
            if deployment is None:
                error(404, "not_found", "The requested resource was not found.")
            if identity["kind"] == "team" and deployment["team_id"] != identity["team_id"]:
                error(404, "not_found", "The requested resource was not found.")
            if route == "deployment_get":
                as_of = self.deployment_as_of_value(parsed.query)
                return 200, {"deployment": self.deployment_view(deployment, as_of)}
            body = self.body(raw)
            if route == "deployment_scan":
                command = self.validate_scan(body)
                return self.mutate(identity, path, body, headers, lambda: self.scan(deployment, command))
            command = self.validate_change(body)
            return self.mutate(identity, path, body, headers, lambda: self.change(deployment, command))

        if route in ("advisory_get", "advisory_exploit", "advisory_amend", "advisory_withdraw"):
            advisory_id = require_id(unquote(params["advisory_id"]))
            advisory = self.state["advisories"].get(advisory_id)
            if advisory is None:
                error(404, "not_found", "The requested resource was not found.")
            if route == "advisory_get":
                return 200, {"advisory": self.advisory_view(advisory)}
            body = self.body(raw)
            if route == "advisory_exploit":
                command = self.validate_exploit(body)
                return self.mutate(identity, path, body, headers, lambda: self.exploit(advisory, command))
            if route == "advisory_amend":
                command = self.validate_amendment(body, advisory["ecosystem"])
                return self.mutate(identity,path,body,headers,lambda:self.amend(advisory,command))
            command = self.validate_day_only(body)
            return self.mutate(identity,path,body,headers,lambda:self.withdraw(advisory,command))

        if route == "freeze_create":
            body = self.body(raw)
            command = self.validate_freeze(body)
            def freeze_after_checks():
                deployment = self.state["deployments"].get(command["deployment_id"])
                if deployment is None:
                    error(404, "not_found", "The requested resource was not found.")
                if identity["kind"] == "team" and deployment["team_id"] != identity["team_id"]:
                    error(404, "not_found", "The requested resource was not found.")
                return self.freeze(deployment, command)
            return self.mutate(identity, path, body, headers, freeze_after_checks)

        if route == "acceptance_create":
            body=self.body(raw)
            command=self.validate_acceptance(body)
            def acceptance_after_checks():
                deployment=self.state["deployments"].get(command["deployment_id"])
                if deployment is None or (identity["kind"]=="team" and deployment["team_id"]!=identity["team_id"]):
                    error(404,"not_found","The requested resource was not found.")
                if not any(e["deployment_id"]==command["deployment_id"] and
                           e["advisory_id"]==command["advisory_id"]
                           for e in self.temporal_state(self.state["max_day"])["exposures"].values()):
                    conflict("not_exposed","The deployment has no open exposure to that advisory.")
                return self.acceptance(command)
            return self.mutate(identity,path,body,headers,acceptance_after_checks)

        if route in ("release_create", "advisory_create", "token_create", "plan_create", "yank_create"):
            body = self.body(raw)
            if route == "release_create":
                command = self.validate_release(body)
                operation = lambda: self.release(command)
            elif route == "advisory_create":
                command = self.validate_advisory(body)
                operation = lambda: self.advisory(command)
            elif route == "token_create":
                command = self.validate_token(body)
                operation = lambda: self.rotate_token(command)
            elif route == "plan_create":
                command = self.validate_plan(body)
                operation = lambda: self.plan(command)
            else:
                command = self.validate_yank(body)
                operation = lambda: self.yank(command)
            return self.mutate(identity, path, body, headers, operation)

        if route == "exposures_get":
            return 200, self.list_exposures(identity, query)
        if route == "summary_get":
            return 200, self.summary(query)
        error(404, "not_found", "The requested resource was not found.")

    def _route(self, method, path):
        routes = (
            ("POST","/releases","release_create",("feed",)),
            ("POST","/advisories","advisory_create",("feed",)),
            ("POST","/yanks","yank_create",("feed",)),
            ("POST","/freezes","freeze_create",("team","ops")),
            ("POST","/acceptances","acceptance_create",("team","ops")),
        )
        for method_text, literal, name, allowed in routes:
            if method == method_text and path == literal:
                return name, {}, allowed
        patterns = (
            ("GET",r"/advisories/([^/]+)","advisory_get",("ops",),"advisory_id"),
            ("POST",r"/advisories/([^/]+)/exploited","advisory_exploit",("feed",),"advisory_id"),
            ("POST",r"/advisories/([^/]+)/amendments","advisory_amend",("feed",),"advisory_id"),
            ("POST",r"/advisories/([^/]+)/withdrawal","advisory_withdraw",("feed",),"advisory_id"),
            ("GET",r"/deployments/([^/]+)","deployment_get",("team","ops"),"deployment_id"),
            ("POST",r"/deployments/([^/]+)/scans","deployment_scan",("scanner",),"deployment_id"),
            ("POST",r"/deployments/([^/]+)/changes","deployment_change",("ops",),"deployment_id"),
        )
        for method_text, pattern, name, allowed, param in patterns:
            match = re.fullmatch(pattern, path)
            if method == method_text and match:
                return name, {param: match.group(1)}, allowed
        for method_text, literal, name, allowed in (
            ("GET","/exposures","exposures_get",("team","ops")),
            ("POST","/plans","plan_create",("ops",)),
            ("POST","/tokens","token_create",("ops",)),
            ("GET","/summary","summary_get",("ops",)),
        ):
            if method == method_text and path == literal:
                return name, {}, allowed
        return None, {}, ()

    def _authenticate(self, headers):
        authorization = headers.get("authorization", "")
        if not authorization.startswith("Bearer "):
            error(401, "unauthenticated", "A valid bearer token is required.")
        identity = self.state["tokens"].get(authorization[7:])
        if identity is None:
            error(401, "unauthenticated", "A valid bearer token is required.")
        return identity

    def body(self, raw):
        if not raw:
            validation("A JSON request body is required.")
        try:
            return json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            validation("The request body must be valid JSON.")

    def _test(self, method, path, raw):
        if path == "/_test/reset" and method == "POST":
            body = self.body(raw)
            state = self.reset(body)
            self.state.clear()
            self.state.update(state)
            self.store.save()
            return 204, None
        if path == "/_test/export" and method == "GET":
            return 200, {"format": "exposure-stage-4", "state": self.state,
                         "signature": self.store.sign(self.state)}
        if path == "/_test/import" and method == "POST":
            body = self.body(raw)
            require_object(body, ("format", "state", "signature"))
            if body["format"] == "exposure-stage-1":
                state = self.import_stage1(body)
            elif body["format"] == "exposure-stage-2":
                state = body["state"]
                self.validate_stage2_state(state)
                state = self.normalize_stage2_state(state)
            elif body["format"] == "exposure-stage-3":
                state = body["state"]
                if not isinstance(body["signature"], str) or not hmac.compare_digest(
                    body["signature"], self.store.sign(state)
                ):
                    validation("The export document is invalid.")
                self.validate_stage3_state(state)
                state = self.normalize_stage3_state(state)
            elif body["format"] == "exposure-stage-4":
                state=body["state"]
                if not isinstance(body["signature"],str) or not hmac.compare_digest(
                    body["signature"],self.store.sign(state)
                ):
                    validation("The export document is invalid.")
                self.validate_stage4_state(state)
            else:
                validation("The export document is invalid.")
            max_day = state["max_day"]
            if body["format"] in ("exposure-stage-1","exposure-stage-2","exposure-stage-3","exposure-stage-4"):
                state["history"] = state.get("history", {})
                state["snapshots"] = state.get("snapshots", {})
                if not state["history"]:
                    state["history"] = {str(max_day): self.snapshot_state(state)}
            self.state.clear()
            self.state.update(state)
            self.store.save()
            return 204, None
        error(404, "not_found", "The requested resource was not found.")

    def reset(self, body):
        require_object(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
        if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
            validation()
        state = empty_state()
        team_ids, deployment_ids, tokens = set(), set(), set()
        for team in body["teams"]:
            require_object(team, ("team_id", "token"))
            team_id = require_id(team["team_id"])
            token = require_string(team["token"])
            if team_id in team_ids or token in tokens:
                validation("ids and tokens must be unique.")
            team_ids.add(team_id)
            tokens.add(token)
            state["teams"][team_id] = {"team_id": team_id}
            state["tokens"][token] = {"kind": "team", "team_id": team_id}
            state["held_tokens"].append(token)
        for deployment in body["deployments"]:
            require_object(deployment, ("deployment_id", "team_id", "criticality", "windows"))
            deployment_id = require_id(deployment["deployment_id"])
            team_id = require_id(deployment["team_id"])
            if deployment_id in deployment_ids:
                validation()
            deployment_ids.add(deployment_id)
            if team_id not in team_ids:
                validation("Every deployment must belong to a listed team.")
            criticality = require_int(deployment["criticality"], 1, 5, "criticality")
            windows = deployment["windows"]
            if not isinstance(windows, list) or not windows or any(not is_int(v) or v < 0 or v > 6 for v in windows) or len(set(windows)) != len(windows):
                validation("windows must contain distinct integers from 0 to 6.")
            state["deployments"][deployment_id] = {
                "deployment_id": deployment_id, "team_id": team_id,
                "criticality": criticality, "base_criticality": criticality,
                "windows": list(windows), "base_windows": list(windows),
                "packages": {}, "last_scan_day": None, "changes": [],
            }
        for token_name, kind in (
            ("feed_token", "feed"), ("scanner_token", "scanner"), ("ops_token", "ops")
        ):
            token = require_string(body[token_name])
            if token in tokens:
                validation("ids and tokens must be unique.")
            tokens.add(token)
            state["tokens"][token] = {"kind": kind}
            state["held_tokens"].append(token)
        state["max_day"] = 0
        state["history"] = {"0": self.snapshot_state(state)}
        return state

    def validate_stage2_state(self, state):
        required = {"teams","deployments","tokens","held_tokens","releases","advisories",
                    "exposures","exposure_history","plans","freezes","yanked","idempotency","max_day"}
        if not isinstance(state, dict) or set(state) != required:
            validation("The export document is invalid.")
        if not is_int(state["max_day"]) or state["max_day"] < 0:
            validation("The export document is invalid.")
        for name in ("teams","deployments","tokens","releases","advisories","exposures","plans","freezes","yanked","idempotency"):
            if not isinstance(state[name], dict):
                validation("The export document is invalid.")
        if not isinstance(state["held_tokens"], list) or not isinstance(state["exposure_history"], list):
            validation("The export document is invalid.")

    def validate_stage3_state(self, state):
        required = {"teams","deployments","tokens","held_tokens","releases","advisories",
                    "exposures","exposure_history","plans","freezes","yanked","idempotency","max_day","history","snapshots"}
        if not isinstance(state, dict) or set(state) != required:
            validation("The export document is invalid.")
        if not is_int(state["max_day"]) or state["max_day"] < 0:
            validation("The export document is invalid.")
        for name in ("teams","deployments","tokens","releases","advisories","exposures","plans","freezes","yanked","idempotency","history","snapshots"):
            if not isinstance(state[name], dict):
                validation("The export document is invalid.")
        if not isinstance(state["held_tokens"], list) or not isinstance(state["exposure_history"], list):
            validation("The export document is invalid.")

    def normalize_stage2_state(self, state):
        state = copy.deepcopy(state)
        state.setdefault("history", {})
        state["snapshots"] = {"stage2_import_max_day": state["max_day"]}
        for eco_package, released in state["releases"].items():
            for text, record in list(released.items()):
                if isinstance(record, int) or isinstance(record, dict) and "day" not in record:
                    released[text] = {"day": record if isinstance(record, int) else record.get("day", 0), "requires": []}
                elif isinstance(record, dict) and "requires" not in record:
                    record["requires"] = []
        for exposure in state["exposures"].values():
            exposure.setdefault("via", [])
        for exposure in state["exposure_history"]:
            exposure.setdefault("via", [])
        self.seed_temporal_history(state)
        state["history"] = {str(state["max_day"]): self.snapshot_state(state)}
        return state

    def validate_stage4_state(self,state):
        required={"teams","deployments","tokens","held_tokens","releases","advisories",
                  "exposures","exposure_history","plans","freezes","yanked","idempotency",
                  "max_day","history","snapshots","timeline","knowledge_events","acceptances","next_order"}
        if not isinstance(state,dict) or set(state)!=required:
            validation("The export document is invalid.")
        if not is_int(state["max_day"]) or state["max_day"]<0 or not is_int(state["next_order"]):
            validation("The export document is invalid.")
        mapping_fields=("teams","deployments","tokens","releases","advisories","exposures","plans",
                        "freezes","yanked","idempotency","history","snapshots")
        if any(not isinstance(state[name],dict) for name in mapping_fields):
            validation("The export document is invalid.")
        if any(not isinstance(state[name],list) for name in
               ("held_tokens","exposure_history","timeline","knowledge_events","acceptances")):
            validation("The export document is invalid.")

    def normalize_stage3_state(self,state):
        state=copy.deepcopy(state)
        state.setdefault("timeline",[])
        state.setdefault("knowledge_events",[])
        state.setdefault("acceptances",[])
        state.setdefault("next_order",0)
        self.seed_temporal_history(state)
        state["snapshots"]["stage3_import_max_day"]=state["max_day"]
        return state

    def seed_temporal_history(self,state):
        state.setdefault("timeline",[])
        state.setdefault("knowledge_events",[])
        state.setdefault("acceptances",[])
        state.setdefault("next_order",0)
        if state["timeline"]:
            return
        order=0
        history=state.get("history",{})
        previous={}
        scan_records=[]
        for day_text,snapshot in sorted(history.items(),key=lambda item:int(item[0])):
            for deployment_id,deployment in snapshot.get("deployments",{}).items():
                scan_day=deployment.get("last_scan_day")
                if scan_day is None:
                    continue
                signature=(scan_day,canonical(deployment.get("packages",{})))
                if previous.get(deployment_id)==signature:
                    continue
                previous[deployment_id]=signature
                order+=1
                scan_records.append({"kind":"scan","day":scan_day,"order":order,
                                     "deployment_id":deployment_id,
                                     "packages":copy.deepcopy(deployment.get("packages",{}))})
        for deployment_id,deployment in state.get("deployments",{}).items():
            scan_day=deployment.get("last_scan_day")
            signature=(scan_day,canonical(deployment.get("packages",{})))
            if scan_day is not None and previous.get(deployment_id)!=signature:
                order+=1
                scan_records.append({"kind":"scan","day":scan_day,"order":order,
                                     "deployment_id":deployment_id,
                                     "packages":copy.deepcopy(deployment.get("packages",{}))})
                previous[deployment_id]=signature
        state["timeline"].extend(scan_records)
        for advisory in state.get("advisories",{}).values():
            order+=1
            advisory.setdefault("amended_day",None)
            advisory.setdefault("withdrawn_day",None)
            state["timeline"].append({
                "kind":"advisory_publish","day":advisory["published_day"],"order":order,
                "advisory_id":advisory["advisory_id"],"ecosystem":advisory["ecosystem"],
                "package":advisory["package"],"ranges":copy.deepcopy(advisory["ranges"]),
                "severity":advisory["severity"],"likelihood":advisory["likelihood"],
            })
            if advisory.get("exploited_day") is not None:
                order+=1
                state["timeline"].append({"kind":"advisory_exploit","day":state["max_day"],
                    "order":order,"advisory_id":advisory["advisory_id"],
                    "since":advisory["exploited_day"]})
        legacy_exposures=list(state.get("exposure_history",[]))+list(state.get("exposures",{}).values())
        for exposure in legacy_exposures:
            order+=1
            state["timeline"].append({"kind":"legacy_exposure_open",
                "day":exposure["opened_day"],"order":order,
                "exposure":copy.deepcopy(exposure)})
            if exposure.get("closed_day") is not None:
                order+=1
                state["timeline"].append({"kind":"legacy_exposure_close",
                    "day":exposure["closed_day"],"order":order,
                    "deployment_id":exposure["deployment_id"],
                    "advisory_id":exposure["advisory_id"]})
        state["next_order"]=max(state["next_order"],order)
        state["knowledge_events"]=[{"day":state["max_day"],"order":0}]
        for released in state.get("releases",{}).values():
            for record in released.values():
                if isinstance(record,dict):
                    record.setdefault("accepted_order",0)
        for deployment in state.get("deployments",{}).values():
            for change in deployment.get("changes",[]):
                change.setdefault("accepted_order",0)

    def snapshot_state(self, state=None):
        state = self.state if state is None else state
        fields = ("teams","deployments","releases","advisories","exposures","exposure_history",
                  "plans","freezes","yanked","max_day","timeline","knowledge_events",
                  "acceptances","next_order")
        defaults = {"timeline":[],"knowledge_events":[],"acceptances":[],"next_order":0}
        snapshot = {name: copy.deepcopy(state.get(name,defaults.get(name))) for name in fields}
        return snapshot

    def record_snapshot(self, day):
        snapshot = self.snapshot_state()
        snapshot["max_day"] = day
        self.state.setdefault("history", {})[str(day)] = snapshot
        self.state.setdefault("snapshots", {})

    def import_stage1(self, body):
        state = body["state"]
        if not isinstance(state, dict):
            validation("The export document is invalid.")
        required = {"teams","deployments","tokens","held_tokens","releases","advisories",
                    "exposures","exposure_history","plans","idempotency","max_day"}
        if set(state) != required:
            validation("The export document is invalid.")
        # Validate the stage-1 export shape.  It is imported as plain ecosystem state.
        for name in ("teams","deployments","tokens","releases","advisories","exposures","plans","idempotency"):
            if not isinstance(state[name], dict):
                validation("The export document is invalid.")
        if not isinstance(state["held_tokens"], list) or not isinstance(state["exposure_history"], list):
            validation("The export document is invalid.")
        state = copy.deepcopy(state)
        state["freezes"] = {}
        state["yanked"] = {}
        state["snapshots"] = {}
        state["history"] = {}
        for deployment in state["deployments"].values():
            packages = {}
            for package, version in deployment["packages"].items():
                packages[package_key("plain", package)] = version
            deployment["packages"] = packages
        for key, advisory in state["advisories"].items():
            advisory["ecosystem"] = "plain"
        for key, exposure in state["exposures"].items():
            exposure["ecosystem"] = "plain"
        for key, exposure in enumerate(state["exposure_history"]):
            exposure["ecosystem"] = "plain"
        plain_releases = {}
        for package, versions in state["releases"].items():
            plain_releases[package_key("plain", package)] = versions
        state["releases"] = plain_releases
        for released in state["releases"].values():
            for text, day in list(released.items()):
                released[text] = {"day": day if isinstance(day, int) else day.get("day", 0), "requires": []}
        for exposure in state["exposures"].values():
            exposure.setdefault("ecosystem", "plain")
            exposure.setdefault("via", [])
        for exposure in state["exposure_history"]:
            exposure.setdefault("ecosystem", "plain")
            exposure.setdefault("via", [])
        self.seed_temporal_history(state)
        state["history"] = {str(state["max_day"]): self.snapshot_state(state)}
        return state

    def mutate(self, identity, path, body, headers, operation):
        day = require_day(body["day"]) if isinstance(body, dict) and "day" in body else None
        if day is None:
            validation("day is required.")
        key = headers.get("idempotency-key")
        if not isinstance(key, str) or not 1 <= len(key) <= 200:
            validation("A valid Idempotency-Key header is required.")
        owner = identity["kind"] + (":" + identity["team_id"] if identity["kind"] == "team" else "")
        key_id = owner + ":" + key
        body_text = canonical(body)
        previous = self.state["idempotency"].get(key_id)
        if previous is not None:
            if previous["path"] != path or previous["body"] != body_text:
                conflict("idempotency_key_reuse", "The idempotency key was already used for a different request.")
            return previous["status"], copy.deepcopy(previous["response"])
        prior_max = self.state["max_day"]
        is_scan = path.endswith("/scans")
        stale = day < prior_max and (not is_scan or day < max(0, prior_max - 14))
        import_floor=self.state.get("snapshots",{}).get("stage3_import_max_day")
        if is_scan and import_floor is not None and day<import_floor:
            stale=True
        order = self.state.get("next_order",0) + 1
        self._pending_timeline = []
        self._event_order = order
        if stale:
            status, response = 409, {"error": {"code": "stale_time", "message": "day is lower than the highest accepted day."}}
        else:
            try:
                status, response = operation()
            except ApiError as exc:
                status, response = exc.status, {"error": {"code": exc.code, "message": exc.message}}
            if status in (200, 201):
                self.state.setdefault("timeline",[]).extend(self._pending_timeline)
                self.state.setdefault("knowledge_events",[]).append({"day":day,"order":order})
                self.state["next_order"] = order
                self.state["max_day"] = max(self.state["max_day"], day)
                if day >= prior_max:
                    self.record_snapshot(day)
        del self._pending_timeline
        del self._event_order
        self.state["idempotency"][key_id] = {"path": path, "body": body_text,
                                              "status": status, "response": copy.deepcopy(response)}
        self.store.save()
        return status, response

    def queue_timeline(self, kind, day, **data):
        self._pending_timeline.append({
            "kind":kind,"day":day,"order":self._event_order,**copy.deepcopy(data),
        })

    def ecosystem_field(self, body):
        if "ecosystem" not in body:
            return "plain"
        return require_ecosystem(body["ecosystem"])

    def validate_release(self, body):
        require_fields(body, ("ecosystem","package","version","day","requires"), ("package","version","day"))
        ecosystem = self.ecosystem_field(body)
        package = require_package(body["package"])
        version = require_string(body["version"])
        if len(version) > 64 or not parse_version(ecosystem, version):
            validation("version is invalid.")
        requires = body.get("requires", [])
        if not isinstance(requires, list) or len(requires)>10:
            validation("requires must contain at most 10 entries.")
        seen=set()
        normalized=[]
        for requirement in requires:
            require_object(requirement, ("package","range"))
            required_package=require_package(requirement["package"])
            if required_package==package:
                validation("A release cannot require itself.")
            if required_package in seen:
                validation("A package may appear only once in requires.")
            seen.add(required_package)
            req_range=requirement["range"]
            require_object(req_range, ("introduced","fixed"))
            introduced=fixed=None
            introduced=req_range["introduced"]; fixed=req_range["fixed"]
            if introduced is not None:
                introduced=require_string(introduced)
                if len(introduced)>64 or not parse_version(ecosystem,introduced):
                    validation("version is invalid.")
            if fixed is not None:
                fixed=require_string(fixed)
                if len(fixed)>64 or not parse_version(ecosystem,fixed):
                    validation("version is invalid.")
            if introduced is not None and fixed is not None and cmp_version(ecosystem,introduced,fixed)>=0:
                validation("introduced must be older than fixed.")
            normalized.append({"package":required_package,"range":{"introduced":introduced,"fixed":fixed}})
        return {"ecosystem": ecosystem, "package": package, "version": version, "day": require_day(body["day"]), "requires":normalized}

    def release(self, command):
        eco, package, text, day = command["ecosystem"], command["package"], command["version"], command["day"]
        key = package_key(eco, package)
        released = self.state["releases"].setdefault(key, {})
        for released_text in released:
            if cmp_version(eco, released_text, text) == 0:
                conflict("already_released", "That package version has already been released.")
        released[text] = {"day": day, "requires": copy.deepcopy(command["requires"]),
                          "accepted_order":getattr(self,"_event_order",0)}
        return 201, {"release": {"ecosystem": eco, "package": package, "version": text, "day": day, "requires": copy.deepcopy(command["requires"])}}

    def validate_advisory(self, body):
        require_fields(body, ("ecosystem","advisory_id","package","ranges","severity","likelihood","day"),
                       ("advisory_id","package","ranges","severity","likelihood","day"))
        eco = self.ecosystem_field(body)
        advisory_id = require_id(body["advisory_id"])
        package = require_package(body["package"])
        ranges=self.validate_ranges(eco,body["ranges"])
        severity = require_int(body["severity"], 0, 100, "severity")
        likelihood = require_int(body["likelihood"], 0, 1000, "likelihood")
        day = require_day(body["day"])
        return {"ecosystem":eco,"advisory_id":advisory_id,"package":package,"ranges":ranges,
                "severity":severity,"likelihood":likelihood,"day":day}

    def validate_ranges(self, eco, raw_ranges):
        if not isinstance(raw_ranges,list) or not 1<=len(raw_ranges)<=10:
            validation("ranges must contain 1 to 10 entries.")
        ranges=[]
        for item in raw_ranges:
            require_object(item,("introduced","fixed"))
            introduced,fixed=item["introduced"],item["fixed"]
            if introduced is not None:
                introduced=require_string(introduced)
                if len(introduced)>64 or not parse_version(eco,introduced):
                    validation("version is invalid.")
            if fixed is not None:
                fixed=require_string(fixed)
                if len(fixed)>64 or not parse_version(eco,fixed):
                    validation("version is invalid.")
            if introduced is not None and fixed is not None and cmp_version(eco,introduced,fixed)>=0:
                validation("introduced must be older than fixed.")
            ranges.append({"introduced":introduced,"fixed":fixed})
        return ranges

    def in_range(self, eco, version, item):
        if item["introduced"] is not None and cmp_version(eco, version, item["introduced"]) < 0:
            return False
        if item["fixed"] is not None and cmp_version(eco, version, item["fixed"]) >= 0:
            return False
        return True

    def advisory(self, command):
        if command["advisory_id"] in self.state["advisories"]:
            conflict("already_exists", "That advisory id already exists.")
        record = {
            "advisory_id": command["advisory_id"], "ecosystem": command["ecosystem"],
            "package": command["package"], "ranges": command["ranges"],
            "severity": command["severity"], "likelihood": command["likelihood"],
            "published_day": command["day"], "exploited_day": None,
            "amended_day":None,"withdrawn_day":None,
        }
        self.state["advisories"][record["advisory_id"]] = record
        self.queue_timeline("advisory_publish",command["day"],advisory_id=record["advisory_id"],
                            ecosystem=record["ecosystem"],package=record["package"],
                            ranges=record["ranges"],severity=record["severity"],
                            likelihood=record["likelihood"])
        for deployment in self.state["deployments"].values():
            self.sync_exposure(deployment, record, command["day"])
        self.recompute_via()
        return 201, {"advisory": self.advisory_view(record)}

    def validate_day_only(self, body):
        require_object(body, ("day",))
        return {"day": require_day(body["day"])}

    def validate_exploit(self,body):
        require_fields(body,("day","since"),("day",))
        day=require_day(body["day"])
        since=require_day(body["since"]) if "since" in body else day
        if since>day:
            validation("since must be an integer from 0 to day.")
        return {"day":day,"since":since}

    def validate_amendment(self,body,eco):
        require_fields(body,("day","ranges","severity"),("day",))
        if "ranges" not in body and "severity" not in body:
            validation("An amendment must include ranges or severity.")
        command={"day":require_day(body["day"])}
        if "ranges" in body:
            command["ranges"]=self.validate_ranges(eco,body["ranges"])
        if "severity" in body:
            command["severity"]=require_int(body["severity"],0,100,"severity")
        return command

    def amend(self,advisory,command):
        if advisory.get("withdrawn_day") is not None:
            conflict("withdrawn","That advisory has been withdrawn.")
        advisory.update({k:v for k,v in command.items() if k in ("ranges","severity")})
        advisory["amended_day"]=command["day"]
        event={k:v for k,v in command.items() if k in ("ranges","severity")}
        event["advisory_id"]=advisory["advisory_id"]
        self.queue_timeline("advisory_amend",command["day"],**event)
        for deployment in self.state["deployments"].values():
            self.sync_exposure(deployment,advisory,command["day"])
        self.recompute_via()
        return 200,{"advisory":self.advisory_view(advisory)}

    def withdraw(self,advisory,command):
        if advisory.get("withdrawn_day") is not None:
            conflict("withdrawn","That advisory has already been withdrawn.")
        advisory["withdrawn_day"]=command["day"]
        self.queue_timeline("advisory_withdraw",command["day"],advisory_id=advisory["advisory_id"])
        for deployment in self.state["deployments"].values():
            self.sync_exposure(deployment,advisory,command["day"])
        self.recompute_via()
        return 200,{"advisory":self.advisory_view(advisory)}

    def exploit(self, advisory, command):
        if advisory.get("withdrawn_day") is not None:
            conflict("withdrawn","That advisory has been withdrawn.")
        if advisory["exploited_day"] is not None:
            conflict("already_exploited", "That advisory is already flagged as exploited.")
        if command["since"]<advisory["published_day"]:
            conflict("before_publication","The exploitation began before the advisory was published.")
        advisory["exploited_day"] = command["since"]
        self.queue_timeline("advisory_exploit",command["day"],advisory_id=advisory["advisory_id"],
                            since=command["since"])
        return 200, {"advisory": self.advisory_view(advisory)}

    def validate_scan(self, body):
        require_fields(body, ("day","packages"), ("day","packages"))
        day = require_day(body["day"])
        if not isinstance(body["packages"], list):
            validation("packages must be a list.")
        packages = {}
        for item in body["packages"]:
            require_fields(item, ("ecosystem","package","version"), ("package","version"))
            eco = self.ecosystem_field(item)
            package = require_package(item["package"])
            version = require_string(item["version"])
            if len(version) > 64 or not parse_version(eco, version):
                validation("version is invalid.")
            key = package_key(eco, package)
            if key in packages:
                validation("A package may appear only once in a scan.")
            packages[key] = version
        return {"day": day, "packages": packages}

    def scan(self, deployment, command):
        for key, text in command["packages"].items():
            eco, package = split_package_key(key)
            released = self.state["releases"].get(key, {})
            if not any(cmp_version(eco, released_text, text) == 0 for released_text in released):
                conflict("unknown_release", "The scanned package version has not been released.")
        self.queue_timeline("scan",command["day"],deployment_id=deployment["deployment_id"],
                            packages=command["packages"])
        if deployment["last_scan_day"] is None or command["day"]>=deployment["last_scan_day"]:
            deployment["packages"] = command["packages"]
            deployment["last_scan_day"] = command["day"]
        else:
            deployment["last_scan_day"] = max(deployment["last_scan_day"],command["day"])
        for advisory in self.state["advisories"].values():
            self.sync_exposure(deployment, advisory, command["day"])
        self.recompute_via()
        return 200, {"deployment": self.deployment_view(deployment)}

    def validate_change(self, body):
        require_fields(body, ("day","criticality","windows"), ("day",))
        day = require_day(body["day"])
        if "criticality" not in body and "windows" not in body:
            validation("A change must include criticality or windows.")
        change = {"day": day}
        if "criticality" in body:
            change["criticality"] = require_int(body["criticality"],1,5,"criticality")
        if "windows" in body:
            windows = body["windows"]
            if not isinstance(windows,list) or not windows or any(not is_int(v) or v<0 or v>6 for v in windows) or len(set(windows)) != len(windows):
                validation("windows must contain distinct integers from 0 to 6.")
            change["windows"] = list(windows)
        return change

    def change(self, deployment, change):
        if "criticality" in change:
            deployment["criticality"] = change["criticality"]
        if "windows" in change:
            deployment["windows"] = change["windows"]
        change["accepted_order"]=getattr(self,"_event_order",0)
        deployment["changes"].append(change)
        return 200, {"deployment": self.deployment_view(deployment)}

    def validate_token(self, body):
        common = {"token","day"}
        if set(body) == common | {"team_id"}:
            selector = "team"
        elif set(body) == common | {"role"} and body["role"] in ("feed","scanner"):
            selector = body["role"]
        elif set(body) == common | {"feed"} and body["feed"] is True:
            selector = "feed"
        elif set(body) == common | {"scanner"} and body["scanner"] is True:
            selector = "scanner"
        elif set(body) == common | {"role","team_id"} and body["role"] == "team":
            selector = "team"
        else:
            validation("Token rotation must name exactly one caller.")
        token = require_string(body["token"])
        day = require_day(body["day"])
        team_id = require_id(body["team_id"]) if selector == "team" else None
        return {"selector":selector,"token":token,"day":day,"team_id":team_id}

    def rotate_token(self, command):
        selector, token, team_id = command["selector"], command["token"], command["team_id"]
        if team_id is not None and team_id not in self.state["teams"]:
            error(404,"not_found","The requested resource was not found.")
        if token in self.state["held_tokens"]:
            conflict("token_taken","That token has already been held.")
        identity = {"kind":"team","team_id":team_id} if selector=="team" else {"kind":selector}
        for old_token, old_identity in list(self.state["tokens"].items()):
            if old_identity == identity:
                del self.state["tokens"][old_token]
        self.state["tokens"][token] = identity
        self.state["held_tokens"].append(token)
        answer = {"token":{"day":command["day"]}}
        answer["token"]["team_id"] = team_id if selector=="team" else selector
        if selector!="team":
            answer["token"]["role"] = selector
            del answer["token"]["team_id"]
        return 200, answer

    def validate_yank(self, body):
        require_fields(body, ("ecosystem","package","version","day"), ("package","version","day"))
        eco = self.ecosystem_field(body)
        package = require_package(body["package"])
        text = require_string(body["version"])
        if len(text)>64 or not parse_version(eco,text):
            validation("version is invalid.")
        return {"ecosystem":eco,"package":package,"version":text,"day":require_day(body["day"])}

    def yank(self, command):
        eco, package, text, day = command["ecosystem"], command["package"], command["version"], command["day"]
        key = package_key(eco, package)
        released = self.state["releases"].get(key, {})
        released_text = None
        for candidate in released:
            if candidate=="__yanked__":
                continue
            if cmp_version(eco,candidate,text)==0:
                released_text = candidate
                break
        if released_text is None:
            conflict("unknown_release","The package version has not been released.")
        yanked = self.state["yanked"].setdefault(key, [])
        if released_text in yanked:
            conflict("already_yanked","That release is already yanked.")
        yanked.append(released_text)
        return 200, {"yank":{"ecosystem":eco,"package":package,"version":released_text,"day":day}}

    def validate_freeze(self, body):
        require_object(body, ("deployment_id","from","until","day"))
        day = require_day(body["day"])
        from_day = require_day(body["from"])
        until = require_day(body["until"])
        if from_day < day or until < from_day:
            validation("freeze bounds are invalid.")
        return {"deployment_id":require_id(body["deployment_id"]),
                "from":from_day,"until":until,"day":day}

    def freeze(self, deployment, command):
        if command["from"] < command["day"] or command["until"] < command["from"]:
            validation("freeze bounds are invalid.")
        freeze = {"deployment_id":deployment["deployment_id"],"from":command["from"],
                  "until":command["until"],"day":command["day"]}
        freeze_id = str(len(self.state["freezes"]))
        while freeze_id in self.state["freezes"]:
            freeze_id += "_"
        self.state["freezes"][freeze_id] = freeze
        return 201, {"freeze":{"deployment_id":freeze["deployment_id"],"from":freeze["from"],
                               "until":freeze["until"],"day":freeze["day"]}}

    def is_frozen(self, deployment_id, day):
        return any(f["deployment_id"]==deployment_id and f["from"]<=day<=f["until"]
                   for f in self.state["freezes"].values())

    def validate_acceptance(self,body):
        require_object(body,("deployment_id","advisory_id","until","day"))
        day=require_day(body["day"])
        until=require_day(body["until"])
        if until<day:
            validation("until must be at least day.")
        return {"deployment_id":require_id(body["deployment_id"]),
                "advisory_id":require_id(body["advisory_id"]),
                "until":until,"day":day}

    def acceptance(self,command):
        record={"deployment_id":command["deployment_id"],"advisory_id":command["advisory_id"],
                "from":command["day"],"until":command["until"],
                "accepted_order":getattr(self,"_event_order",0)}
        self.state.setdefault("acceptances",[]).append(record)
        self.queue_timeline("acceptance",command["day"],deployment_id=record["deployment_id"],
                            advisory_id=record["advisory_id"],until=record["until"])
        return 201,{"acceptance":{"deployment_id":record["deployment_id"],
            "advisory_id":record["advisory_id"],"from":record["from"],"until":record["until"]}}

    def accepted_until(self,acceptances,deployment_id,advisory_id,day,order_limit=None):
        values=[a["until"] for a in acceptances
                if a["deployment_id"]==deployment_id and a["advisory_id"]==advisory_id
                and a["from"]<=day<=a["until"]
                and (order_limit is None or a.get("accepted_order",0)<=order_limit)]
        return max(values) if values else None

    def validate_plan(self, body):
        require_object(body, ("day","slots"))
        return {"day":require_day(body["day"]),"slots":require_int(body["slots"],0,1000,"slots")}

    def requirement_holds(self, eco, deployment, requirement):
        target_key=package_key(eco, requirement["package"])
        version=deployment["packages"].get(target_key)
        if version is None:
            return False
        return self.in_range(eco, version, requirement["range"])

    def upgrades_rule3_holds(self, deployment, upgrades):
        simulated=copy.deepcopy(deployment)
        upgraded_keys=set()
        for upgrade in upgrades:
            if "deployment_id" in upgrade and upgrade["deployment_id"]!=deployment["deployment_id"]:
                continue
            key=package_key(upgrade["ecosystem"], upgrade["package"])
            if key not in simulated["packages"]:
                return False
            upgraded_keys.add(key)
            simulated["packages"][key]=upgrade["version"]

        eco=set(u["ecosystem"] for u in upgrades)
        for key in upgraded_keys:
            eco_key, package=split_package_key(key)
            for requirement in self.requirements_for(simulated, key):
                if not self.requirement_holds(eco_key, simulated, requirement):
                    return False

        for source_key in list(simulated["packages"]):
            source_eco, source_package=split_package_key(source_key)
            for requirement in self.requirements_for(simulated, source_key):
                target_key=package_key(source_eco, requirement["package"])
                if target_key in upgraded_keys and not self.requirement_holds(source_eco, simulated, requirement):
                    return False
        return True

    def set_closes_exposure(self, deployment, exposure, upgrades):
        simulated=copy.deepcopy(deployment)
        for upgrade in upgrades:
            if "deployment_id" in upgrade and upgrade["deployment_id"]!=deployment["deployment_id"]:
                continue
            simulated["packages"][package_key(upgrade["ecosystem"],upgrade["package"])]=upgrade["version"]
        advisory=self.state["advisories"][exposure["advisory_id"]]
        eco=advisory["ecosystem"]
        version=simulated["packages"].get(package_key(eco,advisory["package"]))
        return version is not None and not any(self.in_range(eco,version,r) for r in advisory["ranges"])

    def fallback_set_for_exposure(self, deployment, exposure, slots, used_slots, already_groups):
        eco=exposure["ecosystem"]
        candidates=[]
        existing=[
            u for u in getattr(self,"_current_plan_upgrades",[])
            if u["deployment_id"]==deployment["deployment_id"]
        ]
        existing_keys={(u["ecosystem"],u["package"]) for u in existing}
        for package_key_name, current in deployment["packages"].items():
            package_eco, package=split_package_key(package_key_name)
            if eco != package_eco or (package_eco,package) in existing_keys:
                continue
            released=self.state["releases"].get(package_key_name,{})
            yanked=self.state["yanked"].get(package_key_name,[])
            for text in released:
                if text=="__yanked__" or text in yanked or cmp_version(package_eco,text,current)<=0:
                    continue
                candidate={"ecosystem":package_eco,"package":package,"version":text}
                candidates.append(candidate)
        candidates.sort(key=cmp_to_key(lambda a,b:
            ((a["package"]>b["package"])-(a["package"]<b["package"]))
            or cmp_version(eco,a["version"],b["version"])
        ))
        candidates=list({(u["ecosystem"],u["package"],u["version"]):u for u in candidates}.values())
        remaining=slots-used_slots
        existing_groups=set(already_groups)
        free_packages={
            (candidate["ecosystem"],candidate["package"])
            for candidate in candidates
            if candidate["ecosystem"]!="plain"
            and (candidate["ecosystem"],candidate["package"],candidate["version"]) in existing_groups
        }
        free_candidates=len(free_packages)
        max_count=min(len(candidates),free_candidates+max(0,remaining))
        existing_signature=tuple(sorted(
            (u["ecosystem"],u["package"],u["version"]) for u in existing
        ))
        cache_key=(
            deployment["deployment_id"],exposure["advisory_id"],existing_signature,
            tuple((u["ecosystem"],u["package"],u["version"]) for u in candidates),
            tuple(sorted(existing_groups)),remaining,
        )
        cache=getattr(self,"_fallback_cache",None)
        if cache is not None and cache_key in cache:
            result=cache[cache_key]
            return (copy.deepcopy(result[0]),result[1]) if result is not None else (None,0)
        rule_cache=getattr(self,"_rule3_cache",None)
        package_state=tuple(sorted(deployment["packages"].items()))

        def viable_sets(count):
            def walk(start, needed, selected, selected_keys, groups, cost):
                if needed==0:
                    yield selected,cost
                    return
                last=len(candidates)-needed
                for index in range(start,last+1):
                    candidate=candidates[index]
                    package_key=(candidate["ecosystem"],candidate["package"])
                    if package_key in selected_keys:
                        continue
                    group=(candidate["ecosystem"],candidate["package"],candidate["version"])
                    extra=int(candidate["ecosystem"]=="plain" or group not in groups)
                    next_cost=cost+extra
                    if next_cost>remaining:
                        continue
                    next_groups=groups
                    if candidate["ecosystem"]!="plain" and extra:
                        next_groups=groups|{group}
                    yield from walk(index+1,needed-1,selected+[candidate],
                                    selected_keys|{package_key},next_groups,next_cost)
            return walk(0,count,[],set(),existing_groups,0)

        for count in range(1,max_count+1):
            for selected,cost in viable_sets(count):
                combined=copy.deepcopy(existing)
                combined.extend({"deployment_id":deployment["deployment_id"],**u} for u in selected)
                rule_key=(
                    deployment["deployment_id"],package_state,
                    tuple(sorted((u["ecosystem"],u["package"],u["version"])
                                 for u in combined)),
                )
                holds=(rule_cache[rule_key] if rule_cache is not None and rule_key in rule_cache
                       else self.upgrades_rule3_holds(deployment,combined))
                if rule_cache is not None:
                    rule_cache[rule_key]=holds
                if not holds:
                    continue
                if self.set_closes_exposure(deployment,exposure,combined):
                    result=(list(selected),cost)
                    if cache is not None:
                        cache[cache_key]=result
                    return result
        if cache is not None:
            cache[cache_key]=None
        return None,0

    def plan(self, command):
        self._fallback_cache={}
        self._rule3_cache={}
        day, slots = command["day"], command["slots"]
        if str(day) in self.state["plans"]:
            conflict("already_planned","A plan already exists for that day.")
        plan_state=self.temporal_state(day)
        candidates=[]
        for exposure in plan_state["exposures"].values():
            if exposure["accepted_until"] is not None:
                continue
            deployment=plan_state["deployments"][exposure["deployment_id"]]
            if self.is_frozen(deployment["deployment_id"],day):
                continue
            if day%7 not in self.windows_on(deployment,day):
                continue
            advisory=plan_state["advisories"][exposure["advisory_id"]]
            weight=self.weight(exposure,advisory,self.criticality_on(deployment,day),day)
            candidates.append((-weight,exposure["deployment_id"],exposure["advisory_id"],exposure))
        candidates.sort(key=lambda item:(item[0],item[1],item[2]))

        upgrades=[]
        already_groups=set()
        while True:
            added=False
            for _,deployment_id,advisory_id,exposure in candidates:
                deployment=plan_state["deployments"][deployment_id]
                selected=[u for u in upgrades if u["deployment_id"]==deployment_id]
                simulated=copy.deepcopy(deployment)
                for upgrade in selected:
                    simulated["packages"][package_key(upgrade["ecosystem"],upgrade["package"])]=upgrade["version"]
                advisory=plan_state["advisories"][advisory_id]
                eco,package=advisory["ecosystem"],advisory["package"]
                key=package_key(eco,package)
                current=simulated["packages"].get(key)
                exposed=current is not None and any(self.in_range(eco,current,r) for r in advisory["ranges"])
                if not exposed or any(u["ecosystem"]==eco and u["package"]==package for u in selected):
                    continue
                choices=[]
                released=plan_state["releases"].get(key,{})
                yanked=self.state["yanked"].get(key,[])
                for text in released:
                    if text=="__yanked__" or text in yanked or cmp_version(eco,text,current)<=0:
                        continue
                    if not any(self.in_range(eco,text,r) for r in advisory["ranges"]):
                        choices.append(text)
                choices.sort(key=cmp_to_key(lambda a,b:cmp_version(eco,a,b)))
                for target in choices:
                    upgrade={"deployment_id":deployment_id,"ecosystem":eco,"package":package,"version":target}
                    combined=copy.deepcopy(upgrades)
                    combined.append(upgrade)
                    if not self.upgrades_rule3_holds(deployment,combined):
                        continue
                    if not self.set_closes_exposure(deployment,exposure,combined):
                        continue
                    group=(eco,package,target)
                    slot_cost=0 if eco!="plain" and group in already_groups else 1
                    if self._plan_slot_count(upgrades)+slot_cost>slots:
                        continue
                    upgrades.append(upgrade)
                    if eco!="plain":
                        already_groups.add(group)
                    added=True
                    break
                if added:
                    break
            if not added:
                for _,deployment_id,advisory_id,exposure in candidates:
                    deployment=plan_state["deployments"][deployment_id]
                    selected=[u for u in upgrades if u["deployment_id"]==deployment_id]
                    simulated=copy.deepcopy(deployment)
                    for upgrade in selected:
                        simulated["packages"][package_key(upgrade["ecosystem"],upgrade["package"])]=upgrade["version"]
                    advisory=plan_state["advisories"][advisory_id]
                    eco=advisory["ecosystem"]
                    current=simulated["packages"].get(package_key(eco,advisory["package"]))
                    exposed=current is not None and any(self.in_range(eco,current,r) for r in advisory["ranges"])
                    if not exposed:
                        continue
                    self._current_plan_upgrades=upgrades
                    selected_set,cost=self.fallback_set_for_exposure(
                        deployment,exposure,slots,self._plan_slot_count(upgrades),already_groups
                    )
                    if selected_set is not None:
                        for upgrade in selected_set:
                            upgrades.append({"deployment_id":deployment_id,**upgrade})
                            if upgrade["ecosystem"]!="plain":
                                already_groups.add((upgrade["ecosystem"],upgrade["package"],upgrade["version"]))
                        added=True
                        break
            if hasattr(self,"_current_plan_upgrades"):
                del self._current_plan_upgrades
            if not added:
                break
        # Rule 4: if the walk ended with spare slots, finish by adding one
        # fewest-upgrade set for the first remaining windowed exposure it can close.
        while self._plan_slot_count(upgrades)<slots:
            added=False
            for _,deployment_id,advisory_id,exposure in candidates:
                deployment=plan_state["deployments"][deployment_id]
                selected=[u for u in upgrades if u["deployment_id"]==deployment_id]
                simulated=copy.deepcopy(deployment)
                for upgrade in selected:
                    simulated["packages"][package_key(upgrade["ecosystem"],upgrade["package"])]=upgrade["version"]
                advisory=plan_state["advisories"][advisory_id]
                eco=advisory["ecosystem"]
                current=simulated["packages"].get(package_key(eco,advisory["package"]))
                if current is None or not any(self.in_range(eco,current,r) for r in advisory["ranges"]):
                    continue
                self._current_plan_upgrades=upgrades
                selected_set,cost=self.fallback_set_for_exposure(
                    deployment,exposure,slots,self._plan_slot_count(upgrades),already_groups
                )
                if selected_set is not None:
                    for upgrade in selected_set:
                        upgrades.append({"deployment_id":deployment_id,**upgrade})
                        if upgrade["ecosystem"]!="plain":
                            already_groups.add((upgrade["ecosystem"],upgrade["package"],upgrade["version"]))
                    added=True
                    break
            if hasattr(self,"_current_plan_upgrades"):
                del self._current_plan_upgrades
            if not added:
                break
        plan = {"day":day,"slots":slots,"upgrades":upgrades}
        self.state["plans"][str(day)] = plan
        del self._fallback_cache
        del self._rule3_cache
        return 201, {"plan":plan}

    def _plan_slot_count(self, upgrades):
        count=0
        groups=set()
        for upgrade in upgrades:
            if upgrade["ecosystem"]=="plain":
                count+=1
            else:
                group=(upgrade["ecosystem"],upgrade["package"],upgrade["version"])
                if group not in groups:
                    groups.add(group)
                    count+=1
        return count

    def sync_exposure(self, deployment, advisory, day):
        eco, package = advisory["ecosystem"], advisory["package"]
        key = package_key(eco,package)
        exposure_key = deployment["deployment_id"]+"/"+advisory["advisory_id"]
        existing = self.state["exposures"].get(exposure_key)
        version = deployment["packages"].get(key)
        exposed = (advisory.get("withdrawn_day") is None and version is not None
                   and any(self.in_range(eco,version,r) for r in advisory["ranges"]))
        if exposed and (existing is None or existing["closed_day"] is not None):
            severity = advisory["severity"]
            duration = 7 if severity>=90 else 30 if severity>=70 else 90 if severity>=40 else 180
            self.state["exposures"][exposure_key] = {
                "deployment_id":deployment["deployment_id"],"advisory_id":advisory["advisory_id"],
                "ecosystem":eco,"package":package,"version":version,"opened_day":day,
                "fix_by":day+duration,"closed_day":None,"via":[],
            }
        elif exposed and existing is not None:
            existing["version"] = version
        elif not exposed and existing is not None:
            existing["closed_day"] = day
            self.state["exposure_history"].append(existing)
            del self.state["exposures"][exposure_key]
    def recompute_via(self):
        for exposure in self.state["exposures"].values():
            deployment=self.state["deployments"].get(exposure["deployment_id"])
            if deployment is not None:
                exposure["via"]=self.via_for_exposure(deployment,exposure)

    def release_record(self, eco_package, version, releases=None):
        released = (self.state["releases"] if releases is None else releases).get(eco_package, {})
        for text, record in released.items():
            if text!="__yanked__" and cmp_version(eco_package.split(":",1)[0], text, version)==0:
                if isinstance(record, dict):
                    return record
                return {"day":record,"requires":[]}
        return None

    def requirements_for(self, deployment, eco_package, releases=None):
        eco, package = split_package_key(eco_package)
        version = deployment["packages"].get(eco_package)
        if version is None:
            return []
        record = self.release_record(eco_package, version, releases)
        return copy.deepcopy(record["requires"]) if record else []

    def via_for_exposure(self, deployment, exposure, releases=None):
        eco = exposure["ecosystem"]
        vulnerable = package_key(eco, exposure["package"])
        if vulnerable not in deployment["packages"]:
            return []

        incoming = set()
        graph = {}
        for source_key in deployment["packages"]:
            source_eco, source_package = split_package_key(source_key)
            if source_eco != eco:
                continue
            requirements = self.requirements_for(deployment, source_key, releases)
            graph[source_key] = set()
            for req in requirements:
                target_key = package_key(eco, req["package"])
                if target_key in deployment["packages"]:
                    graph[source_key].add(target_key)
                    incoming.add(target_key)

        top_level = set()
        for key in deployment["packages"]:
            eco_key, name = split_package_key(key)
            if eco_key == eco and key not in incoming:
                top_level.add(name)

        result = set()
        stack = list(top_level)
        reached_top_names = set()
        while stack:
            top_name = stack.pop()
            top_key = package_key(eco, top_name)
            if top_name in reached_top_names:
                continue
            reached_top_names.add(top_name)
            seen = set()
            nodes = [top_key]
            while nodes:
                node = nodes.pop()
                if node in seen:
                    continue
                seen.add(node)
                if node == vulnerable:
                    result.add(top_name)
                    break
                nodes.extend(graph.get(node, set()))
        if split_package_key(vulnerable)[1] in top_level:
            result.add(split_package_key(vulnerable)[1])
        return sorted(result)

    def deployment_view(self, deployment, as_of=None):
        if as_of is not None:
            snapshot=self.temporal_state(as_of)
            deployment=copy.deepcopy(snapshot["deployments"].get(
                deployment["deployment_id"],deployment))
            deployment["criticality"]=self.criticality_on(deployment,as_of)
            deployment["windows"]=self.windows_on(deployment,as_of)
        packages = []
        for key, version in deployment["packages"].items():
            eco, package = split_package_key(key)
            packages.append({"ecosystem":eco,"package":package,"version":version})
        packages.sort(key=lambda x:(x["ecosystem"],x["package"]))
        return {"deployment_id":deployment["deployment_id"],"team_id":deployment["team_id"],
                "criticality":deployment["criticality"],"windows":list(deployment["windows"]),
                "packages":packages,"last_scan_day":deployment["last_scan_day"]}

    def advisory_view(self, advisory):
        return {"advisory_id":advisory["advisory_id"],"ecosystem":advisory["ecosystem"],
                "package":advisory["package"],"ranges":advisory["ranges"],
                "severity":advisory["severity"],"likelihood":advisory["likelihood"],
                "published_day":advisory["published_day"],"exploited_day":advisory["exploited_day"],
                "amended_day":advisory.get("amended_day"),
                "withdrawn_day":advisory.get("withdrawn_day")}

    def criticality_on(self, deployment, day):
        value = deployment["base_criticality"]
        for change in deployment["changes"]:
            if change["day"]>day:
                break
            if "criticality" in change:
                value = change["criticality"]
        return value

    def windows_on(self, deployment, day):
        value = deployment["base_windows"]
        for change in deployment["changes"]:
            if change["day"]>day:
                break
            if "windows" in change:
                value = change["windows"]
        return value

    def weight(self, exposure, advisory, criticality, day):
        if exposure.get("accepted_until") is not None and exposure["accepted_until"]>=day:
            return 0
        exploited = advisory["exploited_day"] is not None and advisory["exploited_day"]<=day
        overdue = day>exposure["fix_by"]
        return criticality*advisory["severity"]*(10 if exploited else 1)*(5 if overdue else 1)

    def known_order_limit(self,known):
        events=self.state.get("knowledge_events",[])
        later=[event["order"] for event in events if event["day"]>known]
        return min(later)-1 if later else self.state.get("next_order",0)

    def temporal_state(self,day,known=None):
        order_limit=self.known_order_limit(known) if known is not None else self.state.get("next_order",0)
        base=self.state_at(day)
        timeline=[event for event in self.state.get("timeline",[])
                  if event.get("order",0)<=order_limit]
        deployments=copy.deepcopy(base["deployments"])
        for deployment in deployments.values():
            deployment["packages"]={}
            deployment["last_scan_day"]=None
            deployment["changes"]=[
                change for change in deployment.get("changes",[])
                if change.get("day",0)<=day and change.get("accepted_order",0)<=order_limit
            ]
        releases={}
        for key,versions in base["releases"].items():
            eco=key.split(":",1)[0]
            visible={}
            for version,record in versions.items():
                release_day=record.get("day",0) if isinstance(record,dict) else record
                accepted_order=record.get("accepted_order",0) if isinstance(record,dict) else 0
                if release_day<=day and accepted_order<=order_limit:
                    visible[version]=record
            if visible:
                releases[key]=visible

        temporal=[event for event in timeline if event["kind"] in
                  ("scan","advisory_publish","advisory_amend","advisory_withdraw",
                   "legacy_exposure_open","legacy_exposure_close")
                  and event["day"]<=day]
        temporal.sort(key=lambda event:(event["day"],event.get("order",0)))
        advisories={}
        open_exposures={}
        def update_pair(deployment_id,advisory_id,event_day):
            deployment=deployments.get(deployment_id)
            advisory=advisories.get(advisory_id)
            if deployment is None or advisory is None:
                return
            key=package_key(advisory["ecosystem"],advisory["package"])
            version=deployment["packages"].get(key)
            exposed=(advisory.get("withdrawn_day") is None and version is not None
                     and any(self.in_range(advisory["ecosystem"],version,r)
                             for r in advisory["ranges"]))
            exposure_key=deployment_id+"/"+advisory_id
            if exposed:
                if exposure_key not in open_exposures:
                    open_exposures[exposure_key]={
                        "deployment_id":deployment_id,"advisory_id":advisory_id,
                        "ecosystem":advisory["ecosystem"],"package":advisory["package"],
                        "version":version,"opened_day":event_day,"closed_day":None,"via":[],
                    }
                else:
                    open_exposures[exposure_key]["version"]=version
            else:
                open_exposures.pop(exposure_key,None)

        for event in temporal:
            kind=event["kind"]
            if kind=="scan":
                deployment=deployments.get(event["deployment_id"])
                if deployment is None:
                    continue
                deployment["packages"]=copy.deepcopy(event["packages"])
                deployment["last_scan_day"]=max(
                    deployment["last_scan_day"] or event["day"],event["day"]
                )
                for advisory_id in advisories:
                    update_pair(event["deployment_id"],advisory_id,event["day"])
            elif kind=="advisory_publish":
                advisory={
                    "advisory_id":event["advisory_id"],"ecosystem":event["ecosystem"],
                    "package":event["package"],"ranges":copy.deepcopy(event["ranges"]),
                    "severity":event["severity"],"likelihood":event["likelihood"],
                    "published_day":event["day"],"exploited_day":None,
                    "amended_day":None,"withdrawn_day":None,
                }
                advisories[advisory["advisory_id"]]=advisory
                for deployment_id in deployments:
                    update_pair(deployment_id,advisory["advisory_id"],event["day"])
            elif kind=="advisory_amend":
                advisory=advisories.get(event["advisory_id"])
                if advisory is None:
                    continue
                advisory.update({key:event[key] for key in ("ranges","severity") if key in event})
                advisory["amended_day"]=event["day"]
                for deployment_id in deployments:
                    update_pair(deployment_id,event["advisory_id"],event["day"])
            elif kind=="advisory_withdraw":
                advisory=advisories.get(event["advisory_id"])
                if advisory is None:
                    continue
                advisory["withdrawn_day"]=event["day"]
                for deployment_id in deployments:
                    update_pair(deployment_id,event["advisory_id"],event["day"])
            elif kind=="legacy_exposure_open":
                exposure=copy.deepcopy(event["exposure"])
                exposure["closed_day"]=None
                open_exposures[exposure["deployment_id"]+"/"+exposure["advisory_id"]]=exposure
            elif kind=="legacy_exposure_close":
                open_exposures.pop(event["deployment_id"]+"/"+event["advisory_id"],None)

        for event in timeline:
            if event["kind"]=="advisory_exploit" and event.get("since",event["day"])<=day:
                advisory=advisories.get(event["advisory_id"])
                if advisory is not None:
                    advisory["exploited_day"]=event.get("since",event["day"])

        acceptances=[event for event in timeline if event["kind"]=="acceptance"
                     and event["day"]<=day]
        for exposure in open_exposures.values():
            exposure["via"]=self.via_for_exposure(deployments[exposure["deployment_id"]],exposure,releases)
            exposure["accepted_until"]=self.accepted_until(
                [{"deployment_id":event["deployment_id"],"advisory_id":event["advisory_id"],
                  "from":event["day"],"until":event["until"],"accepted_order":event["order"]}
                 for event in acceptances],
                exposure["deployment_id"],exposure["advisory_id"],day,order_limit)
            advisory=advisories[exposure["advisory_id"]]
            exposure["fix_by"]=exposure["opened_day"]+(
                7 if advisory["severity"]>=90 else 30 if advisory["severity"]>=70
                else 90 if advisory["severity"]>=40 else 180
            )
        return {"deployments":deployments,"advisories":advisories,"exposures":open_exposures,
                "releases":releases,"acceptances":acceptances,"max_day":day,
                "order_limit":order_limit}

    def state_at(self, day):
        floor=self.state.get("snapshots",{}).get("stage2_import_max_day")
        if floor is not None and day<floor:
            validation("as_of must be at least the highest day recorded in the imported document.")
        history = self.state.get("history", {})
        available = [int(d) for d in history if int(d)<=day]
        if not available:
            return self.snapshot_state()
        latest = str(max(available))
        return copy.deepcopy(history[latest])

    def deployment_as_of_value(self, query):
        try:
            values = parse_qs(query, keep_blank_values=True, strict_parsing=True)
        except ValueError:
            validation("The query string is invalid.")
        if set(values)-{"as_of"} or any(len(v)!=1 for v in values.values()):
            validation("The query string is invalid.")
        if "as_of" not in values:
            return None
        text=values["as_of"][0]
        if not re.fullmatch(r"[0-9]+", text):
            validation("as_of must be an integer from 0 to the highest accepted day.")
        day=int(text)
        if day>self.state["max_day"]:
            validation("as_of must be an integer from 0 to the highest accepted day.")
        return day

    def exposure_view(self, exposure, advisory, day):
        return {"deployment_id":exposure["deployment_id"],"advisory_id":exposure["advisory_id"],
                "ecosystem":exposure["ecosystem"],"package":exposure["package"],
                "version":exposure["version"],"opened_day":exposure["opened_day"],
                "fix_by":exposure["fix_by"],
                "via":list(exposure.get("via",[])),
                "exploited":advisory["exploited_day"] is not None and advisory["exploited_day"]<=day,
                "accepted_until":exposure["accepted_until"],
                "overdue":day>exposure["fix_by"] and exposure["accepted_until"] is None}

    def list_exposures(self, identity, query):
        try:
            values = parse_qs(query,keep_blank_values=True,strict_parsing=True)
        except ValueError:
            validation("The query string is invalid.")
        allowed = {"deployment_id","limit","after","ecosystem","as_of","known"}
        if not set(values).issubset(allowed) or any(len(v)!=1 for v in values.values()):
            validation("The query string is invalid.")
        limit_text = values.get("limit",["100"])[0]
        if not re.fullmatch(r"[0-9]+",limit_text):
            validation("limit must be an integer from 1 to 500.")
        limit=int(limit_text)
        if not 1<=limit<=500:
            validation("limit must be an integer from 1 to 500.")
        after=values.get("after",[None])[0]
        after_pair=None
        if after is not None:
            parts=after.split("/")
            if len(parts)!=2 or any(ID_RE.fullmatch(p) is None for p in parts):
                validation("after must contain two ids separated by '/'.")
            after_pair=(parts[0],parts[1])
        as_of=None
        if "as_of" in values:
            text=values["as_of"][0]
            if not re.fullmatch(r"[0-9]+",text):
                validation("as_of must be an integer from 0 to the highest accepted day.")
            as_of=int(text)
            if as_of>self.state["max_day"]:
                validation("as_of must be an integer from 0 to the highest accepted day.")
        known=None
        if "known" in values:
            if as_of is None:
                validation("known requires as_of.")
            known_text=values["known"][0]
            if not re.fullmatch(r"[0-9]+",known_text):
                validation("known must be from as_of to the highest accepted day.")
            known=int(known_text)
            if known<as_of or known>self.state["max_day"]:
                validation("known must be from as_of to the highest accepted day.")
            floor=self.state.get("snapshots",{}).get("stage3_import_max_day")
            if floor is not None and known<floor:
                validation("known must be at least the highest day recorded in the imported document.")
        deployment_id = values.get("deployment_id",[None])[0]
        if deployment_id is not None:
            deployment_id = require_id(deployment_id)
            deployment = self.state["deployments"].get(deployment_id)
            if deployment is None or (identity["kind"]=="team" and deployment["team_id"]!=identity["team_id"]):
                error(404,"not_found","The requested resource was not found.")
        eco = values.get("ecosystem",[None])[0]
        if eco is not None:
            require_ecosystem(eco)
        day=self.state["max_day"] if as_of is None else as_of
        snapshot=self.temporal_state(day,known)
        exposure_source=snapshot["exposures"]
        deployment_source=snapshot["deployments"]
        rows=[]
        for exposure in exposure_source.values():
            if deployment_id is not None and exposure["deployment_id"]!=deployment_id:
                continue
            if eco is not None and exposure["ecosystem"]!=eco:
                continue
            deployment=deployment_source[exposure["deployment_id"]]
            if identity["kind"]=="team" and deployment["team_id"]!=identity["team_id"]:
                continue
            order=(exposure["deployment_id"],exposure["advisory_id"])
            if after_pair is not None and order<=after_pair:
                continue
            advisory=snapshot["advisories"][exposure["advisory_id"]]
            view=self.exposure_view(exposure,advisory,day)
            rows.append((order,view))
        rows.sort(key=lambda x:x[0])
        has_more=len(rows)>limit
        return {"exposures":[v for _,v in rows[:limit]],"has_more":has_more}

    def summary(self, query=""):
        as_of=self.state["max_day"]
        known=None
        if query:
            try:
                values=parse_qs(query,keep_blank_values=True,strict_parsing=True)
            except ValueError:
                validation("The query string is invalid.")
            if not set(values).issubset({"as_of","known"}) or any(len(v)!=1 for v in values.values()):
                validation("The query string is invalid.")
            if "as_of" in values:
                text=values["as_of"][0]
                if not re.fullmatch(r"[0-9]+",text):
                    validation("as_of must be an integer from 0 to the highest accepted day.")
                as_of=int(text)
                if as_of>self.state["max_day"]:
                    validation("as_of must be an integer from 0 to the highest accepted day.")
            if "known" in values:
                if "as_of" not in values:
                    validation("known requires as_of.")
                known_text=values["known"][0]
                if not re.fullmatch(r"[0-9]+",known_text):
                    validation("known must be from as_of to the highest accepted day.")
                known=int(known_text)
                if known<as_of or known>self.state["max_day"]:
                    validation("known must be from as_of to the highest accepted day.")
                floor=self.state.get("snapshots",{}).get("stage3_import_max_day")
                if floor is not None and known<floor:
                    validation("known must be at least the highest day recorded in the imported document.")
        snapshot=self.temporal_state(as_of,known)
        day=as_of
        opened=list(snapshot["exposures"].values())
        overdue=0
        exploited=0
        risk=0
        for exposure in opened:
            advisory=snapshot["advisories"][exposure["advisory_id"]]
            deployment=snapshot["deployments"][exposure["deployment_id"]]
            if day>exposure["fix_by"] and exposure["accepted_until"] is None: overdue+=1
            if advisory["exploited_day"] is not None and advisory["exploited_day"]<=day: exploited+=1
            risk+=self.weight(exposure,advisory,self.criticality_on(deployment,day),day)
        return {"day":day,"open_exposures":len(opened),"overdue":overdue,
                "exploited_open":exploited,"risk":risk}


class Handler(BaseHTTPRequestHandler):
    service=None
    protocol_version="HTTP/1.1"
    def do_GET(self):
        self.serve_request()
    def do_POST(self):
        self.serve_request()
    def serve_request(self):
        try:
            length=int(self.headers.get("Content-Length","0"))
        except ValueError:
            length=-1
        if length<0:
            status,body=422,{"error":{"code":"validation_failed","message":"The request body is invalid."}}
        else:
            raw=self.rfile.read(length) if length else b""
            headers={k.lower():v for k,v in self.headers.items()}
            if isinstance(self.service,dict):
                status,body=self.service
            else:
                try:
                    status,body=self.service.handle(self.command,self.path,headers,raw)
                except Exception:
                    logging.exception("Unhandled request error")
                    status,body=500,{"error":{"code":"internal_error","message":"The service could not complete the request."}}
        if isinstance(body,str):
            payload=body.encode()
            content_type="text/html; charset=utf-8"
        elif body is None:
            payload=b""
            content_type=None
        else:
            payload=json.dumps(body,ensure_ascii=False,separators=(",",":")).encode()
            content_type="application/json; charset=utf-8"
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type",content_type)
        self.send_header("Content-Length",str(len(payload)))
        self.send_header("Connection","close")
        self.end_headers()
        if payload:
            self.wfile.write(payload)
        self.close_connection=True
    def log_message(self,fmt,*args):
        logging.info("%s - %s",self.address_string(),fmt%args)


def main():
    logging.basicConfig(level=os.environ.get("LOG_LEVEL","INFO"))
    port=int(os.environ.get("PORT","8080"))
    db_path=os.environ.get("STATE_PATH","/data/exposure.sqlite3")
    service=ExposureService(db_path)
    Handler.service=service
    server=ThreadingHTTPServer(("0.0.0.0",port),Handler)
    server.daemon_threads=True
    logging.info("Exposure Stage 4 listening on port %s",port)
    server.serve_forever()


if __name__=="__main__":
    main()
