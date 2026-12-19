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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit


VERSION_RE = re.compile(r"(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\Z")
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")
MAX_BODY = 2 * 1024 * 1024


class ApiError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def response(self):
        return self.status, {"error": {"code": self.code, "message": self.message}}


def fail_validation(message="The request is invalid."):
    raise ApiError(422, "validation_failed", message)


def fail_not_found():
    raise ApiError(404, "not_found", "The requested resource was not found.")


def fail_conflict(code, message):
    raise ApiError(409, code, message)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def require_object(value, fields):
    if not isinstance(value, dict) or set(value) != set(fields):
        fail_validation()
    return value


def require_fields(value, allowed, required):
    if not isinstance(value, dict) or not set(required).issubset(value) or not set(value).issubset(allowed):
        fail_validation()
    return value


def require_string(value, *, nonempty=True):
    if not isinstance(value, str) or (nonempty and not value):
        fail_validation()
    return value


def require_day(value):
    if not is_int(value) or value < 0:
        fail_validation("day must be a non-negative integer.")
    return value


def require_int(value, low, high, field):
    if not is_int(value) or value < low or value > high:
        fail_validation(f"{field} is out of range.")
    return value


def require_package(value):
    if not isinstance(value, str) or PACKAGE_RE.fullmatch(value) is None:
        fail_validation("package is invalid.")
    return value


def require_id(value):
    if not isinstance(value, str) or ID_RE.fullmatch(value) is None:
        fail_validation("id is invalid.")
    return value


def parse_version(value):
    if not isinstance(value, str) or VERSION_RE.fullmatch(value) is None:
        fail_validation("version is invalid.")
    return tuple(int(component) for component in value.split("."))


def valid_ranges(value):
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        fail_validation("ranges must contain 1 to 10 entries.")
    result = []
    for item in value:
        require_object(item, ("introduced", "fixed"))
        introduced = item["introduced"]
        fixed = item["fixed"]
        introduced_tuple = None if introduced is None else parse_version(introduced)
        fixed_tuple = None if fixed is None else parse_version(fixed)
        if introduced_tuple is not None and fixed_tuple is not None and introduced_tuple >= fixed_tuple:
            fail_validation("introduced must be older than fixed.")
        result.append({"introduced": introduced, "fixed": fixed})
    return result


def version_in_range(version, item):
    parsed = parse_version(version)
    introduced = None if item["introduced"] is None else tuple(int(x) for x in item["introduced"].split("."))
    fixed = None if item["fixed"] is None else tuple(int(x) for x in item["fixed"].split("."))
    return (introduced is None or parsed >= introduced) and (fixed is None or parsed < fixed)


def in_any_range(version, ranges):
    return any(version_in_range(version, item) for item in ranges)


def valid_windows(value):
    if not isinstance(value, list) or not value:
        fail_validation("windows must be a non-empty list.")
    if any(not is_int(item) or item < 0 or item > 6 for item in value) or len(set(value)) != len(value):
        fail_validation("windows must contain distinct integers from 0 to 6.")
    return list(value)


def empty_state():
    return {
        "teams": {},
        "deployments": {},
        "tokens": {},
        "held_tokens": [],
        "releases": {},
        "advisories": {},
        "exposures": {},
        "exposure_history": [],
        "plans": {},
        "idempotency": {},
        "max_day": 0,
    }


class Store:
    def __init__(self, filename):
        path = Path(filename)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK (id = 1), value TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self.db.commit()
        row = self.db.execute("SELECT value FROM state WHERE id = 1").fetchone()
        if row is None:
            self.state = empty_state()
            self.db.execute("INSERT INTO state (id, value) VALUES (1, ?)", (canonical(self.state),))
        else:
            self.state = json.loads(row[0])
        secret = self.db.execute("SELECT value FROM metadata WHERE key = 'export_key'").fetchone()
        if secret is None:
            key = os.urandom(32).hex()
            self.db.execute("INSERT INTO metadata (key, value) VALUES ('export_key', ?)", (key,))
            self.export_key = key.encode()
        else:
            self.export_key = secret[0].encode()
        self.db.commit()

    def save(self):
        self.db.execute("UPDATE state SET value = ? WHERE id = 1", (canonical(self.state),))
        self.db.commit()

    def sign(self, state):
        return hmac.new(self.export_key, canonical(state).encode(), hashlib.sha256).hexdigest()


class ExposureService:
    def __init__(self, db_path):
        self.store = Store(db_path)
        self.state = self.store.state
        self.lock = threading.RLock()

    def handle(self, method, target, headers, raw_body=b""):
        with self.lock:
            try:
                status, result = self._dispatch(method.upper(), target, headers, raw_body)
            except ApiError as error:
                status, result = error.response()
            self.store.state = self.state
            return status, copy.deepcopy(result)

    def _dispatch(self, method, target, headers, raw_body):
        parsed = urlsplit(target)
        path = parsed.path
        if path == "/health" and method == "GET":
            return 200, {"status": "ok"}

        if path.startswith("/_test/"):
            return self._test_endpoint(method, path, raw_body)

        route, params, allowed = self._route(method, path)
        identity = self._authenticate(headers)
        if route is None:
            fail_not_found()
        if identity["kind"] not in allowed:
            raise ApiError(403, "forbidden", "This caller is not allowed to make the request.")

        if route in ("deployment_get", "deployment_scan", "deployment_change"):
            deployment_id = require_id(unquote(params["deployment_id"]))
            deployment = self.state["deployments"].get(deployment_id)
            if deployment is None:
                fail_not_found()
            if identity["kind"] == "team" and deployment["team_id"] != identity["team_id"]:
                fail_not_found()
            if route == "deployment_get":
                return 200, {"deployment": self._deployment_view(deployment)}
            body = self._body(raw_body)
            if route == "deployment_scan":
                command = self._validate_scan(body)
                return self._mutate(identity, path, body, headers, lambda: self._scan(deployment, command))
            command = self._validate_change(body)
            return self._mutate(identity, path, body, headers, lambda: self._change(deployment, command))

        if route in ("advisory_get", "advisory_exploit"):
            advisory_id = require_id(unquote(params["advisory_id"]))
            advisory = self.state["advisories"].get(advisory_id)
            if advisory is None:
                fail_not_found()
            if route == "advisory_get":
                return 200, {"advisory": self._advisory_view(advisory)}
            body = self._body(raw_body)
            command = self._validate_exploit(body)
            return self._mutate(identity, path, body, headers, lambda: self._exploit(advisory, command))

        if route in ("release_create", "advisory_create", "token_create", "plan_create"):
            body = self._body(raw_body)
            validators = {
                "release_create": self._validate_release,
                "advisory_create": self._validate_advisory,
                "token_create": self._validate_token_rotation,
                "plan_create": self._validate_plan,
            }
            operations = {
                "release_create": self._release,
                "advisory_create": self._advisory,
                "token_create": self._rotate_token,
                "plan_create": self._plan,
            }
            command = validators[route](body)
            return self._mutate(identity, path, body, headers, lambda: operations[route](command))

        if route == "exposures_get":
            return 200, self._list_exposures(identity, parsed.query)
        if route == "summary_get":
            return 200, self._summary()
        fail_not_found()

    def _route(self, method, path):
        routes = (
            ("POST", re.fullmatch(r"/releases", path), "release_create", ("feed",)),
            ("POST", re.fullmatch(r"/advisories", path), "advisory_create", ("feed",)),
            ("GET", re.fullmatch(r"/advisories/([^/]+)", path), "advisory_get", ("ops",)),
            ("POST", re.fullmatch(r"/advisories/([^/]+)/exploited", path), "advisory_exploit", ("feed",)),
            ("GET", re.fullmatch(r"/deployments/([^/]+)", path), "deployment_get", ("team", "ops")),
            ("POST", re.fullmatch(r"/deployments/([^/]+)/scans", path), "deployment_scan", ("scanner",)),
            ("POST", re.fullmatch(r"/deployments/([^/]+)/changes", path), "deployment_change", ("ops",)),
            ("GET", re.fullmatch(r"/exposures", path), "exposures_get", ("team", "ops")),
            ("POST", re.fullmatch(r"/plans", path), "plan_create", ("ops",)),
            ("POST", re.fullmatch(r"/tokens", path), "token_create", ("ops",)),
            ("GET", re.fullmatch(r"/summary", path), "summary_get", ("ops",)),
        )
        for expected_method, match, name, allowed in routes:
            if expected_method == method and match is not None:
                params = {}
                if match.lastindex:
                    params["deployment_id" if name.startswith("deployment_") else "advisory_id"] = match.group(1)
                return name, params, allowed
        return None, {}, ()

    def _authenticate(self, headers):
        authorization = headers.get("authorization", "")
        if not isinstance(authorization, str) or not authorization.startswith("Bearer "):
            raise ApiError(401, "unauthenticated", "A valid bearer token is required.")
        token = authorization[7:]
        identity = self.state["tokens"].get(token)
        if identity is None:
            raise ApiError(401, "unauthenticated", "A valid bearer token is required.")
        return identity

    def _body(self, raw):
        if not raw:
            fail_validation("A JSON request body is required.")
        try:
            value = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            fail_validation("The request body must be valid JSON.")
        return value

    def _test_endpoint(self, method, path, raw_body):
        if path == "/_test/reset" and method == "POST":
            body = self._body(raw_body)
            new_state = self._reset(body)
            self.state.clear()
            self.state.update(new_state)
            self.store.save()
            return 204, None
        if path == "/_test/export" and method == "GET":
            payload = {"format": "exposure-stage-1", "state": self.state}
            payload["signature"] = self.store.sign(payload["state"])
            return 200, payload
        if path == "/_test/import" and method == "POST":
            body = self._body(raw_body)
            require_object(body, ("format", "state", "signature"))
            if body["format"] != "exposure-stage-1" or not isinstance(body["state"], dict):
                fail_validation("The export document is invalid.")
            if not isinstance(body["signature"], str) or not hmac.compare_digest(
                body["signature"], self.store.sign(body["state"])
            ):
                fail_validation("The export document is invalid.")
            self._validate_import_state(body["state"])
            self.state.clear()
            self.state.update(body["state"])
            self.store.save()
            return 204, None
        fail_not_found()

    def _validate_import_state(self, state):
        required = {"teams", "deployments", "tokens", "held_tokens", "releases", "advisories", "exposures", "exposure_history", "plans", "idempotency", "max_day"}
        if set(state) != required or not isinstance(state["max_day"], int) or isinstance(state["max_day"], bool) or state["max_day"] < 0:
            fail_validation("The export document is invalid.")
        for field in ("teams", "deployments", "tokens", "releases", "advisories", "exposures", "plans", "idempotency"):
            if not isinstance(state[field], dict):
                fail_validation("The export document is invalid.")
        if not isinstance(state["exposure_history"], list):
            fail_validation("The export document is invalid.")
        if not isinstance(state["held_tokens"], list) or any(not isinstance(token, str) for token in state["held_tokens"]):
            fail_validation("The export document is invalid.")

    def _reset(self, body):
        require_object(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
        if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
            fail_validation()
        result = empty_state()
        seen_ids = set()
        seen_tokens = set()

        def add_token(token, identity):
            require_string(token)
            if token in seen_tokens:
                fail_validation("tokens must be unique.")
            seen_tokens.add(token)
            result["tokens"][token] = identity
            result["held_tokens"].append(token)

        for team in body["teams"]:
            require_object(team, ("team_id", "token"))
            team_id = require_id(team["team_id"])
            if team_id in seen_ids:
                fail_validation("ids must be unique.")
            seen_ids.add(team_id)
            result["teams"][team_id] = {"team_id": team_id}
            add_token(team["token"], {"kind": "team", "team_id": team_id})

        deployment_ids = set()
        for deployment in body["deployments"]:
            require_object(deployment, ("deployment_id", "team_id", "criticality", "windows"))
            deployment_id = require_id(deployment["deployment_id"])
            team_id = require_id(deployment["team_id"])
            if deployment_id in deployment_ids:
                fail_validation("deployment ids must be unique.")
            deployment_ids.add(deployment_id)
            if team_id not in result["teams"]:
                fail_validation("Every deployment must belong to a listed team.")
            criticality = require_int(deployment["criticality"], 1, 5, "criticality")
            windows = valid_windows(deployment["windows"])
            result["deployments"][deployment_id] = {
                "deployment_id": deployment_id,
                "team_id": team_id,
                "criticality": criticality,
                "windows": windows,
                "base_criticality": criticality,
                "base_windows": list(windows),
                "packages": {},
                "last_scan_day": None,
                "changes": [],
            }

        add_token(body["feed_token"], {"kind": "feed"})
        add_token(body["scanner_token"], {"kind": "scanner"})
        add_token(body["ops_token"], {"kind": "ops"})
        return result

    def _mutate(self, identity, path, body, headers, operation):
        day = require_day(body.get("day")) if isinstance(body, dict) and "day" in body else None
        if day is None:
            fail_validation("day is required.")
        key = headers.get("idempotency-key")
        if not isinstance(key, str) or not 1 <= len(key) <= 200:
            fail_validation("A valid Idempotency-Key header is required.")
        owner = identity["kind"] + (":" + identity["team_id"] if identity["kind"] == "team" else "")
        key_id = owner + ":" + key
        body_text = canonical(body)
        existing = self.state["idempotency"].get(key_id)
        if existing is not None:
            if existing["path"] != path or existing["body"] != body_text:
                fail_conflict("idempotency_key_reuse", "The idempotency key was already used for a different request.")
            return existing["status"], existing["response"]
        if day < self.state["max_day"]:
            status, response = ApiError(409, "stale_time", "day is lower than the highest accepted day.").response()
        else:
            try:
                status, response = operation()
            except ApiError as error:
                status, response = error.response()
            if status in (200, 201):
                self.state["max_day"] = max(self.state["max_day"], day)
        self.state["idempotency"][key_id] = {
            "path": path,
            "body": body_text,
            "status": status,
            "response": response,
        }
        self.store.save()
        return status, response

    def _validate_release(self, body):
        require_object(body, ("package", "version", "day"))
        package = require_package(body["package"])
        version = require_string(body["version"])
        parse_version(version)
        day = require_day(body["day"])
        return {"package": package, "version": version, "day": day}

    def _release(self, command):
        package, version, day = command["package"], command["version"], command["day"]
        existing = self.state["releases"].setdefault(package, {})
        if version in existing:
            fail_conflict("already_released", "That package version has already been released.")
        existing[version] = day
        return 201, {"release": {"package": package, "version": version, "day": day}}

    def _validate_advisory(self, body):
        require_object(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
        advisory_id = require_id(body["advisory_id"])
        package = require_package(body["package"])
        ranges = valid_ranges(body["ranges"])
        severity = require_int(body["severity"], 0, 100, "severity")
        likelihood = require_int(body["likelihood"], 0, 1000, "likelihood")
        day = require_day(body["day"])
        return {
            "advisory_id": advisory_id,
            "package": package,
            "ranges": ranges,
            "severity": severity,
            "likelihood": likelihood,
            "day": day,
        }

    def _advisory(self, command):
        advisory_id = command["advisory_id"]
        package = command["package"]
        ranges = command["ranges"]
        severity = command["severity"]
        likelihood = command["likelihood"]
        day = command["day"]
        if advisory_id in self.state["advisories"]:
            fail_conflict("already_exists", "That advisory id already exists.")
        advisory = {
            "advisory_id": advisory_id,
            "package": package,
            "ranges": ranges,
            "severity": severity,
            "likelihood": likelihood,
            "published_day": day,
            "exploited_day": None,
        }
        self.state["advisories"][advisory_id] = advisory
        for deployment in self.state["deployments"].values():
            self._sync_exposure(deployment, advisory, day)
        return 201, {"advisory": self._advisory_view(advisory)}

    def _validate_exploit(self, body):
        require_object(body, ("day",))
        day = require_day(body["day"])
        return {"day": day}

    def _exploit(self, advisory, command):
        day = command["day"]
        if advisory["exploited_day"] is not None:
            fail_conflict("already_exploited", "That advisory is already flagged as exploited.")
        advisory["exploited_day"] = day
        return 200, {"advisory": self._advisory_view(advisory)}

    def _validate_scan(self, body):
        require_object(body, ("day", "packages"))
        day = require_day(body["day"])
        if not isinstance(body["packages"], list):
            fail_validation("packages must be a list.")
        packages = {}
        for item in body["packages"]:
            require_object(item, ("package", "version"))
            package = require_package(item["package"])
            version = require_string(item["version"])
            parse_version(version)
            if package in packages:
                fail_validation("A package may appear only once in a scan.")
            packages[package] = version
        return {"day": day, "packages": packages}

    def _scan(self, deployment, command):
        day, packages = command["day"], command["packages"]
        for package, version in packages.items():
            if version not in self.state["releases"].get(package, {}):
                fail_conflict("unknown_release", "The scanned package version has not been released.")
        deployment["packages"] = packages
        deployment["last_scan_day"] = day
        for advisory in self.state["advisories"].values():
            self._sync_exposure(deployment, advisory, day)
        return 200, {"deployment": self._deployment_view(deployment)}

    def _validate_change(self, body):
        require_fields(body, ("day", "criticality", "windows"), ("day",))
        day = require_day(body["day"])
        if "criticality" not in body and "windows" not in body:
            fail_validation("A change must include criticality or windows.")
        change = {"day": day}
        if "criticality" in body:
            change["criticality"] = require_int(body["criticality"], 1, 5, "criticality")
        if "windows" in body:
            change["windows"] = valid_windows(body["windows"])
        return change

    def _change(self, deployment, change):
        day = change["day"]
        if "criticality" in change:
            deployment["criticality"] = change["criticality"]
        if "windows" in change:
            deployment["windows"] = change["windows"]
        deployment["changes"].append(change)
        return 200, {"deployment": self._deployment_view(deployment)}

    def _validate_token_rotation(self, body):
        if not isinstance(body, dict):
            fail_validation()
        common = {"token", "day"}
        if set(body).issubset(common | {"team_id"}) and {"token", "day", "team_id"} == set(body):
            selector = "team"
        elif set(body) == common | {"role"} and body.get("role") in ("feed", "scanner"):
            selector = body["role"]
        elif set(body) == common | {"feed"} and body.get("feed") is True:
            selector = "feed"
        elif set(body) == common | {"scanner"} and body.get("scanner") is True:
            selector = "scanner"
        elif set(body) == common | {"role", "team_id"} and body.get("role") == "team":
            selector = "team"
        else:
            fail_validation("Token rotation must name exactly one caller.")
        token = require_string(body["token"])
        day = require_day(body["day"])
        if selector == "team":
            team_id = require_id(body["team_id"])
        else:
            team_id = None
        return {"selector": selector, "token": token, "day": day, "team_id": team_id}

    def _rotate_token(self, command):
        selector, token, day, team_id = (
            command["selector"], command["token"], command["day"], command["team_id"]
        )
        if team_id is not None and team_id not in self.state["teams"]:
            fail_not_found()
        if token in self.state["held_tokens"]:
            fail_conflict("token_taken", "That token has already been held.")
        identity = {"kind": "team", "team_id": team_id} if selector == "team" else {"kind": selector}
        for old_token, old_identity in list(self.state["tokens"].items()):
            if old_identity == identity:
                del self.state["tokens"][old_token]
        self.state["tokens"][token] = identity
        self.state["held_tokens"].append(token)
        result = {"token": {"day": day}}
        if selector == "team":
            result["token"]["team_id"] = team_id
        else:
            result["token"]["role"] = selector
        return 200, result

    def _validate_plan(self, body):
        require_object(body, ("day", "slots"))
        day = require_day(body["day"])
        slots = require_int(body["slots"], 0, 1000, "slots")
        return {"day": day, "slots": slots}

    def _plan(self, command):
        day, slots = command["day"], command["slots"]
        day_key = str(day)
        if day_key in self.state["plans"]:
            fail_conflict("already_planned", "A plan already exists for that day.")
        candidates = []
        for exposure in self.state["exposures"].values():
            if exposure["closed_day"] is not None:
                continue
            deployment = self.state["deployments"][exposure["deployment_id"]]
            criticality = self._criticality_on(deployment, day)
            windows = self._windows_on(deployment, day)
            if day % 7 not in windows:
                continue
            advisory = self.state["advisories"][exposure["advisory_id"]]
            current = deployment["packages"].get(advisory["package"])
            if current is None:
                continue
            newer = sorted(
                (
                    version for version in self.state["releases"].get(advisory["package"], {})
                    if tuple(int(part) for part in version.split(".")) > tuple(int(part) for part in current.split("."))
                    and not in_any_range(version, advisory["ranges"])
                ),
                key=lambda version: tuple(int(part) for part in version.split(".")),
            )
            if not newer:
                continue
            weight = self._weight(exposure, advisory, criticality, day)
            candidates.append((-weight, exposure["deployment_id"], exposure["advisory_id"], advisory["package"], newer[0]))
        candidates.sort()
        upgrades = []
        upgraded = set()
        for _, deployment_id, _, package, version in candidates:
            key = (deployment_id, package)
            if key in upgraded or len(upgrades) >= slots:
                continue
            upgraded.add(key)
            upgrades.append({"deployment_id": deployment_id, "package": package, "version": version})
        plan = {"day": day, "slots": slots, "upgrades": upgrades}
        self.state["plans"][day_key] = plan
        return 201, {"plan": plan}

    def _sync_exposure(self, deployment, advisory, day):
        key = deployment["deployment_id"] + "/" + advisory["advisory_id"]
        existing = self.state["exposures"].get(key)
        version = deployment["packages"].get(advisory["package"])
        exposed = version is not None and in_any_range(version, advisory["ranges"])
        if exposed and (existing is None or existing["closed_day"] is not None):
            severity = advisory["severity"]
            duration = 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180
            self.state["exposures"][key] = {
                "deployment_id": deployment["deployment_id"],
                "advisory_id": advisory["advisory_id"],
                "package": advisory["package"],
                "version": version,
                "opened_day": day,
                "fix_by": day + duration,
                "closed_day": None,
            }
        elif exposed:
            existing["version"] = version
        elif not exposed and existing is not None:
            existing["closed_day"] = day
            self.state["exposure_history"].append(existing)
            del self.state["exposures"][key]

    def _deployment_view(self, deployment):
        return {
            "deployment_id": deployment["deployment_id"],
            "team_id": deployment["team_id"],
            "criticality": deployment["criticality"],
            "windows": list(deployment["windows"]),
            "packages": [
                {"package": package, "version": version}
                for package, version in sorted(deployment["packages"].items())
            ],
            "last_scan_day": deployment["last_scan_day"],
        }

    def _advisory_view(self, advisory):
        return {
            "advisory_id": advisory["advisory_id"],
            "package": advisory["package"],
            "ranges": advisory["ranges"],
            "severity": advisory["severity"],
            "likelihood": advisory["likelihood"],
            "published_day": advisory["published_day"],
            "exploited_day": advisory["exploited_day"],
        }

    def _criticality_on(self, deployment, day):
        value = deployment["base_criticality"]
        for change in deployment["changes"]:
            if change["day"] > day:
                break
            if "criticality" in change:
                value = change["criticality"]
        return value

    def _windows_on(self, deployment, day):
        value = deployment["base_windows"]
        for change in deployment["changes"]:
            if change["day"] > day:
                break
            if "windows" in change:
                value = change["windows"]
        return value

    def _weight(self, exposure, advisory, criticality, day):
        exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
        overdue = day > exposure["fix_by"]
        return criticality * advisory["severity"] * (10 if exploited else 1) * (5 if overdue else 1)

    def _exposure_view(self, exposure):
        advisory = self.state["advisories"][exposure["advisory_id"]]
        return {
            "deployment_id": exposure["deployment_id"],
            "advisory_id": exposure["advisory_id"],
            "package": exposure["package"],
            "version": exposure["version"],
            "opened_day": exposure["opened_day"],
            "fix_by": exposure["fix_by"],
            "exploited": advisory["exploited_day"] is not None,
            "overdue": self.state["max_day"] > exposure["fix_by"],
        }

    def _list_exposures(self, identity, query):
        try:
            values = parse_qs(query, keep_blank_values=True, strict_parsing=True)
        except ValueError:
            fail_validation("The query string is invalid.")
        if not set(values).issubset({"deployment_id", "limit", "after"}) or any(len(v) != 1 for v in values.values()):
            fail_validation("The query string is invalid.")
        deployment_id = values.get("deployment_id", [None])[0]
        if deployment_id is not None:
            deployment_id = require_id(deployment_id)
            deployment = self.state["deployments"].get(deployment_id)
            if deployment is None or (identity["kind"] == "team" and deployment["team_id"] != identity["team_id"]):
                fail_not_found()
        limit_text = values.get("limit", ["100"])[0]
        if not re.fullmatch(r"[0-9]+", limit_text):
            fail_validation("limit must be an integer from 1 to 500.")
        limit = int(limit_text)
        if not 1 <= limit <= 500:
            fail_validation("limit must be an integer from 1 to 500.")
        after = values.get("after", [None])[0]
        after_pair = None
        if after is not None:
            pieces = after.split("/")
            if len(pieces) != 2 or any(ID_RE.fullmatch(piece) is None for piece in pieces):
                fail_validation("after must contain two ids separated by '/'.")
            after_pair = (pieces[0], pieces[1])
        exposures = []
        for exposure in self.state["exposures"].values():
            if exposure["closed_day"] is not None:
                continue
            if deployment_id is not None and exposure["deployment_id"] != deployment_id:
                continue
            deployment = self.state["deployments"][exposure["deployment_id"]]
            if identity["kind"] == "team" and deployment["team_id"] != identity["team_id"]:
                continue
            order = (exposure["deployment_id"], exposure["advisory_id"])
            if after_pair is not None and order <= after_pair:
                continue
            exposures.append((order, self._exposure_view(exposure)))
        exposures.sort(key=lambda item: item[0])
        return {
            "exposures": [item[1] for item in exposures[:limit]],
            "has_more": len(exposures) > limit,
        }

    def _summary(self):
        day = self.state["max_day"]
        opened = [
            exposure for exposure in self.state["exposures"].values()
            if exposure["closed_day"] is None
        ]
        overdue = 0
        exploited_open = 0
        risk = 0
        for exposure in opened:
            advisory = self.state["advisories"][exposure["advisory_id"]]
            deployment = self.state["deployments"][exposure["deployment_id"]]
            if day > exposure["fix_by"]:
                overdue += 1
            if advisory["exploited_day"] is not None:
                exploited_open += 1
            risk += self._weight(exposure, advisory, self._criticality_on(deployment, day), day)
        return {
            "day": day,
            "open_exposures": len(opened),
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        }


class Handler(BaseHTTPRequestHandler):
    service = None
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self._serve()

    def do_POST(self):
        self._serve()

    def _serve(self):
        length_text = self.headers.get("Content-Length", "0")
        try:
            length = int(length_text)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            status, body = ApiError(422, "validation_failed", "The request body is invalid.").response()
        else:
            raw = self.rfile.read(length) if length else b""
            headers = {key.lower(): value for key, value in self.headers.items()}
            try:
                status, body = self.service.handle(self.command, self.path, headers, raw)
            except Exception:
                logging.exception("Unhandled request error")
                status, body = ApiError(500, "internal_error", "The service could not complete the request.").response()
        payload = b"" if body is None else json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        if payload:
            self.wfile.write(payload)
        self.close_connection = True

    def log_message(self, fmt, *args):
        logging.info("%s - %s", self.address_string(), fmt % args)


def main():
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    port = int(os.environ.get("PORT", "8080"))
    db_path = os.environ.get("STATE_PATH", "/data/exposure.sqlite3")
    service = ExposureService(db_path)
    Handler.service = service
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.daemon_threads = True
    logging.info("Exposure Stage 1 listening on port %s", port)
    server.serve_forever()


if __name__ == "__main__":
    main()
