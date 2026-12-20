import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from http.server import ThreadingHTTPServer

from app import ExposureService, Handler, cmp_crane, cmp_crane_part


class ExposureServiceTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tempdir.name) / "state.sqlite3")
        self.service = ExposureService(self.db_path)
        self.call("POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": "team-token"}],
            "deployments": [{
                "deployment_id": "d1",
                "team_id": "t1",
                "criticality": 3,
                "windows": [0, 4],
            }],
            "feed_token": "feed-token",
            "scanner_token": "scanner-token",
            "ops_token": "ops-token",
        })

    def tearDown(self):
        self.tempdir.cleanup()

    def call(self, method, path, body=None, token=None, key=None):
        headers = {}
        if token is not None:
            headers["authorization"] = "Bearer " + token
        if key is not None:
            headers["idempotency-key"] = key
        raw = b"" if body is None else json.dumps(body).encode()
        return self.service.handle(method, path, headers, raw)

    def publish(self):
        self.call("POST", "/releases", {
            "package": "libz", "version": "1.0.0", "day": 0,
        }, "feed-token", "release-1")
        self.call("POST", "/releases", {
            "package": "libz", "version": "1.2.0", "day": 0,
        }, "feed-token", "release-2")

    def open_exposure(self):
        self.publish()
        self.call("POST", "/deployments/d1/scans", {
            "day": 1, "packages": [{"package": "libz", "version": "1.0.0"}],
        }, "scanner-token", "scan-1")
        self.call("POST", "/advisories", {
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75,
            "likelihood": 120,
            "day": 2,
        }, "feed-token", "advisory-1")

    def test_exposure_reopens_with_a_new_fix_by_day(self):
        self.open_exposure()
        status, response = self.call("GET", "/exposures", token="team-token")
        self.assertEqual(status, 200)
        first = response["exposures"][0]
        self.assertEqual(first["opened_day"], 2)
        self.assertEqual(first["fix_by"], 32)

        self.call("POST", "/deployments/d1/scans", {
            "day": 3, "packages": [{"package": "libz", "version": "1.2.0"}],
        }, "scanner-token", "scan-2")
        self.assertEqual(len(self.service.state["exposure_history"]), 1)
        status, response = self.call("GET", "/exposures", token="team-token")
        self.assertEqual(response["exposures"], [])

        self.call("POST", "/deployments/d1/scans", {
            "day": 4, "packages": [{"package": "libz", "version": "1.0.0"}],
        }, "scanner-token", "scan-3")
        status, response = self.call("GET", "/exposures", token="team-token")
        self.assertEqual(status, 200)
        self.assertEqual(response["exposures"][0]["opened_day"], 4)
        self.assertEqual(response["exposures"][0]["fix_by"], 34)

    def test_export_import_restores_exposure_history_and_state(self):
        self.open_exposure()
        self.call("POST", "/deployments/d1/scans", {
            "day": 3, "packages": [{"package": "libz", "version": "1.2.0"}],
        }, "scanner-token", "scan-2")
        export_status, export = self.call("GET", "/_test/export")
        self.assertEqual(export_status, 200)

        self.call("POST", "/_test/reset", {
            "teams": [],
            "deployments": [],
            "feed_token": "feed-2",
            "scanner_token": "scanner-2",
            "ops_token": "ops-2",
        })
        import_status, _ = self.call("POST", "/_test/import", export)
        self.assertEqual(import_status, 204)
        status, response = self.call("GET", "/exposures", token="team-token")
        self.assertEqual(status, 200)
        self.assertEqual(response["exposures"], [])
        self.assertEqual(len(self.service.state["exposure_history"]), 1)

    def test_http_import_accepts_export_larger_than_two_megabytes(self):
        body = '{"package":"libz","version":"1.0.0","day":0}'
        response = {"error": {"code": "already_released", "message": "That package version has already been released."}}
        self.service.state["releases"] = {"libz": {"1.0.0": 0}}
        self.service.state["idempotency"] = {
            f"feed:large-key-{index}": {
                "path": "/releases",
                "body": body,
                "status": 409,
                "response": response,
            }
            for index in range(16000)
        }
        export_status, export = self.call("GET", "/_test/export")
        self.assertEqual(export_status, 200)
        payload = json.dumps(export, separators=(",", ":")).encode()
        self.assertGreater(len(payload), 2 * 1024 * 1024)

        self.service.state["idempotency"] = {}
        self.service.store.save()
        Handler.service = self.service
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=15)
            connection.request(
                "POST",
                "/_test/import",
                body=payload,
                headers={"Content-Type": "application/json"},
            )
            result = connection.getresponse()
            result.read()
            self.assertEqual(result.status, 204)
            connection.close()
        finally:
            server.shutdown()
            server.server_close()
            worker.join()
        self.assertEqual(len(self.service.state["idempotency"]), 16000)

    def test_plan_uses_released_upgrade_and_respects_window(self):
        self.open_exposure()
        status, response = self.call("POST", "/plans", {
            "day": 7, "slots": 1,
        }, "ops-token", "plan-7")
        self.assertEqual(status, 201)
        self.assertEqual(response["plan"]["upgrades"], [{
            "deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0",
        }])
        deployment_status, deployment = self.call("GET", "/deployments/d1", token="team-token")
        self.assertEqual(deployment_status, 200)
        self.assertEqual(deployment["deployment"]["packages"][0]["version"], "1.0.0")

    def test_scan_updates_exposure_version_without_resetting_fix_by(self):
        self.publish()
        self.call("POST", "/releases", {
            "package": "libz", "version": "1.1.0", "day": 0,
        }, "feed-token", "release-1-1")
        self.call("POST", "/deployments/d1/scans", {
            "day": 1, "packages": [{"package": "libz", "version": "1.0.0"}],
        }, "scanner-token", "scan-1")
        self.call("POST", "/advisories", {
            "advisory_id": "A1",
            "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75,
            "likelihood": 120,
            "day": 2,
        }, "feed-token", "advisory-1")
        self.call("POST", "/deployments/d1/scans", {
            "day": 3, "packages": [{"package": "libz", "version": "1.1.0"}],
        }, "scanner-token", "scan-2")

        status, response = self.call("GET", "/exposures", token="team-token")
        self.assertEqual(status, 200)
        exposure = response["exposures"][0]
        self.assertEqual(exposure["version"], "1.1.0")
        self.assertEqual(exposure["opened_day"], 2)
        self.assertEqual(exposure["fix_by"], 32)

    def test_summary_is_returned_without_an_extra_wrapper(self):
        self.open_exposure()
        status, response = self.call("GET", "/summary", token="ops-token")
        self.assertEqual(status, 200)
        self.assertEqual(response["open_exposures"], 1)
        self.assertNotIn("summary", response)

    def test_idempotent_stale_refusal_survives_restart(self):
        self.open_exposure()
        first = self.call("POST", "/releases", {
            "package": "other", "version": "1.0.0", "day": 1,
        }, "feed-token", "stale-key")
        self.assertEqual(first[0], 409)

        self.service = ExposureService(self.db_path)
        retry = self.call("POST", "/releases", {
            "package": "other", "version": "1.0.0", "day": 1,
        }, "feed-token", "stale-key")
        self.assertEqual(retry, first)

    def test_same_key_on_another_path_is_rejected(self):
        self.publish()
        body = {"package": "other", "version": "1.0.0", "day": 0}
        self.call("POST", "/releases", body, "feed-token", "shared-key")
        status, response = self.call("POST", "/advisories", {
            "advisory_id": "A2",
            "package": "other",
            "ranges": [{"introduced": None, "fixed": None}],
            "severity": 1,
            "likelihood": 0,
            "day": 0,
        }, "feed-token", "shared-key")
        self.assertEqual(status, 409)
        self.assertEqual(response["error"]["code"], "idempotency_key_reuse")

    def test_wren_versions_and_ecosystem_records(self):
        status, _ = self.call("POST", "/releases", {
            "ecosystem": "wren", "package": "libz", "version": "1.4.0-rc.2", "day": 0,
        }, "feed-token", "wren-release")
        self.assertEqual(status, 201)
        status, response = self.call("POST", "/advisories", {
            "ecosystem": "wren", "advisory_id": "W1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.4.0"}],
            "severity": 80, "likelihood": 100, "day": 1,
        }, "feed-token", "wren-advisory")
        self.assertEqual(status, 201)
        self.assertEqual(response["advisory"]["ecosystem"], "wren")
        status, _ = self.call("POST", "/deployments/d1/scans", {
            "day": 2, "packages": [{
                "ecosystem": "wren", "package": "libz", "version": "1.4.0-rc.2",
            }],
        }, "scanner-token", "wren-scan")
        self.assertEqual(status, 200)
        status, response = self.call("GET", "/exposures?ecosystem=wren", token="team-token")
        self.assertEqual(status, 200)
        self.assertEqual(response["exposures"][0]["ecosystem"], "wren")
        self.assertEqual(response["exposures"][0]["version"], "1.4.0-rc.2")

    def test_yank_and_freeze_affect_plans(self):
        self.call("POST", "/releases", {
            "ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0,
        }, "feed-token", "heron-release")
        self.call("POST", "/releases", {
            "ecosystem": "heron", "package": "libz", "version": "2.1", "day": 0,
        }, "feed-token", "heron-release-2")
        self.call("POST", "/deployments/d1/scans", {
            "day": 1, "packages": [{
                "ecosystem": "heron", "package": "libz", "version": "1.9",
            }],
        }, "scanner-token", "heron-scan")
        self.call("POST", "/advisories", {
            "ecosystem": "heron", "advisory_id": "H1", "package": "libz",
            "ranges": [{"introduced": "1.9", "fixed": "2.1"}],
            "severity": 80, "likelihood": 100, "day": 2,
        }, "feed-token", "heron-advisory")
        status, _ = self.call("POST", "/yanks", {
            "ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 3,
        }, "feed-token", "heron-yank")
        self.assertEqual(status, 200)
        status, _ = self.call("POST", "/freezes", {
            "deployment_id": "d1", "from": 4, "until": 4, "day": 4,
        }, "team-token", "freeze-1")
        self.assertEqual(status, 201)
        status, response = self.call("POST", "/plans", {
            "day": 4, "slots": 1,
        }, "ops-token", "plan-4")
        self.assertEqual(status, 201)
        self.assertEqual(response["plan"]["upgrades"], [])

    def test_dashboard_route_is_html_with_test_ids(self):
        raw = b""
        status, body = self.service.handle("GET", "/dashboard", {}, raw)
        self.assertEqual(status, 200)
        self.assertIn("data-testid=\"dashboard-token\"", body)
        self.assertIn("data-testid=\"exposures-ecosystem\"", body)

    def test_release_requires_and_exposure_via(self):
        self.call("POST", "/releases", {
            "ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0,
        }, "feed-token", "libz-release")
        status, release = self.call("POST", "/releases", {
            "ecosystem": "wren", "package": "api", "version": "2.0.0", "day": 1,
            "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
        }, "feed-token", "api-release")
        self.assertEqual(status, 201)
        self.assertEqual(release["release"]["requires"][0]["package"], "libz")
        self.call("POST", "/deployments/d1/scans", {
            "day": 2, "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "api", "version": "2.0.0"},
            ],
        }, "scanner-token", "stage3-scan")
        self.call("POST", "/advisories", {
            "ecosystem": "wren", "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
            "severity": 80, "likelihood": 100, "day": 3,
        }, "feed-token", "stage3-advisory")
        status, response = self.call("GET", "/exposures", token="ops-token")
        self.assertEqual(status, 200)
        exposure = response["exposures"][0]
        self.assertEqual(exposure["via"], ["api"])

    def test_as_of_exposure_and_deployment_reads(self):
        self.publish()
        self.call("POST", "/deployments/d1/scans", {
            "day": 1, "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
        }, "scanner-token", "asof-scan")
        self.call("POST", "/advisories", {
            "ecosystem": "plain", "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 80, "likelihood": 100, "day": 2,
        }, "feed-token", "asof-advisory")
        status, response = self.call("GET", "/exposures?as_of=1", token="ops-token")
        self.assertEqual(status, 200)
        self.assertEqual(response["exposures"], [])
        status, response = self.call("GET", "/exposures?as_of=2", token="ops-token")
        self.assertEqual(status, 200)
        self.assertEqual(len(response["exposures"]), 1)
        status, response = self.call("GET", "/deployments/d1?as_of=1", token="ops-token")
        self.assertEqual(status, 200)
        self.assertEqual(response["deployment"]["last_scan_day"], 1)
        status, response = self.call("GET", "/summary?as_of=1", token="ops-token")
        self.assertEqual(status, 200)
        self.assertEqual(response["day"], 1)

    def test_crane_letters_are_case_sensitive_and_tilde_orders_before_end(self):
        self.assertLess(cmp_crane("1.0~rc1-1", "1.0-1"), 0)
        self.assertLess(cmp_crane("1.0A", "1.0a"), 0)
        self.assertLess(cmp_crane("1.0~", "1.0"), 0)
        self.assertLess(cmp_crane("1.0~", "1."), 0)
        self.assertLess(cmp_crane_part("A", "a"), 0)
        self.assertGreater(cmp_crane("1.2a", "1.2a~"), 0)

    def test_shared_slot_with_remaining_slot_prefers_oldest_closing_target(self):
        self.call("POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": "team-token"}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d3", "team_id": "t1", "criticality": 3, "windows": [0]},
            ],
            "feed_token": "feed-token",
            "scanner_token": "scanner-token",
            "ops_token": "ops-token",
        })
        for version, key in (("0.0", "policy-r0"), ("2.0", "policy-r2"), ("3.0", "policy-r3")):
            self.call("POST", "/releases", {
                "ecosystem": "heron", "package": "libz", "version": version, "day": 0,
            }, "feed-token", key)
        self.call("POST", "/deployments/d1/scans", {
            "day": 1, "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0"}],
        }, "scanner-token", "policy-scan-d1")
        self.call("POST", "/deployments/d2/scans", {
            "day": 1, "packages": [{"ecosystem": "heron", "package": "libz", "version": "0.0"}],
        }, "scanner-token", "policy-scan-d2")
        self.call("POST", "/deployments/d3/scans", {
            "day": 1, "packages": [{"ecosystem": "heron", "package": "libz", "version": "0.0"}],
        }, "scanner-token", "policy-scan-d3")
        self.call("POST", "/advisories", {
            "ecosystem": "heron", "advisory_id": "H1", "package": "libz",
            "ranges": [{"introduced": "2.0", "fixed": "3.0"}],
            "severity": 80, "likelihood": 100, "day": 2,
        }, "feed-token", "policy-advisory-d1")
        self.call("POST", "/advisories", {
            "ecosystem": "heron", "advisory_id": "H2", "package": "libz",
            "ranges": [{"introduced": "0.0", "fixed": "2.0"}],
            "severity": 80, "likelihood": 100, "day": 2,
        }, "feed-token", "policy-advisory-d2")
        status, response = self.call("POST", "/plans", {
            "day": 7, "slots": 2,
        }, "ops-token", "policy-plan")
        self.assertEqual(status, 201)
        upgrades = {u["deployment_id"]: u["version"] for u in response["plan"]["upgrades"]}
        self.assertEqual(upgrades["d1"], "3.0")
        self.assertEqual(upgrades["d2"], "2.0")

    def test_freeze_idempotency_and_stale_checks_precede_unknown_deployment(self):
        self.service.state["max_day"] = 10
        status, response = self.call("POST", "/freezes", {
            "deployment_id": "missing", "from": 20, "until": 21, "day": 9,
        }, "ops-token", "freeze-order")
        self.assertEqual(status, 409)
        self.assertEqual(response["error"]["code"], "stale_time")

        self.service.state["max_day"] = 0
        status, _ = self.call("POST", "/freezes", {
            "deployment_id": "d1", "from": 1, "until": 2, "day": 1,
        }, "ops-token", "freeze-repeat")
        self.assertEqual(status, 201)
        status, response = self.call("POST", "/freezes", {
            "deployment_id": "missing", "from": 1, "until": 2, "day": 1,
        }, "ops-token", "freeze-repeat")
        self.assertEqual(status, 409)
        self.assertEqual(response["error"]["code"], "idempotency_key_reuse")

    def test_requirement_range_endpoints_must_be_strings(self):
        status, response = self.call("POST", "/releases", {
            "ecosystem": "wren", "package": "api", "version": "2.0.0", "day": 1,
            "requires": [{"package": "libz", "range": {
                "introduced": 123, "fixed": None,
            }}],
        }, "feed-token", "bad-range")
        self.assertEqual(status, 422)
        self.assertEqual(response["error"]["code"], "validation_failed")

    def test_duplicate_advisories_emit_one_upgrade_for_package(self):
        self.call("POST", "/releases", {
            "ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0,
        }, "feed-token", "dup-release-1")
        self.call("POST", "/releases", {
            "ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0,
        }, "feed-token", "dup-release")
        self.call("POST", "/deployments/d1/scans", {
            "day": 1, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}],
        }, "scanner-token", "dup-scan")
        for advisory_id in ("H1", "H2"):
            self.call("POST", "/advisories", {
                "ecosystem": "heron", "advisory_id": advisory_id, "package": "libz",
                "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                "severity": 80, "likelihood": 100, "day": 2,
            }, "feed-token", "dup-"+advisory_id)
        status, response = self.call("POST", "/plans", {
            "day": 7, "slots": 1,
        }, "ops-token", "dup-plan")
        self.assertEqual(status, 201)
        libz_upgrades=[u for u in response["plan"]["upgrades"] if u["package"]=="libz"]
        self.assertEqual(len(libz_upgrades), 1)

    def test_accumulated_upgrades_apply_to_every_candidate(self):
        for package, version, key in (
            ("libz", "1.0.0", "joint-libz-1"),
            ("libz", "2.0.0", "joint-libz-2"),
            ("api", "1.0.0", "joint-api-1"),
            ("api", "2.0.0", "joint-api-2"),
        ):
            requires=[]
            if package=="api" and version=="1.0.0":
                requires=[{"package":"libz","range":{"introduced":"1.0.0","fixed":"3.0.0"}}]
            if package=="api" and version=="2.0.0":
                requires=[{"package":"libz","range":{"introduced":"2.0.0","fixed":"3.0.0"}}]
            self.call("POST", "/releases", {
                "ecosystem": "wren", "package": package, "version": version, "day": 0,
                "requires": requires,
            }, "feed-token", key)
        self.call("POST", "/deployments/d1/scans", {
            "day": 1, "packages": [
                {"ecosystem":"wren","package":"libz","version":"1.0.0"},
                {"ecosystem":"wren","package":"api","version":"1.0.0"},
            ],
        }, "scanner-token", "joint-scan")
        for advisory_id, package in (("A-libz","libz"),("A-api","api")):
            self.call("POST", "/advisories", {
                "ecosystem":"wren","advisory_id":advisory_id,"package":package,
                "ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],
                "severity":80,"likelihood":100,"day":2,
            }, "feed-token", "joint-"+advisory_id)
        status, response = self.call("POST", "/plans", {
            "day":7,"slots":2,
        }, "ops-token", "joint-plan")
        self.assertEqual(status,201)
        upgrades={(u["package"],u["version"]) for u in response["plan"]["upgrades"]}
        self.assertIn(("libz","2.0.0"),upgrades)
        self.assertIn(("api","2.0.0"),upgrades)

    def test_dependency_set_can_reuse_a_shared_slot(self):
        self.call("POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": "team-token"}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [3]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [3]},
            ],
            "feed_token": "feed-token", "scanner_token": "scanner-token",
            "ops_token": "ops-token",
        })
        releases = [
            ("libz", "1.0.0", []), ("libz", "1.1.0", []), ("libz", "1.2.0", []),
            ("api", "1.0.0", [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "1.2.0"}}]),
            ("api", "1.1.0", [{"package": "libz", "range": {"introduced": "1.2.0", "fixed": None}}]),
            ("cli", "3.0.0", [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}}]),
        ]
        for index, (package, version, requires) in enumerate(releases):
            self.call("POST", "/releases", {
                "ecosystem": "wren", "package": package, "version": version,
                "day": 0, "requires": requires,
            }, "feed-token", f"shared-dependency-release-{index}")
        self.call("POST", "/deployments/d1/scans", {
            "day": 0, "packages": [
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            ],
        }, "scanner-token", "shared-dependency-scan-d1")
        self.call("POST", "/deployments/d2/scans", {
            "day": 0, "packages": [
                {"ecosystem": "wren", "package": "cli", "version": "3.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.1.0"},
            ],
        }, "scanner-token", "shared-dependency-scan-d2")
        self.call("POST", "/advisories", {
            "ecosystem": "wren", "advisory_id": "SHARED", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.2.0"}],
            "severity": 90, "likelihood": 100, "day": 1,
        }, "feed-token", "shared-dependency-advisory")
        status, response = self.call("POST", "/plans", {
            "day": 3, "slots": 2,
        }, "ops-token", "shared-dependency-plan")
        self.assertEqual(status, 201)
        upgrades = {(u["deployment_id"], u["package"], u["version"])
                    for u in response["plan"]["upgrades"]}
        self.assertIn(("d1", "libz", "1.2.0"), upgrades)
        self.assertIn(("d1", "api", "1.1.0"), upgrades)
        self.assertIn(("d2", "libz", "1.2.0"), upgrades)
        self.assertEqual(self.service._plan_slot_count(response["plan"]["upgrades"]), 2)

    def test_wren_freeze_yank_and_oldest_target_policy(self):
        for package, version, key in (
            ("libz","1.0.0","wfix-libz-1"),("libz","1.2.0","wfix-libz-12"),
            ("libz","1.1.0","wfix-libz-11"),("api","1.0.0","wfix-api-1"),
            ("api","2.0.0","wfix-api-2"),
        ):
            requires=[{"package":"libz","range":{"introduced":"1.1.0","fixed":"2.0.0"}}] if package=="api" and version=="2.0.0" else []
            self.call("POST","/releases",{
                "ecosystem":"wren","package":package,"version":version,"day":0,
                "requires":requires,
            },"feed-token",key)
        self.call("POST","/yanks",{
            "ecosystem":"wren","package":"libz","version":"1.2.0","day":1,
        },"feed-token","wfix-yank")
        self.call("POST","/deployments/d1/scans",{
            "day":2,"packages":[
                {"ecosystem":"wren","package":"libz","version":"1.0.0"},
                {"ecosystem":"wren","package":"api","version":"1.0.0"},
            ],
        },"scanner-token","wfix-scan")
        self.call("POST","/advisories",{
            "ecosystem":"wren","advisory_id":"W1","package":"libz",
            "ranges":[{"introduced":"1.0.0","fixed":"1.1.0"}],
            "severity":80,"likelihood":100,"day":3,
        },"feed-token","wfix-advisory")
        self.call("POST","/freezes",{
            "deployment_id":"d1","from":7,"until":7,"day":4,
        },"team-token","wfix-freeze")
        status,response=self.call("POST","/plans",{
            "day":7,"slots":3,
        },"ops-token","wfix-plan")
        self.assertEqual(status,201)
        self.assertEqual(response["plan"]["upgrades"],[])

    def test_stage2_import_rejects_as_of_before_import_max_day(self):
        status, exported=self.call("GET","/_test/export")
        self.assertEqual(status,200)
        stage2={
            "teams":exported["state"]["teams"],
            "deployments":exported["state"]["deployments"],
            "tokens":exported["state"]["tokens"],
            "held_tokens":exported["state"]["held_tokens"],
            "releases":exported["state"]["releases"],
            "advisories":exported["state"]["advisories"],
            "exposures":exported["state"]["exposures"],
            "exposure_history":exported["state"]["exposure_history"],
            "plans":exported["state"]["plans"],
            "freezes":{},
            "yanked":{},
            "idempotency":exported["state"]["idempotency"],
            "max_day":5,
        }
        status,_=self.call("POST","/_test/import",{
            "format":"exposure-stage-2","state":stage2,"signature":"",
        })
        self.assertEqual(status,204)
        status,response=self.call("GET","/summary?as_of=0",token="ops-token")
        self.assertEqual(status,422)
        self.assertEqual(response["error"]["code"],"validation_failed")

    def test_wren_fallback_plan_is_persisted(self):
        for package,version,key in (
            ("libz","1.0.0","persist-libz-1"),("libz","1.1.0","persist-libz-11"),
            ("api","1.0.0","persist-api-1"),("api","2.0.0","persist-api-2"),
        ):
            requires=[{"package":"libz","range":{"introduced":"1.1.0","fixed":"2.0.0"}}] if package=="api" and version=="2.0.0" else []
            self.call("POST","/releases",{
                "ecosystem":"wren","package":package,"version":version,"day":0,"requires":requires,
            },"feed-token",key)
        self.call("POST","/deployments/d1/scans",{
            "day":1,"packages":[
                {"ecosystem":"wren","package":"libz","version":"1.0.0"},
                {"ecosystem":"wren","package":"api","version":"1.0.0"},
            ],
        },"scanner-token","persist-scan")
        self.call("POST","/advisories",{
            "ecosystem":"wren","advisory_id":"W1","package":"libz",
            "ranges":[{"introduced":"1.0.0","fixed":"1.1.0"}],
            "severity":80,"likelihood":100,"day":2,
        },"feed-token","persist-advisory")
        status,response=self.call("POST","/plans",{"day":7,"slots":1},"ops-token","persist-plan-a")
        self.assertEqual(status,201)
        repeat=self.call("POST","/plans",{"day":7,"slots":1},"ops-token","persist-plan-b")
        self.assertEqual(repeat[0],409)
        self.assertIn("plans",self.service.state)
        self.assertIn("7",self.service.state["plans"])

    def test_shared_non_plain_slot_does_not_skip_later_deployments(self):
        self.call("POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": "team-token"}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0]},
            ],
            "feed_token": "feed-token",
            "scanner_token": "scanner-token",
            "ops_token": "ops-token",
        })
        for version, key in (("0.0", "shared-r0"), ("2.0", "shared-r2"), ("3.0", "shared-r3")):
            self.call("POST", "/releases", {
                "ecosystem": "heron", "package": "libz", "version": version, "day": 0,
            }, "feed-token", key)
        self.call("POST", "/deployments/d1/scans", {
            "day": 1, "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0"}],
        }, "scanner-token", "shared-scan-d1")
        self.call("POST", "/deployments/d2/scans", {
            "day": 1, "packages": [{"ecosystem": "heron", "package": "libz", "version": "0.0"}],
        }, "scanner-token", "shared-scan-d2")
        self.call("POST", "/advisories", {
            "ecosystem": "heron", "advisory_id": "H1", "package": "libz",
            "ranges": [{"introduced": "2.0", "fixed": "3.0"}],
            "severity": 80, "likelihood": 100, "day": 2,
        }, "feed-token", "shared-advisory-d1")
        self.call("POST", "/advisories", {
            "ecosystem": "heron", "advisory_id": "H2", "package": "libz",
            "ranges": [{"introduced": "0.0", "fixed": "2.0"}],
            "severity": 80, "likelihood": 100, "day": 2,
        }, "feed-token", "shared-advisory-d2")
        status, response = self.call("POST", "/plans", {
            "day": 7, "slots": 1,
        }, "ops-token", "shared-plan")
        self.assertEqual(status, 201)
        self.assertEqual([u["deployment_id"] for u in response["plan"]["upgrades"]], ["d1", "d2"])


if __name__ == "__main__":
    unittest.main()
