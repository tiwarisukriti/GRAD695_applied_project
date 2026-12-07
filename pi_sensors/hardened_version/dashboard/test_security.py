import base64
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from werkzeug.security import check_password_hash, generate_password_hash

import app_debug_off as dashboard


class DashboardSecurityTests(unittest.TestCase):
    def setUp(self):
        self.old_username = dashboard.DASHBOARD_USERNAME
        self.old_password_hash = dashboard.DASHBOARD_PASSWORD_HASH
        self.old_testing = dashboard.app.config.get("TESTING", False)
        self.old_wsgi_app = dashboard.app.wsgi_app
        self.old_proxy_setting = os.environ.get("DASHBOARD_TRUST_PROXY")
        dashboard.DASHBOARD_USERNAME = "dashboard-user"
        dashboard.DASHBOARD_PASSWORD_HASH = generate_password_hash(
            "long-test-password"
        )
        dashboard.app.config["TESTING"] = True
        os.environ["DASHBOARD_TRUST_PROXY"] = "nginx"
        dashboard.configure_trusted_proxy()
        with dashboard._login_failures_lock:
            dashboard._login_failures.clear()
        self.client = dashboard.app.test_client()

    def tearDown(self):
        with dashboard._login_failures_lock:
            dashboard._login_failures.clear()
        dashboard.DASHBOARD_USERNAME = self.old_username
        dashboard.DASHBOARD_PASSWORD_HASH = self.old_password_hash
        dashboard.app.config["TESTING"] = self.old_testing
        if self.old_proxy_setting is None:
            os.environ.pop("DASHBOARD_TRUST_PROXY", None)
        else:
            os.environ["DASHBOARD_TRUST_PROXY"] = self.old_proxy_setting
        dashboard.app.wsgi_app = self.old_wsgi_app

    @staticmethod
    def auth_header(username, password):
        credentials = base64.b64encode(
            f"{username}:{password}".encode("utf-8")
        ).decode("ascii")
        return {"Authorization": f"Basic {credentials}"}

    def get_dashboard(self, address, headers=None):
        return self.client.get(
            "/",
            headers=headers,
            environ_overrides={"REMOTE_ADDR": address},
        )

    def test_auth_responses_include_anti_framing_headers(self):
        response = self.get_dashboard("192.0.2.10")

        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(
            response.headers["Content-Security-Policy"],
            "frame-ancestors 'none'",
        )

    def test_api_is_protected_and_remains_available_with_valid_credentials(self):
        unauthenticated = self.client.get(
            "/api/data",
            environ_overrides={"REMOTE_ADDR": "192.0.2.13"},
        )
        self.assertEqual(unauthenticated.status_code, 401)

        with patch.object(dashboard, "load_sensor_data", return_value=([], [], None)):
            authenticated = self.client.get(
                "/api/data",
                headers=self.auth_header("dashboard-user", "long-test-password"),
                environ_overrides={"REMOTE_ADDR": "192.0.2.14"},
            )

        self.assertEqual(authenticated.status_code, 200)

    def test_authentication_outcomes_are_logged_without_credentials(self):
        bad_credentials = self.auth_header("dashboard-user", "wrong-password")
        good_credentials = self.auth_header(
            "dashboard-user", "long-test-password"
        )

        with self.assertLogs(dashboard.app.logger, level="INFO") as captured:
            self.get_dashboard("192.0.2.15", bad_credentials)
            self.get_dashboard("192.0.2.16", good_credentials)

        output = "\n".join(captured.output)
        self.assertIn("outcome=failure", output)
        self.assertIn("outcome=success", output)
        self.assertNotIn("wrong-password", output)
        self.assertNotIn("long-test-password", output)
        self.assertNotIn("dashboard-user", output)

    def test_password_hash_command_never_prints_the_plaintext(self):
        password = "long-test-password"
        output = io.StringIO()
        with patch.object(
            dashboard.getpass, "getpass", side_effect=[password, password]
        ), patch.object(
            sys, "argv", ["app_debug_off.py", "--generate-password-hash"]
        ), redirect_stdout(output):
            dashboard.main()

        password_hash = output.getvalue().strip()
        self.assertNotEqual(password_hash, password)
        self.assertTrue(check_password_hash(password_hash, password))

    def test_service_uses_highest_numbered_trial_from_this_checkout(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            project_root = Path(temporary_directory) / "checkout" / "pi_sensors"
            dashboard_dir = project_root / "hardened_version" / "dashboard"
            dashboard_dir.mkdir(parents=True)
            (project_root / "hardened_version" / "hard_combined_data2.csv").write_text(
                "event_type,run_id,timestamp_utc,duration_seconds,elapsed_seconds,outcome\n"
                "TRIAL_START,older,2026-01-01T00:00:00+00:00,900,0,\n",
                encoding="utf-8",
            )
            newest_file = (
                project_root / "hardened_version" / "hard_combined_data10.csv"
            )
            newest_file.write_text(
                "event_type,run_id,timestamp_utc,duration_seconds,elapsed_seconds,outcome\n"
                "TRIAL_START,newest,2026-01-01T00:00:00+00:00,900,0,\n",
                encoding="utf-8",
            )
            service_path = (
                project_root / "results" / "pi" / "live"
                / "hardened_sensor_trial.csv"
            )

            with patch.object(
                dashboard, "__file__", str(dashboard_dir / "app_debug_off.py")
            ), patch.object(dashboard, "COMBINED_CSV_PATH", str(service_path)):
                self.assertEqual(dashboard.latest_numbered_trial_csv(), newest_file)
                _, _, trial = dashboard.read_combined_sensor_data()

        self.assertEqual(trial["run_id"], "newest")
        self.assertEqual(trial["source_csv"], "hard_combined_data10.csv")

    def test_five_failures_lock_out_only_that_client(self):
        bad_credentials = self.auth_header("dashboard-user", "wrong-password")
        for attempt in range(dashboard.FAILED_LOGIN_LIMIT):
            response = self.get_dashboard("192.0.2.11", bad_credentials)
            if attempt < dashboard.FAILED_LOGIN_LIMIT - 1:
                self.assertEqual(response.status_code, 401)
            else:
                self.assertEqual(response.status_code, 429)
                self.assertEqual(
                    response.headers["Retry-After"],
                    str(dashboard.LOGIN_LOCKOUT_SECONDS),
                )

        valid_credentials = self.auth_header(
            "dashboard-user", "long-test-password"
        )
        locked_response = self.get_dashboard("192.0.2.11", valid_credentials)
        other_client_response = self.get_dashboard(
            "192.0.2.12", valid_credentials
        )
        self.assertEqual(locked_response.status_code, 429)
        self.assertEqual(other_client_response.status_code, 200)

    def test_proxy_forwarded_client_addresses_keep_lockouts_separate(self):
        bad_credentials = self.auth_header("dashboard-user", "wrong-password")
        for attempt in range(dashboard.FAILED_LOGIN_LIMIT):
            response = self.client.get(
                "/",
                headers={
                    **bad_credentials,
                    "X-Forwarded-For": "192.0.2.21",
                },
                environ_overrides={"REMOTE_ADDR": "127.0.0.1"},
            )
            self.assertEqual(response.status_code, 401 if attempt < 4 else 429)

        valid_credentials = self.auth_header(
            "dashboard-user", "long-test-password"
        )
        response = self.client.get(
            "/",
            headers={
                **valid_credentials,
                "X-Forwarded-For": "192.0.2.22",
            },
            environ_overrides={"REMOTE_ADDR": "127.0.0.1"},
        )
        self.assertEqual(response.status_code, 200)

    def test_forwarded_addresses_are_ignored_without_explicit_proxy_setting(self):
        os.environ.pop("DASHBOARD_TRUST_PROXY", None)
        dashboard.configure_trusted_proxy()
        bad_credentials = self.auth_header("dashboard-user", "wrong-password")

        for attempt in range(dashboard.FAILED_LOGIN_LIMIT):
            response = self.client.get(
                "/",
                headers={
                    **bad_credentials,
                    "X-Forwarded-For": "192.0.2.{}".format(30 + attempt),
                },
                environ_overrides={"REMOTE_ADDR": "127.0.0.1"},
            )

        self.assertEqual(response.status_code, 429)


if __name__ == "__main__":
    unittest.main()
