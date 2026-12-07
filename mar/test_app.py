import http.cookiejar
import http.client
import json
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

import app


class ApplicationAPITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_directory = tempfile.TemporaryDirectory()
        app.DB_PATH = Path(cls.temp_directory.name) / "test.sqlite3"
        app.initialize_database()
        cls.http_server = app.ThreadingHTTPServer(
            ("127.0.0.1", 0), app.ApplicationHandler
        )
        cls.server_thread = threading.Thread(
            target=cls.http_server.serve_forever, daemon=True
        )
        cls.server_thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.http_server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.http_server.shutdown()
        cls.http_server.server_close()
        cls.server_thread.join()
        cls.temp_directory.cleanup()

    def setUp(self):
        with app.database() as connection:
            connection.execute("DELETE FROM sessions")
            connection.execute("DELETE FROM submissions")
            connection.execute("DELETE FROM users")
        for attachment_path in app.attachment_directory().iterdir():
            attachment_path.unlink()
        app.create_user("admin", None, "admin-pass-123", "admin")
        app.create_user("mho-user", "MHO", "mho-pass-123", "department")
        app.create_user("mho-other", "MHO", "other-pass-123", "department")
        app.create_user("peso-user", "PESO", "peso-pass-123", "department")
        self.admin = self.client()
        self.mho = self.client()
        self.mho_other = self.client()
        self.peso = self.client()
        self.login(self.admin, "admin", "admin-pass-123")
        self.login(self.mho, "mho-user", "mho-pass-123")
        self.login(self.mho_other, "mho-other", "other-pass-123")
        self.login(self.peso, "peso-user", "peso-pass-123")

    def client(self):
        cookie_jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(cookie_jar)
        )
        return opener

    def request(self, client, path, method="GET", payload=None):
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {}
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            self.base_url + path, data=data, headers=headers, method=method
        )
        try:
            response = client.open(request)
        except urllib.error.HTTPError as error:
            response = error
        return response.code, json.loads(response.read().decode("utf-8"))

    def multipart_request(self, client, path, fields, files):
        boundary = "----program-event-attachment-test"
        body = bytearray()
        for name, value in fields.items():
            body.extend(f"--{boundary}\r\n".encode("ascii"))
            body.extend(
                f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode("ascii")
            )
            body.extend(value.encode("utf-8"))
            body.extend(b"\r\n")
        for filename, content in files:
            body.extend(f"--{boundary}\r\n".encode("ascii"))
            body.extend(
                (
                    'Content-Disposition: form-data; name="attachments"; '
                    f'filename="{filename}"\r\n'
                    "Content-Type: application/octet-stream\r\n\r\n"
                ).encode("ascii")
            )
            body.extend(content)
            body.extend(b"\r\n")
        body.extend(f"--{boundary}--\r\n".encode("ascii"))
        request = urllib.request.Request(
            self.base_url + path,
            data=bytes(body),
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            method="POST",
        )
        try:
            response = client.open(request)
        except urllib.error.HTTPError as error:
            response = error
        return response.code, response.read(), response.headers

    def stream_multipart_request(self, client, path, fields, files):
        boundary = "----large-program-event-attachment-test"
        field_parts = []
        for name, value in fields.items():
            field_parts.append(
                (
                    f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n'
                    f"{value}\r\n"
                ).encode("utf-8")
            )
        file_headers = [
            (
                f'--{boundary}\r\nContent-Disposition: form-data; name="attachments"; '
                f'filename="{filename}"\r\nContent-Type: application/pdf\r\n\r\n'
            ).encode("ascii")
            for filename, _, _ in files
        ]
        closing = f"--{boundary}--\r\n".encode("ascii")
        content_length = (
            sum(map(len, field_parts))
            + sum(len(header) + size + 2 for header, (_, size, _) in zip(file_headers, files))
            + len(closing)
        )
        cookie_handler = next(
            handler
            for handler in client.handlers
            if isinstance(handler, urllib.request.HTTPCookieProcessor)
        )
        cookie_header = "; ".join(
            f"{cookie.name}={cookie.value}" for cookie in cookie_handler.cookiejar
        )
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.http_server.server_port, timeout=60
        )
        try:
            connection.putrequest("POST", path)
            connection.putheader(
                "Content-Type", f"multipart/form-data; boundary={boundary}"
            )
            connection.putheader("Content-Length", str(content_length))
            connection.putheader("Cookie", cookie_header)
            connection.endheaders()
            for part in field_parts:
                connection.send(part)
            chunk = b"x" * (1024 * 1024)
            for header, (_, size, signature) in zip(file_headers, files):
                connection.send(header)
                connection.send(signature)
                remaining = size - len(signature)
                while remaining > 0:
                    chunk_size = min(remaining, len(chunk))
                    connection.send(chunk[:chunk_size])
                    remaining -= chunk_size
                connection.send(b"\r\n")
            connection.send(closing)
            response = connection.getresponse()
            return response.status, response.read(), response.headers
        finally:
            connection.close()

    def login(self, client, username, password):
        status, _ = self.request(
            client,
            "/api/login",
            "POST",
            {"username": username, "password": password},
        )
        self.assertEqual(status, 200)

    def test_admin_account_is_associated_with_mgado(self):
        status, result = self.request(self.admin, "/api/session")

        self.assertEqual(status, 200)
        self.assertEqual(result["user"]["role"], "admin")
        self.assertEqual(result["user"]["department"], "MGADO")

    def test_secure_cookie_can_be_enabled_behind_tls_proxy(self):
        client = self.client()
        request = urllib.request.Request(
            self.base_url + "/api/login",
            data=json.dumps(
                {"username": "admin", "password": "admin-pass-123"}
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with patch.dict(app.os.environ, {"EVENT_APP_SECURE_COOKIES": "true"}):
            response = client.open(request)

        self.assertEqual(response.status, 200)
        cookie = response.headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertIn("Secure", [value.strip() for value in cookie.split(";")])
        request = urllib.request.Request(
            self.base_url + "/api/logout",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with patch.dict(app.os.environ, {"EVENT_APP_SECURE_COOKIES": "true"}):
            logout_response = client.open(request)
        self.assertIn(
            "Secure",
            [
                value.strip()
                for value in logout_response.headers["Set-Cookie"].split(";")
            ],
        )

    def create_submission(self, client, name="Test event"):
        status, result = self.request(
            client,
            "/api/submissions",
            "POST",
            {"type": "Program", "name": name, "date": "2026-12-10"},
        )
        self.assertEqual(status, 201)
        return result["submission"]

    def test_all_submission_types_are_accepted_and_legacy_types_are_rejected(self):
        for submission_type in app.SUBMISSION_TYPES:
            status, result = self.request(
                self.mho,
                "/api/submissions",
                "POST",
                {
                    "type": submission_type,
                    "name": f"{submission_type} submission",
                    "date": "2026-12-10",
                },
            )
            self.assertEqual(status, 201)
            self.assertEqual(result["submission"]["type"], submission_type)

        for submission_type in app.LEGACY_SUBMISSION_TYPES:
            status, _ = self.request(
                self.mho,
                "/api/submissions",
                "POST",
                {
                    "type": submission_type,
                    "name": "Legacy type submission",
                    "date": "2026-12-10",
                },
            )
            self.assertEqual(status, 400)

    def test_database_migration_preserves_existing_submissions_and_attachments(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            database_path = Path(temp_directory) / "legacy.sqlite3"
            with sqlite3.connect(database_path) as connection:
                connection.executescript(
                    """
                    PRAGMA foreign_keys = ON;
                    CREATE TABLE users (
                        username TEXT PRIMARY KEY COLLATE NOCASE,
                        department TEXT,
                        email TEXT,
                        role TEXT NOT NULL CHECK (role IN ('admin', 'department')),
                        salt BLOB NOT NULL,
                        password_hash BLOB NOT NULL,
                        created_at INTEGER NOT NULL
                    );
                    INSERT INTO users VALUES (
                        'legacy-user', 'MHO', NULL, 'department', X'01', X'02', 1
                    );
                    CREATE TABLE submissions (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        owner_username TEXT NOT NULL REFERENCES users(username),
                        department TEXT NOT NULL,
                        type TEXT NOT NULL CHECK (type IN ('Program', 'Event')),
                        name TEXT NOT NULL,
                        event_date TEXT NOT NULL,
                        status TEXT NOT NULL CHECK (
                            status IN ('Pending', 'Approved', 'Declined')
                        ),
                        admin_comment TEXT NOT NULL DEFAULT '',
                        created_at INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL
                    );
                    INSERT INTO submissions VALUES (
                        1, 'legacy-user', 'MHO', 'Event', 'Legacy event',
                        '2026-12-10', 'Pending', '', 1, 1
                    );
                    CREATE TABLE submission_attachments (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        submission_id INTEGER NOT NULL
                            REFERENCES submissions(id) ON DELETE CASCADE,
                        storage_name TEXT NOT NULL UNIQUE,
                        original_name TEXT NOT NULL,
                        mime_type TEXT NOT NULL,
                        size INTEGER NOT NULL,
                        created_at INTEGER NOT NULL
                    );
                    INSERT INTO submission_attachments VALUES (
                        1, 1, 'legacy-file', 'legacy.pdf', 'application/pdf', 10, 1
                    );
                    """
                )

            original_database_path = app.DB_PATH
            app.DB_PATH = database_path
            try:
                app.initialize_database()
                with app.database() as connection:
                    submission = connection.execute(
                        "SELECT type, name FROM submissions WHERE id = 1"
                    ).fetchone()
                    attachment = connection.execute(
                        "SELECT original_name FROM submission_attachments WHERE id = 1"
                    ).fetchone()
                    connection.execute(
                        """
                        INSERT INTO submissions
                            (owner_username, department, type, name, event_date, status,
                             created_at, updated_at)
                        VALUES ('legacy-user', 'MHO', 'Meeting', 'New meeting',
                                '2026-12-11', 'Pending', 2, 2)
                        """
                    )
                    violations = connection.execute(
                        "PRAGMA foreign_key_check"
                    ).fetchall()
                self.assertEqual(submission["type"], "Event")
                self.assertEqual(submission["name"], "Legacy event")
                self.assertEqual(attachment["original_name"], "legacy.pdf")
                self.assertEqual(violations, [])
            finally:
                app.DB_PATH = original_database_path

    def test_calendar_is_shared_with_all_users_and_only_includes_approved_items(self):
        mho_submission = self.create_submission(self.mho, "MHO approved event")
        peso_submission = self.create_submission(self.peso, "PESO approved program")
        pending_submission = self.create_submission(self.mho, "MHO pending event")
        declined_submission = self.create_submission(self.peso, "PESO declined program")
        self.assertEqual(pending_submission["status"], "Pending")

        for submission in (mho_submission, peso_submission):
            status, _ = self.request(
                self.admin,
                f"/api/submissions/{submission['id']}/review",
                "POST",
                {"status": "Approved", "comment": "Approved."},
            )
            self.assertEqual(status, 200)

        status, _ = self.request(
            self.admin,
            f"/api/submissions/{declined_submission['id']}/review",
            "POST",
            {"status": "Declined", "comment": "Needs changes."},
        )
        self.assertEqual(status, 200)

        for client in (self.admin, self.mho, self.peso):
            status, result = self.request(client, "/api/calendar")
            self.assertEqual(status, 200)
            self.assertEqual(
                {item["name"] for item in result["submissions"]},
                {"MHO approved event", "PESO approved program"},
            )
            self.assertTrue(
                all(
                    set(item) == {"id", "department", "type", "name", "date"}
                    for item in result["submissions"]
                )
            )

        status, _ = self.request(self.client(), "/api/calendar")
        self.assertEqual(status, 401)

    def test_only_admin_can_approve_or_decline(self):
        submission = self.create_submission(self.mho)

        status, _ = self.request(
            self.peso,
            f"/api/submissions/{submission['id']}/review",
            "POST",
            {"status": "Approved", "comment": ""},
        )
        self.assertEqual(status, 403)

        status, result = self.request(
            self.admin,
            f"/api/submissions/{submission['id']}/review",
            "POST",
            {"status": "Approved", "comment": "Approved."},
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["submission"]["status"], "Approved")

    def test_admin_review_emails_submitter_for_approval_and_decline(self):
        with app.database() as connection:
            connection.execute(
                "UPDATE users SET email = ? WHERE username = ?",
                ("mho@example.com", "mho-user"),
            )

        with patch("app.send_submission_decision_email") as send_email:
            for decision, comment in (
                ("Approved", "Approved for the upcoming schedule."),
                ("Declined", "Please update the implementation plan."),
            ):
                name = f"Notification test {decision.lower()}"
                submission = self.create_submission(self.mho, name)
                status, result = self.request(
                    self.admin,
                    f"/api/submissions/{submission['id']}/review",
                    "POST",
                    {"status": decision, "comment": comment},
                )
                self.assertEqual(status, 200)
                self.assertEqual(result["submission"]["status"], decision)
                self.assertNotIn("notification_warning", result)

        self.assertEqual(
            [call.args for call in send_email.call_args_list],
            [
                ("mho@example.com", "Notification test approved", "MHO",
                 "Approved", "Approved for the upcoming schedule.", False),
                ("mho@example.com", "Notification test declined", "MHO",
                 "Declined", "Please update the implementation plan.", False),
            ],
        )

    def test_admin_review_succeeds_and_reports_when_email_delivery_fails(self):
        with app.database() as connection:
            connection.execute(
                "UPDATE users SET email = ? WHERE username = ?",
                ("mho@example.com", "mho-user"),
            )
        submission = self.create_submission(self.mho, "Email delivery failure")
        with patch(
            "app.send_submission_decision_email",
            side_effect=OSError("SMTP server unavailable"),
        ):
            status, result = self.request(
                self.admin,
                f"/api/submissions/{submission['id']}/review",
                "POST",
                {"status": "Approved", "comment": ""},
            )
        self.assertEqual(status, 200)
        self.assertEqual(result["submission"]["status"], "Approved")
        self.assertIn("notification_warning", result)
        self.assertIn("could not be sent", result["notification_warning"])

    def test_admin_review_reports_missing_submitter_email(self):
        submission = self.create_submission(self.mho, "Missing email")
        with patch("app.send_submission_decision_email") as send_email:
            status, result = self.request(
                self.admin,
                f"/api/submissions/{submission['id']}/review",
                "POST",
                {"status": "Declined", "comment": "Please revise."},
            )
        self.assertEqual(status, 200)
        self.assertEqual(result["submission"]["status"], "Declined")
        self.assertIn("no registered email", result["notification_warning"])
        send_email.assert_not_called()

    def test_admin_created_submission_notifies_target_department(self):
        with app.database() as connection:
            connection.execute(
                "UPDATE users SET email = ? WHERE username = ?",
                ("admin@example.com", "admin"),
            )
            connection.execute(
                "UPDATE users SET email = ? WHERE username = ?",
                ("mho@example.com", "mho-user"),
            )
        status, result = self.request(
            self.admin,
            "/api/submissions",
            "POST",
            {
                "department": "MHO",
                "type": "Program",
                "name": "Admin-created department program",
                "date": "2026-12-10",
            },
        )
        self.assertEqual(status, 201)
        submission = result["submission"]
        with patch("app.send_submission_decision_email") as send_email:
            status, _ = self.request(
                self.admin,
                f"/api/submissions/{submission['id']}/review",
                "POST",
                {"status": "Approved", "comment": ""},
            )
        self.assertEqual(status, 200)
        send_email.assert_called_once_with(
            "mho@example.com",
            "Admin-created department program",
            "MHO",
            "Approved",
            "",
            False,
        )

    def test_admin_return_sends_correction_notification(self):
        with app.database() as connection:
            connection.execute(
                "UPDATE users SET email = ? WHERE username = ?",
                ("mho@example.com", "mho-user"),
            )
        submission = self.create_submission(self.mho, "Returned submission")
        with patch("app.send_submission_decision_email") as send_email:
            self.request(
                self.admin,
                f"/api/submissions/{submission['id']}/review",
                "POST",
                {"status": "Approved", "comment": ""},
            )
            send_email.reset_mock()
            status, result = self.request(
                self.admin,
                f"/api/submissions/{submission['id']}/return",
                "POST",
                {"comment": "Please update the delivery schedule."},
            )
        self.assertEqual(status, 200)
        self.assertEqual(result["submission"]["status"], "Declined")
        send_email.assert_called_once_with(
            "mho@example.com",
            "Returned submission",
            "MHO",
            "Declined",
            "Please update the delivery schedule.",
            True,
        )

    def test_submission_decision_email_contains_status_and_feedback(self):
        smtp_settings = ("smtp.example.com", 587, "", "", "noreply@example.com")
        for decision, returned, subject, expected_text in (
            (
                "Approved",
                False,
                "Program of Works approved: Bridge repair",
                "has been approved by the administrator.",
            ),
            (
                "Declined",
                False,
                "Program of Works declined: Bridge repair",
                "has been declined by the administrator.",
            ),
            (
                "Declined",
                True,
                "Program of Works returned for correction: Bridge repair",
                "has been returned for correction by the administrator.",
            ),
        ):
            with self.subTest(decision=decision, returned=returned):
                with patch(
                    "app.smtp_mail_settings", return_value=smtp_settings
                ), patch("app.send_smtp_message") as send_message:
                    app.send_submission_decision_email(
                        "mho@example.com",
                        "Bridge repair",
                        "MHO",
                        decision,
                        "Please review the timeline.",
                        returned,
                    )
                message = send_message.call_args.args[0]
                self.assertEqual(message["To"], "mho@example.com")
                self.assertEqual(message["Subject"], subject)
                self.assertIn(expected_text, message.get_content())
                self.assertIn("Please review the timeline.", message.get_content())

    def test_only_admin_can_list_departments_for_admin_creation(self):
        status, _ = self.request(self.mho, "/api/admin/departments")
        self.assertEqual(status, 403)

        status, result = self.request(self.admin, "/api/admin/departments")
        self.assertEqual(status, 200)
        self.assertEqual(result["departments"], sorted(app.DEPARTMENTS))

    def test_admin_can_create_pending_submission_for_department(self):
        status, result = self.request(
            self.admin,
            "/api/submissions",
            "POST",
            {
                "department": "MHO",
                "type": "Program",
                "name": "Admin-created event",
                "date": "2026-12-10",
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(result["submission"]["department"], "MHO")
        self.assertEqual(result["submission"]["username"], "admin")
        self.assertEqual(result["submission"]["status"], "Pending")

        status, mho_result = self.request(self.mho, "/api/submissions")
        self.assertEqual(status, 200)
        self.assertEqual(
            [item["name"] for item in mho_result["submissions"]],
            ["Admin-created event"],
        )
        status, peso_result = self.request(self.peso, "/api/submissions")
        self.assertEqual(status, 200)
        self.assertEqual(peso_result["submissions"], [])

    def test_department_cannot_choose_another_department_when_submitting(self):
        status, result = self.request(
            self.mho,
            "/api/submissions",
            "POST",
            {
                "department": "PESO",
                "type": "Program",
                "name": "MHO event",
                "date": "2026-12-10",
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(result["submission"]["department"], "MHO")

    def test_admin_can_return_approved_submission_for_department_correction(self):
        submission = self.create_submission(self.mho, "Approved event")
        self.request(
            self.admin,
            f"/api/submissions/{submission['id']}/review",
            "POST",
            {"status": "Approved", "comment": ""},
        )

        status, _ = self.request(
            self.mho,
            f"/api/submissions/{submission['id']}/return",
            "POST",
            {"comment": "Please update the event date."},
        )
        self.assertEqual(status, 403)

        status, result = self.request(
            self.admin,
            f"/api/submissions/{submission['id']}/return",
            "POST",
            {"comment": "Please update the event date."},
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["submission"]["status"], "Declined")
        self.assertEqual(result["submission"]["comment"], "Please update the event date.")

        status, result = self.request(
            self.mho,
            f"/api/submissions/{submission['id']}/correction",
            "POST",
            {"type": "Program", "name": "Corrected event", "date": "2026-12-11"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["submission"]["status"], "Pending")
        self.assertEqual(result["submission"]["name"], "Corrected event")

    def test_department_can_immediately_remove_declined_attachment(self):
        content = b"%PDF-1.7\nold plan"
        status, body, _ = self.multipart_request(
            self.mho,
            "/api/submissions",
            {
                "type": "Benchmarking",
                "name": "Attachment to remove",
                "date": "2026-12-10",
            },
            [("old-plan.pdf", content)],
        )
        self.assertEqual(status, 201)
        submission = json.loads(body)["submission"]
        attachment_id = submission["attachments"][0]["id"]
        self.request(
            self.admin,
            f"/api/submissions/{submission['id']}/review",
            "POST",
            {"status": "Declined", "comment": "Replace the file."},
        )

        status, result = self.request(
            self.mho,
            f"/api/attachments/{attachment_id}",
            "DELETE",
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["removed_attachment_id"], attachment_id)

        status, listing = self.request(self.mho, "/api/submissions")
        self.assertEqual(status, 200)
        listed_submission = next(
            item for item in listing["submissions"] if item["id"] == submission["id"]
        )
        self.assertEqual(listed_submission["attachments"], [])

    def test_declined_submission_can_be_resubmitted_with_attachments(self):
        original_content = b"%PDF-1.7\nold plan"
        status, body, _ = self.multipart_request(
            self.mho,
            "/api/submissions",
            {
                "type": "Benchmarking",
                "name": "Needs an attachment",
                "date": "2026-12-10",
            },
            [("old-plan.pdf", original_content)],
        )
        self.assertEqual(status, 201)
        submission = json.loads(body)["submission"]
        original_attachment_id = submission["attachments"][0]["id"]
        self.request(
            self.admin,
            f"/api/submissions/{submission['id']}/review",
            "POST",
            {"status": "Declined", "comment": "Attach the revised plan."},
        )
        content = b"%PDF-1.7\nrevised plan"
        status, body, _ = self.multipart_request(
            self.mho,
            f"/api/submissions/{submission['id']}/correction",
            {
                "type": "Benchmarking",
                "name": "Corrected project plan",
                "date": "2026-12-11",
                "remove_attachment_ids": json.dumps([original_attachment_id]),
            },
            [("revised-plan.pdf", content)],
        )
        self.assertEqual(status, 200)
        corrected = json.loads(body)["submission"]
        self.assertEqual(corrected["status"], "Pending")
        self.assertEqual(corrected["attachments"][0]["name"], "revised-plan.pdf")
        self.assertEqual(corrected["attachments"][0]["size"], len(content))

        response = self.mho.open(
            urllib.request.Request(
                self.base_url + corrected["attachments"][0]["url"], method="GET"
            )
        )
        self.assertEqual(response.read(), content)

    def test_department_can_correct_admin_created_item_for_its_department(self):
        status, result = self.request(
            self.admin,
            "/api/submissions",
            "POST",
            {
                "department": "MHO",
                "type": "Benchmarking",
                "name": "Admin-created program",
                "date": "2026-12-10",
            },
        )
        submission = result["submission"]
        self.request(
            self.admin,
            f"/api/submissions/{submission['id']}/review",
            "POST",
            {"status": "Declined", "comment": "Please correct the name."},
        )

        status, result = self.request(
            self.mho_other,
            f"/api/submissions/{submission['id']}/correction",
            "POST",
            {"type": "Benchmarking", "name": "Corrected program", "date": "2026-12-11"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["submission"]["status"], "Pending")
        self.assertEqual(result["submission"]["department"], "MHO")

        status, _ = self.request(
            self.peso,
            f"/api/submissions/{submission['id']}/correction",
            "POST",
            {"type": "Benchmarking", "name": "Wrong department", "date": "2026-12-11"},
        )
        self.assertEqual(status, 404)

    def test_department_accounts_only_see_their_department(self):
        self.create_submission(self.mho, "MHO event")
        self.create_submission(self.peso, "PESO event")

        status, mho_result = self.request(self.mho, "/api/submissions")
        self.assertEqual(status, 200)
        self.assertEqual([item["name"] for item in mho_result["submissions"]], ["MHO event"])

        status, admin_result = self.request(self.admin, "/api/submissions")
        self.assertEqual(status, 200)
        self.assertEqual(
            {item["department"] for item in admin_result["submissions"]},
            {"MHO", "PESO"},
        )

    def test_department_can_upload_and_download_authorized_attachments(self):
        content = b"\x89PNG\r\n\x1a\nimage data"
        status, body, _ = self.multipart_request(
            self.mho,
            "/api/submissions",
            {
                "type": "Benchmarking",
                "name": "Community project",
                "date": "2026-12-10",
            },
            [(f"project-page-{index}.png", content) for index in range(6)],
        )
        self.assertEqual(status, 201)
        submission = json.loads(body)["submission"]
        self.assertEqual(len(submission["attachments"]), 6)
        attachment = submission["attachments"][0]
        self.assertEqual(attachment["name"], "project-page-0.png")
        self.assertEqual(attachment["size"], len(content))

        status, listing = self.request(self.admin, "/api/submissions")
        self.assertEqual(status, 200)
        self.assertEqual(listing["submissions"][0]["attachments"][0]["id"], attachment["id"])

        def download_request():
            return urllib.request.Request(
                self.base_url + attachment["url"], method="GET"
            )

        with self.assertRaises(urllib.error.HTTPError) as error:
            self.peso.open(download_request())
        self.assertEqual(error.exception.code, 404)

        response = self.mho_other.open(download_request())
        self.assertEqual(response.read(), content)
        self.assertIn("inline;", response.headers["Content-Disposition"])

        response = self.admin.open(download_request())
        self.assertEqual(response.read(), content)

        forced_download_request = urllib.request.Request(
            self.base_url + attachment["url"] + "?download=1",
            method="GET",
        )
        response = self.admin.open(forced_download_request)
        self.assertEqual(response.read(), content)
        self.assertIn("attachment;", response.headers["Content-Disposition"])

    def test_all_listed_departments_can_submit_attachments(self):
        departments = [
            "MSWDO",
            "MHO",
            "MGADO",
            "HPDO",
            "MITO",
            "OMM",
            "MTLVESDC",
            "MPDO",
            "PESO",
            "MDRRMO",
            "POPCOM",
            "OSCA",
            "LYDO",
            "MTO",
            "HRMO",
        ]
        self.assertEqual(app.DEPARTMENTS, set(departments))
        clients = {"MHO": self.mho, "PESO": self.peso}
        content = b"%PDF-1.7\nattachment"

        for index, department in enumerate(departments):
            client = clients.get(department)
            if client is None:
                username = f"dept-upload-{index}"
                app.create_user(
                    username, department, "department-pass-123", "department"
                )
                client = self.client()
                self.login(client, username, "department-pass-123")

            status, body, _ = self.multipart_request(
                client,
                "/api/submissions",
                {
                    "type": "Benchmarking",
                    "name": f"{department} attachment upload",
                    "date": "2026-12-10",
                },
                [(f"{department}.pdf", content)],
            )
            self.assertEqual(status, 201, department)
            submission = json.loads(body)["submission"]
            self.assertEqual(submission["department"], department)
            self.assertEqual(submission["attachments"][0]["name"], f"{department}.pdf")

    def test_upload_enforces_per_file_size_limit(self):
        with patch.object(app, "MAX_ATTACHMENT_SIZE", 5):
            status, body, _ = self.multipart_request(
                self.mho,
                "/api/submissions",
                {
                    "type": "Benchmarking",
                    "name": "Oversized attachment",
                    "date": "2026-12-10",
                },
                [("large.pdf", b"%PDF-1")],
            )
        self.assertEqual(status, 413)
        self.assertIn("25 MiB", json.loads(body)["error"])
        self.assertEqual(list(app.attachment_directory().iterdir()), [])

    def test_upload_enforces_total_size_limit(self):
        with (
            patch.object(app, "MAX_ATTACHMENT_SIZE", 5),
            patch.object(app, "MAX_TOTAL_ATTACHMENT_SIZE", 8),
        ):
            status, body, _ = self.multipart_request(
                self.mho,
                "/api/submissions",
                {
                    "type": "Benchmarking",
                    "name": "Oversized attachment total",
                    "date": "2026-12-10",
                },
                [("first.pdf", b"%PDF-"), ("second.pdf", b"%PDF-")],
            )
        self.assertEqual(status, 413)
        self.assertIn("100 MiB", json.loads(body)["error"])
        self.assertEqual(list(app.attachment_directory().iterdir()), [])

    def test_upload_rejects_mismatched_and_disallowed_file_types(self):
        for filename, content in (
            ("notes.txt", b"not allowed"),
            ("fake.pdf", b"not a PDF"),
        ):
            status, body, _ = self.multipart_request(
                self.mho,
                "/api/submissions",
                {
                    "type": "Program",
                    "name": "Invalid upload",
                    "date": "2026-12-10",
                },
                [(filename, content)],
            )
            self.assertEqual(status, 415)
            self.assertIn("file", json.loads(body)["error"].lower())

    def test_static_server_only_exposes_public_website_assets(self):
        for path in ("/app.py", "/test_app.py", "/.venv/pyvenv.cfg", "/event_app.db"):
            with self.subTest(path=path):
                try:
                    self.admin.open(self.base_url + path)
                except urllib.error.HTTPError as error:
                    self.assertEqual(error.code, 404)
                    error.close()
                else:
                    self.fail(f"{path} should not be publicly accessible.")

        response = self.admin.open(self.base_url + "/")
        self.assertEqual(response.status, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn("Content-Security-Policy", response.headers)
        self.assertIn("X-Content-Type-Options", response.headers)

    def test_only_owner_can_correct_own_declined_submission(self):
        submission = self.create_submission(self.mho, "Needs correction")
        self.request(
            self.admin,
            f"/api/submissions/{submission['id']}/review",
            "POST",
            {"status": "Declined", "comment": "Please fix the name."},
        )

        status, _ = self.request(
            self.mho_other,
            f"/api/submissions/{submission['id']}/correction",
            "POST",
            {"type": "Program", "name": "Changed by another user", "date": "2026-12-11"},
        )
        self.assertEqual(status, 404)

        status, result = self.request(
            self.mho,
            f"/api/submissions/{submission['id']}/correction",
            "POST",
            {"type": "Benchmarking", "name": "Corrected event", "date": "2026-12-11"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["submission"]["status"], "Pending")
        self.assertEqual(result["submission"]["name"], "Corrected event")
        self.assertEqual(result["submission"]["comment"], "Please fix the name.")

    def test_department_signup_cannot_claim_admin_username(self):
        status, result = self.request(
            self.mho,
            "/api/signup",
            "POST",
            {"username": "admin", "department": "MHO", "password": "password1234"},
        )
        self.assertEqual(status, 400)
        self.assertIn("reserved", result["error"])

    def test_department_signup_requires_and_saves_email(self):
        client = self.client()
        base_payload = {
            "username": "new-department-user",
            "department": "MHO",
            "password": "password1234",
        }
        status, result = self.request(client, "/api/signup", "POST", base_payload)
        self.assertEqual(status, 400)
        self.assertIn("email", result["error"].lower())

        invalid_payload = {**base_payload, "email": "not-an-email"}
        status, result = self.request(client, "/api/signup", "POST", invalid_payload)
        self.assertEqual(status, 400)
        self.assertIn("email", result["error"].lower())

        short_password_payload = {
            **base_payload,
            "email": "mho@example.com",
            "password": "password123",
        }
        status, result = self.request(
            client, "/api/signup", "POST", short_password_payload
        )
        self.assertEqual(status, 400)
        self.assertIn("12 characters", result["error"])

        valid_payload = {**base_payload, "email": "mho@example.com"}
        status, result = self.request(client, "/api/signup", "POST", valid_payload)
        self.assertEqual(status, 201)
        self.assertEqual(result["message"], "Account created. Please sign in.")
        with app.database() as connection:
            row = connection.execute(
                "SELECT email FROM users WHERE username = ?",
                ("new-department-user",),
            ).fetchone()
        self.assertEqual(row["email"], "mho@example.com")

    def test_password_reset_changes_the_valid_login(self):
        app.reset_user_password("mho-user", "new-mho-password")

        status, _ = self.request(
            self.mho,
            "/api/login",
            "POST",
            {"username": "mho-user", "password": "mho-pass-123"},
        )
        self.assertEqual(status, 401)

        status, _ = self.request(self.mho, "/api/session")
        self.assertEqual(status, 401)

        new_client = self.client()
        status, _ = self.request(
            new_client,
            "/api/login",
            "POST",
            {"username": "mho-user", "password": "new-mho-password"},
        )
        self.assertEqual(status, 200)

    def test_only_admin_can_save_admin_recovery_email(self):
        status, _ = self.request(
            self.mho,
            "/api/admin/email",
            "POST",
            {"email": "recovery@example.com"},
        )
        self.assertEqual(status, 403)

        status, result = self.request(
            self.admin,
            "/api/admin/email",
            "POST",
            {"email": "recovery@example.com"},
        )
        self.assertEqual(status, 200)
        self.assertIn("saved", result["message"])

        status, session = self.request(self.admin, "/api/session")
        self.assertEqual(status, 200)
        self.assertEqual(session["user"]["email"], "recovery@example.com")

    def test_admin_email_reset_link_is_one_time_and_revokes_sessions(self):
        app.set_admin_email("admin@example.com")
        with (
            patch("app.password_reset_mail_settings", return_value=("smtp", 587, "", "", "from@example.com", "http://localhost")),
            patch("app.send_password_reset_email") as send_email,
        ):
            status, response = self.request(
                self.admin,
                "/api/password-reset/request",
                "POST",
                {"email": "not-admin@example.com"},
            )
            self.assertEqual(status, 200)
            self.assertEqual(send_email.call_count, 0)

            status, _ = self.request(
                self.admin,
                "/api/password-reset/request",
                "POST",
                {"email": "ADMIN@example.com"},
            )
            self.assertEqual(status, 200)
            send_email.assert_called_once()

        token = send_email.call_args.args[1]
        status, response = self.request(
            self.admin,
            "/api/password-reset/confirm",
            "POST",
            {"token": token, "password": "new-admin-password"},
        )
        self.assertEqual(status, 200)
        self.assertIn("sign in", response["message"])

        status, _ = self.request(self.admin, "/api/session")
        self.assertEqual(status, 401)

        new_client = self.client()
        status, _ = self.request(
            new_client,
            "/api/login",
            "POST",
            {"username": "admin", "password": "new-admin-password"},
        )
        self.assertEqual(status, 200)

        status, result = self.request(
            new_client,
            "/api/password-reset/confirm",
            "POST",
            {"token": token, "password": "another-new-password"},
        )
        self.assertEqual(status, 400)
        self.assertIn("invalid or expired", result["error"])

    def test_password_reset_reports_missing_smtp_configuration(self):
        app.set_admin_email("admin@example.com")
        with patch.dict(
            app.os.environ,
            {
                "EVENT_APP_SMTP_HOST": "",
                "EVENT_APP_SMTP_FROM": "",
                "EVENT_APP_SMTP_USERNAME": "",
                "EVENT_APP_SMTP_PASSWORD": "",
            },
        ):
            status, result = self.request(
                self.admin,
                "/api/password-reset/request",
                "POST",
                {"email": "admin@example.com"},
            )
        self.assertEqual(status, 503)
        self.assertIn("not configured", result["error"])


if __name__ == "__main__":
    unittest.main()
