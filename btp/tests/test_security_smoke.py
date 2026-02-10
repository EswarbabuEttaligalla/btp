import os
import secrets
import unittest

import server as app_module


class SecuritySmokeTests(unittest.TestCase):
    def setUp(self):
        os.environ["EXPOSE_RECOVERY_TOKEN"] = "true"
        app_module.user_app.config["TESTING"] = True
        self.client = app_module.user_app.test_client()
        csrf = self.client.get("/api/csrf").get_json()
        self.csrf = csrf["csrf_token"]

    def _post(self, path, payload, csrf=True):
        headers = {"Content-Type": "application/json", "Origin": "http://localhost:5000"}
        if csrf:
            headers["X-CSRF-Token"] = self.csrf
        return self.client.post(path, json=payload, headers=headers)

    def _signup_and_login(self, username="alice", hpwu=None):
        hpwu = hpwu or ("a" * 64)
        r1 = self._post("/api/signup", {"username": username, "hpwu": hpwu})
        self.assertIn(r1.status_code, (200, 409))
        r2 = self._post("/api/login", {"username": username, "hpwu": hpwu})
        self.assertEqual(r2.status_code, 200)

    def test_auth_bypass_blocked(self):
        res = self._post(
            "/api/execute_protocol",
            {"sensor_type": "Heart Rate Monitor", "client_nonce": "abc123noncevalue", "client_ts": 9999999999},
        )
        self.assertEqual(res.status_code, 401)

    def test_csrf_required_on_state_change(self):
        self._signup_and_login()
        res = self._post("/api/logout", {}, csrf=False)
        self.assertEqual(res.status_code, 403)

    def test_recovery_token_one_time_use(self):
        username = "recover_user"
        old_hpwu = "b" * 64
        new_hpwu = "c" * 64
        self._post("/api/signup", {"username": username, "hpwu": old_hpwu})

        req = self._post("/api/recovery/request", {"username": username})
        body = req.get_json()
        self.assertTrue(body.get("success"))
        token = body.get("debug_recovery_token")
        self.assertTrue(token)

        reset_1 = self._post("/api/recovery/reset", {"username": username, "token": token, "hpwu": new_hpwu})
        self.assertEqual(reset_1.status_code, 200)

        reset_2 = self._post("/api/recovery/reset", {"username": username, "token": token, "hpwu": old_hpwu})
        self.assertEqual(reset_2.status_code, 403)

    def test_replay_cache_blocks_duplicates(self):
        username = f"alice-{secrets.token_hex(4)}"
        nonce_id = f"nonce-{secrets.token_hex(8)}"
        ok1 = app_module.cache_replay_nonce(username, nonce_id, ttl_seconds=120)
        ok2 = app_module.cache_replay_nonce(username, nonce_id, ttl_seconds=120)
        self.assertTrue(ok1)
        self.assertFalse(ok2)

    def test_ids_escalates_on_decryption_failures(self):
        username = "ids-user"
        device = "dev-1"
        ip_addr = "127.0.0.1"
        app_module.ids_state["blocked_users"].pop(username, None)
        app_module.ids_state["blocked_devices"].pop((username, device), None)

        for _ in range(5):
            app_module.record_decryption_failure(username, device, ip_addr)

        self.assertTrue(app_module.ids_state["blocked_users"].get(username, 0) > app_module._now())
        self.assertTrue(app_module.ids_state["blocked_devices"].get((username, device), 0) > app_module._now())


if __name__ == "__main__":
    unittest.main()
