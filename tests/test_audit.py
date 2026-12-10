"""python3 -m unittest discover -s tests -v   (uruchamiać z katalogu repo)"""
import io
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import keycloak_audit as ka  # noqa: E402
import mock_kc  # noqa: E402


class AuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = mock_kc.start()
        cls.port = cls.srv.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        ka.no_color()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def ns(self, **over):
        base = dict(target=self.base, realm_export=None, nginx=None, realm=None, client_id=None,
                    level="passive", active=False,
                    test_user=None, enum_user=None, admin_user=None, admin_pass=None,
                    admin_realm="master", admin_client="admin-cli", admin_secret=None,
                    user=None, user_pass=None, user_realm=None, confirm_intrusive=False,
                    users_file=None, passwords_file=None, delay=0.0, max_attempts=5, quiet_mfa=False,
                    insecure=True, proxy=None, timeout=8, outdir=None, json=False, html=False, no_color=True)
        base.update(over)
        return ka.argparse.Namespace(**base)

    def run_audit(self, *extra, **over):
        if "--active" in extra and "level" not in over:
            over["level"] = "safe"
        a = ka.Audit(self.base, ka.Http(timeout=8), self.ns(**over))
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            ka.run_audit(a)
        return a

    def titles(self, a):
        return [f.title for f in a.findings]

    def sev_of(self, a, substr):
        for f in a.findings:
            if substr.lower() in f.title.lower():
                return f.sev
        return None

    def test_discovers_realm(self):
        a = self.run_audit()
        self.assertIn("master", a.realms)
        self.assertEqual(a.prefix, "")

    def test_ssl_issuer(self):
        a = self.run_audit()
        self.assertEqual(self.sev_of(a, "Issuer używa HTTP"), "high")

    def test_implicit_and_password(self):
        a = self.run_audit()
        self.assertTrue(any("Implicit Flow" in t for t in self.titles(a)))
        self.assertTrue(any("password" in t for t in self.titles(a)))

    def test_pkce_missing_s256(self):
        a = self.run_audit()
        self.assertEqual(self.sev_of(a, "PKCE S256"), "medium")

    def test_open_dynamic_registration(self):
        a = self.run_audit()
        self.assertEqual(self.sev_of(a, "dynamiczna rejestracja"), "high")

    def test_clickjacking(self):
        a = self.run_audit()
        self.assertEqual(self.sev_of(a, "clickjacking"), "medium")

    def test_admin_console_exposed(self):
        a = self.run_audit()
        self.assertEqual(self.sev_of(a, "Konsola administracyjna"), "medium")

    def test_metrics_exposed(self):
        a = self.run_audit()
        self.assertTrue(any("/metrics" in t for t in self.titles(a)))

    def test_hostname_debug(self):
        a = self.run_audit()
        self.assertEqual(self.sev_of(a, "hostname-debug"), "low")

    def test_registration_link(self):
        a = self.run_audit()
        self.assertTrue(any("rejestracja użytkowników" in t for t in self.titles(a)))

    def test_bruteforce_note_always(self):
        a = self.run_audit()
        self.assertTrue(any("brute force" in t.lower() for t in self.titles(a)))

    def test_active_redirect_uri(self):
        a = self.run_audit("--active")
        self.assertEqual(self.sev_of(a, "redirect_uri"), "high")

    def test_active_direct_grant(self):
        a = self.run_audit("--active")
        self.assertTrue(any("Direct Access Grants" in t for t in self.titles(a)))

    def test_passive_has_no_active_findings(self):
        a = self.run_audit()
        self.assertIsNone(self.sev_of(a, "redirect_uri"))

    # ── poziom active (3) ──
    def test_default_creds(self):
        a = self.run_audit(level="active")
        self.assertEqual(self.sev_of(a, "domyślne/słabe dane"), "high")

    def test_cors_reflect(self):
        a = self.run_audit(level="active")
        self.assertEqual(self.sev_of(a, "odbicie dowolnego Origin"), "high")

    def test_anon_admin_rest_is_protected(self):
        a = self.run_audit(level="active")
        # mock zwraca 401 anon -> nie powinno być findingu "anonimowo"
        self.assertIsNone(self.sev_of(a, "anonimowo"))

    def test_user_enum_requires_known_user(self):
        a = self.run_audit(level="active")
        self.assertTrue(any("Enumeracja" in t for t in self.titles(a)))

    # ── aggressive (4) ──
    def test_aggressive_gated(self):
        a = self.run_audit(level="aggressive")  # bez --confirm-intrusive
        self.assertTrue(any("pominięto" in t for t in self.titles(a)))
        self.assertIsNone(self.sev_of(a, "trafione dane"))

    def test_brute_force_hits(self):
        import os
        import tempfile
        d = tempfile.mkdtemp()
        uf, pf = os.path.join(d, "u"), os.path.join(d, "p")
        open(uf, "w").write("admin\nbob\n")
        open(pf, "w").write("wrong1\nwrong2\nadmin\n")  # 'admin' trafia dla usera admin
        a = self.run_audit(level="aggressive", confirm_intrusive=True,
                           users_file=uf, passwords_file=pf, client_id=["admin-cli"], max_attempts=5)
        self.assertEqual(self.sev_of(a, "trafione dane"), "high")

    # ── uwierzytelniony admin ──
    def test_admin_api_audit(self):
        a = self.run_audit(admin_user="admin", admin_pass="admin")
        ts = self.titles(a)
        self.assertTrue(any("Brute force detection wyłączone" in t for t in ts))
        self.assertTrue(any("redirect_uri = *" in t for t in ts))
        self.assertTrue(any("Implicit Flow" in t for t in ts))
        self.assertTrue(any("Web Origins = *" in t for t in ts))
        self.assertTrue(any("polityki haseł" in t.lower() or "polityka haseł" in t.lower() for t in ts))
        self.assertEqual(self.sev_of(a, "Brute force detection wyłączone"), "high")

    def test_user_token_audit(self):
        a = self.run_audit(user="alice", user_pass="alice123", client_id=["account"])
        self.assertTrue(any("Token użytkownika" in t for t in self.titles(a)))
        self.assertTrue(any("role administracyjne" in t for t in self.titles(a)))

    # ── offline: eksport realmu i NGINX ──
    def offline(self, **over):
        a = ka.Audit("", ka.Http(timeout=5), self.ns(target=None, **over))
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            ka.run_audit(a)
        return a

    def test_realm_export_review(self):
        fx = os.path.join(HERE, "fixtures", "realm-export.json")
        a = self.offline(realm_export=[fx])
        ts = self.titles(a)
        self.assertEqual(self.sev_of(a, "Brute force detection wyłączone"), "high")
        self.assertEqual(self.sev_of(a, "redirect_uri = *"), "high")
        self.assertTrue(any("clickjacking" in t.lower() for t in ts))
        self.assertTrue(any("Rejestracja bez weryfikacji e-mail" in t for t in ts))
        self.assertTrue(any("Logowanie zdarzeń wyłączone" in t for t in ts))
        self.assertTrue(any("sekrety klientów" in t for t in ts))
        self.assertTrue(any("PKCE" in t for t in ts))
        self.assertTrue(any("Web Origins = *" in t for t in ts))
        # bez celu sieciowego nie powinno być findingów ze skanu live
        self.assertIsNone(self.sev_of(a, "Konsola administracyjna"))

    def test_nginx_review(self):
        fx = os.path.join(HERE, "fixtures", "keycloak.nginx.conf")
        a = self.offline(nginx=[fx])
        ts = self.titles(a)
        self.assertTrue(any("konsola/API admina bez ograniczenia" in t or "admina bez ograniczenia" in t for t in ts))
        self.assertTrue(any("metryki bez ograniczenia" in t for t in ts))
        self.assertTrue(any("przestarzałe protokoły TLS" in t for t in ts))
        self.assertTrue(any("server_tokens on" in t for t in ts))
        self.assertTrue(any("nagłówków proxy" in t for t in ts))
        self.assertTrue(any("bez przekierowania na HTTPS" in t for t in ts))

    def test_offline_requires_no_target(self):
        a = self.offline(realm_export=[os.path.join(HERE, "fixtures", "realm-export.json")])
        self.assertFalse(a.base_target)
        self.assertTrue(len(a.findings) > 5)

    def test_no_false_positive_on_clean_server(self):
        # czysty serwer: tylko / odpowiada, brak realmów
        import http.server
        import threading

        class Clean(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                self.send_response(404); self.end_headers()
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Clean)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        a = ka.Audit(base, ka.Http(timeout=5), self.ns(target=base, timeout=5, level="active"))
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            ka.run_audit(a)
        srv.shutdown()
        self.assertEqual(a.realms, {})
        self.assertTrue(any("Nie wykryto żadnego realmu" in f.title for f in a.findings))
        # żadnych findingów high/medium na pustym serwerze
        self.assertFalse(any(f.sev in ("high", "medium") for f in a.findings))


if __name__ == "__main__":
    unittest.main()
