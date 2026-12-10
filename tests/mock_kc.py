"""Mock serwera Keycloak z celowymi błędami konfiguracji — do testów audytora."""
import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def fake_jwt(payload):
    def seg(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{seg({'alg': 'RS256', 'typ': 'JWT'})}.{seg(payload)}.sig"


ADMIN_TOKEN = fake_jwt({"iat": 1000, "exp": 2800, "typ": "Bearer", "azp": "admin-cli",
                        "realm_access": {"roles": ["admin", "create-realm"]}, "aud": "account",
                        "scope": "openid profile"})

REALMS_CFG = [
    {"realm": "master", "bruteForceProtected": False, "sslRequired": "external",
     "registrationAllowed": True, "verifyEmail": False, "editUsernameAllowed": True,
     "passwordPolicy": "length(6)", "accessTokenLifespan": 1800},
]
CLIENTS_CFG = {
    "master": [
        {"clientId": "account", "publicClient": True, "directAccessGrantsEnabled": True,
         "implicitFlowEnabled": True, "redirectUris": ["*"], "webOrigins": ["*"],
         "serviceAccountsEnabled": True, "fullScopeAllowed": True},
        {"clientId": "secure-app", "publicClient": False, "directAccessGrantsEnabled": False,
         "implicitFlowEnabled": False, "redirectUris": ["https://app.example/cb"], "webOrigins": []},
    ],
}


def discovery(base, realm):
    b = f"{base}/realms/{realm}"
    return {
        "issuer": b,  # http:// -> trigger SSL finding
        "authorization_endpoint": f"{b}/protocol/openid-connect/auth",
        "token_endpoint": f"{b}/protocol/openid-connect/token",
        "userinfo_endpoint": f"{b}/protocol/openid-connect/userinfo",
        "end_session_endpoint": f"{b}/protocol/openid-connect/logout",
        "jwks_uri": f"{b}/protocol/openid-connect/certs",
        "check_session_iframe": f"{b}/protocol/openid-connect/login-status-iframe.html",
        "registration_endpoint": f"{b}/clients-registrations/openid-connect",
        "grant_types_supported": ["authorization_code", "implicit", "refresh_token", "password",
                                  "client_credentials"],
        "response_types_supported": ["code", "none", "id_token", "token", "id_token token",
                                     "code id_token", "code token", "code id_token token"],
        "code_challenge_methods_supported": ["plain"],  # brak S256 -> finding
    }


class Handler(BaseHTTPRequestHandler):
    base = "http://127.0.0.1"
    realms = ("master",)

    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", headers=None, ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if isinstance(body, str):
            body = body.encode()
        self.wfile.write(body)

    def _auth_ok(self):
        return self.headers.get("Authorization", "") == "Bearer " + ADMIN_TOKEN

    def do_OPTIONS(self):
        # CORS: odbij dowolny Origin z credentials (błąd konfiguracji Web Origins)
        origin = self.headers.get("Origin", "")
        if "userinfo" in self.path and origin:
            return self._send(204, headers={"Access-Control-Allow-Origin": origin,
                                            "Access-Control-Allow-Credentials": "true"})
        return self._send(204)

    def do_GET(self):
        p = self.path
        base = f"http://{self.headers.get('Host', '127.0.0.1')}"
        for realm in self.realms:
            if p == f"/realms/{realm}/.well-known/openid-configuration":
                return self._send(200, json.dumps(discovery(base, realm)))
            if p.startswith(f"/realms/{realm}/.well-known/"):
                return self._send(404)
            if p == f"/realms/{realm}/account":
                # brak X-Frame-Options, brak CSP, brak HSTS -> clickjacking + HSTS findings
                return self._send(200, "<html><body>Account</body></html>", ctype="text/html")
            if p == f"/realms/{realm}/hostname-debug":
                return self._send(200, "Hostname settings\nhostname: 127.0.0.1\n", ctype="text/plain")
            if p.startswith(f"/realms/{realm}/protocol/openid-connect/auth"):
                # akceptuje obcy redirect_uri -> 302 na niego (słaba walidacja)
                if "attacker.example" in p:
                    return self._send(302, headers={"Location": "https://attacker.example/cb?code=abc"})
                return self._send(200, "<html><form action='/login-actions/registration'>"
                                       "<input name='username'><a href='reset-credentials'>forgot</a>"
                                       "<a href='registration'>Register</a></form></html>", ctype="text/html")
        if p == "/admin/" or p == "/admin/master/console/":
            return self._send(200, "<html>Admin Console</html>", ctype="text/html")
        if p == "/metrics":
            return self._send(200, "# HELP jvm_memory_used_bytes x\n# TYPE jvm_memory_used_bytes gauge\n"
                                   "jvm_memory_used_bytes 1234\n", ctype="text/plain")
        if p == "/health" or p == "/health/ready":
            return self._send(200, json.dumps({"status": "UP"}))
        # Admin REST API (wymaga Bearer)
        if p == "/admin/realms":
            if not self._auth_ok():
                return self._send(401, json.dumps({"error": "unauthorized"}))
            return self._send(200, json.dumps(REALMS_CFG))
        if p.startswith("/admin/realms/") and p.endswith("/clients"):
            if not self._auth_ok():
                return self._send(401)
            realm = p.split("/")[3]
            return self._send(200, json.dumps(CLIENTS_CFG.get(realm, [])))
        if p.startswith("/admin/realms/") and p.endswith("/users/count"):
            if not self._auth_ok():
                return self._send(401)
            return self._send(200, "42")
        if p.startswith("/admin/realms/"):  # anonimowy dostęp do konfiguracji realmu -> 401 (poprawnie)
            if not self._auth_ok():
                return self._send(401, json.dumps({"error": "HTTP 401 Unauthorized"}))
            return self._send(200, json.dumps(REALMS_CFG[0]))
        if p == "/":
            return self._send(200, "<html>Keycloak</html>", headers={"Server": "Keycloak"}, ctype="text/html")
        return self._send(404)

    def do_POST(self):
        p = self.path
        for realm in self.realms:
            if p == f"/realms/{realm}/clients-registrations/openid-connect":
                # otwarta rejestracja klientów -> 201
                return self._send(201, json.dumps({"client_id": "x"}))
            if p == f"/realms/{realm}/protocol/openid-connect/token":
                length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(length).decode()
                from urllib.parse import parse_qs
                q = {k: v[0] for k, v in parse_qs(body).items()}
                if q.get("grant_type") == "password":
                    u, pw = q.get("username", ""), q.get("password", "")
                    # działające domyślne dane: admin/admin ; zwykły user: alice/alice123
                    if (u, pw) in (("admin", "admin"), ("alice", "alice123")):
                        tok = ADMIN_TOKEN if u == "admin" else fake_jwt(
                            {"iat": 1000, "exp": 4600, "typ": "Bearer", "azp": "account",
                             "realm_access": {"roles": ["admin", "default-roles-master"]},
                             "aud": "account", "scope": "openid"})
                        return self._send(200, json.dumps({"access_token": tok, "expires_in": 1800,
                                                           "refresh_token": "r", "token_type": "Bearer"}))
                    return self._send(401, json.dumps({"error": "invalid_grant",
                                                       "error_description": "Invalid user credentials"}))
                return self._send(400, json.dumps({"error": "unsupported_grant_type"}))
        return self._send(404)


def start(port=0):
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv
