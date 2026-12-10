#!/usr/bin/env python3
"""
keycloak_audit.py — audytor konfiguracji i bezpieczeństwa Keycloak / Red Hat build of Keycloak.

Pasywnie (domyślnie) i aktywnie (--active) sprawdza typowe błędy konfiguracji serwera
Keycloak 17+ (Quarkus) oraz 26.x: wystawione endpointy admina/metryk/health, nagłówki
anty-clickjacking, wymuszenie SSL, implicit flow, direct access grants, PKCE, otwartą
rejestrację dynamiczną klientów, słabą walidację redirect_uri i enumerację użytkowników.

Tylko do AUTORYZOWANYCH testów bezpieczeństwa. Skanuj wyłącznie serwery objęte zleceniem.

Użycie:
    python3 keycloak_audit.py https://sso.klient.pl
    python3 keycloak_audit.py https://sso.klient.pl -r master -r customers --active
    python3 keycloak_audit.py https://sso.klient.pl --proxy http://127.0.0.1:8080 --insecure
    python3 keycloak_audit.py https://sso.klient.pl -o raport --json --html

Zero zależności zewnętrznych — czysta biblioteka standardowa Pythona 3.8+.
"""

import argparse
import csv
import json
import os
import re
import socket
import ssl
import sys
import time
from urllib import request, parse, error

__version__ = "2.1.0"

# ─────────────────────────── warstwa HTTP ───────────────────────────

class Resp:
    __slots__ = ("status", "headers", "body", "url", "error")

    def __init__(self, status=0, headers=None, body=b"", url="", err=None):
        self.status = status
        self.headers = headers or {}
        self.body = body
        self.url = url
        self.error = err

    def header(self, name, default=""):
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return default

    def text(self, limit=0):
        try:
            t = self.body.decode("utf-8", "replace")
        except Exception:
            t = ""
        return t[:limit] if limit else t

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8", "replace"))
        except Exception:
            return None


class Http:
    def __init__(self, timeout=12, insecure=False, proxy=None, ua=None):
        self.timeout = timeout
        handlers = [NoRedirect()]
        if proxy:
            handlers.append(request.ProxyHandler({"http": proxy, "https": proxy}))
        else:
            handlers.append(request.ProxyHandler({}))  # ignoruj env proxy
        if insecure:
            ctx = ssl._create_unverified_context()
        else:
            ctx = ssl.create_default_context()
        handlers.append(request.HTTPSHandler(context=ctx))
        self.opener = request.build_opener(*handlers)
        self.ua = ua or f"keycloak-audit/{__version__}"

    def req(self, url, method="GET", data=None, headers=None, allow_redirect=False):
        hdrs = {"User-Agent": self.ua, "Accept": "*/*"}
        if headers:
            hdrs.update(headers)
        body = None
        if data is not None:
            body = parse.urlencode(data).encode() if isinstance(data, dict) else data
            hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
        r = request.Request(url, data=body, headers=hdrs, method=method)
        try:
            with self.opener.open(r, timeout=self.timeout) as resp:
                return Resp(resp.status, dict(resp.headers), resp.read(), resp.geturl())
        except error.HTTPError as e:
            return Resp(e.code, dict(e.headers or {}), e.read() if hasattr(e, "read") else b"", url)
        except (error.URLError, socket.timeout, ssl.SSLError, ConnectionError, OSError) as e:
            return Resp(0, {}, b"", url, err=str(getattr(e, "reason", e)))

    get = req


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # nie podążaj za przekierowaniami — chcemy je widzieć


# ─────────────────────────── findings ───────────────────────────

SEV = {"high": 3, "medium": 2, "low": 1, "info": 0}
SEV_PL = {"high": "WYSOKIE", "medium": "ŚREDNIE", "low": "NISKIE", "info": "INFO"}


class Finding:
    def __init__(self, sev, title, detail="", evidence="", rec="", ref="", where=""):
        self.sev = sev
        self.title = title
        self.detail = detail
        self.evidence = evidence
        self.rec = rec
        self.ref = ref
        self.where = where

    def as_dict(self):
        return dict(severity=self.sev, title=self.title, detail=self.detail,
                    evidence=self.evidence, recommendation=self.rec, reference=self.ref, location=self.where)


class Audit:
    def __init__(self, base, http, args):
        self.base = (base or "").rstrip("/")
        self.base_target = bool(self.base)
        self.http = http
        self.args = args
        self.findings = []
        self.realms = {}          # realm -> discovery doc
        self.info = {}            # dowolne dane pomocnicze
        self.prefix = ""          # wykryty prefiks ścieżki ("" lub "/auth")

    def add(self, sev, title, **kw):
        self.findings.append(Finding(sev, title, **kw))
        return self.findings[-1]

    def url(self, path):
        return f"{self.base}{self.prefix}{path}"


# ─────────────────────────── detekcja prefiksu i realmów ───────────────────────────

COMMON_REALMS = ["master", "demo", "test", "dev", "development", "staging", "stage",
                 "prod", "production", "users", "customers", "internal", "external",
                 "employees", "partners", "api", "web", "app", "sso", "admin", "public"]


def detect_prefix_and_realms(a):
    """Ustala prefiks (/ lub /auth) i potwierdza, które realmy istnieją."""
    candidates = list(dict.fromkeys((a.args.realm or []) + COMMON_REALMS))
    found = {}
    tested_prefix = False
    for prefix in ("", "/auth"):
        for realm in candidates:
            u = f"{a.base}{prefix}/realms/{parse.quote(realm)}/.well-known/openid-configuration"
            r = a.http.get(u)
            if r.status == 200 and (doc := r.json()) and doc.get("issuer"):
                a.prefix = prefix
                found[realm] = doc
                tested_prefix = True
        if found:
            break
    # jeśli podano realmy ręcznie, ale nic nie znaleziono pod żadnym prefiksem — spróbuj jeszcze raz tylko dla nich
    if not found and a.args.realm:
        for realm in a.args.realm:
            for prefix in ("", "/auth"):
                u = f"{a.base}{prefix}/realms/{parse.quote(realm)}/.well-known/openid-configuration"
                r = a.http.get(u)
                if r.status == 200 and (doc := r.json()) and doc.get("issuer"):
                    a.prefix, found[realm] = prefix, doc
    a.realms = found
    return found


# ─────────────────────────── checki ───────────────────────────

def check_reachable(a):
    r = a.http.get(a.base + "/")
    if r.error and not a.realms:
        a.add("info", "Serwer nieosiągalny lub to nie Keycloak",
              detail=f"Nie udało się połączyć z {a.base} ({r.error}).",
              rec="Sprawdź adres, port i dostępność sieciową. Dla self-signed certów użyj --insecure.")
        return False
    server = r.header("Server")
    if server:
        a.info["server_header"] = server
    return True


def check_discovery(a):
    """Analiza dokumentu OIDC discovery każdego realmu."""
    for realm, doc in a.realms.items():
        iss = doc.get("issuer", "")
        if iss.startswith("http://"):
            a.add("high", "Issuer używa HTTP zamiast HTTPS",
                  detail=f"Realm '{realm}' zwraca issuer '{iss}'. Tokeny i dane logowania idą bez szyfrowania.",
                  evidence=iss, where=realm,
                  rec="Wymuś SSL (Realm Settings → General → Require SSL = All requests) i wystaw Keycloak wyłącznie po HTTPS.",
                  ref="Server Administration Guide, 17.8 SSL/HTTPS Requirement")

        grants = set(doc.get("grant_types_supported", []))
        resp_types = set(doc.get("response_types_supported", []))
        # Implicit flow
        if "implicit" in grants or any("token" in rt and "code" not in rt for rt in resp_types):
            a.add("medium", "Włączony Implicit Flow",
                  detail=f"Realm '{realm}' ogłasza wsparcie implicit flow (tokeny w URL fragment). "
                         "Flow przestarzały, podatny na wyciek tokenów przez historię/logi/referer.",
                  evidence="grant_types_supported/response_types_supported zawiera implicit",
                  where=realm, rec="Wyłącz 'Implicit flow' w klientach; używaj Authorization Code + PKCE.",
                  ref="Server Administration Guide, 10.1.1.2 Implicit Flow")
        # Resource Owner Password Credentials
        if "password" in grants:
            a.add("low", "Włączony grant 'password' (Direct Access Grants)",
                  detail=f"Realm '{realm}' wspiera Resource Owner Password Credentials. "
                         "Flow odradzany (klient widzi hasło, utrudnia MFA/SSO) i ułatwia brute force przez API.",
                  evidence="grant_types_supported zawiera password", where=realm,
                  rec="Wyłącz 'Direct access grants' w klientach, które go nie potrzebują.",
                  ref="OAuth 2.0 Security Best Current Practice")
        # PKCE
        ccm = doc.get("code_challenge_methods_supported", [])
        if ccm and "S256" not in ccm:
            a.add("medium", "Brak PKCE S256 w metadanych",
                  detail=f"Realm '{realm}' nie ogłasza metody 'S256' (dostępne: {ccm or 'brak'}).",
                  where=realm, rec="Wymuś PKCE (S256) przez client policies / ustawienia klienta.",
                  ref="Server Administration Guide, 17.14 Compromised Authorization Code")
        elif not ccm:
            a.add("info", "Metadane nie ogłaszają metod PKCE",
                  detail=f"Realm '{realm}' nie zawiera 'code_challenge_methods_supported'.",
                  where=realm, rec="Zweryfikuj ręcznie, czy klienci publiczni wymuszają PKCE.",
                  ref="Server Administration Guide, 17.14")
        # Dynamic client registration
        if doc.get("registration_endpoint"):
            reg = doc["registration_endpoint"]
            rr = a.http.req(reg, method="POST", data=b"{}",
                            headers={"Content-Type": "application/json"})
            if rr.status in (200, 201):
                a.add("high", "Otwarta dynamiczna rejestracja klientów",
                      detail=f"Endpoint rejestracji klientów realmu '{realm}' przyjmuje żądania bez uwierzytelnienia.",
                      evidence=f"POST {reg} -> HTTP {rr.status}", where=realm,
                      rec="Wymagaj Initial Access Token / wyłącz anonimową rejestrację (Client Registration Policies).",
                      ref="Server Administration Guide, Client Registration")
            elif rr.status in (401, 403):
                a.add("info", "Dynamiczna rejestracja klientów wymaga autoryzacji",
                      detail=f"Realm '{realm}': endpoint rejestracji odrzuca anonimowe żądania (HTTP {rr.status}) — poprawnie.",
                      where=realm)
        # check_session_iframe (relewantne dla clickjackingu)
        if doc.get("check_session_iframe"):
            a.info.setdefault("check_session_iframe", {})[realm] = doc["check_session_iframe"]


def check_security_headers(a):
    """Nagłówki anty-clickjacking i transportowe na stronie logowania realmu."""
    for realm in a.realms:
        doc = a.realms[realm]
        auth = doc.get("authorization_endpoint") or a.url(f"/realms/{realm}/protocol/openid-connect/auth")
        # żądanie do strony logowania (account console daje ładną stronę HTML)
        login_url = a.url(f"/realms/{parse.quote(realm)}/account")
        r = a.http.get(login_url)
        if r.status == 0:
            continue
        xfo = r.header("X-Frame-Options")
        csp = r.header("Content-Security-Policy")
        fa = ""
        if csp:
            m = re.search(r"frame-ancestors([^;]*)", csp, re.I)
            fa = m.group(1).strip() if m else ""
        clickjack_ok = bool(xfo and re.search(r"deny|sameorigin", xfo, re.I)) or \
                       bool(fa and not re.search(r"(^|\s)(\*|https?:)(\s|$)", fa))
        if not clickjack_ok:
            a.add("medium", "Brak ochrony przed clickjackingiem",
                  detail=f"Realm '{realm}': strona nie zwraca skutecznego X-Frame-Options ani CSP frame-ancestors. "
                         "Domyślnie Keycloak ustawia SAMEORIGIN — brak sugeruje nadpisaną/wyłączoną konfigurację Security Defenses.",
                  evidence=f"X-Frame-Options: {xfo or 'brak'} | CSP frame-ancestors: {fa or 'brak'}",
                  where=realm, rec="Realm Settings → Security Defenses: ustaw X-Frame-Options i Content-Security-Policy (frame-ancestors 'self').",
                  ref="Server Administration Guide, 17.7 Clickjacking")
        if not r.header("Strict-Transport-Security") and a.base.startswith("https"):
            a.add("low", "Brak nagłówka HSTS",
                  detail=f"Realm '{realm}': brak Strict-Transport-Security na odpowiedzi HTTPS.",
                  evidence="brak Strict-Transport-Security", where=realm,
                  rec="Realm Settings → Security Defenses → ustaw Strict-Transport-Security (np. max-age=31536000; includeSubDomains).",
                  ref="Server Administration Guide, 17. Security Defenses")
        if not r.header("Referrer-Policy"):
            a.add("info", "Brak nagłówka Referrer-Policy",
                  detail=f"Realm '{realm}': brak Referrer-Policy (domyślnie Keycloak ustawia no-referrer).",
                  where=realm, rec="Ustaw Referrer-Policy w Security Defenses.", ref="17. Security Defenses")


def check_admin_console(a):
    """Konsola i REST admina nie powinny być wystawione na zewnątrz."""
    for path in ("/admin/master/console/", "/admin/"):
        r = a.http.get(a.url(path))
        # 200 = konsola serwowana; 302 na stronę logowania też oznacza, że /admin/ jest osiągalne z zewnątrz
        reachable = r.status == 200 or (r.status in (301, 302, 303) and bool(r.header("Location")))
        if reachable:
            a.add("medium", "Konsola administracyjna dostępna z zewnątrz",
                  detail=f"Ścieżka admina odpowiada pod {a.url(path)} (HTTP {r.status}). Dokumentacja zaleca "
                         "nie wystawiać ścieżek /admin/ na zewnątrz — to zbędny wektor ataku.",
                  evidence=f"GET {a.url(path)} -> HTTP {r.status}",
                  rec="Ogranicz dostęp do /admin/ na reverse proxy / firewallu do sieci administracyjnej.",
                  ref="Server Configuration Guide, 9.5 Exposed path recommendations; 17.2 Admin endpoints")
            break


def check_mgmt_endpoints(a):
    """health/metrics nie powinny być dostępne — ani na porcie głównym, ani na 9000."""
    parsed = parse.urlparse(a.base)
    host = parsed.hostname
    scheme = parsed.scheme
    # a) na porcie głównym (gdy legacy-observability-interface=true)
    for path in ("/metrics", "/health", "/health/ready"):
        r = a.http.get(a.url(path))
        if r.status == 200 and _looks_like_obs(path, r):
            a.add("medium" if path == "/metrics" else "low",
                  f"Endpoint {path} wystawiony na porcie głównym",
                  detail=f"{a.url(path)} zwraca dane (HTTP 200). Prawdopodobnie włączono legacy-observability-interface. "
                         "Dokumentacja odradza wystawianie health/metrics na serwerze głównym.",
                  evidence=f"GET {a.url(path)} -> HTTP 200", where="port główny",
                  rec="Przenieś health/metrics na interfejs zarządzania (port 9000) i nie wystawiaj go publicznie.",
                  ref="Server Configuration Guide, 19.1.4; 9.5 Exposed path recommendations")
    # b) na porcie zarządzania 9000
    if host:
        mgmt = f"{scheme}://{host}:9000"
        for path in ("/metrics", "/health"):
            r = a.http.get(mgmt + path)
            if r.status == 200 and _looks_like_obs(path, r):
                a.add("medium" if path == "/metrics" else "info",
                      f"Interfejs zarządzania (9000) dostępny z zewnątrz: {path}",
                      detail=f"{mgmt + path} jest osiągalny i zwraca dane. Port zarządzania powinien być dostępny "
                             "tylko z sieci wewnętrznej/monitoringu.",
                      evidence=f"GET {mgmt + path} -> HTTP 200", where="port 9000",
                      rec="Ogranicz dostęp do portu 9000 na firewallu do hostów monitoringu.",
                      ref="Server Configuration Guide, 19.1 Management interface")


def _looks_like_obs(path, r):
    t = r.text(400).lower()
    if path.startswith("/metrics"):
        return "# help" in t or "# type" in t or "jvm_" in t or "base_" in t
    return '"status"' in t or "up" in t or "down" in t


def check_hostname_debug(a):
    for realm in (list(a.realms) or ["master"]):
        r = a.http.get(a.url(f"/realms/{parse.quote(realm)}/hostname-debug"))
        if r.status == 200 and "hostname" in r.text(2000).lower():
            a.add("low", "Dostępny endpoint hostname-debug",
                  detail=f"'/realms/{realm}/hostname-debug' jest dostępny (domyślnie wyłączony). "
                         "Ujawnia szczegóły konfiguracji hostname/proxy.",
                  evidence=f"GET {a.url(f'/realms/{realm}/hostname-debug')} -> HTTP 200", where=realm,
                  rec="Ustaw --hostname-debug=false (wartość domyślna) na produkcji.",
                  ref="Server Configuration Guide, 8.10 Troubleshooting")
            break


def check_registration_and_account(a):
    for realm in a.realms:
        # strona logowania z linkiem rejestracji
        login = a.url(f"/realms/{parse.quote(realm)}/protocol/openid-connect/auth"
                      f"?client_id=account&response_type=code&scope=openid"
                      f"&redirect_uri={parse.quote(a.url(f'/realms/{realm}/account'))}")
        r = a.http.get(login)
        body = r.text()
        if r.status == 200 and re.search(r"/login-actions/registration|register", body, re.I):
            a.add("info", "Włączona samodzielna rejestracja użytkowników",
                  detail=f"Realm '{realm}': strona logowania zawiera link rejestracji (User registration = ON).",
                  evidence="widoczny link registration na stronie logowania", where=realm,
                  rec="Potwierdź, że otwarta rejestracja jest zamierzona; rozważ weryfikację e-mail i reCAPTCHA.",
                  ref="Server Administration Guide, 5.4 Allowing users to self-register")
        if r.status == 200 and re.search(r"name=[\"']?username", body, re.I):
            # sprawdź reset hasła (enumeracja) tylko pasywnie: obecność linku
            if re.search(r"reset-credentials|forgot", body, re.I):
                a.info.setdefault("reset_available", []).append(realm)


# ── aktywne ──

def active_redirect_uri(a):
    """Test walidacji redirect_uri dla typowych client_id (bez logowania)."""
    evil = "https://attacker.example/cb"
    clients = list(dict.fromkeys((a.args.client_id or []) +
                                 ["account", "account-console", "security-admin-console", "admin-cli", "broker"]))
    evil_host = evil.split("//")[1].split("/")[0]
    for realm in a.realms:
        auth = a.realms[realm].get("authorization_endpoint") or \
            a.url(f"/realms/{realm}/protocol/openid-connect/auth")
        vuln = []
        for cid in clients:
            q = {"client_id": cid, "response_type": "code", "scope": "openid",
                 "redirect_uri": evil, "state": "kctest"}
            u = auth + ("&" if "?" in auth else "?") + parse.urlencode(q)
            r = a.http.get(u)
            if r.status in (301, 302, 303) and evil_host in r.header("Location", ""):
                vuln.append(cid)
        if vuln:
            a.add("high", "Słaba walidacja redirect_uri (możliwy wyciek kodu/tokenu)",
                  detail=f"Realm '{realm}': serwer zaakceptował obcy redirect_uri '{evil}' dla klientów: "
                         f"{', '.join(vuln)}. Pozwala to przejąć kod autoryzacyjny/token ofiary.",
                  evidence=f"GET auth?client_id={vuln[0]}&redirect_uri={evil} -> 302 na obcą domenę",
                  where=realm,
                  rec="Zarejestruj konkretne Valid Redirect URIs bez wildcardów; użyj secure-redirect-uris enforcer "
                      "(client policies). Sprawdź też, czy to nie klienci domyślni z szerokim wzorcem.",
                  ref="Server Administration Guide, 17.10 Unspecific Redirect URIs; 17.15 Open Redirectors")


def active_direct_grant(a):
    """Czy direct access grants działa (próba z celowo błędnymi danymi — bez ryzyka blokady realnego konta)."""
    user = a.args.test_user or "kc_audit_probe_" + str(int(time.time()))
    for realm in a.realms:
        token = a.realms[realm].get("token_endpoint") or \
            a.url(f"/realms/{realm}/protocol/openid-connect/token")
        for cid in (list(dict.fromkeys((a.args.client_id or []) + ["account", "admin-cli"]))):
            r = a.http.req(token, method="POST",
                           data={"grant_type": "password", "client_id": cid,
                                 "username": user, "password": "wrong-" + str(int(time.time()))})
            j = r.json() or {}
            err = j.get("error", "")
            if r.status == 401 and err == "invalid_grant":
                a.add("low", "Direct Access Grants aktywne (grant 'password')",
                      detail=f"Realm '{realm}', klient '{cid}': endpoint tokenu przyjmuje grant_type=password "
                             f"(odpowiedź invalid_grant na błędne dane). Flow umożliwia brute force przez API.",
                      evidence=f"POST token grant_type=password client_id={cid} -> 401 invalid_grant", where=realm,
                      rec="Wyłącz 'Direct access grants' tam, gdzie niepotrzebne; włącz brute force detection.",
                      ref="Server Administration Guide, 17.3 Brute force attacks")
                break
            elif err == "unauthorized_client":
                pass  # klient nie ma direct grants — dobrze


def check_bruteforce_note(a):
    a.add("info", "Zweryfikuj ręcznie: ochrona przed brute force",
          detail="Brute force detection w Keycloak jest DOMYŚLNIE WYŁĄCZONE (Max Login Failures 30 po włączeniu). "
                 "Audytor nie testuje tego aktywnie, aby nie blokować kont. Sprawdź w Realm Settings → Security Defenses "
                 "→ Brute Force Detection.",
          rec="Włącz brute force detection (najlepiej tryb trwały lub tymczasowy) dla każdego realmu produkcyjnego.",
          ref="Server Administration Guide, 17.3 Brute force attacks")


def check_wellknown_variants(a):
    for realm in a.realms:
        for wk, name in ((".well-known/uma2-configuration", "UMA2"),
                         (".well-known/oauth-authorization-server", "OAuth AS metadata")):
            u = a.url(f"/realms/{parse.quote(realm)}/{wk}")
            r = a.http.get(u)
            if r.status == 200 and r.json():
                a.info.setdefault("wellknown", {}).setdefault(realm, []).append(name)


# ─────────────────────────── poziom ACTIVE (3) ───────────────────────────

def token_endpoint(a, realm):
    doc = a.realms.get(realm)
    if doc and doc.get("token_endpoint"):
        return doc["token_endpoint"]
    return a.url(f"/realms/{parse.quote(realm)}/protocol/openid-connect/token")


def get_token(a, realm, client_id, username, password, secret=None):
    """Zwraca (resp, json). Direct access grant."""
    data = {"grant_type": "password", "client_id": client_id, "username": username,
            "password": password, "scope": "openid"}
    if secret:
        data["client_secret"] = secret
    r = a.http.req(token_endpoint(a, realm), method="POST", data=data)
    return r, (r.json() or {})


DEFAULT_CREDS = [("admin", "admin"), ("admin", "password"), ("admin", "admin123"),
                 ("admin", "Pa55w0rd"), ("keycloak", "keycloak"), ("admin", "changeit"),
                 ("admin", "keycloak"), ("temp-admin", "admin")]


def check_default_creds(a):
    """Próba typowych domyślnych/słabych danych admina (tylko kilka — to nie brute force)."""
    for realm in a.realms:
        for user, pwd in DEFAULT_CREDS:
            r, j = get_token(a, realm, "admin-cli", user, pwd)
            if r.status == 200 and j.get("access_token"):
                a.add("high", "Działające domyślne/słabe dane logowania",
                      detail=f"Realm '{realm}': udało się uzyskać token dla '{user}' z typowym hasłem.",
                      evidence=f"grant_type=password client_id=admin-cli user={user} -> 200 access_token",
                      where=realm, rec="Zmień hasło, usuń konta tymczasowe (temp-admin), wymuś silną politykę haseł i MFA dla administratorów.",
                      ref="Server Administration Guide, 8.1 Password policies")
                a.info.setdefault("creds", {})[realm] = (user, pwd)
                return  # mamy dostęp — nie próbuj dalej, by nie ryzykować blokady


def check_cors(a):
    """Odbicie Origin na endponcie tokenu/userinfo (zbyt szerokie Web Origins)."""
    origin = "https://evil.attacker.example"
    for realm in a.realms:
        ui = a.realms[realm].get("userinfo_endpoint") or \
            a.url(f"/realms/{realm}/protocol/openid-connect/userinfo")
        r = a.http.req(ui, method="OPTIONS",
                       headers={"Origin": origin, "Access-Control-Request-Method": "GET"})
        acao = r.header("Access-Control-Allow-Origin")
        acac = r.header("Access-Control-Allow-Credentials")
        if acao == "*" :
            a.add("low", "CORS: Access-Control-Allow-Origin = *",
                  detail=f"Realm '{realm}': endpoint zwraca ACAO '*'.",
                  evidence=f"OPTIONS userinfo Origin:{origin} -> ACAO: *", where=realm,
                  rec="Ogranicz Web Origins klientów do konkretnych domen.", ref="OAuth/CORS best practice")
        elif acao == origin:
            sev = "high" if (acac or "").lower() == "true" else "medium"
            a.add(sev, "CORS: odbicie dowolnego Origin" + (" z credentials" if sev == "high" else ""),
                  detail=f"Realm '{realm}': serwer odbija obcy Origin w Access-Control-Allow-Origin"
                         f"{' razem z Allow-Credentials:true' if sev=='high' else ''}. "
                         "Umożliwia to odczyt odpowiedzi przez stronę atakującego.",
                  evidence=f"OPTIONS userinfo Origin:{origin} -> ACAO:{acao} ACAC:{acac}", where=realm,
                  rec="Ustaw konkretne Web Origins w klientach; nie odbijaj dowolnego Origin.",
                  ref="Server Administration Guide, Managing clients (Web Origins)")


def check_user_enum(a):
    """Porównuje odpowiedź tokenu dla konta nieistniejącego i wskazanego (--enum-user)."""
    known = a.args.enum_user
    if not known:
        a.add("info", "Enumeracja użytkowników — pominięto",
              detail="Podaj --enum-user KONTO, aby porównać odpowiedzi logowania dla konta istniejącego i losowego "
                     "(Keycloak domyślnie zwraca jednakowy błąd, więc to weryfikacja, czy tego nie osłabiono).",
              rec="Przykład: --enum-user jan.kowalski")
        return
    for realm in a.realms:
        rnd = "nouser_" + str(int(time.time()))
        r1, j1 = get_token(a, realm, "admin-cli", rnd, "x")
        r2, j2 = get_token(a, realm, "admin-cli", known, "definitely-wrong-" + rnd)
        d1 = (r1.status, j1.get("error"), j1.get("error_description", "")[:60])
        d2 = (r2.status, j2.get("error"), j2.get("error_description", "")[:60])
        if d1 != d2:
            a.add("medium", "Możliwa enumeracja użytkowników",
                  detail=f"Realm '{realm}': odpowiedź dla konta nieistniejącego różni się od '{known}'. "
                         "Pozwala to ustalić, które loginy istnieją.",
                  evidence=f"nieistniejące: {d1} | '{known}': {d2}", where=realm,
                  rec="Ujednolić komunikaty błędów logowania i resetu hasła niezależnie od istnienia konta.",
                  ref="OWASP: Authentication — user enumeration")
        else:
            a.add("info", "Brak enumeracji użytkowników (odpowiedzi jednakowe)",
                  detail=f"Realm '{realm}': odpowiedzi dla konta istniejącego i losowego są identyczne — poprawnie.",
                  where=realm)


def check_anon_admin_rest(a):
    """Admin REST API nie powinno być anonimowe (oczekiwane 401)."""
    for realm in (list(a.realms) or ["master"]):
        u = a.url(f"/admin/realms/{parse.quote(realm)}")
        r = a.http.get(u)
        if r.status == 200 and r.json():
            a.add("high", "Admin REST API dostępne anonimowo",
                  detail=f"'{u}' zwraca konfigurację realmu bez uwierzytelnienia.",
                  evidence=f"GET {u} -> HTTP 200 (JSON)", where=realm,
                  rec="Natychmiast zablokuj anonimowy dostęp do /admin/realms; to krytyczna luka konfiguracji/proxy.",
                  ref="Server Administration Guide, 17.2 Admin endpoints and Admin Console")


# ─────────────────────────── poziom AGGRESSIVE (4) ───────────────────────────

def brute_force(a):
    """Password spray / brute force. Bramka: --confirm-intrusive. Może blokować konta."""
    if not a.args.confirm_intrusive:
        a.add("info", "Brute force — pominięto (brak --confirm-intrusive)",
              detail="Poziom aggressive obejmuje password spray/brute force, który MOŻE ZABLOKOWAĆ KONTA "
                     "(Keycloak domyślnie blokuje po 30 błędach). Uruchom świadomie z --confirm-intrusive, "
                     "podając --users-file i --passwords-file.",
              rec="python3 keycloak_audit.py URL --level aggressive --confirm-intrusive "
                  "--users-file users.txt --passwords-file pass.txt")
        return
    users = _read_lines(a.args.users_file)
    pwds = _read_lines(a.args.passwords_file)
    if not users or not pwds:
        a.add("info", "Brute force — brak słowników",
              detail="Podaj --users-file i --passwords-file (po jednym wpisie w wierszu).")
        return
    client = (a.args.client_id or ["admin-cli"])[0]
    delay = a.args.delay
    max_attempts = a.args.max_attempts
    for realm in a.realms:
        a.add("info", "Brute force uruchomiony",
              detail=f"Realm '{realm}': {len(users)} kont × {len(pwds)} haseł, klient '{client}', "
                     f"odstęp {delay}s, limit {max_attempts}/konto, stop po sukcesie. UWAGA: może blokować konta.",
              where=realm)
        attempts = 0
        for user in users:
            hit = False
            for pwd in pwds[:max_attempts]:
                r, j = get_token(a, realm, client, user, pwd)
                attempts += 1
                if r.status == 200 and j.get("access_token"):
                    a.add("high", "Brute force: trafione dane logowania",
                          detail=f"Realm '{realm}': {user} : {pwd}",
                          evidence=f"grant_type=password client_id={client} -> 200 access_token",
                          where=realm, rec="Wymuś silne hasła, MFA i brute force detection.",
                          ref="Server Administration Guide, 17.3 Brute force attacks; 8.1 Password policies")
                    hit = True
                    break
                desc = (j.get("error_description") or "").lower()
                if "disabled" in desc or "temporarily" in desc:
                    a.add("info", "Brute force: wykryto blokadę konta",
                          detail=f"Realm '{realm}': konto '{user}' zostało zablokowane (brute force detection działa). "
                                 "Przerwano dla tego konta.",
                          evidence=desc[:80], where=realm)
                    break
                if delay:
                    time.sleep(delay)
            if not hit:
                continue


def _read_lines(path):
    if not path or not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as fh:
        return [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]


# ─────────────────────────── tryb UWIERZYTELNIONY ───────────────────────────

def b64url_json(seg):
    import base64
    seg += "=" * (-len(seg) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(seg.encode()))
    except Exception:
        return {}


def admin_token(a):
    """Zdobywa token admina (z --admin-user/pass albo z wcześniej znalezionych default creds)."""
    realm = a.args.admin_realm or "master"
    client = a.args.admin_client or "admin-cli"
    if a.args.admin_user:
        r, j = get_token(a, realm, client, a.args.admin_user, a.args.admin_pass or "", a.args.admin_secret)
        if j.get("access_token"):
            return realm, j["access_token"]
        a.add("info", "Nie udało się zalogować jako admin",
              detail=f"Logowanie admina ({a.args.admin_user}@{realm}, klient {client}) nie powiodło się: "
                     f"{j.get('error_description') or j.get('error') or r.status}.",
              rec="Sprawdź login/hasło/realm/klienta (--admin-realm, --admin-client, --admin-secret).")
    found = a.info.get("creds")
    if found:
        realm = next(iter(found))
        u, p = found[realm]
        r, j = get_token(a, realm, "admin-cli", u, p)
        if j.get("access_token"):
            return realm, j["access_token"]
    return None, None


def admin_api(a, token, path):
    r = a.http.get(a.url("/admin" + path), headers={"Authorization": "Bearer " + token})
    return r, (r.json() if r.status == 200 else None)


def _realm_findings(a, rc, source="API"):
    """Checki na poziomie realmu — wspólne dla Admin REST API i eksportu JSON."""
    name = rc.get("realm", "?")
    ev = f"({source})"
    # Brute force
    if not rc.get("bruteForceProtected"):
        a.add("high", "Brute force detection wyłączone",
              detail=f"Realm '{name}': bruteForceProtected = false. Konta nie są chronione przed zgadywaniem haseł.",
              evidence=f"bruteForceProtected: false {ev}", where=name,
              rec="Realm Settings → Security Defenses → Brute Force Detection: włącz.",
              ref="Server Administration Guide, 17.3 Brute force attacks")
    else:
        a.add("info", f"Brute force detection włączone (failureFactor={rc.get('failureFactor', '?')})",
              detail=f"Realm '{name}': ochrona aktywna.", where=name)
    # SSL
    ssl_mode = rc.get("sslRequired", "?")
    if ssl_mode in ("none", "external"):
        a.add("high" if ssl_mode == "none" else "medium", f"Require SSL = {ssl_mode}",
              detail=f"Realm '{name}': sslRequired='{ssl_mode}'. "
                     + ("Brak wymogu SSL." if ssl_mode == "none"
                        else "SSL niewymagane dla prywatnych adresów IP — ryzyko przy złej segmentacji."),
              evidence=f"sslRequired: {ssl_mode} {ev}", where=name,
              rec="Ustaw sslRequired='all' na produkcji.", ref="Server Administration Guide, 17.8")
    # Nagłówki bezpieczeństwa (browserSecurityHeaders — także w eksporcie)
    bsh = rc.get("browserSecurityHeaders") or {}
    if bsh:
        xfo = bsh.get("xFrameOptions", "")
        csp = bsh.get("contentSecurityPolicy", "")
        if not re.search(r"deny|sameorigin", xfo, re.I) and "frame-ancestors" not in csp.lower():
            a.add("medium", "Osłabione nagłówki anty-clickjacking",
                  detail=f"Realm '{name}': xFrameOptions='{xfo}', CSP bez frame-ancestors. Domyślnie Keycloak "
                         "ustawia SAMEORIGIN / frame-ancestors 'self' — ta konfiguracja to osłabiła.",
                  evidence=f"xFrameOptions: {xfo or 'brak'} | CSP: {csp or 'brak'} {ev}", where=name,
                  rec="Przywróć X-Frame-Options SAMEORIGIN i CSP frame-ancestors 'self' w Security Defenses.",
                  ref="Server Administration Guide, 17.7 Clickjacking")
        if not bsh.get("strictTransportSecurity"):
            a.add("low", "Brak HSTS w Security Defenses",
                  detail=f"Realm '{name}': strictTransportSecurity puste.",
                  evidence=f"strictTransportSecurity: (brak) {ev}", where=name,
                  rec="Ustaw np. max-age=31536000; includeSubDomains.", ref="17. Security Defenses")
    # Logowanie zdarzeń
    if rc.get("eventsEnabled") is False or (source != "API" and "eventsEnabled" in rc and not rc.get("eventsEnabled")):
        a.add("low", "Logowanie zdarzeń wyłączone",
              detail=f"Realm '{name}': eventsEnabled=false — brak logów logowań (utrudnia wykrycie ataku).",
              evidence=f"eventsEnabled: false {ev}", where=name,
              rec="Włącz Login Events; rozważ dłuższy expiration i eksport do SIEM.",
              ref="Server Administration Guide, Configuring auditing")
    if rc.get("adminEventsEnabled") is False:
        a.add("low", "Logowanie zdarzeń administracyjnych wyłączone",
              detail=f"Realm '{name}': adminEventsEnabled=false — brak śladu zmian konfiguracji.",
              evidence=f"adminEventsEnabled: false {ev}", where=name,
              rec="Włącz Admin Events (z Include Representation).", ref="Configuring auditing")
    # Rejestracja / e-mail
    if rc.get("registrationAllowed"):
        a.add("low", "Otwarta rejestracja użytkowników",
              detail=f"Realm '{name}': registrationAllowed=true.",
              evidence=f"registrationAllowed: true {ev}", where=name,
              rec="Jeśli rejestracja jest potrzebna, wymuś weryfikację e-mail i reCAPTCHA.",
              ref="Server Administration Guide, 5.4")
        if not rc.get("verifyEmail"):
            a.add("medium", "Rejestracja bez weryfikacji e-mail",
                  detail=f"Realm '{name}': można zakładać konta bez potwierdzenia adresu e-mail.",
                  evidence=f"verifyEmail: false {ev}", where=name,
                  rec="Włącz Verify Email.", ref="Server Administration Guide, 5.4")
    if rc.get("editUsernameAllowed"):
        a.add("low", "Zezwolono na zmianę nazwy użytkownika",
              detail=f"Realm '{name}': editUsernameAllowed=true.", where=name, ref="Server Administration Guide")
    # MFA / OTP
    reqd = rc.get("requiredActions")
    if isinstance(reqd, list):
        totp = next((x for x in reqd if x.get("alias") == "CONFIGURE_TOTP"), None)
        if totp is not None and not totp.get("defaultAction"):
            a.add("info", "OTP nie jest wymagane domyślnie",
                  detail=f"Realm '{name}': CONFIGURE_TOTP nie jest akcją domyślną — MFA zależy od flow logowania.",
                  where=name, rec="Rozważ wymuszenie MFA przez Authentication Flow / Conditional OTP.",
                  ref="Server Administration Guide, 9. OTP policies")
    # Polityka haseł
    pp = rc.get("passwordPolicy") or ""
    if not pp:
        a.add("medium", "Brak polityki haseł",
              detail=f"Realm '{name}': passwordPolicy pusta. Brak wymogów długości/złożoności.",
              evidence=f"passwordPolicy: (brak) {ev}", where=name,
              rec="Ustaw: length, upperCase, lowerCase, digits, specialChars, notUsername, passwordHistory.",
              ref="Server Administration Guide, 8.1 Password policies")
    else:
        weak = []
        m = re.search(r"length\((\d+)\)", pp)
        if not m or int(m.group(1)) < 12:
            weak.append(f"minimalna długość {m.group(1) if m else 'nieustawiona'} (<12)")
        mi = re.search(r"hashIterations\((\d+)\)", pp)
        if mi and int(mi.group(1)) < 27500:
            weak.append(f"hashIterations {mi.group(1)} niskie")
        for need in (("notUsername", "brak notUsername"), ("passwordHistory", "brak historii haseł")):
            if need[0] not in pp:
                weak.append(need[1])
        if weak:
            a.add("low", "Słaba polityka haseł",
                  detail=f"Realm '{name}': {', '.join(weak)}.", evidence=f"{pp} {ev}", where=name,
                  rec="Wzmocnij politykę (długość ≥12, złożoność, notUsername, historia).",
                  ref="Server Administration Guide, 8.1")
    # Lifespany
    at = rc.get("accessTokenLifespan")
    if isinstance(at, int) and at > 900:
        a.add("low", "Długi czas życia access tokenu",
              detail=f"Realm '{name}': accessTokenLifespan={at}s (>15 min).",
              evidence=f"accessTokenLifespan: {at} {ev}", where=name,
              rec="Skróć access token lifespan (np. 300s) i polegaj na refresh.",
              ref="Server Administration Guide, 17.13 Compromised tokens")
    if rc.get("ssoSessionIdleTimeout", 0) and rc.get("ssoSessionIdleTimeout", 0) > 3600 * 12:
        a.add("info", "Długi idle timeout sesji SSO",
              detail=f"Realm '{name}': ssoSessionIdleTimeout={rc.get('ssoSessionIdleTimeout')}s.",
              where=name, rec="Rozważ krótszy idle timeout.", ref="Managing user sessions")


def _client_findings(a, name, c, source="API"):
    ev = f"({source})"
    cid = c.get("clientId", "?")
    if c.get("publicClient") and c.get("directAccessGrantsEnabled"):
        a.add("low", "Klient publiczny z Direct Access Grants",
              detail=f"Realm '{name}', klient '{cid}': publiczny + directAccessGrants — hasła przez API bez sekretu.",
              where=name, rec="Wyłącz direct grants lub użyj klienta poufnego.", ref="OAuth 2.0 BCP")
    if c.get("implicitFlowEnabled"):
        a.add("medium", "Klient z włączonym Implicit Flow",
              detail=f"Realm '{name}', klient '{cid}': implicitFlowEnabled=true.", where=name,
              rec="Wyłącz implicit; użyj code+PKCE.", ref="Server Administration Guide, 10.1.1.2")
    uris = c.get("redirectUris") or []
    if any(u in ("*", "http://*", "https://*") for u in uris):
        a.add("high", "Klient z redirect_uri = *",
              detail=f"Realm '{name}', klient '{cid}': redirectUris zawiera '*'. Przejęcie kodu/tokenu.",
              evidence=f"{uris} {ev}"[:180], where=name,
              rec="Zarejestruj konkretne URI bez wildcardów.", ref="Server Administration Guide, 17.10")
    elif [u for u in uris if "*" in u]:
        a.add("low", "Wildcard w redirect_uri klienta",
              detail=f"Realm '{name}', klient '{cid}': {[u for u in uris if '*' in u]}.",
              evidence=f"{uris} {ev}"[:180], where=name,
              rec="Zawęź wzorce redirect_uri.", ref="Server Administration Guide, 17.10")
    if any(u.startswith("http://") and "localhost" not in u and "127.0.0.1" not in u for u in uris):
        a.add("low", "redirect_uri po HTTP (bez TLS)",
              detail=f"Realm '{name}', klient '{cid}': redirect_uri używa http:// na nielokalnym hoście.",
              evidence=f"{uris} {ev}"[:180], where=name, rec="Używaj https:// w redirect_uri.",
              ref="Server Administration Guide, 17.10")
    if "*" in (c.get("webOrigins") or []):
        a.add("medium", "Klient z Web Origins = *",
              detail=f"Realm '{name}', klient '{cid}': webOrigins zawiera '*' (szeroki CORS).",
              evidence=f"{c.get('webOrigins')} {ev}", where=name,
              rec="Ogranicz Web Origins do konkretnych domen.", ref="Managing clients — Web Origins")
    if c.get("serviceAccountsEnabled") and c.get("fullScopeAllowed"):
        a.add("low", "Service account z Full Scope Allowed",
              detail=f"Realm '{name}', klient '{cid}': konto serwisowe z pełnym zakresem ról (nadmiarowe uprawnienia).",
              where=name, rec="Wyłącz Full Scope Allowed i przypisz tylko potrzebne role.",
              ref="Server Administration Guide, 14.1.8 Service accounts")
    # PKCE w eksporcie: atrybut pkce.code.challenge.method
    attrs = c.get("attributes") or {}
    if (c.get("standardFlowEnabled") and c.get("publicClient")
            and attrs.get("pkce.code.challenge.method", "") != "S256"):
        a.add("medium", "Klient publiczny bez wymuszonego PKCE S256",
              detail=f"Realm '{name}', klient '{cid}': brak atrybutu pkce.code.challenge.method=S256.",
              evidence=f"pkce.code.challenge.method: {attrs.get('pkce.code.challenge.method') or 'brak'} {ev}",
              where=name, rec="Ustaw PKCE S256 dla klientów publicznych.",
              ref="Server Administration Guide, 17.14")


def audit_admin_api(a):
    """Głęboki audyt przez Admin REST API — czyta realną konfigurację (read-only)."""
    login_realm, token = admin_token(a)
    if not token:
        return
    a.add("info", "Zalogowano do Admin REST API",
          detail=f"Audyt uwierzytelniony przez {a.url('/admin/realms')} (realm logowania: {login_realm}).")
    r, realms = admin_api(a, token, "/realms")
    if not realms:
        a.add("info", "Brak uprawnień do listowania realmów",
              detail="Token admina nie ma uprawnień view-realm na /admin/realms (konto o ograniczonych prawach?).")
        return
    for rc in realms:
        name = rc.get("realm", "?")
        _realm_findings(a, rc, source="API")
        _, clients = admin_api(a, token, f"/realms/{parse.quote(name)}/clients")
        for c in (clients or []):
            _client_findings(a, name, c, source="API")
        _, cnt = admin_api(a, token, f"/realms/{parse.quote(name)}/users/count")
        if isinstance(cnt, int):
            a.info.setdefault("user_counts", {})[name] = cnt


# ─────────────────────────── przegląd OFFLINE (pliki) ───────────────────────────

def audit_realm_export(a, paths):
    """Statyczny przegląd eksportu realmu Keycloak (realm-export.json)."""
    for path in paths or []:
        if not os.path.isfile(path):
            a.add("info", "Plik eksportu nie istnieje", detail=path)
            continue
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError) as e:
            a.add("info", "Nie udało się wczytać eksportu realmu", detail=f"{path}: {e}")
            continue
        reps = data if isinstance(data, list) else data.get("realms", [data])
        for rc in reps:
            if not isinstance(rc, dict) or "realm" not in rc:
                continue
            a.add("info", f"Przegląd eksportu realmu '{rc.get('realm')}'",
                  detail=f"Źródło: {os.path.basename(path)} ({len(rc.get('clients') or [])} klientów).")
            _realm_findings(a, rc, source="export")
            for c in (rc.get("clients") or []):
                _client_findings(a, rc.get("realm", "?"), c, source="export")
            # ostrzeżenie o sekretach w eksporcie
            for c in (rc.get("clients") or []):
                if c.get("secret"):
                    a.add("medium", "Eksport zawiera sekrety klientów",
                          detail=f"Realm '{rc.get('realm')}': klient '{c.get('clientId')}' ma pole 'secret' w eksporcie. "
                                 "Eksporty z sekretami nie powinny krążyć poza bezpiecznym kanałem.",
                          where=rc.get("realm"), rec="Przekazuj eksporty bez sekretów; rotuj ujawnione sekrety.",
                          ref="Dobre praktyki zarządzania sekretami")
                    break


# parser NGINX — uproszczony (bez pełnej gramatyki), nastawiony na przegląd bezpieczeństwa

def _nginx_tokens(text):
    text = re.sub(r"#[^\n]*", "", text)                      # komentarze
    return text


def audit_nginx(a, paths):
    files = []
    for p in paths or []:
        if os.path.isdir(p):
            for root, _d, fs in os.walk(p):
                files += [os.path.join(root, f) for f in fs if f.endswith((".conf", ".nginx")) or "nginx" in f]
        elif os.path.isfile(p):
            files.append(p)
    for path in files:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
        except OSError as e:
            a.add("info", "Nie udało się wczytać pliku NGINX", detail=f"{path}: {e}")
            continue
        txt = _nginx_tokens(raw)
        base = os.path.basename(path)
        a.add("info", f"Przegląd konfiguracji NGINX: {base}", detail=f"{len(raw.splitlines())} linii.")
        low = txt.lower()
        proxies_kc = bool(re.search(r"proxy_pass\s+https?://", low)) and \
            bool(re.search(r"/realms/|/auth|keycloak|8080|8443", low))

        # 1) wystawione wrażliwe ścieżki Keycloaka bez ograniczenia dostępu
        for loc in re.finditer(r"location\s+([^\{]+)\{([^}]*)\}", txt, re.I | re.S):
            path_pat, block = loc.group(1).strip(), loc.group(2)
            for sens, label in (("/admin", "konsola/API admina"), ("/metrics", "metryki"),
                                ("/realms/master/", "realm master")):
                if sens in path_pat.lower() and "proxy_pass" in block.lower():
                    if not re.search(r"\b(allow|deny|satisfy|auth_basic|auth_request|internal)\b", block, re.I):
                        a.add("medium", f"NGINX wystawia {label} bez ograniczenia dostępu",
                              detail=f"{base}: location '{path_pat}' proxuje do backendu bez allow/deny/auth. "
                                     "Dokumentacja Keycloak zaleca nie wystawiać /admin i /metrics na zewnątrz.",
                              evidence=f"location {path_pat}", where=base,
                              rec="Dodaj allow/deny (IP sieci admin) albo auth_request, albo nie proxuj tej ścieżki.",
                              ref="Server Configuration Guide, 9.5 Exposed path recommendations")

        # 2) TLS: przestarzałe protokoły
        m = re.search(r"ssl_protocols\s+([^;]+);", low)
        if m:
            protos = m.group(1)
            old = [p for p in ("tlsv1 ", "tlsv1;", "tlsv1.1", "sslv3", "sslv2") if p.strip(";") in protos + " "]
            if re.search(r"tlsv1(\s|;)|tlsv1\.1|sslv", protos):
                a.add("medium", "NGINX: włączone przestarzałe protokoły TLS",
                      detail=f"{base}: ssl_protocols = {protos.strip()}. TLS 1.0/1.1/SSLv3 są niebezpieczne.",
                      evidence=f"ssl_protocols {protos.strip()}", where=base,
                      rec="Zostaw tylko TLSv1.2 i TLSv1.3.", ref="Dobre praktyki TLS")
        elif proxies_kc and "ssl_certificate" in low:
            a.add("info", "NGINX: brak jawnego ssl_protocols",
                  detail=f"{base}: nie ustawiono ssl_protocols — zależy od domyślnych wartości NGINX/OS.",
                  where=base, rec="Ustaw jawnie ssl_protocols TLSv1.2 TLSv1.3;")

        # 3) nagłówki forwarded wymagane przez Keycloak w trybie proxy
        if proxies_kc:
            needed = {"x-forwarded-for": "X-Forwarded-For", "x-forwarded-proto": "X-Forwarded-Proto",
                      "host": "Host"}
            missing = [lbl for key, lbl in needed.items()
                       if not re.search(rf"proxy_set_header\s+{re.escape(key)}\b", low)]
            if missing:
                a.add("low", "NGINX: brak nagłówków proxy wymaganych przez Keycloak",
                      detail=f"{base}: brak proxy_set_header dla: {', '.join(missing)}. Bez nich Keycloak może "
                             "budować złe URL-e (ryzyko przy walidacji hostname / cookie / redirectów).",
                      evidence=f"brak: {', '.join(missing)}", where=base,
                      rec="Ustaw X-Forwarded-For, X-Forwarded-Proto i Host; w Keycloak włącz --proxy-headers=xforwarded.",
                      ref="Server Configuration Guide, Using a reverse proxy")

        # 4) ujawnianie wersji
        if re.search(r"server_tokens\s+on", low):
            a.add("low", "NGINX: server_tokens on (ujawnia wersję)",
                  detail=f"{base}: server_tokens on — nagłówek Server ujawnia wersję NGINX.",
                  evidence="server_tokens on", where=base, rec="Ustaw server_tokens off;")

        # 5) HTTP bez przekierowania na HTTPS
        listens = re.findall(r"listen\s+([^;]+);", low)
        plain80 = any(re.search(r"(^|\s|:)80(\s|$)", ls) and "ssl" not in ls for ls in listens)
        has_redirect = bool(re.search(r"return\s+30[12]\s+https|rewrite\s+[^;]*https", low))
        if plain80 and proxies_kc and not has_redirect:
            a.add("medium", "NGINX: nasłuch na HTTP bez przekierowania na HTTPS",
                  detail=f"{base}: jest listen 80 bez return 301 na https — ruch do Keycloaka może iść po HTTP.",
                  where=base, rec="Przekieruj cały ruch 80 → 443 (return 301 https://$host$request_uri).",
                  ref="Server Administration Guide, 17.8")


def audit_user_token(a):
    """Analiza tokenu zwykłego użytkownika (--user/--user-pass)."""
    if not a.args.user:
        return
    realm = a.args.user_realm or next(iter(a.realms), "master")
    client = (a.args.client_id or ["account"])[0]
    r, j = get_token(a, realm, client, a.args.user, a.args.user_pass or "")
    if not j.get("access_token"):
        a.add("info", "Logowanie użytkownika nieudane",
              detail=f"Nie uzyskano tokenu dla '{a.args.user}'@{realm} (klient {client}): "
                     f"{j.get('error_description') or j.get('error') or r.status}.",
              rec="Sprawdź dane i czy klient ma Direct Access Grants.")
        return
    parts = j["access_token"].split(".")
    if len(parts) != 3:
        return
    payload = b64url_json(parts[1])
    iat, exp = payload.get("iat"), payload.get("exp")
    life = (exp - iat) if (iat and exp) else None
    roles = (payload.get("realm_access", {}) or {}).get("roles", [])
    a.add("info", "Token użytkownika — analiza",
          detail=f"Realm '{realm}', user '{a.args.user}': lifespan={life}s, "
                 f"aud={payload.get('aud')}, role={roles[:10]}, scope='{payload.get('scope','')}'.",
          evidence=f"azp={payload.get('azp')} typ={payload.get('typ')}", where=realm)
    if life and life > 900:
        a.add("low", "Długi czas życia access tokenu (z realnego tokenu)",
              detail=f"Token użytkownika żyje {life}s (>15 min).", where=realm,
              rec="Skróć accessTokenLifespan.", ref="Server Administration Guide, 17.13")
    admin_roles = [r for r in roles if r in ("admin", "realm-admin", "create-realm")]
    if admin_roles:
        a.add("medium", "Zwykłe konto ma role administracyjne",
              detail=f"Realm '{realm}': '{a.args.user}' posiada role {admin_roles}.", where=realm,
              rec="Zweryfikuj zasadność; stosuj zasadę najmniejszych uprawnień.")


# ─────────────────────────── raport ───────────────────────────

C = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[96m", "info": "\033[90m",
     "reset": "\033[0m", "bold": "\033[1m", "grey": "\033[90m"}


def no_color():
    for k in C:
        C[k] = ""


def print_report(a):
    fs = sorted(a.findings, key=lambda f: -SEV[f.sev])
    counts = {s: sum(1 for f in fs if f.sev == s) for s in SEV}
    scope = f"{a.base}{a.prefix or ''}" if a.base_target else "przegląd offline (pliki)"
    print(f"\n{C['bold']}╔══ Keycloak Audit — {scope}{C['reset']}")
    if a.base_target:
        print(f"║ Realmy wykryte: {', '.join(a.realms) or '(brak — podaj --realm)'}")
    if a.info.get("server_header"):
        print(f"║ Server: {a.info['server_header']}")
    print(f"║ Znaleziska: "
          f"{C['high']}{counts['high']} wysokie{C['reset']}, "
          f"{C['medium']}{counts['medium']} średnie{C['reset']}, "
          f"{C['low']}{counts['low']} niskie{C['reset']}, "
          f"{counts['info']} info")
    print("╚" + "═" * 50)
    for f in fs:
        c = C[f.sev]
        loc = f" [{f.where}]" if f.where else ""
        print(f"\n{c}● {SEV_PL[f.sev]:7}{C['reset']} {C['bold']}{f.title}{C['reset']}{loc}")
        if f.detail:
            print(f"  {f.detail}")
        if f.evidence:
            print(f"  {C['grey']}dowód:{C['reset']} {f.evidence}")
        if f.rec:
            print(f"  {C['grey']}zalecenie:{C['reset']} {f.rec}")
        if f.ref:
            print(f"  {C['grey']}ref:{C['reset']} {f.ref}")
    print()


def write_outputs(a, outdir):
    os.makedirs(outdir, exist_ok=True)
    data = {
        "target": a.base + (a.prefix or ""),
        "version": __version__,
        "realms": list(a.realms),
        "server_header": a.info.get("server_header", ""),
        "findings": [f.as_dict() for f in sorted(a.findings, key=lambda f: -SEV[f.sev])],
    }
    if a.args.json:
        with open(os.path.join(outdir, "keycloak_audit.json"), "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
    with open(os.path.join(outdir, "keycloak_audit.csv"), "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["severity", "realm", "title", "detail", "evidence", "recommendation", "reference"])
        for f in sorted(a.findings, key=lambda f: -SEV[f.sev]):
            w.writerow([SEV_PL[f.sev], f.where, f.title, f.detail, f.evidence, f.rec, f.ref])
    if a.args.html:
        write_html(a, os.path.join(outdir, "keycloak_audit.html"))


def write_html(a, path):
    esc = lambda s: (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    colors = {"high": "#ef4444", "medium": "#f59e0b", "low": "#06b6d4", "info": "#94a3b8"}
    rows = ""
    for f in sorted(a.findings, key=lambda f: -SEV[f.sev]):
        rows += f"""<div class="f" style="border-left-color:{colors[f.sev]}">
<div class="h"><span class="sev" style="background:{colors[f.sev]}">{SEV_PL[f.sev]}</span>
<b>{esc(f.title)}</b>{f' <span class="loc">{esc(f.where)}</span>' if f.where else ''}</div>
{f'<p>{esc(f.detail)}</p>' if f.detail else ''}
{f'<p class="m">dowód: <code>{esc(f.evidence)}</code></p>' if f.evidence else ''}
{f'<p class="m">zalecenie: {esc(f.rec)}</p>' if f.rec else ''}
{f'<p class="r">{esc(f.ref)}</p>' if f.ref else ''}</div>"""
    html = f"""<!doctype html><html lang="pl"><head><meta charset="utf-8">
<title>Keycloak Audit — {esc(a.base)}</title><style>
body{{font:14px/1.6 system-ui,sans-serif;max-width:900px;margin:30px auto;padding:0 20px;color:#1e293b}}
h1{{font-size:20px}} .meta{{color:#64748b;margin-bottom:20px}}
.f{{border:1px solid #e2e8f0;border-left-width:4px;border-radius:8px;padding:12px 16px;margin:12px 0}}
.h{{display:flex;gap:8px;align-items:center}} .sev{{color:#fff;font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px}}
.loc{{color:#64748b;font-size:12px}} .m{{color:#475569;font-size:13px}} .r{{color:#94a3b8;font-size:12px}}
code{{background:#f1f5f9;padding:1px 5px;border-radius:4px;word-break:break-all}} p{{margin:6px 0}}</style></head>
<body><h1>Keycloak Audit</h1>
<div class="meta">Cel: <b>{esc(a.base + (a.prefix or ''))}</b> · Realmy: {esc(', '.join(a.realms) or '—')} · {time.strftime('%Y-%m-%d %H:%M')}</div>
{rows or '<p>Brak znalezisk.</p>'}
<p class="r">Wygenerowano przez keycloak-audit {__version__}. Tylko do autoryzowanych testów.</p>
</body></html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html)


# ─────────────────────────── main ───────────────────────────

LEVELS = {"passive": 1, "safe": 2, "active": 3, "aggressive": 4}


def run_audit(a):
    lvl = LEVELS.get(a.args.level, 1)
    # tryb offline — przegląd plików (działa bez celu)
    if a.args.realm_export:
        audit_realm_export(a, a.args.realm_export)
    if a.args.nginx:
        audit_nginx(a, a.args.nginx)
    if not a.base_target:
        return  # sam przegląd plików, bez skanu sieciowego
    if not detect_prefix_and_realms(a):
        check_reachable(a)
        if not a.realms:
            a.add("info", "Nie wykryto żadnego realmu Keycloak",
                  detail=f"Pod {a.base} (prefiks / i /auth) nie znaleziono działającego discovery. "
                         "Podaj nazwy realmów przez --realm, jeśli znasz je z innego źródła.",
                  rec="Przykład: --realm nazwa_realmu")
            # tryb uwierzytelniony może jeszcze zadziałać, jeśli podano realm admina
            if a.args.admin_user and a.args.admin_realm:
                audit_admin_api(a)
            return
    check_reachable(a)
    # poziom 1: pasywny
    check_discovery(a)
    check_security_headers(a)
    check_admin_console(a)
    check_mgmt_endpoints(a)
    check_hostname_debug(a)
    check_registration_and_account(a)
    check_wellknown_variants(a)
    check_bruteforce_note(a)
    # poziom 2: safe-active
    if lvl >= 2:
        active_redirect_uri(a)
        active_direct_grant(a)
    # poziom 3: active
    if lvl >= 3:
        check_anon_admin_rest(a)
        check_default_creds(a)
        check_cors(a)
        check_user_enum(a)
    # poziom 4: aggressive
    if lvl >= 4:
        brute_force(a)
    # tryby uwierzytelnione (niezależne od poziomu — wymagają danych logowania)
    if a.args.admin_user or a.info.get("creds"):
        audit_admin_api(a)
    if a.args.user:
        audit_user_token(a)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Audytor konfiguracji bezpieczeństwa Keycloak / Red Hat build of Keycloak.",
        epilog="Tylko do autoryzowanych testów. Skanuj wyłącznie serwery objęte zleceniem.")
    ap.add_argument("target", nargs="?", help="bazowy URL serwera, np. https://sso.klient.pl "
                    "(opcjonalny, gdy robisz tylko przegląd plików)")
    ap.add_argument("--realm-export", action="append", metavar="PLIK",
                    help="przegląd offline eksportu realmu Keycloak (JSON); można wielokrotnie")
    ap.add_argument("--nginx", action="append", metavar="PLIK/KAT",
                    help="przegląd offline konfiguracji NGINX (plik lub katalog); można wielokrotnie")
    ap.add_argument("-r", "--realm", action="append", help="nazwa realmu (można podać wielokrotnie)")
    ap.add_argument("-c", "--client-id", action="append", help="dodatkowy client_id do testów (wielokrotnie)")
    ap.add_argument("-L", "--level", choices=list(LEVELS), default="passive",
                    help="poziom intensywności: passive (domyślnie), safe, active, aggressive")
    ap.add_argument("--active", action="store_true", help="skrót dla --level safe (zgodność wstecz)")
    ap.add_argument("--test-user", help="nazwa nieistniejącego konta do testu direct grant (domyślnie losowa)")
    ap.add_argument("--enum-user", help="istniejące konto do testu enumeracji (poziom active)")
    # tryb uwierzytelniony — admin
    ap.add_argument("--admin-user", help="login administratora do audytu przez Admin REST API")
    ap.add_argument("--admin-pass", help="hasło administratora")
    ap.add_argument("--admin-realm", default="master", help="realm logowania admina (domyślnie master)")
    ap.add_argument("--admin-client", default="admin-cli", help="client_id logowania admina (domyślnie admin-cli)")
    ap.add_argument("--admin-secret", help="client secret, jeśli klient admina jest poufny")
    # tryb uwierzytelniony — zwykły użytkownik
    ap.add_argument("--user", help="login zwykłego użytkownika (analiza wydanego tokenu)")
    ap.add_argument("--user-pass", help="hasło użytkownika")
    ap.add_argument("--user-realm", help="realm użytkownika (domyślnie pierwszy wykryty)")
    # aggressive / brute force
    ap.add_argument("--confirm-intrusive", action="store_true",
                    help="POTWIERDZENIE dla testów mogących blokować konta (wymagane na poziomie aggressive)")
    ap.add_argument("--users-file", help="plik z loginami do brute force (jeden na wiersz)")
    ap.add_argument("--passwords-file", help="plik z hasłami do brute force (jeden na wiersz)")
    ap.add_argument("--delay", type=float, default=0.0, help="odstęp między próbami logowania (s)")
    ap.add_argument("--max-attempts", type=int, default=5, help="maks. haseł na konto przy brute force (domyślnie 5)")
    ap.add_argument("--quiet-mfa", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--insecure", action="store_true", help="nie weryfikuj certyfikatu TLS (self-signed)")
    ap.add_argument("--proxy", help="proxy HTTP(S), np. http://127.0.0.1:8080 (Burp)")
    ap.add_argument("--timeout", type=int, default=12, help="timeout żądania w sekundach (domyślnie 12)")
    ap.add_argument("-o", "--outdir", help="katalog na raport (CSV zawsze; --json/--html dodatkowo)")
    ap.add_argument("--json", action="store_true", help="zapisz raport JSON")
    ap.add_argument("--html", action="store_true", help="zapisz raport HTML")
    ap.add_argument("--no-color", action="store_true", help="bez kolorów w terminalu")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args(argv)

    if args.no_color or not sys.stdout.isatty():
        no_color()
    # --active to skrót dla poziomu safe
    if args.active and args.level == "passive":
        args.level = "safe"
    if args.level == "aggressive" and not args.confirm_intrusive:
        print(f"{C['medium']}[!] Poziom 'aggressive' obejmuje brute force, który może zablokować konta. "
              f"Dodaj --confirm-intrusive, aby go uruchomić (reszta poziomu wykona się mimo to).{C['reset']}",
              file=sys.stderr)
    offline = bool(args.realm_export or args.nginx)
    if not args.target and not offline:
        ap.error("podaj URL celu albo pliki do przeglądu (--realm-export / --nginx)")
    target = args.target
    if target and not re.match(r"^https?://", target):
        target = "https://" + target

    http = Http(timeout=args.timeout, insecure=args.insecure, proxy=args.proxy)
    a = Audit(target, http, args)
    authn = []
    if args.admin_user:
        authn.append("admin")
    if args.user:
        authn.append("user")
    mode = f"poziom: {args.level}" if target else "przegląd offline"
    if offline and target:
        mode += " + pliki"
    print(f"{C['grey']}[*] Audyt {target or '(pliki)'} … ({mode}"
          f"{', uwierzytelniony: ' + '+'.join(authn) if authn else ''}){C['reset']}", file=sys.stderr)
    run_audit(a)
    print_report(a)
    if args.outdir:
        write_outputs(a, args.outdir)
        print(f"{C['grey']}[*] Raport zapisany w: {args.outdir}/{C['reset']}", file=sys.stderr)
    return 0 if not any(f.sev in ("high", "medium") for f in a.findings) else 2


if __name__ == "__main__":
    sys.exit(main())
