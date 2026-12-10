# keycloak-audit

Audytor konfiguracji bezpieczeństwa **Keycloak** / **Red Hat build of Keycloak** (wersje 17+ na Quarkusie, w tym 26.x). Jednym poleceniem wykrywa typowe błędy konfiguracji i generuje raport do przeglądu i do dokumentu z testu.

Czysty Python 3.8+, **bez zależności zewnętrznych** — działa od ręki na Kali Linux. Cztery poziomy intensywności plus tryb uwierzytelniony (Admin REST API), od pasywnego rozpoznania po pełny pentest. Dodatkowo **przegląd offline (whitebox)**: eksport realmu (JSON) i konfiguracja NGINX, bez dotykania serwera.

> ⚠️ Tylko do **autoryzowanych** testów bezpieczeństwa. Skanuj wyłącznie serwery objęte pisemnym zleceniem. Poziom `aggressive` może **zablokować konta** i wymaga świadomego potwierdzenia.

## Poziomy intensywności (`-L / --level`)

| Poziom | Co dochodzi | Ryzyko |
|---|---|---|
| `passive` (domyślny) | discovery, metadane OIDC, nagłówki, wystawione endpointy — same odczyty GET | brak |
| `safe` | + walidacja redirect_uri, wykrycie direct access grants (bez logowania) | minimalne |
| `active` | + domyślne/słabe dane logowania, CORS, enumeracja użytkowników, test anonimowego Admin REST | niskie (kilka prób logowania) |
| `aggressive` | + brute force / password spray | **może blokować konta** — wymaga `--confirm-intrusive` |

**Tryb uwierzytelniony** (niezależny od poziomu) daje największą głębię, bo czyta realną konfigurację:
- `--admin-user/--admin-pass` — audyt przez **Admin REST API** (read-only): brute force detection, Require SSL, polityka haseł, weryfikacja e-mail, rejestracja, lifespany tokenów oraz per-klient: implicit flow, direct grants, `redirect_uri`/Web Origins z wildcardami, konta serwisowe z Full Scope.
- `--user/--user-pass` — logowanie jako zwykły użytkownik i analiza wydanego **tokenu JWT** (lifespan, audience, role, nadmiarowe uprawnienia).

## Co sprawdza

Checki są oparte na dokumentacji Red Hat build of Keycloak 26.6 (Server Administration Guide, Server Configuration Guide). Każde znalezisko ma odwołanie do konkretnego rozdziału.

**Poziom `active` dokłada:** działające domyślne/słabe dane admina, odbicie Origin w CORS (zbyt szerokie Web Origins), enumerację użytkowników (z `--enum-user`) oraz test, czy Admin REST API nie jest anonimowe.

**Poziom `aggressive` dokłada:** password spray / brute force ze słowników (`--users-file`, `--passwords-file`), z odstępem (`--delay`), limitem prób na konto (`--max-attempts`), zatrzymaniem po sukcesie i wykrywaniem blokady konta.

**Tryb uwierzytelniony dokłada** (patrz tabela wyżej): realny odczyt konfiguracji realmów i klientów przez Admin REST API oraz analizę tokenu użytkownika.

**Pasywnie (domyślnie):**
- **Wykrycie realmów** — podane (`--realm`) i ze słownika typowych nazw, pod prefiksem `/` oraz `/auth` (legacy).
- **SSL/HTTPS** — issuer po `http://` (brak wymuszenia SSL; w Keycloak SSL nie jest włączone domyślnie).
- **Implicit flow** — przestarzały, tokeny w URL.
- **Direct Access Grants** (`grant_type=password`) — ułatwia brute force przez API.
- **PKCE** — brak metody `S256` w metadanych.
- **Otwarta dynamiczna rejestracja klientów** — endpoint rejestracji przyjmujący anonimowe żądania.
- **Clickjacking** — brak `X-Frame-Options` / CSP `frame-ancestors` (Keycloak domyślnie ustawia `SAMEORIGIN`).
- **HSTS, Referrer-Policy** — brak nagłówków transportowych.
- **Konsola administracyjna** (`/admin/`) dostępna z zewnątrz — dokumentacja zaleca jej nie wystawiać.
- **health / metrics** na porcie głównym (gdy `legacy-observability-interface=true`) oraz na porcie zarządzania 9000.
- **hostname-debug** (`/realms/{realm}/hostname-debug`) — domyślnie wyłączony, ujawnia konfigurację.
- **Samodzielna rejestracja użytkowników** — link rejestracji na stronie logowania.
- **Przypomnienie o brute force** — detekcja jest w Keycloak domyślnie wyłączona (nie da się tego bezpiecznie sprawdzić zdalnie bez blokowania kont).

**Aktywnie (`--active`, nadal bez logowania):**
- **Walidacja redirect_uri** — próba obcego `redirect_uri` dla typowych klientów (`account`, `security-admin-console`, `admin-cli`, `broker`…). Akceptacja = możliwy wyciek kodu/tokenu.
- **Direct Access Grants** — potwierdzenie, że endpoint tokenu realnie przyjmuje `grant_type=password` (test z celowo błędnymi danymi nieistniejącego konta, bez ryzyka blokady).

## Przegląd offline (whitebox, bez serwera)

Gdy klient dostarcza eksport realmu i pliki NGINX (bez haseł i kluczy) do przeglądu konfiguracji — URL celu nie jest potrzebny:

```bash
# sam eksport realmu
python3 keycloak_audit.py --realm-export realm-export.json

# eksport + konfiguracja NGINX, raport do pliku
python3 keycloak_audit.py --realm-export customers-realm.json --nginx /etc/nginx/conf.d -o raport --html
```

**Z eksportu realmu** czytane są m.in.: `bruteForceProtected`, `sslRequired`, `browserSecurityHeaders` (clickjacking, HSTS), `eventsEnabled`/`adminEventsEnabled`, `passwordPolicy`, `registrationAllowed`/`verifyEmail`, lifespany, a per-klient: implicit flow, direct grants, `redirectUris`/`webOrigins` z wildcardami, PKCE (`pkce.code.challenge.method`), konta serwisowe z Full Scope, obecność sekretów w eksporcie.

**Z NGINX** sprawdzane jest: proxowanie `/admin`, `/metrics`, `/realms/master/` bez `allow`/`deny`/auth, przestarzałe `ssl_protocols` (TLS 1.0/1.1), brak nagłówków `proxy_set_header` wymaganych przez Keycloak (X-Forwarded-*), `server_tokens on`, nasłuch na HTTP 80 bez przekierowania na HTTPS.

Tryb offline można łączyć ze skanem live (podaj i URL, i pliki).

## Instalacja (Kali)

Nic do instalowania — wystarczy Python 3, który jest w Kali domyślnie.

```bash
git clone https://github.com/kacperwaliczek/keycloak-audit.git
cd keycloak-audit
python3 keycloak_audit.py --help
```

Opcjonalnie dodaj do PATH:

```bash
chmod +x keycloak_audit.py
sudo ln -s "$PWD/keycloak_audit.py" /usr/local/bin/keycloak-audit
```

## Użycie

```bash
# szybki, pasywny skan
python3 keycloak_audit.py https://sso.klient.pl

# poziom active + konkretne realmy + enumeracja
python3 keycloak_audit.py https://sso.klient.pl -L active -r master -r customers --enum-user jan.kowalski

# pełny audyt uwierzytelniony (Admin REST API) + analiza tokenu usera
python3 keycloak_audit.py https://sso.klient.pl -L active \
    --admin-user admin --admin-pass '***' \
    --user jan.kowalski --user-pass '***'

# brute force (UWAGA: może blokować konta)
python3 keycloak_audit.py https://sso.klient.pl -L aggressive --confirm-intrusive \
    --users-file users.txt --passwords-file pass.txt --delay 1 --max-attempts 5

# przez Burpa, self-signed cert, raport do pliku
python3 keycloak_audit.py https://sso.klient.pl -L active --proxy http://127.0.0.1:8080 --insecure -o raport --json --html
```

| Opcja | Opis |
|---|---|
| `-L, --level` | `passive` (domyślnie), `safe`, `active`, `aggressive` |
| `-r, --realm NAZWA` | realm do sprawdzenia (wielokrotnie); bez tego słownik typowych nazw |
| `-c, --client-id ID` | dodatkowy `client_id` do testów (wielokrotnie) |
| `--enum-user KONTO` | istniejące konto do testu enumeracji (poziom active) |
| `--admin-user`, `--admin-pass` | logowanie admina do audytu przez Admin REST API |
| `--admin-realm`, `--admin-client`, `--admin-secret` | realm/klient/sekret logowania admina (domyślnie master / admin-cli) |
| `--user`, `--user-pass`, `--user-realm` | logowanie zwykłego użytkownika (analiza tokenu) |
| `--confirm-intrusive` | wymagane dla brute force (poziom aggressive) |
| `--users-file`, `--passwords-file` | słowniki do brute force (jeden wpis na wiersz) |
| `--delay N`, `--max-attempts N` | odstęp między próbami (s) i limit haseł na konto |
| `--proxy URL` | proxy HTTP(S), np. `http://127.0.0.1:8080` (Burp) |
| `--insecure` | nie weryfikuj certyfikatu TLS |
| `-o, --outdir KAT` | katalog na raport (CSV zawsze; `--json` / `--html` dodatkowo) |
| `--json`, `--html`, `--no-color` | formaty raportu / bez kolorów |

Kod wyjścia: `0` — brak znalezisk średnich/wysokich, `2` — są (przydatne w CI/skryptach).

## Ograniczenia

- **To nie skaner CVE.** Narzędzie sprawdza konfigurację, a nie konkretne wersje i luki. Wersję i znane CVE zweryfikuj osobno.
- **Brute force detection** jest domyślnie wyłączone w Keycloak, ale nie da się tego bezpiecznie potwierdzić zdalnie bez blokowania kont — dlatego jest tylko przypomnienie do ręcznego sprawdzenia.
- **TLS (szyfry, wersje, certyfikat)** — użyj dedykowanych narzędzi (testssl.sh, sslscan).
- Część ustawień (weryfikacja e-mail, polityka haseł, MFA, szczegóły klientów) wymaga dostępu administracyjnego i nie jest widoczna bez logowania.
- Testy aktywne wysyłają żądania do serwera celu — uruchamiaj je tylko w zakresie zlecenia.

## Zastrzeżenie prawne

Autor nie ponosi odpowiedzialności za użycie narzędzia niezgodne z prawem. Odpowiedzialność za legalność i zakres testów ponosi wyłącznie osoba korzystająca z narzędzia.

## Licencja

MIT, zobacz [LICENSE](LICENSE).
