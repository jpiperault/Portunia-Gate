#!/usr/bin/env python3
"""Essai du banc : une origine par interface web (A1, B7) et refus des envois croisés (B8).

À lancer sur le LXC du banc, à côté de recette.py et intrusion_lib.py. Le script règle un
domaine d'interfaces sur l'entrée interne (web.banc.test), parle au portail en donnant
lui-même l'en-tête Host, puis remet le réglage à vide."""
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, "/root")
import intrusion_lib as L  # noqa: E402
import recette as r  # noqa: E402

state = r.load_state()
step, http = L.step, L.http
PORTAL = L.PORTAL
DOMAIN = "web.banc.test"

seen = []
mode = {"cookies": []}


class Server(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        seen.append((self.command, self.path, {k.lower(): v for k, v in self.headers.items()}))
        body = json.dumps({"serveur": "banc-mechant", "chemin": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        for c in mode["cookies"]:
            self.send_header("Set-Cookie", c)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


server = HTTPServer(("127.0.0.1", 8098), Server)
threading.Thread(target=server.serve_forever, daemon=True).start()
r.gate("target", "add", "--host", "127.0.0.1", "--port", "8098", "--protocol", "http", "--mode", "enregistre", "--folder", "Banc", "banc-mechant", check=False)
r.gate("rule", "add", "--group", "banc-groupe", "--targets", "banc-mechant", "banc-mechant", check=False)
r.gate("portal", "set", "--internal-web-domain", DOMAIN)
print("domaine réglé, attente de la relecture de l'exposition (32 s)…", flush=True)
time.sleep(32)


def last():
    return seen[-1] if seen else ("", "", {})


def cookies(hdr):
    return hdr.get_all("Set-Cookie") or []


try:
    a = state["comptes"]["banc-user"]
    code, body, hdr = http("POST", PORTAL + "/api/connexion", {"login": "banc-user", "mot_de_passe": a["mot_de_passe"], "code": r.fresh_code(state, "banc-user"), "turnstile": ""},
                           headers={"X-Portunia-Gate": "portail"})
    portal_cookie = (cookies(hdr) or [""])[0].split(";")[0]
    step("connexion au portail", code == 200 and portal_cookie.startswith("portunia_gate_portail="), code)
    P = {"X-Portunia-Gate": "portail", "Cookie": portal_cookie}

    # 1. Ouverture : vers l'hôte de l'interface, avec un jeton, sans cookie d'interface.
    code, body, hdr = http("GET", PORTAL + "/web/banc-mechant", headers=P)
    to = hdr.get("Location") or ""
    step("ouverture : redirection vers l'hôte de l'interface", code == 302 and to.startswith("https://banc-mechant-") and f".{DOMAIN}:8446/.portunia-gate/entree?jeton=" in to, to[:90])
    step("ouverture : aucun cookie posé sur le portail", not cookies(hdr), cookies(hdr))
    host = to.split("//", 1)[1].split("/", 1)[0] if "//" in to else ""
    entry = "/" + to.split("//", 1)[1].split("/", 1)[1] if host else "/"

    def site(method, path, cookie=None, extra=None, form=None, at=None):
        h = {"Host": at or host}
        if cookie:
            h["Cookie"] = cookie
        h.update(extra or {})
        return http(method, PORTAL + path, headers=h, form=form)

    # 2. Entrée : le jeton devient la clé de cet hôte.
    code, body, hdr = site("GET", entry)
    key = next((c for c in cookies(hdr) if c.startswith("__Host-portunia_gate_web_cle=")), "")
    low = key.lower()
    step("entrée : clé posée sur l'hôte (__Host-, HttpOnly, Secure, Path=/)", code == 302 and hdr.get("Location") == "/" and "httponly" in low and "secure" in low and "path=/" in low and "domain=" not in low, (code, key[:40]))
    K = key.split(";")[0]
    code, body, hdr = site("GET", entry)
    step("entrée : jeton à usage unique", code == 401 and not cookies(hdr), code)

    # 3. Relais à la racine, sans cookie de la Gate vers le serveur.
    n = len(seen)
    code, body, hdr = site("GET", "/ui/page?x=1", K)
    m, path, h = last()
    step("relais : chemin à la racine de l'hôte", code == 200 and len(seen) == n + 1 and path == "/ui/page?x=1", (code, path))
    step("relais : aucun cookie de la Gate envoyé au serveur", "portunia_gate" not in (h.get("cookie") or "").lower(), h.get("cookie"))

    # 4. Rien du portail sur cet hôte.
    n = len(seen)
    code, body, hdr = site("GET", "/api/serveurs", portal_cookie, {"X-Portunia-Gate": "portail"})
    step("hôte d'interface : le cookie du portail n'y vaut rien", code == 401 and len(seen) == n, code)
    code, body, hdr = site("GET", "/api/serveurs", K + "; " + portal_cookie, {"X-Portunia-Gate": "portail"})
    step("hôte d'interface : /api/… va au serveur, jamais au portail", code == 200 and "banc-mechant" in body and last()[1] == "/api/serveurs", (code, body[:60]))
    code, body, hdr = site("GET", "/", None)
    step("hôte d'interface : sans clé, refus", code == 401, code)

    # 5. La clé d'une interface ne vaut pas sur l'hôte d'une autre.
    n = len(seen)
    code, body, hdr = site("GET", "/", K, at=f"banc-autre-deadbeef.{DOMAIN}:8446")
    step("clé refusée sur l'hôte d'une autre interface", code == 403 and len(seen) == n, code)
    code, body, hdr = http("GET", PORTAL + "/api/serveurs", headers={"X-Portunia-Gate": "portail", "Cookie": K})
    step("clé d'interface refusée par le portail", code in (401, 403), code)

    # 6. Le serveur ne pose aucun cookie de la Gate.
    mode["cookies"] = ["portunia_gate_portail=pirate; Path=/", "__Host-portunia_gate_web_cle=pirate; Path=/; Secure", "normal=1; Path=/; Domain=banc.test"]
    code, body, hdr = site("GET", "/", K)
    got = cookies(hdr)
    step("cookies de la Gate posés par le serveur : retirés", code == 200 and got == ["normal=1; Path=/"], got)
    mode["cookies"] = []

    # 7. Anciennes adresses sur l'origine du portail.
    n = len(seen)
    code, body, hdr = http("GET", PORTAL + "/web/banc-mechant/ui/", headers=P)
    step("portail : /web/<nom>/… renvoie à l'ouverture", code == 302 and hdr.get("Location") == "/web/banc-mechant" and len(seen) == n, (code, hdr.get("Location")))
    code, body, hdr = http("POST", PORTAL + "/web/banc-mechant/ui/", headers=P, form={"a": "1"})
    step("portail : écriture sous /web/<nom>/… refusée", code in (403, 404) and len(seen) == n, code)
    code, body, hdr = http("GET", PORTAL + "/chemin-absolu", headers={"Cookie": portal_cookie + "; portunia_gate_web=banc-mechant"})
    step("portail : plus de relais par le cookie d'interface", code == 404 and len(seen) == n, code)

    # 8. B8 : envois croisés.
    origin = "https://" + host
    n = len(seen)
    code, body, hdr = site("POST", "/config", K, {"Sec-Fetch-Site": "cross-site", "Origin": "https://pirate.example"}, form={"a": "1"})
    step("B8 : écriture venue d'un autre site refusée", code == 403 and len(seen) == n, code)
    code, body, hdr = site("POST", "/config", K, {"Sec-Fetch-Site": "same-site", "Origin": "https://autre-00000000." + DOMAIN}, form={"a": "1"})
    step("B8 : écriture venue d'un hôte voisin refusée", code == 403 and len(seen) == n, code)
    code, body, hdr = site("POST", "/config", K, {"Sec-Fetch-Site": "same-origin", "Origin": origin, "Referer": origin + "/ui/"}, form={"a": "1"})
    m, path, h = last()
    step("B8 : écriture de la page elle-même relayée, origine réécrite", code == 200 and m == "POST" and h.get("origin") == "http://127.0.0.1:8098" and h.get("referer") == "http://127.0.0.1:8098/ui/", (code, h.get("origin"), h.get("referer")))
    code, body, hdr = site("GET", "/image", K, {"Sec-Fetch-Site": "cross-site", "Origin": "https://pirate.example", "Referer": "https://pirate.example/x"})
    m, path, h = last()
    step("B8 : lecture croisée relayée avec sa vraie origine", code == 200 and h.get("origin") == "https://pirate.example" and h.get("referer") == "https://pirate.example/x", (code, h.get("origin")))

    # 9. La déconnexion du portail coupe l'interface.
    code, body, hdr = http("POST", PORTAL + "/api/deconnexion", {}, headers=P)
    n = len(seen)
    code2, body, hdr = site("GET", "/", K)
    step("déconnexion du portail : l'interface est coupée", code == 200 and code2 == 401 and len(seen) == n, (code, code2))
finally:
    r.gate("portal", "set", "--internal-web-domain", "", check=False)
    L.summary()
