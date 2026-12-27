"""Passive URL security checks: one GET request, no attack payloads."""
import http.client
import ipaddress
import socket
import ssl
import time
from urllib.parse import quote, urlsplit

TIMEOUT = 8
PORTS = {"http": 80, "https": 443}
NAT64 = ipaddress.ip_network("64:ff9b::/96")


class ScanError(Exception):
    pass


# ---------- Protection against SSRF ----------
def is_public(address):
    ip = ipaddress.ip_address(address)
    if ip.version == 6:
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip in NAT64 or ip.sixtofour:
            return False
    return ip.is_global and not ip.is_multicast


def resolve_public(host, port):
    """Resolve the name and refuse it if ANY address is internal."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise ScanError("Could not resolve that host name.")
    addresses = [info[4][0] for info in infos]
    if not addresses or not all(is_public(a) for a in addresses):
        raise ScanError("Internal or reserved addresses are not allowed.")
    return addresses[0]


def parse_url(url):
    url = url.strip()
    if len(url) > 2000:
        raise ScanError("URL is too long.")
    if "://" not in url:
        url = "https://" + url
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ScanError("That is not a valid URL.")
    if parts.scheme not in PORTS:
        raise ScanError("Only http and https are allowed.")
    if not parts.hostname:
        raise ScanError("The URL has no host name.")
    if parts.username or parts.password:
        raise ScanError("Do not put a user name or password in the URL.")
    if port not in (None, PORTS[parts.scheme]):
        raise ScanError("Only the standard ports 80 and 443 are allowed.")
    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
    if parts.query:
        path += "?" + quote(parts.query, safe="=&%:@!$'()*+,;/?-._~")
    return parts.scheme, parts.hostname, PORTS[parts.scheme], path


# ---------- One safe request ----------
def fetch(url):
    scheme, host, port, path = parse_url(url)
    address = resolve_public(host, port)
    tls = None
    sock = None
    try:
        # Connect to the address we checked, so DNS cannot change in between.
        sock = socket.create_connection((address, port), timeout=TIMEOUT)
        if scheme == "https":
            context = ssl.create_default_context()
            sock = context.wrap_socket(sock, server_hostname=host)
            tls = {"version": sock.version(), "expires": sock.getpeercert()["notAfter"]}
        conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
        conn.sock = sock
        header_host = f"[{host}]" if ":" in host else host.encode("idna").decode()
        conn.request("GET", path, headers={"Host": header_host, "User-Agent": "url-scanner-lab/1.0"})
        response = conn.getresponse()
        # Redirects are reported, never followed. The body is not read.
        return {"scheme": scheme, "status": response.status,
                "headers": response.getheaders(), "tls": tls}
    except ssl.SSLCertVerificationError as error:
        raise ScanError(f"HIGH: the TLS certificate is not trusted ({error.verify_message}).")
    except (OSError, http.client.HTTPException, ValueError):
        raise ScanError("Could not connect to the site.")
    finally:
        if sock:
            sock.close()


# ---------- Checks ----------
def analyze(result, now=None):
    findings = []

    def add(severity, title, fix):
        findings.append({"severity": severity, "title": title, "fix": fix})

    headers, cookies = {}, []
    for name, value in result["headers"]:
        name = name.lower()
        if name == "set-cookie":
            cookies.append(value)
        else:
            headers[name] = f"{headers[name]}, {value}" if name in headers else value

    https = result["scheme"] == "https"
    if not https:
        if not headers.get("location", "").lower().startswith("https://"):
            add("High", "HTTP does not redirect to HTTPS", "Redirect all HTTP traffic to HTTPS.")
    else:
        if "strict-transport-security" not in headers:
            add("Medium", "Missing Strict-Transport-Security", "Add: max-age=31536000; includeSubDomains")
        tls = result["tls"]
        if tls:
            days = int((ssl.cert_time_to_seconds(tls["expires"]) - (now or time.time())) // 86400)
            if days < 30:
                add("Medium", f"Certificate expires in {days} days", "Renew it and automate renewal.")

    csp = headers.get("content-security-policy", "").lower()
    if not csp:
        add("Medium", "Missing Content-Security-Policy", "Start with report-only mode, then enforce.")
    if "x-frame-options" not in headers and "frame-ancestors" not in csp:
        add("Medium", "Page can be framed (clickjacking)", "Add CSP frame-ancestors 'none' or 'self'.")
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        add("Low", "Missing X-Content-Type-Options", "Add: nosniff")
    if "referrer-policy" not in headers:
        add("Low", "Missing Referrer-Policy", "Add: strict-origin-when-cross-origin")

    for name in ("server", "x-powered-by"):
        value = headers.get(name, "")
        if any(c.isdigit() for c in value):
            add("Low", f"Version shown in {name}: {value[:80]}", "Hide version details.")

    for cookie in cookies:
        first, *attributes = cookie.split(";")
        cookie_name = first.split("=")[0].strip()[:60]
        flags = {a.split("=")[0].strip().lower() for a in attributes}
        missing = [label for label in ("Secure", "HttpOnly", "SameSite") if label.lower() not in flags]
        if missing:
            add("Medium", f"Cookie {cookie_name} lacks {', '.join(missing)}", "Set the flags on this cookie.")

    if headers.get("access-control-allow-origin") == "*":
        add("Info", "Any website can read this response (CORS *)", "Fine for public data only.")

    order = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
    return sorted(findings, key=lambda f: order[f["severity"]])
