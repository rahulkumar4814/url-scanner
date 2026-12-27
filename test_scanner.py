import pytest

from scanner import ScanError, analyze, fetch, is_public, parse_url


@pytest.mark.parametrize("address", [
    "127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1", "169.254.169.254",
    "0.0.0.0", "100.64.0.1", "::1", "fd00:ec2::254", "fe80::1", "::ffff:127.0.0.1",
])
def test_internal_addresses_blocked(address):
    assert not is_public(address)


def test_public_address_allowed():
    assert is_public("8.8.8.8")


@pytest.mark.parametrize("url", [
    "file:///etc/passwd", "ftp://example.com", "http://user:pass@example.com",
    "https://example.com:22",
])
def test_bad_urls_rejected(url):
    with pytest.raises(ScanError):
        parse_url(url)


@pytest.mark.parametrize("url", [
    "http://127.0.0.1", "http://localhost", "http://169.254.169.254/latest/meta-data/",
    "http://[::1]/", "http://2130706433/",
])
def test_ssrf_targets_rejected(url):
    with pytest.raises(ScanError):
        fetch(url)


def test_weak_site_has_findings():
    result = {"scheme": "http", "status": 200, "tls": None, "headers": [
        ("Server", "nginx/1.18.0"), ("Set-Cookie", "session=abc; Path=/")]}
    titles = " | ".join(f["title"] for f in analyze(result))
    assert "does not redirect" in titles
    assert "Cookie session lacks Secure, HttpOnly, SameSite" in titles
    assert "nginx/1.18.0" in titles


def test_hardened_site_is_clean():
    result = {"scheme": "https", "status": 200, "tls": None, "headers": [
        ("Strict-Transport-Security", "max-age=31536000"),
        ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
        ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer")]}
    assert analyze(result) == []
