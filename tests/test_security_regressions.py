from sec_signed_urls.core import sign_url, verify_url


def test_query_param_tampering_is_rejected():
    secret = "test-secret"
    url = sign_url(secret, "GET", "https://example.com/dl?file=a.pdf", 2000, scope="read")
    assert verify_url(secret, "GET", url, scope="read", now=1000).ok is True

    tampered = url.replace("file=a.pdf", "file=secret.pdf")
    assert verify_url(secret, "GET", tampered, scope="read", now=1000).ok is False

    injected = url + "&admin=1"
    assert verify_url(secret, "GET", injected, scope="read", now=1000).ok is False


def test_host_and_scheme_tampering_is_rejected():
    secret = "test-secret"
    url = sign_url(secret, "GET", "https://app-a.example/file", 2000)
    other_host = url.replace("app-a.example", "app-b.example")
    other_scheme = url.replace("https://", "http://", 1)

    assert verify_url(secret, "GET", other_host, now=1000).ok is False
    assert verify_url(secret, "GET", other_scheme, now=1000).ok is False


def test_duplicate_reserved_params_rejected():
    secret = "test-secret"
    url = sign_url(secret, "GET", "https://example.com/file", 2000)
    polluted = url + "&expires=999999"
    assert verify_url(secret, "GET", polluted, now=1000).ok is False
