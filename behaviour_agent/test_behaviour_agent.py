"""
Unit tests for Behaviour Analysis Agent (behaviour_agent/behaviour_agent.py).
Tests HTTP status detection, redirect chains, cross-domain redirects, hostname changes,
protocol downgrades, loops, hop limits, timeouts, connection errors, invalid URLs,
and private/local IP & DNS rebinding SSRF protections using mocked HTTP responses and DNS.
"""

import socket
from unittest.mock import MagicMock, patch
import pytest
import requests

from behaviour_agent.behaviour_agent import (
    analyze_behaviour,
    analyze_redirect_chain,
    is_safe_destination_host,
    is_private_or_local_host,
    is_private_ip,
    get_registered_domain,
)


def create_mock_response(status_code: int, url: str, location: str | None = None) -> requests.Response:
    """Helper to generate a mock HTTP response object."""
    resp = MagicMock(spec=requests.Response)
    resp.status_code = status_code
    resp.url = url
    resp.headers = {"Location": location} if location else {}
    return resp


# ---------------------------------------------------------------------------
# 1. HTTP Status & Basic Navigation
# ---------------------------------------------------------------------------

def test_single_page_no_redirect():
    """Test standard single URL that returns 200 OK directly without redirects."""
    mock_session = MagicMock(spec=requests.Session)
    mock_session.get.return_value = create_mock_response(200, "https://example.com/home")

    result = analyze_behaviour(
        url="https://example.com/home",
        session=mock_session
    )

    assert result["agent"] == "Behaviour Analysis Agent"
    assert result["original_url"] == "https://example.com/home"
    assert result["final_url"] == "https://example.com/home"
    assert result["redirect_count"] == 0
    assert len(result["redirect_chain"]) == 1
    assert result["redirect_chain"][0]["status_code"] == 200
    assert result["redirect_chain"][0]["hostname"] == "example.com"
    assert result["unique_domains"] == ["example.com"]
    assert result["domain_changes_count"] == 0
    assert result["has_cross_domain_redirect"] is False
    assert result["has_protocol_downgrade"] is False
    assert result["status"] == "completed"
    assert "not proof of phishing" in result["note"]


def test_terminal_http_error():
    """Test terminal 4xx / 5xx HTTP error statuses."""
    mock_session = MagicMock(spec=requests.Session)
    mock_session.get.return_value = create_mock_response(404, "https://example.com/notfound")

    result = analyze_behaviour(
        url="https://example.com/notfound",
        session=mock_session
    )

    finding_types = [f["type"] for f in result["findings"]]
    assert "http_error_response" in finding_types
    assert result["redirect_chain"][0]["status_code"] == 404


def test_terminal_http_server_error_500():
    """Test terminal 500 server error status detection."""
    mock_session = MagicMock(spec=requests.Session)
    mock_session.get.return_value = create_mock_response(500, "https://example.com/error")

    result = analyze_behaviour(
        url="https://example.com/error",
        session=mock_session
    )

    finding_types = [f["type"] for f in result["findings"]]
    assert "http_error_response" in finding_types
    assert result["redirect_chain"][0]["status_code"] == 500


# ---------------------------------------------------------------------------
# 2. Redirect Chain, Loop & Hop Limit Detection
# ---------------------------------------------------------------------------

def test_legitimate_redirect_chain():
    """Test standard canonical redirect (HTTP -> HTTPS -> login) on the same domain."""
    mock_session = MagicMock(spec=requests.Session)
    mock_session.get.side_effect = [
        create_mock_response(301, "http://example.com", "https://example.com"),
        create_mock_response(302, "https://example.com", "https://example.com/login"),
        create_mock_response(200, "https://example.com/login")
    ]

    result = analyze_behaviour(
        url="http://example.com",
        session=mock_session
    )

    assert result["redirect_count"] == 2
    assert len(result["redirect_chain"]) == 3
    assert result["final_url"] == "https://example.com/login"
    assert result["unique_domains"] == ["example.com"]
    assert result["domain_changes_count"] == 0
    assert result["has_cross_domain_redirect"] is False
    assert result["status"] == "completed"


def test_redirect_loop_detection():
    """Test circular redirect loop (URL A -> URL B -> URL A) terminates safely."""
    mock_session = MagicMock(spec=requests.Session)
    mock_session.get.side_effect = [
        create_mock_response(302, "https://loop.example/step1", "https://loop.example/step2"),
        create_mock_response(302, "https://loop.example/step2", "https://loop.example/step1"),
    ]

    result = analyze_behaviour(
        url="https://loop.example/step1",
        session=mock_session,
        max_redirects=10
    )

    assert result["status"] == "redirect_loop"
    finding_types = [f["type"] for f in result["findings"]]
    assert "redirect_loop" in finding_types


def test_max_redirects_exceeded():
    """Test exceeding the maximum allowed redirect hops threshold."""
    mock_session = MagicMock(spec=requests.Session)
    mock_session.get.side_effect = [
        create_mock_response(302, f"https://chain.example/hop{i}", f"https://chain.example/hop{i+1}")
        for i in range(10)
    ]

    result = analyze_behaviour(
        url="https://chain.example/hop0",
        session=mock_session,
        max_redirects=3
    )

    assert result["status"] == "max_redirects_exceeded"
    assert len(result["redirect_chain"]) == 3
    finding_types = [f["type"] for f in result["findings"]]
    assert "max_redirects_exceeded" in finding_types


def test_unusually_long_chain():
    """Test that a chain with 3 or more redirects generates the unusually_long_chain finding."""
    mock_session = MagicMock(spec=requests.Session)
    mock_session.get.side_effect = [
        create_mock_response(302, "https://chain.example/hop1", "https://chain.example/hop2"),
        create_mock_response(302, "https://chain.example/hop2", "https://chain.example/hop3"),
        create_mock_response(302, "https://chain.example/hop3", "https://chain.example/hop4"),
        create_mock_response(200, "https://chain.example/hop4"),
    ]

    result = analyze_behaviour(
        url="https://chain.example/hop1",
        session=mock_session,
        max_redirects=5
    )

    assert result["status"] == "completed"
    assert result["redirect_count"] == 3
    finding_types = [f["type"] for f in result["findings"]]
    assert "unusually_long_chain" in finding_types


def test_analyze_redirect_chain_offline():
    """Test offline analysis of pre-recorded redirect chains."""
    pre_recorded = [
        {"hop": 1, "url": "https://a.example/1", "status_code": 302, "hostname": "a.example"},
        {"hop": 2, "url": "https://b.example/2", "status_code": 302, "hostname": "b.example"},
        {"hop": 3, "url": "http://c.example/3", "status_code": 200, "hostname": "c.example"}
    ]

    result = analyze_redirect_chain("https://a.example/1", pre_recorded)

    assert result["redirect_count"] == 2
    assert result["has_cross_domain_redirect"] is True
    assert result["has_protocol_downgrade"] is True
    assert len(result["unique_domains"]) == 3


# ---------------------------------------------------------------------------
# 3. Cross-Domain Redirects & Hostname Changes
# ---------------------------------------------------------------------------

def test_cross_domain_redirect():
    """Test redirect from a shortener/affiliate domain to another target domain."""
    mock_session = MagicMock(spec=requests.Session)
    mock_session.get.side_effect = [
        create_mock_response(302, "https://short.example/xyz", "https://target-portal.example/welcome"),
        create_mock_response(200, "https://target-portal.example/welcome")
    ]

    result = analyze_behaviour(
        url="https://short.example/xyz",
        session=mock_session
    )

    assert result["redirect_count"] == 1
    assert result["has_cross_domain_redirect"] is True
    assert result["domain_changes_count"] == 1
    assert result["unique_domains"] == ["short.example", "target-portal.example"]
    assert result["domain_changes"][0]["from"] == "short.example"
    assert result["domain_changes"][0]["to"] == "target-portal.example"

    finding_types = [f["type"] for f in result["findings"]]
    assert "cross_domain_redirects" in finding_types


def test_google_to_www_google_not_cross_domain():
    """
    Test redirect from google.com to www.google.com.
    Must be treated as a hostname/subdomain change within the same registered domain,
    NOT as a cross-domain redirect.
    """
    mock_session = MagicMock(spec=requests.Session)
    mock_session.get.side_effect = [
        create_mock_response(301, "https://google.com", "https://www.google.com/"),
        create_mock_response(200, "https://www.google.com/")
    ]

    result = analyze_behaviour(
        url="https://google.com",
        session=mock_session
    )

    assert result["redirect_count"] == 1
    assert result["has_cross_domain_redirect"] is False
    assert result["domain_changes_count"] == 0
    assert result["domain_changes"] == []
    assert result["unique_domains"] == ["google.com"]

    assert result["has_hostname_change"] is True
    assert result["hostname_changes_count"] == 1
    assert result["unique_hostnames"] == ["google.com", "www.google.com"]
    assert result["hostname_changes"][0]["from"] == "google.com"
    assert result["hostname_changes"][0]["to"] == "www.google.com"
    assert result["hostname_changes"][0]["same_registered_domain"] is True

    finding_types = [f["type"] for f in result["findings"]]
    assert "cross_domain_redirects" not in finding_types
    assert "subdomain_redirect" in finding_types


def test_example_to_another_site_cross_domain():
    """Test genuine registered-domain change: example.com -> another-site.com."""
    mock_session = MagicMock(spec=requests.Session)
    mock_session.get.side_effect = [
        create_mock_response(302, "https://example.com", "https://another-site.com/landing"),
        create_mock_response(200, "https://another-site.com/landing")
    ]

    result = analyze_behaviour(
        url="https://example.com",
        session=mock_session
    )

    assert result["redirect_count"] == 1
    assert result["has_cross_domain_redirect"] is True
    assert result["domain_changes_count"] == 1
    assert result["domain_changes"][0]["from"] == "example.com"
    assert result["domain_changes"][0]["to"] == "another-site.com"
    assert result["unique_domains"] == ["example.com", "another-site.com"]
    assert result["has_hostname_change"] is True

    finding_types = [f["type"] for f in result["findings"]]
    assert "cross_domain_redirects" in finding_types


def test_example_to_same_domain_path():
    """Test internal path redirect on the same domain and hostname."""
    mock_session = MagicMock(spec=requests.Session)
    mock_session.get.side_effect = [
        create_mock_response(301, "https://example.com", "https://example.com/page"),
        create_mock_response(200, "https://example.com/page")
    ]

    result = analyze_behaviour(
        url="https://example.com",
        session=mock_session
    )

    assert result["redirect_count"] == 1
    assert result["has_cross_domain_redirect"] is False
    assert result["domain_changes_count"] == 0
    assert result["domain_changes"] == []
    assert result["has_hostname_change"] is False
    assert result["hostname_changes_count"] == 0
    assert result["hostname_changes"] == []
    assert result["unique_domains"] == ["example.com"]
    assert result["unique_hostnames"] == ["example.com"]

    finding_types = [f["type"] for f in result["findings"]]
    assert "cross_domain_redirects" not in finding_types
    assert "subdomain_redirect" not in finding_types


def test_get_registered_domain_psl():
    """Verify get_registered_domain extracts correct eTLD+1 across hostnames and IPs."""
    assert get_registered_domain("google.com") == "google.com"
    assert get_registered_domain("www.google.com") == "google.com"
    assert get_registered_domain("mail.google.com") == "google.com"
    assert get_registered_domain("another-site.com") == "another-site.com"
    assert get_registered_domain("sub.example.co.uk") == "example.co.uk"
    assert get_registered_domain("short.example") == "short.example"
    assert get_registered_domain("127.0.0.1") == "127.0.0.1"
    assert get_registered_domain("localhost") == "localhost"
    assert get_registered_domain("") == ""


def test_raw_public_ip_final_destination():
    """Test identification of raw public IP addresses as final destinations."""
    mock_session = MagicMock(spec=requests.Session)
    mock_session.get.side_effect = [
        create_mock_response(302, "https://link.example/target", "http://198.51.100.25/login"),
        create_mock_response(200, "http://198.51.100.25/login")
    ]

    result = analyze_behaviour(
        url="https://link.example/target",
        session=mock_session
    )

    finding_types = [f["type"] for f in result["findings"]]
    assert "ip_hostname_destination" in finding_types


# ---------------------------------------------------------------------------
# 4. Protocol Downgrade Detection
# ---------------------------------------------------------------------------

def test_protocol_downgrade():
    """Test detection of navigation downgrading from secure HTTPS to unencrypted HTTP."""
    mock_session = MagicMock(spec=requests.Session)
    mock_session.get.side_effect = [
        create_mock_response(302, "https://secure.example/auth", "http://insecure.example/auth"),
        create_mock_response(200, "http://insecure.example/auth")
    ]

    result = analyze_behaviour(
        url="https://secure.example/auth",
        session=mock_session
    )

    assert result["has_protocol_downgrade"] is True
    finding_types = [f["type"] for f in result["findings"]]
    assert "protocol_downgrade" in finding_types


def test_https_to_http_protocol_downgrade_explicit():
    """Test HTTPS -> HTTP protocol downgrade detection on same domain."""
    mock_session = MagicMock(spec=requests.Session)
    mock_session.get.side_effect = [
        create_mock_response(302, "https://example.com/secure", "http://example.com/insecure"),
        create_mock_response(200, "http://example.com/insecure")
    ]

    result = analyze_behaviour(
        url="https://example.com/secure",
        session=mock_session
    )

    assert result["has_protocol_downgrade"] is True
    assert result["redirect_count"] == 1
    assert result["has_cross_domain_redirect"] is False

    finding_types = [f["type"] for f in result["findings"]]
    assert "protocol_downgrade" in finding_types


# ---------------------------------------------------------------------------
# 5. Private / Local IP Blocking & SSRF Protections
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("private_ip", [
    "192.168.1.1",
    "192.168.0.254",
    "10.0.0.1",
    "10.254.0.1",
    "172.16.0.1",
    "172.31.255.254",
    "169.254.169.254",  # Cloud metadata service
    "0.0.0.0",
    "127.0.0.1",
    "127.0.0.2",
    "127.1",            # Abbreviated IPv4
    "0177.0.0.1",       # Octal IPv4
])
def test_private_ipv4_blocked_behaviour_agent(private_ip):
    """Verify Behaviour Analysis Agent blocks private IPv4 destinations before HTTP dispatch."""
    mock_session = MagicMock(spec=requests.Session)
    target_url = f"http://{private_ip}:8080/setup"

    result = analyze_behaviour(url=target_url, session=mock_session, allow_private_ips=False)

    assert result["status"] == "blocked_private_address"
    assert "private" in result["error_detail"].lower() or "blocked" in result["error_detail"].lower()
    mock_session.get.assert_not_called()


@pytest.mark.parametrize("loopback_host", [
    "::1",
    "[::1]",
    "::ffff:127.0.0.1",
    "[::ffff:127.0.0.1]",
])
def test_ipv6_loopback_blocked(loopback_host):
    """Verify IPv6 loopback addresses are blocked before HTTP requests."""
    mock_session = MagicMock(spec=requests.Session)
    target_url = f"http://{loopback_host}:8080/debug"

    result = analyze_behaviour(url=target_url, session=mock_session, allow_private_ips=False)
    assert result["status"] == "blocked_private_address"
    mock_session.get.assert_not_called()


@pytest.mark.parametrize("ipv6_local", [
    "fe80::1",
    "[fe80::1]",
    "fe80::200:5aee:feaa:20a2",
    "fc00::1",
    "[fc00::1]",
    "fd00::1",
    "[fd00::1]",
    "fd12:3456:789a::1",
    "::",
    "[::]",
    "::ffff:192.168.1.1",
    "::ffff:10.0.0.1",
])
def test_ipv6_private_local_blocked(ipv6_local):
    """Verify IPv6 link-local, ULA, unspecified, and mapped private IPs are blocked."""
    mock_session = MagicMock(spec=requests.Session)
    target_url = f"http://{ipv6_local}/status"

    result = analyze_behaviour(url=target_url, session=mock_session, allow_private_ips=False)
    assert result["status"] == "blocked_private_address"
    mock_session.get.assert_not_called()


def test_ssrf_blocked_private_initial_hostnames():
    """Test that local/internal hostnames are blocked before making any HTTP request."""
    mock_session = MagicMock(spec=requests.Session)
    private_urls = [
        "http://localhost:5000/api",
        "http://localhost.localdomain/api",
        "http://internal.service.local/status",
        "http://backend.internal/info",
    ]
    for p_url in private_urls:
        result = analyze_behaviour(url=p_url, session=mock_session)
        assert result["status"] == "blocked_private_address"
        finding_types = [f["type"] for f in result["findings"]]
        assert "blocked_private_address" in finding_types
        mock_session.get.assert_not_called()


@pytest.mark.parametrize("private_dest", [
    "http://192.168.1.1/setup",
    "http://10.0.0.1/admin",
    "http://172.16.0.1/portal",
    "http://169.254.169.254/latest/meta-data",
    "http://[fd00::1]/internal",
    "http://[fe80::1]/api",
])
def test_public_redirect_to_private_ip_blocked(private_dest):
    """When a public URL redirects to a private IP, halt at the redirect hop without requesting it."""
    mock_session = MagicMock(spec=requests.Session)
    public_url = "https://public-service.example/redirect"
    mock_session.get.side_effect = [create_mock_response(302, public_url, private_dest)]

    res = analyze_behaviour(url=public_url, session=mock_session, allow_private_ips=False)

    assert res["status"] == "blocked_private_address"
    assert len(res["redirect_chain"]) == 2
    assert res["redirect_chain"][0]["url"] == public_url
    assert res["redirect_chain"][1]["blocked"] is True
    assert mock_session.get.call_count == 1


@pytest.mark.parametrize("localhost_dest", [
    "http://localhost:8000/callback",
    "http://127.0.0.1:3000/secret",
    "http://127.0.0.2:5000/console",
    "http://[::1]:9000/oauth",
    "http://localhost.localdomain/api",
])
def test_public_redirect_to_localhost_blocked(localhost_dest):
    """Verify redirects from public sites to localhost / loopback variants are blocked."""
    mock_session = MagicMock(spec=requests.Session)
    public_url = "https://auth-hub.example/login"
    mock_session.get.side_effect = [create_mock_response(302, public_url, localhost_dest)]

    res = analyze_behaviour(url=public_url, session=mock_session, allow_private_ips=False)

    assert res["status"] == "blocked_private_address"
    assert len(res["redirect_chain"]) == 2
    assert res["redirect_chain"][1]["blocked"] is True
    assert mock_session.get.call_count == 1


def test_dns_resolution_to_private_ip_initial_url():
    """A domain whose DNS A record resolves to a private IP must be blocked before HTTP request."""
    mock_session = MagicMock(spec=requests.Session)
    fake_host = "spoofed-intranet.example"
    fake_url = f"https://{fake_host}/login"

    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host == fake_host:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.50", 0))]
        raise socket.gaierror(11001, "getaddrinfo failed")

    with patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
        res = analyze_behaviour(url=fake_url, session=mock_session, allow_private_ips=False)
        assert res["status"] == "blocked_private_address"
        mock_session.get.assert_not_called()


def test_dns_resolution_to_ipv6_loopback():
    """A domain resolving to IPv6 loopback (::1) must be blocked before request."""
    mock_session = MagicMock(spec=requests.Session)
    fake_host = "local-v6-tunnel.example"
    fake_url = f"https://{fake_host}/api"

    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host == fake_host:
            return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 0, 0, 0))]
        raise socket.gaierror(11001, "getaddrinfo failed")

    with patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
        res = analyze_behaviour(url=fake_url, session=mock_session, allow_private_ips=False)
        assert res["status"] == "blocked_private_address"
        mock_session.get.assert_not_called()


def test_dns_rebinding_mixed_records_blocked():
    """If DNS returns both public and private IP records, block the destination."""
    fake_host = "rebind-trick.example"

    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host == fake_host:
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
            ]
        raise socket.gaierror(11001, "getaddrinfo failed")

    with patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
        assert is_safe_destination_host(fake_host, allow_private_ips=False) is False


def test_dns_resolution_on_redirect_destination():
    """Redirect target resolving to a private IP must be blocked before following redirect."""
    mock_session = MagicMock(spec=requests.Session)
    public_url = "https://public-cdn.example/fetch"
    target_host = "internal-cache.example"
    target_url = f"http://{target_host}/data"

    mock_session.get.side_effect = [create_mock_response(302, public_url, target_url)]

    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host == target_host:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0))]
        if host == "public-cdn.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("104.26.10.1", 0))]
        raise socket.gaierror(11001, "getaddrinfo failed")

    with patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
        res = analyze_behaviour(url=public_url, session=mock_session, allow_private_ips=False)
        assert res["status"] == "blocked_private_address"
        assert len(res["redirect_chain"]) == 2
        assert res["redirect_chain"][1]["blocked"] is True
        assert mock_session.get.call_count == 1


def test_three_hop_chain_with_intermediate_private_domain():
    """Hop 1 (public) -> Hop 2 (public) -> Hop 3 (resolves to private IP) halts before Hop 3."""
    mock_session = MagicMock(spec=requests.Session)
    hop1 = "https://short.example/1"
    hop2 = "https://intermediary.example/2"
    hop3_host = "secret-vault.example"
    hop3 = f"http://{hop3_host}/tokens"

    mock_session.get.side_effect = [
        create_mock_response(302, hop1, hop2),
        create_mock_response(302, hop2, hop3)
    ]

    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host == hop3_host:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.2", 0))]
        if host in ("short.example", "intermediary.example"):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("151.101.1.69", 0))]
        raise socket.gaierror(11001, "getaddrinfo failed")

    with patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
        res = analyze_behaviour(url=hop1, session=mock_session, allow_private_ips=False)
        assert res["status"] == "blocked_private_address"
        assert len(res["redirect_chain"]) == 3
        assert res["redirect_chain"][2]["blocked"] is True
        assert mock_session.get.call_count == 2


# ---------------------------------------------------------------------------
# 6. Invalid URL, Timeout & Connection Error Handling
# ---------------------------------------------------------------------------

def test_request_timeout():
    """Test handling of request timeouts gracefully."""
    mock_session = MagicMock(spec=requests.Session)
    mock_session.get.side_effect = requests.Timeout("Connection timed out after 5.0s")

    result = analyze_behaviour(
        url="https://slow-site.example/page",
        session=mock_session,
        timeout=5.0
    )

    assert result["status"] == "timeout"
    finding_types = [f["type"] for f in result["findings"]]
    assert "request_timeout" in finding_types


def test_connection_error():
    """Test handling of connection errors gracefully."""
    mock_session = MagicMock(spec=requests.Session)
    mock_session.get.side_effect = requests.ConnectionError("Failed to resolve host")

    result = analyze_behaviour(
        url="https://down-host.example/page",
        session=mock_session
    )

    assert result["status"] == "connection_error"
    finding_types = [f["type"] for f in result["findings"]]
    assert "connection_error" in finding_types


def test_invalid_urls_and_schemes():
    """Test unsupported schemes (file://, javascript:) and invalid/empty inputs."""
    res_empty = analyze_behaviour("")
    assert res_empty["status"] == "invalid_url"

    res_none = analyze_behaviour(None)
    assert res_none["status"] == "invalid_url"

    res_file = analyze_behaviour("file:///etc/passwd")
    assert res_file["status"] == "invalid_scheme"

    res_js = analyze_behaviour("javascript:alert(1)")
    assert res_js["status"] == "invalid_scheme"
