"""Tests for server-side HTTPS link expansion and sanitization."""

from __future__ import annotations

import pytest

from linear_mcp.links import assemble_structured_link, build_https_url, expand_markdown_links, extract_https_urls


def test_expand_markdown_links_and_shortcodes():
    text = (
        "Check [[CISC 497|onq.queensu.ca|/d2l/home/1173640]] and "
        "[[Short|onq:1173640]] and [[Ventus|ventus:student]] and [[Office Hours|zoom:99123456789]]."
    )
    expanded = expand_markdown_links(text)
    assert "[CISC 497](https://onq.queensu.ca/d2l/home/1173640)" in expanded
    assert "[Short](https://onq.queensu.ca/d2l/home/1173640)" in expanded
    assert "[Ventus](https://ventus.queensu.ca/student)" in expanded
    assert "[Office Hours](https://queensu.zoom.us/j/99123456789)" in expanded


def test_assemble_structured_link():
    item = assemble_structured_link(
        {"title": "Course Shell", "host": "onq.queensu.ca", "path": "/d2l/home/1173640", "subtitle": "Fall"}
    )
    assert item == {
        "title": "Course Shell",
        "url": "https://onq.queensu.ca/d2l/home/1173640",
        "subtitle": "Fall",
    }

    sc = assemble_structured_link({"title": "OnQ", "shortcode": "onq:1173640"})
    assert sc["url"] == "https://onq.queensu.ca/d2l/home/1173640"


@pytest.mark.parametrize(
    "host,path",
    [
        ("localhost", "/"),
        ("internal.local", "/secret"),
        ("127.0.0.1", "/"),
        ("169.254.169.254", "/latest/meta-data"),
        ("user@onq.queensu.ca", "/"),
        ("onq.queensu.ca", "/a/../etc/passwd"),
        ("onq.queensu.ca", "/bad)markdown"),
        ("onq.queensu.ca", "/bad\nline"),
    ],
)
def test_rejects_unsafe_hosts_and_paths(host: str, path: str):
    with pytest.raises(ValueError):
        build_https_url(host, path)


def test_optional_allowed_link_hosts_enforcement():
    assert build_https_url("onq.queensu.ca", "/d2l", allowed_hosts=("onq.queensu.ca",)) == "https://onq.queensu.ca/d2l"
    with pytest.raises(ValueError):
        build_https_url("evil.example.com", "/", allowed_hosts=("onq.queensu.ca",))


def test_extract_https_urls():
    text = (
        "Check [Teams](https://teams.microsoft.com/l/chat/19:abc@thread.v2/conversations?tenantId=123), "
        "visit (https://ventus.queensu.ca/student/). "
        "Also [Wiki](https://en.wikipedia.org/wiki/Foo_(bar))[Quiz](https://onq.queensu.ca/d2l/lms/quizzing/user/quiz_summary.d2l?ou=1&qi=2) "
        "and <https://ventus.queensu.ca/student/> and http://insecure.example.com/ignored."
    )
    assert extract_https_urls(text) == [
        "https://teams.microsoft.com/l/chat/19:abc@thread.v2/conversations?tenantId=123",
        "https://ventus.queensu.ca/student/",
        "https://en.wikipedia.org/wiki/Foo_(bar)",
        "https://onq.queensu.ca/d2l/lms/quizzing/user/quiz_summary.d2l?ou=1&qi=2",
    ]
    assert extract_https_urls("") == []
    assert extract_https_urls("no urls here") == []
