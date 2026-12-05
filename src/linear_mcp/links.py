"""Server-side HTTPS link assembly and shortcode expansion (zero SSRF)."""

from __future__ import annotations

import ipaddress
import re

HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
LINK_TOKEN_RE = re.compile(r"\[\[([^|\[\]\r\n]+)\|([^\[\]\r\n]+)\]\]")
HTTPS_URL_RE = re.compile(r"https://[^\s<>\"'`\[\]]+", re.IGNORECASE)
FORBIDDEN_URL_CHARS = set(" \t\r\n<>\"'\\`()[]")
BLOCKED_HOST_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home", ".arpa", ".invalid")

SHORTCODES: dict[str, tuple[str, str]] = {
    "onq": ("onq.queensu.ca", "/d2l/home/"),
    "onq-content": ("onq.queensu.ca", "/d2l/le/content/"),
    "onq-dropbox": ("onq.queensu.ca", "/d2l/lms/dropbox/user/folders_list.d2l?ou="),
    "ventus": ("ventus.queensu.ca", "/"),
    "zoom": ("queensu.zoom.us", "/j/"),
}


def validate_host(host: str, *, allowed_hosts: tuple[str, ...] = ()) -> str:
    cleaned = host.strip().lower().rstrip(".")
    if not cleaned or len(cleaned) > 253 or "." not in cleaned:
        raise ValueError(f"Invalid link host: {host!r}")
    if any(ch in cleaned for ch in ("@", ":", "/", "?", "#")) or any(ch.isspace() for ch in cleaned):
        raise ValueError(f"Invalid characters in link host: {host!r}")
    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    else:
        raise ValueError(f"IP literal hosts are not allowed: {host!r}")
    if cleaned == "localhost" or any(cleaned.endswith(suffix) for suffix in BLOCKED_HOST_SUFFIXES):
        raise ValueError(f"Private/local hosts are not allowed: {host!r}")
    labels = cleaned.split(".")
    if any(not HOST_LABEL_RE.fullmatch(label) for label in labels):
        raise ValueError(f"Invalid hostname label in: {host!r}")
    if allowed_hosts and cleaned not in allowed_hosts:
        raise ValueError(f"Host {cleaned!r} is not in ALLOWED_LINK_HOSTS")
    return cleaned


def validate_path(path: str) -> str:
    cleaned = path.strip()
    if not cleaned:
        return "/"
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    if any(ch in FORBIDDEN_URL_CHARS or ord(ch) < 32 for ch in cleaned):
        raise ValueError(f"Invalid characters in link path: {path!r}")
    path_only = cleaned.split("?", 1)[0].split("#", 1)[0]
    if ".." in path_only.split("/"):
        raise ValueError(f"Path traversal is not allowed: {path!r}")
    return cleaned


def build_https_url(host: str, path: str = "/", *, allowed_hosts: tuple[str, ...] = ()) -> str:
    safe_host = validate_host(host, allowed_hosts=allowed_hosts)
    safe_path = validate_path(path)
    return f"https://{safe_host}{safe_path}"


def resolve_shortcode(code: str, *, allowed_hosts: tuple[str, ...] = ()) -> str:
    prefix, sep, rest = code.strip().partition(":")
    prefix = prefix.lower()
    if not sep or prefix not in SHORTCODES:
        raise ValueError(f"Unknown link shortcode: {code!r}")
    rest = rest.strip().lstrip("/")
    if not rest:
        raise ValueError(f"Missing target in link shortcode: {code!r}")
    host, base_path = SHORTCODES[prefix]
    return build_https_url(host, base_path + rest, allowed_hosts=allowed_hosts)


def sanitize_label(label: str) -> str:
    cleaned = label.strip()
    if not cleaned:
        raise ValueError("Link label cannot be empty")
    if any(ch in "[]()\r\n<>" for ch in cleaned):
        raise ValueError(f"Invalid characters in link label: {label!r}")
    return cleaned


def expand_markdown_links(text: str, *, allowed_hosts: tuple[str, ...] = ()) -> str:
    """Rewrite [[Label|host|/path]] and [[Label|shortcode:target]] into [Label](https://...)."""
    if "[[" not in text:
        return text

    def _replace(match: re.Match[str]) -> str:
        label = sanitize_label(match.group(1))
        target = match.group(2).strip()
        if "|" in target:
            host, path = target.split("|", 1)
            url = build_https_url(host, path, allowed_hosts=allowed_hosts)
        elif ":" in target:
            url = resolve_shortcode(target, allowed_hosts=allowed_hosts)
        else:
            raise ValueError(f"Link token target must be 'host|/path' or 'shortcode:value', got {target!r}")
        return f"[{label}]({url})"

    return LINK_TOKEN_RE.sub(_replace, text)


def assemble_structured_link(item: dict, *, allowed_hosts: tuple[str, ...] = ()) -> dict[str, str]:
    """Assemble {title, host, path, subtitle?} or {title, shortcode, subtitle?} into a Linear attachment payload."""
    if not isinstance(item, dict):
        raise ValueError("Each link entry must be an object")
    title = str(item.get("title", "")).strip()
    if not title:
        raise ValueError("Link entry requires a non-empty 'title'")
    if "shortcode" in item and item["shortcode"]:
        url = resolve_shortcode(str(item["shortcode"]), allowed_hosts=allowed_hosts)
    else:
        host = str(item.get("host", "")).strip()
        path = str(item.get("path", "/")).strip()
        if not host:
            raise ValueError("Link entry requires 'host' (or 'shortcode')")
        url = build_https_url(host, path, allowed_hosts=allowed_hosts)
    result = {"title": title, "url": url}
    subtitle = item.get("subtitle")
    if isinstance(subtitle, str) and subtitle.strip():
        result["subtitle"] = subtitle.strip()
    return result


def extract_https_urls(text: str) -> list[str]:
    """Extract unique https:// URLs from Markdown or plain text in appearance order."""
    if "://" not in text:
        return []
    urls: list[str] = []
    seen: set[str] = set()
    for match in HTTPS_URL_RE.finditer(text):
        url = match.group(0)
        while url:
            if url[-1] in ".,;:!?":
                url = url[:-1]
            elif url[-1] == ")" and url.count(")") > url.count("("):
                url = url[:-1]
            else:
                break
        if len(url) > len("https://") and url not in seen:
            seen.add(url)
            urls.append(url)
    return urls
