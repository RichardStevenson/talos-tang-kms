import base64
import json

import pytest

from talos_tang_kms.__main__ import boot_config
from talos_tang_kms.policy import check_binding, check_thumbprint, endpoint

URL = "https://tang.example:7443/keys"
PIN = "A" * 43
BOOT = f'talos-tang-kms.url="{URL}/" talos-tang-kms.thumbprint={PIN}'


def test_go_url_normalization_preserves_host_and_path_case():
    assert endpoint("HTTPS://Site.example/Keys/") == "https://Site.example/Keys"


def test_boot_values_and_flag_precedence():
    line = f'x="ignore talos-tang-kms.url=wrong" {BOOT} -- talos-tang-kms.thumbprint=ignored'
    tang = boot_config(line)
    assert (tang.url, tang.thumbprint) == (URL, PIN)
    assert boot_config(line, url="http://other").url == "http://other"
    assert boot_config(BOOT, thumbprint="B" * 42 + "A").thumbprint != PIN


@pytest.mark.parametrize(
    "line", ["", "-- " + BOOT, BOOT + ' "', BOOT + " " + BOOT, BOOT + " talos-tang-kms.url="]
)
def test_reject_missing_or_ambiguous_boot_values(line):
    with pytest.raises(ValueError):
        boot_config(line)


@pytest.mark.parametrize(
    "url",
    [
        "host",
        "ftp://host",
        "http://user@host",
        "http://host:99999",
        "http://",
        URL + "?q",
        URL + "#",
        URL + "/../x",
        URL + "%2f",
        URL + "//",
        URL + "\\",
        URL + "\n",
    ],
)
def test_endpoint_policy(url):
    with pytest.raises(ValueError):
        endpoint(url)


@pytest.mark.parametrize("pin", ["", "Z" * 43, PIN + "=", "*" * 43])
def test_signer_requires_canonical_sha256(pin):
    with pytest.raises(ValueError):
        check_thumbprint(pin)


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def example(header):
    return b".".join([encode(header), b"", encode(bytes(12)), b"YQ", encode(bytes(16))])


HEADER = json.dumps(
    {
        "alg": "ECDH-ES",
        "enc": "A256GCM",
        "kid": PIN,
        "epk": {},
        "clevis": {"pin": "tang", "tang": {"url": URL, "adv": {"keys": []}}},
    }
).encode()


@pytest.mark.parametrize(
    "bad",
    [
        HEADER.replace(URL.encode(), b"https://other"),
        HEADER.replace(b'"tang"', b'"sss"', 1),
        HEADER.replace(b'"url"', b'"URL"'),
        HEADER.replace(b'"url"', b'"url": "other", "url"'),
        HEADER.replace(b'"url"', b'"cacert": "custom", "url"'),
        HEADER.replace(b'"kid"', b'"zip": "DEF", "kid"'),
        HEADER.replace(b"A256GCM", b"A128GCM"),
        HEADER.replace(b'"adv"', b'"other"'),
        HEADER.replace(b"[]", b"[NaN]"),
        HEADER.replace(PIN.encode(), b"unknown"),
    ],
)
def test_only_expected_tang_profile(bad):
    check_binding(example(HEADER), URL)
    with pytest.raises(ValueError):
        check_binding(example(bad), URL)


def test_compact_fields_must_be_canonical():
    token = example(HEADER)
    for bad in (
        token + b"=",
        token + b"\n",
        token + b".",
        token.replace(b"..", b".QQ."),
        token[:-1],
    ):
        with pytest.raises(ValueError):
            check_binding(bad, URL)
