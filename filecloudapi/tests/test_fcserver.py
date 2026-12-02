# Copyright (c) 2024 FileCloud. All Rights Reserved.

import datetime
from io import BufferedReader, BytesIO
from urllib.parse import parse_qs, urlsplit

import pytest

from filecloudapi.fcserver import FCServer


def test_noop():
    pass


class _FakeResponse:
    text = "OK"
    headers = {"ETag": '"etag1"'}

    def raise_for_status(self):
        pass


def _upload_and_capture_urls(serverpath: str, data: bytes) -> list[str]:
    server = FCServer("https://fc.example.com/", None, "user", "pass", login=False)
    urls: list[str] = []

    def fake_post(url, **_kwargs):
        urls.append(url)
        return _FakeResponse()

    server.session.post = fake_post  # type: ignore
    server.upload(
        BufferedReader(BytesIO(data)),  # type: ignore
        serverpath,
        datetime.datetime(2024, 1, 1),
    )
    return urls


# An empty upload and a non-empty upload build their query in separate branches
@pytest.mark.parametrize("data", [b"", b"data"])
def test_upload_to_public_share_keeps_exclamation_mark_unencoded(data):
    urls = _upload_and_capture_urls("/SHARED/!abc123/share1/file.txt", data)

    assert len(urls) == 1
    query = urlsplit(urls[0]).query
    assert "path=%2FSHARED%2F!abc123%2Fshare1&" in query
    assert "%21" not in query
    assert parse_qs(query)["path"] == ["/SHARED/!abc123/share1"]


@pytest.mark.parametrize("data", [b"", b"data"])
def test_upload_outside_public_share_keeps_exclamation_mark_encoded(data):
    urls = _upload_and_capture_urls("/user/folder!1/file.txt", data)

    assert len(urls) == 1
    assert "path=%2Fuser%2Ffolder%211&" in urlsplit(urls[0]).query
