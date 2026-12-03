# Copyright (c) 2024 FileCloud. All Rights Reserved.

import datetime
from io import BufferedReader, BytesIO
from urllib.parse import parse_qs, urlsplit

import pytest

from filecloudapi.datastructures import FCShare, SystemStatus
from filecloudapi.exceptions import ServerError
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


OK_COMMAND = (
    "<commands><command><result>1</result><message></message></command></commands>"
)
FAILED_COMMAND = "<commands><command><result>0</result><message>denied</message></command></commands>"


class _FakeApiResponse:
    headers: dict = {}

    def __init__(self, xml: str):
        self.content = xml.encode()

    def raise_for_status(self):
        pass


def _server_answering(xml: str) -> tuple[FCServer, list[tuple[str, dict]]]:
    """
    A server whose API calls are recorded as (url, form data) and answered with 'xml'
    """
    server = FCServer("https://fc.example.com", None, "user", "pass", login=False)
    calls: list[tuple[str, dict]] = []

    def fake_post(url, data=None, **_kwargs):
        calls.append((url, data))
        return _FakeApiResponse(xml)

    server.session.post = fake_post  # type: ignore
    return server, calls


SHARE = FCShare("share1", "", "", False, False, False, False)


def test_deleteshare_sends_admin_proxy_user():
    server, calls = _server_answering(OK_COMMAND)

    server.deleteshare(SHARE, adminproxyuserid="owner")

    assert calls == [
        (
            "https://fc.example.com/core/deleteshare",
            {"shareid": "share1", "adminproxyuserid": "owner"},
        )
    ]


def test_updateshare_sends_name_and_public_access():
    server, calls = _server_answering(
        "<shares><share><shareid>share1</shareid></share></shares>"
    )

    server.updateshare(
        SHARE, "renamed", allowpublicaccess=True, adminproxyuserid="owner"
    )

    assert calls == [
        (
            "https://fc.example.com/core/updateshare",
            {
                "shareid": "share1",
                "sharename": "renamed",
                "allowpublicaccess": 1,
                "adminproxyuserid": "owner",
            },
        )
    ]


@pytest.mark.parametrize(
    "xml",
    [
        "<shares><meta><error>denied</error></meta></shares>",
        FAILED_COMMAND,
    ],
)
def test_updateshare_raises_on_failure(xml):
    server, _ = _server_answering(xml)

    with pytest.raises(ServerError, match="denied"):
        server.updateshare(SHARE, "renamed", allowpublicaccess=False)


def test_admin_createnewgroup_returns_group_id():
    server, _ = _server_answering(
        "<groups><group><groupid>g1</groupid><groupname>team</groupname></group></groups>"
    )

    assert server.admin_createnewgroup("team") == "g1"


def test_getsystemstatus_returns_version_and_chunk_size():
    server, calls = _server_answering(
        "<systemstatus><status><appversion>23.263.0.35023</appversion>"
        "<uploadchunksize>40</uploadchunksize></status></systemstatus>"
    )

    assert server.getsystemstatus() == SystemStatus("23.263.0.35023", "40")
    assert calls[0][0] == "https://fc.example.com/core/getsystemstatus"


def test_getsystemstatus_without_fields_returns_empty_strings():
    server, _ = _server_answering("<systemstatus><status></status></systemstatus>")

    assert server.getsystemstatus() == SystemStatus("", "")


@pytest.mark.parametrize(
    "call, endpoint, data",
    [
        (
            lambda s: s.deleteuserfromshare(SHARE, "user2"),
            "/core/deleteuserfromshare",
            {"shareid": "share1", "userid": "user2"},
        ),
        (
            lambda s: s.admin_deletememberfromgroup("g1", "user2"),
            "/admin/deletememberfromgroup",
            {"op": "deletememberfromgroup", "groupid": "g1", "userid": "user2"},
        ),
        (
            lambda s: s.admin_addusertoexternal("e1", "user2", writemode="0"),
            "/admin/addusertoexternal",
            {
                "op": "addusertoexternal",
                "externalid": "e1",
                "userid": "user2",
                "writemode": "0",
            },
        ),
        (
            lambda s: s.admin_deleteuserfromexternal("e1", "user2"),
            "/admin/deleteuserfromexternal",
            {"op": "deleteuserfromexternal", "externalid": "e1", "userid": "user2"},
        ),
        (
            lambda s: s.admin_deleteexternal("e1"),
            "/admin/deleteexternal",
            {"op": "deleteexternal", "externalid": "e1"},
        ),
    ],
)
def test_command_endpoints_send_their_parameters_and_raise_on_failure(
    call, endpoint, data
):
    server, calls = _server_answering(OK_COMMAND)
    call(server)
    assert calls == [("https://fc.example.com" + endpoint, data)]

    server, _ = _server_answering(FAILED_COMMAND)
    with pytest.raises(ServerError, match="denied"):
        call(server)


ENTRY = (
    "<entry><path>/user/a.txt</path><name>a.txt</name><fullsize>1</fullsize>"
    "<type>file</type>{extra}</entry>"
)


def test_fileinfo_reads_creation_dates():
    extra = (
        "<createdepochutc>1700000000</createdepochutc>"
        "<systemcreatedepochutc>1600000000</systemcreatedepochutc>"
    )
    server, _ = _server_answering(f"<entries>{ENTRY.format(extra=extra)}</entries>")

    entry = server.fileinfo_no_retry("/user/a.txt")

    assert entry.createdepochutc == "1700000000"
    assert entry.systemcreatedepochutc == "1600000000"


def test_fileinfo_without_creation_dates_returns_empty_strings():
    server, _ = _server_answering(f"<entries>{ENTRY.format(extra='')}</entries>")

    entry = server.fileinfo_no_retry("/user/a.txt")

    assert entry.createdepochutc == ""
    assert entry.systemcreatedepochutc == ""


def test_admin_addnewuser_sends_authtype():
    server, calls = _server_answering(OK_COMMAND)

    server.admin_addnewuser("user2", "user2@example.com", "pass", authtype="1")

    assert calls[0][1]["authtype"] == "1"
    assert "authtype " not in calls[0][1]


@pytest.mark.parametrize("xml, deleted", [(OK_COMMAND, True), (FAILED_COMMAND, False)])
def test_admin_deletegroup_returns_whether_the_group_was_deleted(xml, deleted):
    server, _ = _server_answering(xml)

    assert server.admin_deletegroup("g1") is deleted
