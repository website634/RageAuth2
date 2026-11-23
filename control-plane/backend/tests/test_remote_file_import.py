import pytest

from authgate.entrypoints.fastapi import remote_file_import


class FakeConnection:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class FakeResponse:
    def __init__(self, body=b"", *, status=200, headers=None):
        self._body = body
        self._offset = 0
        self.status = status
        self.headers = headers or {}
        self.closed = False

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def read(self, size=-1):
        if size < 0:
            size = len(self._body) - self._offset
        chunk = self._body[self._offset : self._offset + size]
        self._offset += len(chunk)
        return chunk

    def close(self):
        self.closed = True


@pytest.mark.parametrize(
    "url",
    [
        "http://downloads.example.com/file.bin",
        "https://user:password@downloads.example.com/file.bin",
        "https://downloads.example.com:8443/file.bin",
        "https://localhost/file.bin",
        "https://metadata.internal/file.bin",
    ],
)
def test_direct_download_url_rejects_unsafe_shapes(url):
    with pytest.raises(remote_file_import.RemoteFileImportError):
        remote_file_import._normalize_url(url)


def test_dns_resolution_rejects_any_private_result(monkeypatch):
    monkeypatch.setattr(
        remote_file_import.socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (2, 1, 6, "", ("127.0.0.1", 443)),
        ],
    )

    with pytest.raises(
        remote_file_import.RemoteFileImportError,
        match="private or local address",
    ):
        remote_file_import._resolve_public_addresses("downloads.example.com")


def test_import_follows_only_revalidated_https_redirects(monkeypatch, tmp_path):
    redirect_connection = FakeConnection()
    redirect_response = FakeResponse(
        status=302,
        headers={"Location": "https://cdn.example.com/release.bin"},
    )
    content = b"verified release bytes"
    file_connection = FakeConnection()
    file_response = FakeResponse(
        content,
        headers={
            "Content-Length": str(len(content)),
            "Content-Type": "application/octet-stream",
            "Content-Disposition": 'attachment; filename="release.bin"',
        },
    )
    responses = iter(
        [
            (redirect_connection, redirect_response),
            (file_connection, file_response),
        ]
    )
    requested_urls = []

    def open_response(url, _timeout):
        requested_urls.append(url)
        return next(responses)

    monkeypatch.setattr(remote_file_import, "_open_response", open_response)
    destination = tmp_path / "import.tmp"

    metadata = remote_file_import.import_remote_file(
        "https://downloads.example.com/latest",
        str(destination),
        max_bytes=1024,
    )

    assert requested_urls == [
        "https://downloads.example.com/latest",
        "https://cdn.example.com/release.bin",
    ]
    assert destination.read_bytes() == content
    assert metadata.original_filename == "release.bin"
    assert metadata.mime_type == "application/octet-stream"
    assert metadata.size_bytes == len(content)
    assert redirect_connection.closed is True
    assert redirect_response.closed is True
    assert file_connection.closed is True
    assert file_response.closed is True


def test_import_removes_partial_oversized_download(monkeypatch, tmp_path):
    response = FakeResponse(b"x" * 17)
    monkeypatch.setattr(
        remote_file_import,
        "_open_response",
        lambda *_args: (FakeConnection(), response),
    )
    destination = tmp_path / "oversized.tmp"

    with pytest.raises(
        remote_file_import.RemoteFileImportError,
        match="too large",
    ):
        remote_file_import.import_remote_file(
            "https://downloads.example.com/file.bin",
            str(destination),
            max_bytes=16,
        )

    assert not destination.exists()


def test_connection_is_pinned_to_a_prevalidated_address(monkeypatch):
    calls = []

    class Connection:
        def __init__(self, hostname, resolved_ip, *, timeout_seconds):
            calls.append((hostname, resolved_ip, timeout_seconds))

        def request(self, method, path, headers):
            calls.append((method, path, headers["Accept-Encoding"]))

        def getresponse(self):
            return FakeResponse(b"ok")

        def close(self):
            pass

    monkeypatch.setattr(
        remote_file_import,
        "_resolve_public_addresses",
        lambda _hostname: ["93.184.216.34"],
    )
    monkeypatch.setattr(remote_file_import, "_PinnedHTTPSConnection", Connection)

    connection, response = remote_file_import._open_response(
        "https://downloads.example.com/release.bin?version=2",
        7.5,
    )

    assert calls == [
        ("downloads.example.com", "93.184.216.34", 7.5),
        ("GET", "/release.bin?version=2", "identity"),
    ]
    response.close()
    connection.close()
