"""Use real subprocesses, including the same curl flags used during enrollment."""

import asyncio
import os
import signal
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from talos_tang_kms import tang

POLICY = Path(__file__).parents[1] / "extension/curlrc"


@pytest.fixture
def curl_home(tmp_path, monkeypatch):
    (tmp_path / ".curlrc").write_bytes(POLICY.read_bytes())
    monkeypatch.setattr(tang, "CURL_HOME", tmp_path)
    return tmp_path


def test_runtime_fails_closed(curl_home, monkeypatch):
    for name in ("CURL", "ENCRYPT", "DECRYPT"):
        monkeypatch.setattr(tang, name, "/usr/bin/true")
    tang.check_runtime()
    config = curl_home / ".curlrc"
    config.write_text("location\n")
    with pytest.raises(ValueError):
        tang.check_runtime()
    config.unlink()
    with pytest.raises(OSError):
        tang.check_runtime()


@pytest.mark.parametrize(
    "response",
    [
        b"307 Temporary Redirect\r\nLocation: /other\r\n\r\n{}",
        b"503 Unavailable\r\n\r\n{}",
        b"200 OK\r\n\r\n" + b" " * 65536 + b"{}",
        b"200 OK\r\n\r\n[]",
    ],
)
async def test_bad_advertisement_stops_before_sealing(response, curl_home, monkeypatch):
    requests = []

    async def serve(reader, writer):
        requests.append(await reader.readline())
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.0 " + response)
        writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    pin = "A" * 43
    backend = tang.Tang(f"http://127.0.0.1:{port}/test", pin)
    monkeypatch.setattr(tang, "ENCRYPT", "/does-not-exist")
    async with server:
        with pytest.raises(ValueError):
            await backend.seal(bytes(32))
    assert requests == [f"GET /test/adv/{pin} HTTP/1.1\r\n".encode()]


async def test_untrusted_binding_never_launches_a_pin(monkeypatch):
    run = AsyncMock()
    monkeypatch.setattr(tang, "_run", run)
    with pytest.raises(ValueError):
        await tang.Tang("http://tang", "A" * 43).unseal(b"invalid")
    run.assert_not_awaited()


async def test_binary_input_and_output_bounds():
    secret = bytes(range(31)) + b"\n"
    assert await tang._run("/bin/cat", data=secret, limit=32) == secret
    with pytest.raises(ValueError):
        await tang._run("/bin/cat", data=secret, limit=31)


@pytest.mark.parametrize("pipeline", ["sleep 30 & wait", "sleep 30 & exit"])
async def test_cancellation_stops_the_whole_helper_group(monkeypatch, pipeline):
    killed = []
    killpg = os.killpg

    def record(group, sig):
        killpg(group, sig)
        killed.append(sig)

    monkeypatch.setattr(os, "killpg", record)
    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0.25):
            await tang._run("/bin/sh", "-c", pipeline, limit=16)
    assert killed == [signal.SIGKILL]


async def test_exit_status_overrides_partial_output(capfd):
    script = "echo partial; echo diagnostic >&2; exit 2"
    with pytest.raises(ValueError, match="Tang helper failed"):
        await tang._run("/bin/sh", "-c", script, limit=128)
    assert capfd.readouterr() == ("", "")
