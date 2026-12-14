"""Exercise the real gRPC transport with a controllable Tang backend."""

import asyncio
from unittest.mock import create_autospec

import grpc
import pytest
from grpc import StatusCode as Code

from talos_tang_kms import service
from talos_tang_kms.kms_pb2 import Request
from talos_tang_kms.kms_pb2_grpc import KMSServiceStub
from talos_tang_kms.tang import Tang

SECRET = bytes(range(31)) + b"\n"
TOKEN = b"sealed.example"


@pytest.fixture
def backend():
    mock = create_autospec(Tang, instance=True)
    mock.seal.return_value = TOKEN
    mock.unseal.return_value = SECRET
    return mock


@pytest.fixture
async def address(backend):
    server = service.make_server(backend)
    port = server.add_insecure_port("127.0.0.1:0")
    await server.start()
    try:
        yield f"127.0.0.1:{port}"
    finally:
        await server.stop(0)


@pytest.fixture
async def client(address):
    async with grpc.aio.insecure_channel(address) as channel:
        yield KMSServiceStub(channel)


async def test_binary_roundtrip_without_uuid_binding(client, backend):
    reply = await client.Seal(Request(data=SECRET, node_uuid="one"))
    assert reply.data == TOKEN
    result = await client.Unseal(Request(data=reply.data, node_uuid="two"))
    assert result.data == SECRET
    backend.seal.assert_awaited_once_with(SECRET)
    backend.unseal.assert_awaited_once_with(TOKEN)


@pytest.mark.parametrize(
    "method,size", [("Seal", 31), ("Seal", 33), ("Unseal", 0), ("Unseal", 4097)]
)
async def test_invalid_size_never_runs_clevis(client, backend, method, size):
    with pytest.raises(grpc.aio.AioRpcError) as error:
        await getattr(client, method)(Request(data=bytes(size)))
    assert error.value.code() == Code.INVALID_ARGUMENT
    assert not backend.mock_calls


@pytest.mark.parametrize(
    "method,output,code",
    [
        ("seal", b"", Code.FAILED_PRECONDITION),
        ("seal", bytes(4097), Code.FAILED_PRECONDITION),
        ("unseal", bytes(31), Code.DATA_LOSS),
        ("unseal", bytes(33), Code.DATA_LOSS),
    ],
)
async def test_invalid_helper_output(client, backend, method, output, code):
    getattr(backend, method).return_value = output
    with pytest.raises(grpc.aio.AioRpcError) as error:
        await getattr(client, method.capitalize())(Request(data=SECRET))
    assert error.value.code() == code


@pytest.mark.parametrize(
    "exc,code", [(ValueError, Code.UNAVAILABLE), (RuntimeError, Code.INTERNAL)]
)
async def test_failures_are_sanitized(client, backend, caplog, exc, code):
    backend.unseal.side_effect = exc("PRIVATE-DIAGNOSTIC")
    with pytest.raises(grpc.aio.AioRpcError) as error:
        await client.Unseal(Request(data=TOKEN))
    assert error.value.code() == code
    assert "PRIVATE-DIAGNOSTIC" not in str(error.value) + caplog.text


@pytest.mark.parametrize("deadline", ["client", "broker"])
async def test_deadline_cancels_work(client, backend, monkeypatch, deadline):
    stopped = asyncio.Event()

    async def stall(_):
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()

    backend.seal.side_effect = stall
    if deadline == "broker":
        monkeypatch.setattr(service, "TIMEOUT", 0.05)
    with pytest.raises(grpc.aio.AioRpcError) as error:
        await client.Seal(Request(data=SECRET), timeout=0.5 if deadline == "client" else 2)
    assert error.value.code() == Code.DEADLINE_EXCEEDED
    await asyncio.wait_for(stopped.wait(), 2)


@pytest.mark.parametrize("enrollments", [0, 6])
async def test_capacity_reserved_for_recovery(client, address, backend, enrollments):
    entered = asyncio.Queue()
    release = asyncio.Event()

    async def block(_):
        entered.put_nowait(True)
        await release.wait()
        return SECRET

    backend.seal.side_effect = backend.unseal.side_effect = block
    request = Request(data=SECRET)
    calls = []
    try:
        for n in range(8):
            if n == enrollments == 6:
                with pytest.raises(grpc.aio.AioRpcError) as error:
                    await client.Seal(request, timeout=2)
                assert error.value.code() == Code.RESOURCE_EXHAUSTED
            calls.append((client.Seal if n < enrollments else client.Unseal)(request))
            await asyncio.wait_for(entered.get(), 2)
        # A separate connection avoids queueing behind the per-connection stream limit.
        options = (("grpc.use_local_subchannel_pool", 1),)
        async with grpc.aio.insecure_channel(address, options=options) as channel:
            with pytest.raises(grpc.aio.AioRpcError) as error:
                await KMSServiceStub(channel).Unseal(request, timeout=2)
            assert error.value.code() == Code.RESOURCE_EXHAUSTED
    finally:
        release.set()
        await asyncio.gather(*calls)
    assert (await client.Unseal(request)).data == SECRET


async def test_wire_size_limit_is_enforced_before_dispatch(client, backend):
    with pytest.raises(grpc.aio.AioRpcError) as error:
        await client.Seal(Request(data=SECRET, node_uuid="x" * 8192))
    assert error.value.code() == Code.RESOURCE_EXHAUSTED
    assert not backend.mock_calls
