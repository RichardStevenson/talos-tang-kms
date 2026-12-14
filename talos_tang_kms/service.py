"""Talos KMS wire contract and resource limits. Node UUID is not authorization."""

import asyncio
import logging
from collections.abc import Awaitable, Callable

import grpc
from grpc import StatusCode as Code

from . import kms_pb2_grpc
from .kms_pb2 import Request, Response
from .tang import Tang

ADDRESS = "127.0.0.1:405"
TIMEOUT = 8
SECRET_BYTES = 32
TOKEN_LIMIT = 4096
CONCURRENCY = 8
MAX_SEALS = CONCURRENCY - 2  # Leave capacity for recovery when enrollment is busy.


class KMS(kms_pb2_grpc.KMSServiceServicer):
    def __init__(self, tang: Tang):
        self.tang = tang
        self.sealing = 0

    async def Seal(self, request: Request, context: grpc.aio.ServicerContext) -> Response:
        if len(request.data) != SECRET_BYTES:
            await context.abort(Code.INVALID_ARGUMENT, "expected a 32-byte passphrase")
        # All handlers run on one event loop. No await between admission and increment.
        if self.sealing >= MAX_SEALS:
            await context.abort(Code.RESOURCE_EXHAUSTED, "KMS is busy")
        self.sealing += 1
        try:
            token = await _call(context, self.tang.seal, request.data)
        finally:
            self.sealing -= 1
        if not 0 < len(token) <= TOKEN_LIMIT:
            await context.abort(
                Code.FAILED_PRECONDITION, "Tang token exceeds format bounds or is empty"
            )
        return Response(data=token)

    async def Unseal(self, request: Request, context: grpc.aio.ServicerContext) -> Response:
        if not 0 < len(request.data) <= TOKEN_LIMIT:
            await context.abort(Code.INVALID_ARGUMENT, "invalid token length")
        secret = await _call(context, self.tang.unseal, request.data)
        if len(secret) != SECRET_BYTES:
            await context.abort(Code.DATA_LOSS, "invalid recovered passphrase")
        return Response(data=secret)


async def _call(
    context: grpc.aio.ServicerContext, operation: Callable[[bytes], Awaitable[bytes]], data: bytes
) -> bytes:
    """One deadline includes the advertisement and pin. Never expose helper diagnostics."""
    try:
        async with asyncio.timeout(TIMEOUT):
            return await operation(data)
    except TimeoutError:
        await context.abort(Code.DEADLINE_EXCEEDED, "Tang operation timed out")
    except (OSError, ValueError, RecursionError):
        await context.abort(Code.UNAVAILABLE, "Tang operation failed")
    except Exception:
        logging.error("unexpected KMS operation failure")
        await context.abort(Code.INTERNAL, "internal error")


def make_server(tang: Tang) -> grpc.aio.Server:
    server = grpc.aio.server(
        maximum_concurrent_rpcs=CONCURRENCY,
        options=(
            ("grpc.so_reuseport", 0),
            ("grpc.max_allowed_incoming_connections", 128),
            ("grpc.max_concurrent_streams", CONCURRENCY),
            ("grpc.max_receive_message_length", 8192),
            ("grpc.max_send_message_length", 8192),
            ("grpc.max_metadata_size", 8192),
            ("grpc.absolute_max_metadata_size", 8192),
            ("grpc.server_handshake_timeout_ms", 5000),
            ("grpc.max_connection_idle_ms", 30_000),
            ("grpc.max_connection_age_ms", 300_000),
            ("grpc.max_connection_age_grace_ms", 10_000),
        ),
    )
    kms_pb2_grpc.add_KMSServiceServicer_to_server(KMS(tang), server)
    return server
