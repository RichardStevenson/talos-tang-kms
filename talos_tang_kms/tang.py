"""Run the distribution's Clevis pins. Only public configuration enters argv."""

import asyncio
import json
import os
import signal
from contextlib import suppress
from pathlib import Path

from . import policy

CURL_HOME = Path("/usr/local/share/talos-tang-kms/curl")
CURL = "/usr/bin/curl"
ENCRYPT = "/usr/bin/clevis-encrypt-tang"
DECRYPT = "/usr/bin/clevis-decrypt-tang"
MAX_ADVERTISEMENT = 64 * 1024


def check_runtime() -> None:
    """curl silently ignores missing defaults. Fail closed even as the service UID."""
    for tool in (CURL, ENCRYPT, DECRYPT):
        if not Path(tool).is_file() or not os.access(tool, os.X_OK):
            raise OSError("missing Tang tool")
    lines = (CURL_HOME / ".curlrc").read_text().splitlines()
    if [s for s in lines if not s.startswith("#")] != [
        'proto = "=http,https"',
        "location",
        "max-redirs = 0",
        "max-filesize = 65536",
        "connect-timeout = 3",
        "max-time = 8",
    ]:
        raise ValueError("invalid curl policy")


async def _run(*args: str, data: bytes = b"", limit: int) -> bytes:
    # Clevis forks shell pipelines. Keep every child inside the request lifetime.
    proc = await asyncio.create_subprocess_exec(
        *args,
        start_new_session=True,
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": "/nonexistent",
            "LC_ALL": "C",
            "CURL_HOME": str(CURL_HOME),
        },
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        proc.stdin.write(data)
        proc.stdin.close()
        output = bytearray()
        while chunk := await proc.stdout.read(8192):
            output.extend(chunk)
            if len(output) > limit:
                raise ValueError("helper output too large")
        if await proc.wait() or not output:
            raise ValueError("Tang helper failed")
        return bytes(output)
    except BaseException:
        # Also covers cancellation and pipelines whose leader has already exited.
        with suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        await proc.communicate()  # Drain the pipe and reap the child.
        raise


class Tang:
    def __init__(self, url: str, thumbprint: str):
        self.url = policy.endpoint(url)
        policy.check_thumbprint(thumbprint)
        self.thumbprint = thumbprint

    async def seal(self, secret: bytes) -> bytes:
        # Supply a fresh signed advertisement so the pin verifies the trusted
        # signer and embeds the exchange key for recovery after key rotation.
        reply = await _run(
            CURL,
            "-sfg",
            "--write-out",
            "%{http_code}",
            f"{self.url}/adv/{self.thumbprint}",
            limit=MAX_ADVERTISEMENT + 3,
        )
        if not reply.endswith(b"200"):
            raise ValueError("advertisement unavailable")
        adv = policy.json_object(reply[:-3])
        config = json.dumps({"url": self.url, "thp": self.thumbprint, "adv": adv}, allow_nan=False)
        token = (await _run(ENCRYPT, config, data=secret, limit=8192)).strip()
        policy.check_binding(token, self.url)
        return token

    async def unseal(self, token: bytes) -> bytes:
        policy.check_binding(token, self.url)
        return await _run(DECRYPT, data=token, limit=2048)
