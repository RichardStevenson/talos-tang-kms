"""Start before STATE mounts, using public settings from the boot command line."""

import argparse
import asyncio
import logging
import shlex
import signal
from pathlib import Path

from .service import ADDRESS, TIMEOUT, make_server
from .tang import Tang, check_runtime


def boot_config(line: str, url: str = "", thumbprint: str = "") -> Tang:
    settings = {"talos-tang-kms.url": url, "talos-tang-kms.thumbprint": thumbprint}
    missing = {key for key, value in settings.items() if not value}
    # Kernel arguments use double quotes, without shell comments or escapes.
    args = shlex.shlex(line, posix=True)
    args.quotes = '"'
    args.escape = args.commenters = ""
    args.whitespace_split = True
    for arg in args:
        if arg == "--":
            break
        key, _, value = arg.partition("=")
        if key in missing:
            if not value or settings[key]:
                raise ValueError(f"expected one nonempty {key}")
            settings[key] = value
    return Tang(settings["talos-tang-kms.url"], settings["talos-tang-kms.thumbprint"])


async def serve(tang: Tang) -> None:
    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    server = make_server(tang)
    if not server.add_insecure_port(ADDRESS):
        raise RuntimeError("could not bind the local KMS endpoint")
    await server.start()
    logging.info("KMS listening on %s", ADDRESS)
    try:
        await stop.wait()
    finally:
        await server.stop(TIMEOUT + 1)


def main() -> None:
    parser = argparse.ArgumentParser(prog="talos-tang-kms", description=__doc__, allow_abbrev=False)
    parser.add_argument("--tang-url", default="", help="trusted Tang base URL")
    parser.add_argument("--tang-thumbprint", default="", help="SHA-256 signing key thumbprint")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        line = "" if args.tang_url and args.tang_thumbprint else Path("/proc/cmdline").read_text()
        tang = boot_config(line, args.tang_url, args.tang_thumbprint)
        check_runtime()
    except ValueError:
        parser.error("invalid Tang URL, SHA-256 signing thumbprint or curl policy")
    except OSError:
        parser.error("required boot configuration, Clevis tools or curl policy unavailable")
    asyncio.run(serve(tang))


if __name__ == "__main__":
    main()
