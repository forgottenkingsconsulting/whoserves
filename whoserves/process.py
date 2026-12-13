"""Run external commands with time and output limits."""

import os
import selectors
import subprocess
import time
from contextlib import contextmanager
from contextvars import ContextVar


_budget = ContextVar("investigation_deadline", default=None)


@contextmanager
def investigation_budget(seconds):
    deadline = time.monotonic() + seconds
    parent = _budget.get()
    token = _budget.set(min(deadline, parent) if parent is not None else deadline)

    try:
        yield
    finally:
        _budget.reset(token)


def budget_remaining():
    deadline = _budget.get()

    if deadline is None:
        return float("inf")

    return max(0, deadline - time.monotonic())


def run_bounded(command, timeout=20, max_output=262144):
    # limit the combined size of stdout and stderr
    timeout = min(timeout, budget_remaining())

    if timeout <= 0:
        raise TimeoutError("investigation deadline reached")

    deadline = time.monotonic() + timeout
    stdout = bytearray()
    stderr = bytearray()

    # do not inherit curl settings that write traffic or TLS secrets
    env = os.environ.copy()
    for name in ("SSLKEYLOGFILE", "QLOGDIR"):
        env.pop(name, None)

    with subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        env=env,
    ) as proc:

        try:
            with selectors.DefaultSelector() as selector:
                selector.register(
                    proc.stdout, selectors.EVENT_READ, stdout
                )
                selector.register(
                    proc.stderr, selectors.EVENT_READ, stderr
                )

                # read both streams without blocking on either one
                while selector.get_map():
                    remaining = deadline - time.monotonic()

                    if remaining <= 0:
                        raise TimeoutError("command timed out")

                    for key, _ in selector.select(remaining):
                        chunk = os.read(key.fileobj.fileno(), 8192)

                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue

                        if len(stdout) + len(stderr) + len(chunk) > max_output:
                            raise ValueError("command output limit exceeded")

                        key.data.extend(chunk)

            rc = proc.wait(
                timeout=max(0, deadline - time.monotonic())
            )

        finally:
            # stop the command if a limit was reached
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    return (
        rc,
        stdout.decode("utf-8", errors="replace"),
        stderr.decode("utf-8", errors="replace"),
    )
