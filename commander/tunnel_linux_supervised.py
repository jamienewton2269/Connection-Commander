"""Linux endpoint owner isolated from the calling viewer lifecycle.

The dedicated child owns only one LinuxTunnel. It tears down on an explicit
close or when its private IPC pipe reaches EOF (including parent SIGKILL).
A supervisor killed simultaneously cannot guarantee cleanup; kernel filtering
remains in place, and production service supervision is still required.
"""
import multiprocessing
import time

from commander.tunnel_linux import LinuxTunnel

CLEANUP_TRIES = 3


def _state(backend):
    return backend.name, backend.created, backend.filtered


def _owner(connection, listen_port):
    backend = LinuxTunnel(listen_port)
    try:
        connection.send((True, None, _state(backend)))
        while True:
            try:
                operation, args = connection.recv()
            except EOFError:
                break
            try:
                if operation == "prepare":
                    value = backend.prepare(*args)
                elif operation == "activate":
                    value = backend.activate(*args)
                elif operation == "close":
                    value = backend.close()
                else:
                    raise ValueError("Unknown local owner operation")
            except Exception as exc:
                # Never expose private key material or subprocess diagnostics.
                connection.send((False, type(exc).__name__, _state(backend)))
            else:
                connection.send((True, value, _state(backend)))
                if operation == "close":
                    break
    except (EOFError, BrokenPipeError, ConnectionResetError):
        pass
    finally:
        try:
            for attempt in range(CLEANUP_TRIES):
                try:
                    backend.close()
                    break
                except Exception:
                    if attempt == CLEANUP_TRIES - 1:
                        raise RuntimeError("Isolated Linux owner could not confirm cleanup") from None
                    time.sleep(.2)
        finally:
            connection.close()


class SupervisedLinuxTunnel:
    """Single-use TunnelLease backend. Spawn before any adapter mutation."""

    def __init__(self, listen_port):
        if type(listen_port) is not int or not 1 <= listen_port <= 65535:
            raise ValueError("Invalid WireGuard port")
        self.listen_port = listen_port
        self.name = None
        self.created = self.filtered = False
        self._connection = self._process = None
        self._used = self._closed = False

    def _finish(self):
        if self._connection is not None:
            self._connection.close()
            self._connection = None
        if self._process is not None:
            # Never terminate an owner still cleaning up privileged resources.
            self._process.join(45)
            if self._process.exitcode != 0:
                raise RuntimeError("Linux tunnel owner cleanup not confirmed")
            self._process.close()
            self._process = None
        self.created = self.filtered = False
        self._closed = True

    def _receive(self, timeout):
        try:
            if not self._connection.poll(timeout):
                raise TimeoutError("Linux tunnel owner response timed out")
            okay, value, state = self._connection.recv()
        except (EOFError, OSError, TimeoutError):
            # Stop sending commands after a transport error. EOF tells the
            # owner to remove its adapter, and exit zero confirms cleanup.
            self._finish()
            raise
        self.name, self.created, self.filtered = state
        if not okay:
            raise RuntimeError("Linux tunnel owner operation failed: " + value)
        return value

    def _request(self, operation, *args):
        try:
            self._connection.send((operation, args))
        except (EOFError, OSError):
            self._finish()
            raise
        return self._receive(40)

    def prepare(self, scope):
        if self._used or self._closed:
            raise RuntimeError("Supervised Linux tunnel is single use")
        self._used = True
        # Spawn, not fork: the privileged owner must not inherit a second
        # copy of the parent pipe, ICE sockets or other open Python handles.
        context = multiprocessing.get_context("spawn")
        parent, child = context.Pipe()
        proc = context.Process(target=_owner, args=(child, self.listen_port),
                               daemon=False)
        try:
            proc.start()
        except BaseException:
            parent.close()
            child.close()
            raise
        child.close()
        self._connection, self._process = parent, proc
        self._receive(10)
        return self._request("prepare", scope)

    def activate(self, scope, peer_public_key, endpoint):
        if self._connection is None or self._closed:
            raise RuntimeError("Linux tunnel owner not prepared")
        return self._request("activate", scope, peer_public_key, endpoint)

    def close(self):
        if self._closed:
            return
        if self._connection is not None:
            self._request("close")
        self._finish()
