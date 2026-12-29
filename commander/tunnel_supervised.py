"""Private spawned endpoint owner with bounded IPC and ordered cleanup."""
import multiprocessing
import signal
import time

CLEANUP_TRIES = 3


def serve_owner(connection, backend, state, keep_guard=False):
    try:
        connection.send((True, None, state(backend)))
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
                connection.send((False, type(exc).__name__, state(backend)))
            else:
                connection.send((True, value, state(backend)))
                if operation == "close":
                    break
    except (EOFError, OSError, KeyboardInterrupt):
        pass
    finally:
        try:
            attempt=0
            while True:
                try:
                    backend.close()
                    break
                except Exception:
                    attempt+=1
                    if attempt>=CLEANUP_TRIES and not keep_guard:
                        raise RuntimeError("Isolated owner could not confirm cleanup") from None
                    # Dynamic Windows guard is lost on owner exit. Preserve
                    # its process and retry while native removal is unconfirmed.
                    time.sleep(1 if attempt>=CLEANUP_TRIES else .2)
        finally:
            connection.close()


def _spawn_owner(target, connection, listen_port, args):
    # Ctrl+C belongs to the caller, which closes or loses its private pipe.
    # Don't interrupt teardown in the dedicated owner process.
    signal.signal(signal.SIGINT,signal.SIG_IGN)
    target(connection,listen_port,*args)


class SupervisedEndpoint:
    """Single-use TunnelLease backend. Spawn before any adapter mutation."""

    def __init__(self, listen_port, owner_target, owner_args=()):
        if type(listen_port) is not int or not 1 <= listen_port <= 65535:
            raise ValueError("Invalid WireGuard port")
        self.listen_port = listen_port
        self.owner_target,self.owner_args=owner_target,tuple(owner_args)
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
                raise RuntimeError("Tunnel owner cleanup not confirmed")
            self._process.close()
            self._process = None
        self.created = self.filtered = False
        self._closed = True

    def _receive(self, timeout):
        try:
            if not self._connection.poll(timeout):
                raise TimeoutError("Tunnel owner response timed out")
            okay, value, state = self._connection.recv()
        except (EOFError, OSError, TimeoutError):
            # Stop sending commands after a transport error. EOF tells the
            # owner to remove its adapter, and exit zero confirms cleanup.
            self._finish()
            raise
        self.name, self.created, self.filtered = state
        if not okay:
            raise RuntimeError("Tunnel owner operation failed: " + value)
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
            raise RuntimeError("Supervised tunnel is single use")
        self._used = True
        # Spawn, not fork: the privileged owner must not inherit a second
        # copy of the parent pipe, ICE sockets or other open Python handles.
        context = multiprocessing.get_context("spawn")
        parent, child = context.Pipe()
        proc = context.Process(target=_spawn_owner, args=(self.owner_target,child,self.listen_port,self.owner_args),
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
            raise RuntimeError("Tunnel owner not prepared")
        return self._request("activate", scope, peer_public_key, endpoint)

    def close(self):
        if self._closed:
            return
        if self._connection is not None:
            self._request("close")
        self._finish()

def runtime_probe(connection):
    """Harmless spawned-process check for packaged executables (no native IO)."""
    try:
        connection.send("commander-owner-v1")
    finally:
        connection.close()
