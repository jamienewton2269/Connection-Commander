"""Keep the Windows dynamic scope guard and dedicated adapter in a spawned owner."""
from commander.tunnel_supervised import SupervisedEndpoint,serve_owner
from commander.tunnel_windows import native_windows_tunnel

def _state(backend):
    return backend.name, bool(backend.driver.luid or backend.driver.handle), bool(backend.guard.handle.value)

def _owner(connection,listen_port,paths,factory):
    backend=factory(listen_port,*paths)
    serve_owner(connection,backend,_state,keep_guard=True)

class SupervisedWindowsTunnel(SupervisedEndpoint):
    """Only the child loads privileged native SDK, guard and key utility."""
    def __init__(self,listen_port,wireguard_dll,wireguard_sha256,wg_exe,helper_dll,
                 *,factory=native_windows_tunnel):
        paths=(wireguard_dll,wireguard_sha256,wg_exe,helper_dll)
        super().__init__(listen_port,_owner,(paths,factory))
