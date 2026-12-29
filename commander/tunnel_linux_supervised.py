"""Linux endpoint owner isolated from the calling viewer lifecycle."""
import time
from commander.tunnel_linux import LinuxTunnel
from commander.tunnel_supervised import SupervisedEndpoint, serve_owner

def _state(backend):
    return backend.name, backend.created, backend.filtered

def _owner(connection,listen_port):
    serve_owner(connection,LinuxTunnel(listen_port),_state)

class SupervisedLinuxTunnel(SupervisedEndpoint):
    def __init__(self,listen_port):
        super().__init__(listen_port,_owner)
