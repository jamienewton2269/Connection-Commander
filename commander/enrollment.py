"""Direct-only enrollment: endpoint retains the token; only its digest travels."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import subprocess
import base64

from commander.profiles import validate


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", value):
        raise ValueError("invalid device ID or group")
    return value


def service_map(services):
    if not isinstance(services, dict) or any(
        kind not in ("ru", "rdp", "ssh", "vnc") or type(port) is not int or not 1 <= port <= 65535
        for kind, port in services.items()
    ):
        raise ValueError("invalid services")
    return dict(services)


def digest(token):
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        raise ValueError("expected an independently generated 32-byte token")
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def private_windows_acl(path):
    """Fail closed unless the current user and SYSTEM are the only allowed principals."""
    script = r"""
$ErrorActionPreference='Stop'
$sid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$acl=Get-Acl -LiteralPath $env:JNS_COMMANDER_ACL_PATH
$allowed=@($sid,'S-1-5-18')
if(-not $acl.AreAccessRulesProtected){exit 2}
foreach($ace in $acl.Access){
 if($ace.AccessControlType -eq 'Allow'){
  $value=$ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
  if($allowed -notcontains $value){exit 2}
 }
}
"""
    env = dict(os.environ, JNS_COMMANDER_ACL_PATH=str(path.resolve()))
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                            env=env, capture_output=True, timeout=10)
    if result.returncode != 0:
        raise PermissionError("Windows enrollment path requires protected current-user/SYSTEM ACLs")


def prepare_config(path, origin, identity, name, services, issued_token=None):
    """Create once, or recover the same digest. Never return or print the token.

    Windows's Python chmod does not implement restrictive ACLs. The documented
    PowerShell bootstrap creates the directory and sets user/SYSTEM-only ACLs
    before calling this function. Unix users must use a private parent.
    """
    path = Path(path).expanduser()
    origin = validate("Directory", origin)["server"]
    identifier(identity)
    if not isinstance(name, str) or not 1 <= len(name) <= 128 or any(ord(c) < 32 for c in name):
        raise ValueError("invalid device name")
    services = service_map(services)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.parent.is_symlink() or path.is_symlink():
        raise ValueError("configuration must not be a symlink")
    if os.name == "nt":
        private_windows_acl(path.parent)
    else:
        st = path.parent.stat()
        if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077:
            raise PermissionError("configuration parent must be private (mode 0700)")
    if issued_token is not None: digest(issued_token)
    expected = dict(server=origin, identity=identity, name=name, services=services)
    if path.exists():
        if os.name == "nt":
            private_windows_acl(path)
        else:
            st = path.stat()
            if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077:
                raise PermissionError("configuration must be private (mode 0600)")
        with path.open(encoding="utf-8") as f:
            current = json.load(f)
        if set(current) != set(expected) | {"token"} or any(current[k] != v for k, v in expected.items()):
            raise ValueError("existing configuration differs; not overwritten")
        if issued_token is not None and not secrets.compare_digest(current["token"],issued_token):
            raise ValueError("existing credential differs; not overwritten")
        result = digest(current["token"])
    else:
        token = issued_token if issued_token is not None else secrets.token_urlsafe(32)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(dict(expected, token=token), f, indent=2)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        if os.name == "nt":
            # Inherited rules are current-user and SYSTEM only (validated on parent).
            # Protect the file and retain those ACEs before returning the digest.
            script = r"""
$ErrorActionPreference='Stop'
$acl=Get-Acl -LiteralPath $env:JNS_COMMANDER_ACL_PATH
$acl.SetAccessRuleProtection($true,$true)
Set-Acl -LiteralPath $env:JNS_COMMANDER_ACL_PATH -AclObject $acl
"""
            env = dict(os.environ, JNS_COMMANDER_ACL_PATH=str(path.resolve()))
            encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
            subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-EncodedCommand",encoded],
                           env=env,capture_output=True,timeout=10,check=True)
            private_windows_acl(path)
        result = digest(token)
    return {"identity": identity, "token_sha256": result}


@contextmanager
def config_lock(path):
    if os.name == "nt":
        raise OSError("server enrollment requires a POSIX host")
    import fcntl
    fd = os.open(str(path) + ".enroll.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def enroll_digest(path, identity, group, token_sha256):
    """Atomically add one identity; conflicting replacement is never automatic."""
    path = Path(path)
    identifier(identity)
    identifier(group)
    if not isinstance(token_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", token_sha256):
        raise ValueError("invalid token digest")
    entry = [group, token_sha256]
    with config_lock(path):
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) & 0o077:
            raise PermissionError("server configuration must be a private regular file")
        with path.open(encoding="utf-8") as f:
            config = json.load(f)
        credentials = config.get("credentials")
        if not isinstance(credentials, dict):
            raise ValueError("invalid server credential store")
        if identity in credentials:
            if credentials[identity] != entry:
                raise ValueError("existing device credential differs; not overwritten")
            return {"identity": identity, "group": group, "changed": False}
        if any(isinstance(v, list) and len(v) == 2 and v[1] == token_sha256 for v in credentials.values()):
            raise ValueError("device credential digest already belongs to another identity")
        credentials[identity] = entry
        fd, tmp = tempfile.mkstemp(prefix=".enroll-", dir=path.parent)
        try:
            os.fchmod(fd, stat.S_IMODE(st.st_mode))
            if os.getuid() == 0:
                os.fchown(fd, st.st_uid, st.st_gid)
            elif os.fstat(fd).st_uid != st.st_uid or os.fstat(fd).st_gid != st.st_gid:
                raise PermissionError("unable to preserve server configuration ownership")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                fd = None
                json.dump(config, f, indent=2)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if fd is not None:
                os.close(fd)
            if os.path.exists(tmp):
                os.unlink(tmp)
    return {"identity": identity, "group": group, "changed": True}

# Persistent server-side invitations, independent of legacy digest enrollment.
from commander.invitations import Enrollment
