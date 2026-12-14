# SPDX-License-Identifier: MIT
"""The unit's own root filesystem: the built root plus its SSH keys and network.

The built rootfs.squashfs is the same for every unit and lets nobody log in.
This adds, for one unit, the public key allowed to log in as root, the unit's
SSH host key (made once and kept in the unit directory, so the host key does
not change between updates) and, if present, the unit's own network.conf and
sniffer.conf. The
result is written to UBI volume `rootfs` in place of the generic image.

    unit directory (see config.py)
      dropbear_ed25519_host_key   generated on first use, or imported
      network.conf                optional; replaces /etc/w1700k/network.conf
      sniffer.conf                optional; replaces /etc/w1700k/sniffer.conf
      rootfs.squashfs             the unit's root, rebuilt by every install/update
"""
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from . import config, paperclip
from .log import private_file

HOST_KEY = 'dropbear_ed25519_host_key'
LOGIN_KEY = 'login-key'         # in the unit directory: the fingerprint of the key in its root, or `none'
KNOWN_HOSTS = 'known_hosts'
NETWORK = 'network.conf'
SNIFFER = 'sniffer.conf'
UNIT_CONFIGS = (
    NETWORK, SNIFFER, 'hub.conf', 'sdr.conf', 'sigwatch.conf', 'gpsview.conf',
    'elrs.conf', 'esb.conf', 'esb-video.conf', 'droneid.conf', 'spectrum.conf',
    'radar.conf', 'mesh.conf', 'ddc.conf', 'fpv.conf', 'wfb.conf',
    'auracast.conf', 'tap.conf', 'wireguard.conf', 'ism.conf',
    'soapyremote.conf', 'tx.conf',
)
IMAGE = 'rootfs.squashfs'
# The options Buildroot uses for the generic image (128 KiB blocks, zstd).
MKSQUASHFS_OPTIONS = ['-noappend', '-processors', '1', '-b', '128K', '-comp', 'zstd',
                      '-Xcompression-level', '22', '-all-root', '-repro-time', '0',
                      '-no-progress', '-exit-on-error']
DOCKERFILE = config.ROOT / 'platform/docker/Dockerfile'
CONTAINER_IMAGE = 'w1700k-sdr-build'
KEY_TYPES = (b'ssh-ed25519', b'ecdsa-sha2-nistp256', b'ecdsa-sha2-nistp384',
             b'ecdsa-sha2-nistp521', b'ssh-rsa')
_MKSQUASHFS_HELP = {}


class ProvisionError(ValueError):
    """An input key or file is unusable."""


def _string(data, offset):
    if offset < 0 or offset + 4 > len(data):
        raise ProvisionError('truncated key data')
    length, = struct.unpack_from('>I', data, offset)
    end = offset + 4 + length
    if end > len(data):
        raise ProvisionError('truncated key field')
    return data[offset + 4:end], end


def _wire(*fields):
    return b''.join(struct.pack('>I', len(field)) + field for field in fields)


def dropbear_from_openssh(text):
    """Convert an unencrypted OpenSSH Ed25519 private key to Dropbear's format.

    Dropbear stores string("ssh-ed25519") + string(seed || public key).
    """
    lines = [line.strip() for line in text.strip().splitlines()]
    if lines[:1] != ['-----BEGIN OPENSSH PRIVATE KEY-----'] or \
            lines[-1:] != ['-----END OPENSSH PRIVATE KEY-----']:
        raise ProvisionError('not an OpenSSH private key')
    try:
        blob = base64.b64decode(''.join(lines[1:-1]), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ProvisionError('invalid base64 in OpenSSH private key') from exc
    magic = b'openssh-key-v1\0'
    if not blob.startswith(magic):
        raise ProvisionError('not an openssh-key-v1 private key')
    offset = len(magic)
    cipher, offset = _string(blob, offset)
    _kdf, offset = _string(blob, offset)
    _options, offset = _string(blob, offset)
    if cipher != b'none':
        raise ProvisionError('the host key must not have a passphrase')
    if offset + 4 > len(blob):
        raise ProvisionError('truncated OpenSSH key count')
    count, = struct.unpack_from('>I', blob, offset)
    offset += 4
    if count < 1:
        raise ProvisionError('OpenSSH private key contains no keys')
    for _ in range(count):
        _public, offset = _string(blob, offset)
    private, offset = _string(blob, offset)
    if len(private) < 8:
        raise ProvisionError('truncated OpenSSH private section')
    cursor = 8                                   # two copies of a check integer
    kind, cursor = _string(private, cursor)
    if kind != b'ssh-ed25519':
        raise ProvisionError('the host key must be Ed25519')
    public, cursor = _string(private, cursor)
    secret, cursor = _string(private, cursor)
    if len(public) != 32 or len(secret) != 64 or secret[32:] != public:
        raise ProvisionError('malformed Ed25519 key')
    return _wire(b'ssh-ed25519', secret)


def host_public_key(dropbear_key):
    """The OpenSSH public key line of a Dropbear Ed25519 private key."""
    kind, offset = _string(dropbear_key, 0)
    secret, _ = _string(dropbear_key, offset)
    if kind != b'ssh-ed25519' or len(secret) != 64:
        raise ProvisionError('not a Dropbear Ed25519 key')
    return b'ssh-ed25519 ' + base64.b64encode(_wire(b'ssh-ed25519', secret[32:]))


def fingerprint(public_line):
    parts = public_line.split()
    if len(parts) < 2:
        raise ProvisionError('malformed SSH public key line')
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ProvisionError('invalid base64 in SSH public key') from exc
    return 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')


def _docker_config_bin_dir(env=None):
    src_env = os.environ if env is None else env
    cfg = src_env.get('DOCKER_CONFIG')
    base = Path(cfg).expanduser() if cfg else (Path.home() / '.docker')
    bin_dir = base / 'bin'
    return str(bin_dir) if bin_dir.is_dir() else None


def _container_env(tool=None):
    env = dict(os.environ)
    prepend = []
    if tool:
        found = tool if os.path.isabs(tool) else shutil.which(tool, path=env.get('PATH'))
        if found:
            try:
                real_dir = str(Path(found).resolve().parent)
            except OSError:
                real_dir = None
            if real_dir and os.path.isdir(real_dir):
                prepend.append(real_dir)
    docker_bin = _docker_config_bin_dir(env)
    if docker_bin and docker_bin not in prepend:
        prepend.append(docker_bin)
    if prepend:
        existing = [p for p in env.get('PATH', '').split(os.pathsep) if p]
        missing = [d for d in prepend if d not in existing]
        if missing:
            env['PATH'] = os.pathsep.join([*missing, *existing])
    return env


def _container_engine():
    """Container runtime (W1700K_CONTAINER_ENGINE, docker, or podman), or None."""
    for name in filter(None, (os.environ.get('W1700K_CONTAINER_ENGINE'), 'docker', 'podman')):
        found = shutil.which(name)
        if found:
            return found
    docker_bin = _docker_config_bin_dir()
    if docker_bin:
        for name in filter(None, (os.environ.get('W1700K_CONTAINER_ENGINE'), 'docker', 'podman')):
            found = shutil.which(name, path=docker_bin)
            if found:
                return found
    return None


def _container_tag():
    return f'{CONTAINER_IMAGE}:{hashlib.sha256(DOCKERFILE.read_bytes()).hexdigest()[:12]}'


def _ensure_container_image(tool):
    tag = _container_tag()
    cenv = _container_env(tool)
    if subprocess.run([tool, 'image', 'inspect', tag], capture_output=True, env=cenv).returncode:
        print(f'provision: making the build image {tag} (once per Dockerfile)', flush=True)
        result = subprocess.run([tool, 'build', '-t', tag, '-f', str(DOCKERFILE),
                                 str(DOCKERFILE.parent)], env=cenv)
        if result.returncode:
            raise ProvisionError('could not build the container image for rootfs provisioning')
    return tag


def _is_podman(tool):
    return bool(tool) and 'podman' in Path(tool).name.lower()


def _container_user_args(tool=None):
    if hasattr(os, 'getuid') and sys.platform == 'linux':
        args = ['--user', f'{os.getuid()}:{os.getgid()}']
        if _is_podman(tool) and os.getuid() != 0:
            return ['--userns=keep-id', *args]
        return args
    return []


def generate_host_key():
    """A new Ed25519 host key, made with ssh-keygen and converted for Dropbear."""
    if shutil.which('ssh-keygen'):
        with tempfile.TemporaryDirectory(prefix='w1700k-key-') as temporary:
            path = Path(temporary) / 'key'
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'w1700k',
                            '-f', str(path)], check=True)
            return dropbear_from_openssh(path.read_text(encoding='utf-8'))
    tool = _container_engine()
    if tool and DOCKERFILE.is_file():
        tag = _ensure_container_image(tool)
        with tempfile.TemporaryDirectory(prefix='w1700k-key-') as temporary:
            result = subprocess.run(
                [tool, 'run', '--rm', '-v', f'{temporary}:/work/key', *_container_user_args(tool),
                 tag, 'ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'w1700k',
                 '-f', '/work/key/id_ed25519'],
                capture_output=True, text=True, encoding='utf-8', errors='replace',
                env=_container_env(tool))
            if result.returncode:
                raise ProvisionError(f'ssh-keygen in {tool} failed: {result.stderr.strip()}')
            return dropbear_from_openssh((Path(temporary) / 'id_ed25519').read_text(encoding='utf-8'))
    raise ProvisionError('ssh-keygen (OpenSSH) is needed to make the unit host key')


def host_key(unit_directory, import_from=None):
    """The unit's Dropbear host key: imported, kept from before, or made now."""
    path = Path(unit_directory) / HOST_KEY
    if import_from:
        data = Path(import_from).read_bytes()
        if data.startswith(b'-----BEGIN OPENSSH PRIVATE KEY-----'):
            data = dropbear_from_openssh(data.decode())
        host_public_key(data)                       # validates
        private_file(path, data)
    elif not path.is_file():
        private_file(path, generate_host_key())
    return path.read_bytes()


def authorized_key(path=None):
    """The public key for root logins: the one given, or the user's default."""
    candidates = [Path(path).expanduser()] if path else \
        [Path('~/.ssh').expanduser() / name
         for name in ('id_ed25519.pub', 'id_ecdsa.pub', 'id_rsa.pub')]
    for candidate in candidates:
        if candidate.is_file():
            line = candidate.read_bytes().strip()
            try:
                paperclip.public_key(line)
            except paperclip.KeyProblem as problem:
                raise ProvisionError(f'{candidate}: {problem}')
            return line + b'\n'
    raise ProvisionError('no SSH public key for root logins; pass --authorized-key '
                         'or create ~/.ssh/id_ed25519.pub')


def private_files(unit_directory, public_key, dropbear_key):
    """{path in the root: (bytes, mode)} for one unit."""
    files = {
        f'etc/dropbear/{HOST_KEY}': (dropbear_key, 0o600),
        f'etc/dropbear/{HOST_KEY}.pub': (host_public_key(dropbear_key) + b'\n', 0o644),
    }
    if public_key is not None:              # None: no login key in the root (--no-login-key)
        files['root/.ssh/authorized_keys'] = (public_key, 0o600)
    for name in UNIT_CONFIGS:
        override = Path(unit_directory) / name
        if override.is_file():
            files[f'etc/w1700k/{name}'] = (override.read_bytes(), 0o644)
    return files


def _write(tree, name, data, mode):
    """Write one file into the unpacked root, keeping its directories' modes."""
    path = tree / name
    missing = [parent for parent in reversed(path.relative_to(tree).parents)
               if not (tree / parent).exists()]
    for parent in missing:
        (tree / parent).mkdir(mode=0o700 if parent.name in ('.ssh', 'dropbear') else 0o755)
    parent = path.parent
    saved = parent.stat().st_mode & 0o7777
    parent.chmod(saved | 0o700)
    try:
        if path.is_symlink() or path.exists():
            path.unlink()
        path.write_bytes(data)
        path.chmod(mode)
    finally:
        parent.chmod(saved)


def _mksquashfs_help(binary):
    key = str(binary)
    if key not in _MKSQUASHFS_HELP:
        probe = subprocess.run([key, '-help'], capture_output=True, text=True,
                               encoding='utf-8', errors='replace')
        _MKSQUASHFS_HELP[key] = (probe.stdout or '') + (probe.stderr or '')
    return _MKSQUASHFS_HELP[key]


def _supports_zstd(binary):
    return 'zstd' in _mksquashfs_help(binary).lower()


def _is_case_sensitive(directory):
    with tempfile.TemporaryDirectory(prefix='w1700k-case-', dir=directory) as td:
        a = Path(td) / 'w1700k_case_probe'
        a.write_bytes(b'1')
        return not (Path(td) / 'W1700K_CASE_PROBE').exists()


def _mksquashfs_args(binary):
    """Options and env for `mksquashfs` (handles 4.6+ -repro-time and 4.5.x SOURCE_DATE_EPOCH)."""
    help_text = _mksquashfs_help(binary)
    options = ['-noappend', '-processors', '1', '-b', '128K', '-comp', 'zstd',
               '-Xcompression-level', '22', '-all-root', '-no-progress']
    env = dict(os.environ, TZ='UTC', LC_ALL='C')
    if '-repro-time' in help_text:
        options += ['-repro-time', '0']
        env.pop('SOURCE_DATE_EPOCH', None)
    elif '-mkfs-time' in help_text and '-all-time' in help_text:
        options += ['-mkfs-time', '0', '-all-time', '0']
        env.pop('SOURCE_DATE_EPOCH', None)
    else:
        env['SOURCE_DATE_EPOCH'] = '0'
    if '-exit-on-error' in help_text:
        options.append('-exit-on-error')
    return options, env


def _find_native_tools(tools):
    """(unsquashfs, mksquashfs) on a Linux host with zstd support: Buildroot's first, then PATH.

    Returns None on Windows (NTFS drops POSIX modes/symlinks) and on macOS (APFS is typically
    case-insensitive and Homebrew squashfs may lack zstd) so callers prefer the Linux container.
    """
    if sys.platform != 'linux':
        return None
    br_un, br_mk = Path(tools) / 'unsquashfs', Path(tools) / 'mksquashfs'
    if br_un.is_file() and br_mk.is_file() and _supports_zstd(br_mk):
        return br_un, br_mk
    sys_un, sys_mk = shutil.which('unsquashfs'), shutil.which('mksquashfs')
    if sys_un and sys_mk and _supports_zstd(sys_mk):
        return Path(sys_un), Path(sys_mk)
    return None


CONTAINER_REPACK_SCRIPT = """\
import json, os, shutil, subprocess, tempfile
from pathlib import Path

work = Path('/work/prov')
manifest = json.loads((work / 'manifest.json').read_text())
with tempfile.TemporaryDirectory(prefix='w1700k-root-') as tmp:
    tree = Path(tmp) / 'root'
    subprocess.run(['unsquashfs', '-no-xattrs', '-quiet', '-no-progress', '-d',
                    str(tree), str(work / 'generic.squashfs')],
                   check=True, stdout=subprocess.DEVNULL)
    dropbear = tree / 'etc/dropbear'
    if dropbear.is_symlink():
        etc_mode = dropbear.parent.stat().st_mode & 0o7777
        dropbear.parent.chmod(etc_mode | 0o700)
        dropbear.unlink()
        dropbear.mkdir(mode=0o700)
        dropbear.parent.chmod(etc_mode)
    for rel, index, mode in manifest:
        path = tree / rel
        missing = [p for p in reversed(path.relative_to(tree).parents) if not (tree / p).exists()]
        for p in missing:
            (tree / p).mkdir(mode=0o700 if p.name in ('.ssh', 'dropbear') else 0o755)
        parent = path.parent
        saved = parent.stat().st_mode & 0o7777
        parent.chmod(saved | 0o700)
        try:
            if path.is_symlink() or path.exists():
                path.unlink()
            shutil.copyfile(work / 'files' / str(index), path)
            path.chmod(mode)
        finally:
            parent.chmod(saved)
    probe = subprocess.run(['mksquashfs', '-help'], capture_output=True, text=True)
    help_text = (probe.stdout or '') + (probe.stderr or '')
    opts = ['-noappend', '-processors', '1', '-b', '128K', '-comp', 'zstd',
            '-Xcompression-level', '22', '-all-root', '-no-progress']
    env = dict(os.environ, TZ='UTC', LC_ALL='C')
    if '-repro-time' in help_text:
        opts += ['-repro-time', '0']
        env.pop('SOURCE_DATE_EPOCH', None)
    elif '-mkfs-time' in help_text and '-all-time' in help_text:
        opts += ['-mkfs-time', '0', '-all-time', '0']
        env.pop('SOURCE_DATE_EPOCH', None)
    else:
        env['SOURCE_DATE_EPOCH'] = '0'
    if '-exit-on-error' in help_text:
        opts.append('-exit-on-error')
    out = Path(tmp) / 'rootfs.squashfs'
    subprocess.run(['mksquashfs', str(tree), str(out), *opts],
                   env=env, check=True, stdout=subprocess.DEVNULL)
    shutil.copyfile(out, work / 'rootfs.squashfs')
"""


def _build_in_container(unit_directory, files, generic, output, tool):
    """Repack the unit rootfs inside the Linux build container (macOS / Windows / minimal hosts)."""
    tag = _ensure_container_image(tool)
    with tempfile.TemporaryDirectory(prefix='w1700k-root-', dir=unit_directory) as temporary:
        work = Path(temporary)
        shutil.copyfile(generic, work / 'generic.squashfs')
        staged = work / 'files'
        staged.mkdir()
        manifest = []
        for index, (name, (data, mode)) in enumerate(files.items()):
            (staged / str(index)).write_bytes(data)
            manifest.append([name, index, mode])
        (work / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8', newline='\n')
        (work / 'repack.py').write_text(CONTAINER_REPACK_SCRIPT, encoding='utf-8', newline='\n')
        result = subprocess.run(
            [tool, 'run', '--rm', '-v', f'{work}:/work/prov', *_container_user_args(tool),
             tag, 'python3', '/work/prov/repack.py'],
            capture_output=True, text=True, encoding='utf-8', errors='replace',
            env=_container_env(tool))
        if result.returncode:
            raise ProvisionError(f'rootfs provisioning in {tool} failed: '
                                 f'{(result.stderr or result.stdout).strip()}')
        partial = work / IMAGE
        if not partial.is_file() or partial.read_bytes()[:4] != b'hsqs':
            raise ProvisionError('mksquashfs did not produce a SquashFS image')
        if partial.stat().st_size > config.partitions.ROOTFS_VOLUME_BYTES:
            raise ProvisionError('the unit root does not fit its volume')
        partial.chmod(0o600)
        partial.replace(output)
    return output


def build(unit_directory, public_key, dropbear_key, generic=config.ROOTFS,
          tools=config.SQUASHFS_TOOLS):
    """Write the unit's rootfs.squashfs into its directory and return the path."""
    generic = Path(generic)
    if not generic.exists():
        raise ProvisionError(f'{generic} is missing; run `uv run build.py`')
    unit_directory = Path(unit_directory)
    output = unit_directory / IMAGE
    files = private_files(unit_directory, public_key, dropbear_key)
    native = _find_native_tools(tools)
    if native is None:
        tool = _container_engine()
        if tool and DOCKERFILE.is_file():
            return _build_in_container(unit_directory, files, generic, output, tool)
        # macOS fallback when no container runtime is available: only allow native squashfs-tools
        # if zstd is supported AND the unit directory is on a case-sensitive filesystem.
        if sys.platform == 'darwin':
            sys_un, sys_mk = shutil.which('unsquashfs'), shutil.which('mksquashfs')
            if sys_un and sys_mk:
                if not _supports_zstd(sys_mk):
                    raise ProvisionError('native mksquashfs lacks zstd support; install Docker Desktop/Podman '
                                         'or a zstd-enabled squashfs-tools')
                if not _is_case_sensitive(unit_directory):
                    raise ProvisionError('cannot unpack Linux rootfs onto case-insensitive macOS APFS; '
                                         'install Docker Desktop or Podman (same as `uv run build.py`)')
                native = (Path(sys_un), Path(sys_mk))
        if native is None:
            hint = ('install Docker Desktop or Podman (same as `uv run build.py`)'
                    if os.name == 'nt' or sys.platform == 'darwin' else
                    'install squashfs-tools with zstd support (`apt install squashfs-tools`) or Docker/Podman')
            raise ProvisionError(f'unsquashfs/mksquashfs not found and no container runtime available; {hint}')
    unsquashfs, mksquashfs = native
    with tempfile.TemporaryDirectory(prefix='w1700k-root-', dir=unit_directory) as temporary:
        tree = Path(temporary) / 'root'
        subprocess.run([str(unsquashfs), '-no-xattrs', '-quiet', '-no-progress', '-d',
                        str(tree), str(generic)], check=True, stdout=subprocess.DEVNULL)
        # The generic root links /etc/dropbear to a RAM directory for per-boot keys.
        dropbear = tree / 'etc/dropbear'
        if dropbear.is_symlink():
            etc_mode = dropbear.parent.stat().st_mode & 0o7777
            dropbear.parent.chmod(etc_mode | 0o700)
            dropbear.unlink()
            dropbear.mkdir(mode=0o700)
            dropbear.parent.chmod(etc_mode)
        for name, (data, mode) in files.items():
            _write(tree, name, data, mode)
        options, env = _mksquashfs_args(mksquashfs)
        partial = Path(temporary) / IMAGE
        subprocess.run([str(mksquashfs), str(tree), str(partial), *options],
                       env=env, check=True, stdout=subprocess.DEVNULL)
        if partial.read_bytes()[:4] != b'hsqs':
            raise ProvisionError('mksquashfs did not produce a SquashFS image')
        if partial.stat().st_size > config.partitions.ROOTFS_VOLUME_BYTES:
            raise ProvisionError('the unit root does not fit its volume')
        partial.chmod(0o600)
        partial.replace(output)
    return output


def _export_address(unit_directory):
    """Export-port IPv4 address (default 10.77.0.1) from unit or repo network.conf."""
    for path in (Path(unit_directory) / NETWORK,
                 config.ROOT / 'platform/rootfs/overlay/etc/w1700k/network.conf'):
        if path.is_file():
            for line in path.read_text(encoding='utf-8').splitlines():
                line = line.strip()
                if line.startswith('EXPORT_ADDRESS='):
                    return line.split('=', 1)[1].strip().strip('"\'').split('/', 1)[0]
    return '10.77.0.1'


def write_known_hosts(unit_directory, public, addresses):
    """Record the unit's SSH host key for each reachable IP (management and export)."""
    seen = []
    for addr in addresses:
        if addr and addr not in seen:
            seen.append(addr)
    (Path(unit_directory) / KNOWN_HOSTS).write_text(
        ''.join(f'{addr} {public}\n' for addr in seen),
        encoding='utf-8',
        newline='\n',
    )


def provision(unit_directory, authorized_key_path=None, import_host_key=None, address='192.168.1.1',
              generic=None, no_login_key=False, say=print):
    """Build the unit's root (from `generic`, default this build's); returns (image path, host
    public key line). Also writes `known_hosts` in the unit's directory, for the host tools'
    `unit.known_hosts`.

    With `no_login_key` the root has no login key built in: the unit takes its key from its reset
    button alone (init/key). What the root carries is noted in the unit's directory, and a root
    with a key made for a unit whose last one had none is said, since that is easily done by
    leaving the option out."""
    unit_directory = Path(unit_directory)
    unit_directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    dropbear_key = host_key(unit_directory, import_host_key)
    key = None if no_login_key else authorized_key(authorized_key_path)
    image = build(unit_directory, key, dropbear_key, **({'generic': generic} if generic else {}))
    public = host_public_key(dropbear_key).decode()
    write_known_hosts(unit_directory, public, (address, '192.168.1.1', _export_address(unit_directory)))
    carries = 'none' if key is None else paperclip.fingerprint(key.split()[1].decode())
    note = unit_directory / LOGIN_KEY
    if key is not None and note.is_file() and note.read_text(encoding='utf-8').strip() == 'none':
        say(f'note: this root has a login key built in ({carries}); the last one made for this unit '
            'had none (--no-login-key)')
    note.write_text(carries + '\n', encoding='utf-8', newline='\n')
    return image, public
