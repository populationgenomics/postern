import pathlib

import pytest

from postern import _sandbox
from postern._sandbox import IsolationError, Sandbox, SandboxProfile, build_base_argv, bwrap_credentials


def test_hardened_flags_present():
    argv = build_base_argv(SandboxProfile(), seccomp_fd=None)
    for flag in ('--unshare-all', '--new-session', '--cap-drop', 'ALL', '--die-with-parent', '--clearenv'):
        assert flag in argv
    assert argv[argv.index('/usr') - 1] == '--ro-bind'


def test_user_and_cgroup_namespaces_are_strict():
    # Explicit --unshare-user/--unshare-cgroup upgrade --unshare-all's best-effort
    # -try variants, so a missing user namespace is a launch failure rather than a
    # silent fall-through to a real-root guest.
    argv = build_base_argv(SandboxProfile(), seccomp_fd=None)
    assert '--unshare-user' in argv
    assert '--unshare-cgroup' in argv


def test_cgroup_namespace_false_names_every_other_namespace_strictly():
    # --unshare-all carries --unshare-cgroup-try, so it cannot appear: the guest
    # would get a cgroup namespace wherever the kernel offers one.
    argv = build_base_argv(SandboxProfile(cgroup_namespace=False), seccomp_fd=None)
    unshared = sorted(flag for flag in argv if flag.startswith('--unshare'))
    assert unshared == ['--unshare-ipc', '--unshare-net', '--unshare-pid', '--unshare-user', '--unshare-uts']


def test_ephemeral_workspace_is_tmpfs():
    argv = build_base_argv(SandboxProfile(workspace=None), seccomp_fd=None)
    assert '--tmpfs' in argv
    assert '/workspace' in argv
    assert '--bind' not in argv  # no host directory is bound writable


def test_non_root_guest_uid_gid_by_default():
    argv = build_base_argv(SandboxProfile(), seccomp_fd=None)
    assert argv[argv.index('--uid') + 1] == '65534'
    assert argv[argv.index('--gid') + 1] == '65534'


def test_guest_uid_none_leaves_uid_unset():
    argv = build_base_argv(SandboxProfile(guest_uid=None, guest_gid=None), seccomp_fd=None)
    assert '--uid' not in argv
    assert '--gid' not in argv


def test_tmp_and_ephemeral_workspace_are_world_writable():
    # A non-root guest needs a writable /tmp and cwd; --perms 1777 precedes each.
    argv = build_base_argv(SandboxProfile(workspace=None), seccomp_fd=None)
    assert argv[argv.index('/tmp') - 1] == '--tmpfs'  # noqa: S108
    assert argv[argv.index('/tmp') - 2] == '1777'  # noqa: S108
    assert argv[argv.index('/workspace') - 1] == '--tmpfs'
    assert argv[argv.index('/workspace') - 2] == '1777'


def test_proc_sysctl_surface_masked_read_only():
    # bwrap's fresh --proc re-exposes /proc/sys writable; a guest whose kernel uid
    # maps to root then owns the global sysctls and escapes by writing
    # core_pattern. The mask must be a read-only self-bind applied *after* --proc.
    argv = build_base_argv(SandboxProfile(), seccomp_fd=None)
    proc_at = argv.index('/proc')
    for path in ('/proc/sys', '/proc/sysrq-trigger', '/proc/kcore'):
        i = argv.index(path)
        assert argv[i - 1] == '--ro-bind-try'
        assert argv[i + 1] == path  # bound over itself, read-only
        assert i > proc_at  # layered on top of the fresh procfs, not before it


def test_bwrap_credentials_no_drop_by_default():
    # host_uid unset: no privilege drop, at either euid.
    assert bwrap_credentials(SandboxProfile(), euid=0) == []
    assert bwrap_credentials(SandboxProfile(), euid=1000) == []


def test_bwrap_credentials_opt_in_when_root():
    # host_uid set + we are root: run bwrap non-root, dropping supplementary groups.
    creds = bwrap_credentials(SandboxProfile(host_uid=65534), euid=0)
    assert creds == ['--uid', '65534', '--gid', '65534']  # gid from guest_gid
    creds = bwrap_credentials(SandboxProfile(host_uid=100000, host_gid=100000, guest_gid=65534), euid=0)
    assert creds == ['--uid', '100000', '--gid', '100000']  # host_gid wins
    creds = bwrap_credentials(SandboxProfile(host_uid=100000, guest_gid=None), euid=0)
    assert creds == ['--uid', '100000']  # no gid to drop to


@pytest.mark.parametrize('host_uid', [65534, 1000], ids=['another-uid', 'its-own-uid'])
def test_bwrap_credentials_refuse_a_drop_when_not_root(host_uid):
    # The drop sets the gid and clears the groups too, which only root can do, even at its own uid.
    with pytest.raises(IsolationError, match=f'host_uid={host_uid} needs a root controller'):
        bwrap_credentials(SandboxProfile(host_uid=host_uid), euid=1000)


def test_a_sandbox_whose_controller_cannot_apply_host_uid_is_refused_when_built(monkeypatch):
    monkeypatch.setattr(_sandbox.os, 'geteuid', lambda: 1000)
    with pytest.raises(IsolationError, match='this one runs at uid 1000'):
        Sandbox(SandboxProfile(host_uid=65534))


@pytest.mark.parametrize(
    'ids',
    [
        {'host_uid': 0},  # no drop at all
        {'host_uid': -1},
        {'host_uid': 2**32 - 1},  # (uid_t)-1: setresuid leaves the uid unchanged
        {'host_uid': 65534, 'host_gid': -1},
        {'host_uid': 65534, 'host_gid': 2**32 - 1},
        {'host_uid': 65534, 'guest_gid': 2**32 - 1},  # the gid the drop falls back to
    ],
)
def test_sandbox_refuses_a_uid_drop_that_would_not_drop(ids):
    # At construction, at any euid: a root controller's launch would otherwise fail inside the launcher.
    with pytest.raises(ValueError, match='host_uid'):
        Sandbox(SandboxProfile(**ids))


def test_bound_workspace(tmp_path):
    argv = build_base_argv(SandboxProfile(workspace=tmp_path), seccomp_fd=None)
    assert '--bind' in argv
    assert str(tmp_path) in argv


def test_seccomp_fd_wired():
    argv = build_base_argv(SandboxProfile(), seccomp_fd=7)
    assert argv[argv.index('--seccomp') + 1] == '7'


def test_no_etc_or_home_bind_by_default():
    argv = build_base_argv(SandboxProfile(), seccomp_fd=None)
    # Only /etc/ld.so.cache is exposed, never /etc wholesale or /home/root.
    assert '/etc' not in argv
    assert '/home' not in argv
    assert '/root' not in argv


def test_rootfs_prefixes_system_dirs():
    argv = build_base_argv(SandboxProfile(rootfs=pathlib.Path('/opt/guest-root')), seccomp_fd=None)
    i = argv.index('/opt/guest-root/usr')
    assert argv[i - 1] == '--ro-bind'  # bound from the rootfs
    assert argv[i + 1] == '/usr'  # mapped to the guest's /usr
    assert '/opt/guest-root/bin' in argv  # the rest of the base too


def test_optional_ro_bind_is_try():
    argv = build_base_argv(SandboxProfile(ro_binds=[('/host/opt', '/opt')]), seccomp_fd=None)
    i = argv.index('/host/opt')
    assert argv[i - 1] == '--ro-bind-try'  # missing source skipped silently
    assert argv[i + 1] == '/opt'


def test_required_ro_bind_is_strict():
    # A required bind maps to --ro-bind, so a missing source fails the launch
    # instead of being skipped and surfacing later as an in-guest ENOENT.
    argv = build_base_argv(SandboxProfile(required_ro_binds=[('/host/tools', '/tools')]), seccomp_fd=None)
    i = argv.index('/host/tools')
    assert argv[i - 1] == '--ro-bind'
    assert argv[i + 1] == '/tools'


def test_with_venv_binds_and_sets_python(tmp_path):
    venv = tmp_path / 'env'
    (venv / 'bin').mkdir(parents=True)
    profile = SandboxProfile.with_venv(venv)
    assert profile.python == str(venv.resolve() / 'bin' / 'python')
    argv = build_base_argv(profile, seccomp_fd=None)
    i = argv.index(str(venv.resolve()))
    assert argv[i - 1] == '--ro-bind'  # strict: a missing venv fails the launch


def test_with_venv_extends_required_ro_binds(tmp_path):
    venv = tmp_path / 'env'
    (venv / 'bin').mkdir(parents=True)
    profile = SandboxProfile.with_venv(venv, required_ro_binds=[('/host/tools', '/tools')])
    assert ('/host/tools', '/tools') in profile.required_ro_binds
    assert (str(venv.resolve()), str(venv.resolve())) in profile.required_ro_binds


def test_stubs_dir_bound_and_on_pythonpath():
    argv = build_base_argv(SandboxProfile(stubs='/srv/stubs'), seccomp_fd=None)
    i = argv.index('/srv/stubs')
    assert argv[i - 1] == '--ro-bind'
    assert argv[i + 1] == '/run/postern/stubs'
    assert argv[argv.index('PYTHONPATH') + 1] == '/run/postern/stubs'


def test_stubs_files_bound_individually():
    argv = build_base_argv(SandboxProfile(stubs=['/a/greeter_pb2.py', '/a/greeter_pb2_grpc.py']), seccomp_fd=None)
    assert '/run/postern/stubs/greeter_pb2.py' in argv
    assert '/run/postern/stubs/greeter_pb2_grpc.py' in argv
    assert argv[argv.index('PYTHONPATH') + 1] == '/run/postern/stubs'


def test_stubs_pythonpath_prepends_existing():
    profile = SandboxProfile(stubs='/srv/stubs', env={'PATH': '/usr/bin', 'PYTHONPATH': '/extra'})
    argv = build_base_argv(profile, seccomp_fd=None)
    assert argv[argv.index('PYTHONPATH') + 1] == '/run/postern/stubs:/extra'
