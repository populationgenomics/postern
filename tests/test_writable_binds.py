"""A launch refuses a writable bind that would carry a cgroupfs into the guest.

The mount-table parsing and the match are pure and run anywhere; the refusal
itself sits on the launch path, so those tests need Linux + bubblewrap.
"""

import contextlib
import pathlib

import pytest

from postern import IsolationError, Sandbox, SandboxProfile, _sandbox, available
from postern._sandbox import _cgroupfs_bound_with, _mount_table

needs_bwrap = pytest.mark.skipif(not available(), reason='requires Linux + bubblewrap')

_MOUNTINFO = (
    '28 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n'
    '22 28 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw\n'
    '30 22 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:9 - cgroup2 cgroup2 rw,nsdelegate\n'
    '40 28 0:35 / /mnt/with\\040space rw - tmpfs tmpfs rw\n'
    '41 28 0:36 / /mnt/v1/memory rw master:1 shared:2 - cgroup cgroup rw,memory\n'
)


class _FakeHatch:
    def __init__(self, path):
        self._path = path

    @property
    def socket_path(self):
        return self._path

    @contextlib.contextmanager
    def accepting(self):
        yield self


def _a_cgroupfs():
    """The mount point of a cgroupfs on this host; skips the test when there is none."""
    mounts = _mount_table(pathlib.Path('/proc/self/mountinfo').read_text())
    points = [point for point, fstype in mounts if fstype in ('cgroup', 'cgroup2')]
    if not points:
        pytest.skip('no cgroupfs mounted here')
    return pathlib.Path(points[0])


def test_mount_table_reads_the_point_and_the_type_past_the_optional_fields():
    assert _mount_table(_MOUNTINFO) == [
        ('/', 'ext4'),
        ('/sys', 'sysfs'),
        ('/sys/fs/cgroup', 'cgroup2'),
        ('/mnt/with space', 'tmpfs'),
        ('/mnt/v1/memory', 'cgroup'),
    ]


@pytest.mark.parametrize('line', ['', 'not a mountinfo line', '28 1 8:1 / / rw,relatime shared:1 ext4 /dev/sda1 rw'])
def test_mount_table_rejects_a_line_it_cannot_read(line):
    with pytest.raises(ValueError, match='malformed mountinfo line'):
        _mount_table(_MOUNTINFO + line + '\n')


def test_mount_table_rejects_an_empty_text():
    with pytest.raises(ValueError, match='mount table is empty'):
        _mount_table('')


@pytest.mark.parametrize('separator', ['\r', '\v', '\f', '\x1c', '\x85', '\u2028'])
def test_mount_table_keeps_a_point_whole_across_what_only_python_calls_a_line_end(separator):
    point = f'/mnt/a{separator}b'
    assert _mount_table(f'40 28 0:35 / {point} rw - tmpfs tmpfs rw\n') == [(point, 'tmpfs')]


@pytest.mark.parametrize(
    ('source', 'carried'),
    [
        ('/sys/fs/cgroup', '/sys/fs/cgroup'),  # the mount itself
        ('/sys/fs/cgroup/job/1', '/sys/fs/cgroup'),  # on it
        ('/sys', '/sys/fs/cgroup'),  # above it: a recursive bind brings it along
        ('/', '/sys/fs/cgroup'),
        ('/mnt/v1', '/mnt/v1/memory'),  # cgroup v1 counts too
        ('/sys/fs/cgroup2', None),  # a sibling whose name merely starts the same
        ('/mnt/with space', None),
        ('/srv/workspaces/a', None),
    ],
)
def test_cgroupfs_bound_with(source, carried):
    assert _cgroupfs_bound_with(source, _mount_table(_MOUNTINFO)) == carried


@needs_bwrap
def test_a_workspace_on_a_cgroupfs_is_refused():
    sandbox = Sandbox(SandboxProfile(workspace=_a_cgroupfs()))
    with pytest.raises(IsolationError, match='cgroupfs'):
        sandbox.run(['true'])


@needs_bwrap
def test_a_workspace_with_a_cgroupfs_beneath_it_is_refused():
    sandbox = Sandbox(SandboxProfile(workspace=_a_cgroupfs().parent))
    with pytest.raises(IsolationError, match='cgroupfs'):
        sandbox.run(['true'])


@needs_bwrap
def test_a_hatch_socket_on_a_cgroupfs_is_refused():
    sandbox = Sandbox(hatch=_FakeHatch(str(_a_cgroupfs() / 'cgroup.procs')))
    with pytest.raises(IsolationError, match='cgroupfs'):
        sandbox.run(['true'])


@needs_bwrap
def test_the_refusal_does_not_depend_on_the_cgroup_namespace():
    sandbox = Sandbox(SandboxProfile(workspace=_a_cgroupfs(), cgroup_namespace=False))
    with pytest.raises(IsolationError, match='cgroupfs'):
        sandbox.run(['true'])


@needs_bwrap
def test_a_bind_source_that_cannot_be_resolved_fails_the_launch(monkeypatch):
    def unresolvable(path):
        raise FileNotFoundError(path)

    with Sandbox() as sandbox:
        monkeypatch.setattr(_sandbox.os.path, 'realpath', unresolvable)
        with pytest.raises(IsolationError, match='cannot resolve'):
            sandbox.run(['true'])


@needs_bwrap
@pytest.mark.parametrize('content', [None, ''], ids=['absent', 'empty'])
def test_an_unreadable_mount_table_fails_the_launch(monkeypatch, tmp_path, content):
    table = tmp_path / 'mountinfo'
    if content is not None:
        table.write_text(content)
    monkeypatch.setattr(_sandbox, '_MOUNTINFO', str(table))
    with Sandbox() as sandbox, pytest.raises(IsolationError, match='cannot read'):
        sandbox.run(['true'])


@needs_bwrap
def test_a_workspace_that_is_a_symlink_onto_a_cgroupfs_is_refused(tmp_path):
    link = tmp_path / 'workspace'
    link.symlink_to(_a_cgroupfs())
    with Sandbox(SandboxProfile(workspace=link)) as sandbox, pytest.raises(IsolationError, match='cgroupfs'):
        sandbox.run(['true'])
