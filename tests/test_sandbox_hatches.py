"""Sandbox hatch wiring: opt-in, several at once, and no colliding guest paths.

Construction-only (no bubblewrap): the normalization and validation live in
__init__, and the bind/env derivation is a pure function of the hatch objects —
neither needs a launch. The bwrap end of the same wiring is covered by the e2e
suites.
"""

import contextlib
import errno
import os
import socket
import stat
import tempfile

import pytest

from postern import Sandbox
from postern._sandbox import _GUEST_SOCK, GUEST_CONNECT, guest_env_var, guest_socket_path


class _FakeHatch:
    """A minimal Hatch: the unnamed singleton, bound at POSTERN_HATCH."""

    def __init__(self, path='/tmp/postern-fake.sock'):  # noqa: S108 — not opened, just a path
        self._path = path

    @property
    def socket_path(self):
        return self._path

    @contextlib.contextmanager
    def accepting(self):
        yield self


class _FakeNamedHatch(_FakeHatch):
    """A named hatch, as UnixSocketHatch is: its own guest socket and env var."""

    def __init__(self, name, path=None):
        super().__init__(path or f'/tmp/postern-{name}.sock')  # noqa: S108 — not opened
        self.guest_name = name


class _FakeConnectorHatch(_FakeNamedHatch):
    guest_connector = True


def _wiring(sandbox):
    """The binds and env for hatches that each serve on a socket of their own, as the fakes here do."""
    return sandbox._hatch_wiring([hatch.socket_path for hatch in sandbox._hatches])


# -- opt-in ------------------------------------------------------------------ #
def test_no_hatch_opens_no_channel():
    sandbox = Sandbox()
    assert sandbox._hatches == []
    binds, env = _wiring(sandbox)
    sandbox.close()
    assert binds == []
    assert env == {}


def test_single_hatch_is_normalized_to_a_list():
    hatch = _FakeHatch()
    sandbox = Sandbox(hatch=hatch)
    assert sandbox._hatches == [hatch]
    sandbox.close()


def test_unnamed_hatch_keeps_the_legacy_socket_and_env_var():
    # GrpcHatch declares no name, so nothing about its wiring changes.
    sandbox = Sandbox(hatch=_FakeHatch())
    binds, env = _wiring(sandbox)
    sandbox.close()
    assert binds == ['--ro-bind', '/tmp/postern-fake.sock', _GUEST_SOCK]  # noqa: S108
    assert env == {'POSTERN_HATCH': _GUEST_SOCK}


def test_two_unnamed_hatches_are_rejected():
    with pytest.raises(ValueError, match='unnamed'):
        Sandbox(hatch=[_FakeHatch(), _FakeHatch()])


# -- named hatches: several of a kind, one socket per resource --------------- #
def test_several_named_hatches_are_allowed():
    # The point of naming: a Unix socket hatch per resource, which a single-hatch
    # sandbox could not express.
    a, b, c = _FakeNamedHatch('repo_a'), _FakeNamedHatch('repo_b'), _FakeNamedHatch('repo_c')
    sandbox = Sandbox(hatch=[a, b, c])
    assert sandbox._hatches == [a, b, c]
    sandbox.close()


def test_named_hatches_coexist_with_the_unnamed_one():
    sandbox = Sandbox(hatch=[_FakeHatch(), _FakeNamedHatch('repo')])
    binds, env = _wiring(sandbox)
    sandbox.close()
    assert env['POSTERN_HATCH'] == _GUEST_SOCK
    assert env['POSTERN_HATCH_REPO'] == guest_socket_path('repo')
    # Every guest path is distinct, or one bind would shadow another.
    bound = [binds[i + 2] for i in range(0, len(binds), 3)]
    assert len(set(bound)) == len(bound)


def test_a_named_hatch_does_not_consume_the_unnamed_slot():
    sandbox = Sandbox(hatch=[_FakeHatch(), _FakeNamedHatch('repo')])
    sandbox.close()  # no ValueError: only the *unnamed* hatch is a singleton


def test_duplicate_hatch_names_are_rejected():
    # Two hatches of the same name collide on every derived artefact at once; the
    # guest socket path is the one reported first because it is the one that would
    # have silently shadowed a bind.
    with pytest.raises(ValueError, match='must not share guest socket paths'):
        Sandbox(hatch=[_FakeNamedHatch('repo'), _FakeNamedHatch('repo')])


def test_env_var_and_socket_are_derived_from_the_name():
    assert guest_env_var('repo') == 'POSTERN_HATCH_REPO'
    assert guest_socket_path('repo') == '/run/postern/repo.sock'


@pytest.mark.parametrize('name', ['has-dash', '../escape', 'a/b', '', '1st', 'with space'])
def test_unusable_hatch_names_are_refused(name):
    # A name is a path component and an env-var tail, so anything that could
    # escape /run/postern or collide after upper-casing is refused outright.
    with pytest.raises(ValueError, match='identifier'):
        Sandbox(hatch=_FakeNamedHatch(name))


# -- the in-guest connector -------------------------------------------------- #
def test_connector_is_bound_only_when_a_hatch_asks_for_it():
    plain = Sandbox(hatch=_FakeNamedHatch('repo'))
    binds, env = _wiring(plain)
    plain.close()
    assert GUEST_CONNECT not in binds
    assert 'POSTERN_CONNECT' not in env

    wanting = Sandbox(hatch=_FakeConnectorHatch('repo'))
    binds, env = _wiring(wanting)
    wanting.close()
    assert env['POSTERN_CONNECT'] == GUEST_CONNECT
    assert binds[-3:] == ['--ro-bind', binds[-2], GUEST_CONNECT]


def test_connector_is_bound_once_for_many_hatches():
    sandbox = Sandbox(hatch=[_FakeConnectorHatch('a'), _FakeConnectorHatch('b')])
    binds, _ = _wiring(sandbox)
    sandbox.close()
    assert binds.count(GUEST_CONNECT) == 1


# -- run() gets the same wiring as run_python() ----------------------------- #
def test_hatch_wiring_is_independent_of_the_entrypoint():
    # Both entrypoints share one wiring helper, so a bare argv has the same
    # capabilities as guest Python.
    sandbox = Sandbox(hatch=[_FakeNamedHatch('repo'), _FakeHatch()])
    binds, env = _wiring(sandbox)
    sandbox.close()
    assert binds[:3] == ['--ro-bind', '/tmp/postern-repo.sock', guest_socket_path('repo')]  # noqa: S108
    assert set(env) == {'POSTERN_HATCH_REPO', 'POSTERN_HATCH'}


# -- a hatch served per launch ---------------------------------------------- #
class _FakePerLaunchHatch:
    """A hatch served afresh for each launch: binds where it is told, and records what it was given."""

    def __init__(self, name=None):
        if name is not None:
            self.guest_name = name
        self.served = []

    @contextlib.contextmanager
    def serving(self, socket_path, launch_token):
        self.served.append((socket_path, launch_token))
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(socket_path)
            try:
                yield
            finally:
                os.unlink(socket_path)


def test_a_per_launch_hatch_is_served_in_a_directory_only_the_controller_can_enter():
    unnamed, named = _FakePerLaunchHatch(), _FakePerLaunchHatch('repo')
    with Sandbox(hatch=[unnamed, named]) as sandbox, contextlib.ExitStack() as launch:
        sockets = sandbox._serve_hatches(launch, b'launch-7')
        directory = os.path.dirname(sockets[0])
        assert [os.path.basename(path) for path in sockets] == ['hatch.sock', 'repo.sock']
        assert os.path.dirname(sockets[1]) == directory
        assert unnamed.served == [(sockets[0], b'launch-7')]
        assert named.served == [(sockets[1], b'launch-7')]
        held = os.stat(directory)
        assert (held.st_uid, stat.S_IMODE(held.st_mode)) == (os.geteuid(), 0o700)
        for path in sockets:
            bound = os.stat(path)
            assert (bound.st_uid, stat.S_IMODE(bound.st_mode)) == (os.geteuid(), 0o600)
        binds, env = sandbox._hatch_wiring(sockets)
        assert binds == ['--ro-bind', sockets[0], _GUEST_SOCK, '--ro-bind', sockets[1], guest_socket_path('repo')]
        assert env == {'POSTERN_HATCH': _GUEST_SOCK, 'POSTERN_HATCH_REPO': guest_socket_path('repo')}
    assert not os.path.exists(directory)


def test_each_launch_gets_a_directory_of_its_own():
    hatch = _FakePerLaunchHatch()
    with Sandbox(hatch=hatch) as sandbox, contextlib.ExitStack() as one, contextlib.ExitStack() as two:
        first, second = sandbox._serve_hatches(one, b'1'), sandbox._serve_hatches(two, b'2')
        assert os.path.dirname(first[0]) != os.path.dirname(second[0])
        one.close()
        assert not os.path.exists(os.path.dirname(first[0]))
        assert os.path.exists(second[0])


def test_a_hatch_that_cannot_serve_stops_the_ones_before_it():
    class _Unservable:
        guest_name = 'broken'

        @contextlib.contextmanager
        def serving(self, socket_path, launch_token):
            raise OSError(f'cannot serve {launch_token!r} at {socket_path}')
            yield

    first = _FakePerLaunchHatch()
    with (
        Sandbox(hatch=[first, _Unservable()]) as sandbox,
        contextlib.ExitStack() as launch,
        pytest.raises(OSError, match='cannot serve'),
    ):
        sandbox._serve_hatches(launch, b'')
    assert not os.path.exists(os.path.dirname(first.served[0][0]))


def test_a_socket_path_too_long_to_bind_fails_the_launch_and_names_tmpdir(tmp_path, monkeypatch):
    deep = tmp_path / ('d' * 100)
    deep.mkdir()
    monkeypatch.setattr(tempfile, 'tempdir', str(deep))
    hatch = _FakePerLaunchHatch()
    with Sandbox(hatch=hatch) as sandbox:
        with contextlib.ExitStack() as launch, pytest.raises(OSError, match='point TMPDIR at a shorter directory') as e:
            sandbox._serve_hatches(launch, b'')
        assert e.value.errno == errno.ENAMETOOLONG
    assert hatch.served == []
    assert os.listdir(deep) == []


def test_per_launch_hatches_cannot_share_a_guest_socket():
    with pytest.raises(ValueError, match='guest socket paths'):
        Sandbox(hatch=[_FakePerLaunchHatch(), _FakePerLaunchHatch('hatch')])
