"""Sandbox hatch wiring: opt-in, several at once of any kind, and no colliding guest paths or ports.

No bubblewrap: the normalization and validation live in ``__init__``, the bind/env
derivation is a pure function of the hatches, and binding a launch's sockets
needs no launch. The bwrap end of the same wiring is covered by the e2e suites.
"""

import collections
import contextlib
import errno
import os
import socket
import stat
import tempfile

import pytest

from postern import IsolationError, Sandbox, SandboxProfile
from postern._sandbox import _GUEST_SOCK, GUEST_CONNECT, guest_env_var, guest_socket_path
from postern.tcp import TcpSocketHatch
from postern.unix import UnixSocketHatch


class _FakeLaunchHatch:
    """A hatch that serves each launch itself, as GrpcHatch does: binds where it is told, and records what it was given.

    Unnamed, it is the singleton bound at POSTERN_HATCH.
    """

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


def _never_called(_handoff):
    pytest.fail('a handler was called with no launch')


def _wiring(*hatches):
    """The binds and env for ``hatches``, each with a host socket named for its position."""
    return Sandbox._hatch_wiring([(hatch, f'/host/{index}.sock') for index, hatch in enumerate(hatches)])


# -- opt-in ------------------------------------------------------------------ #
def test_no_hatch_opens_no_channel():
    with Sandbox() as sandbox, contextlib.ExitStack() as launch:
        assert sandbox._hatches == []
        assert sandbox._serve_hatches(launch, b'') == ([], [])
    assert _wiring() == ([], {})


def test_single_hatch_is_normalized_to_a_list():
    hatch = _FakeLaunchHatch()
    with Sandbox(hatch=hatch) as sandbox:
        assert sandbox._hatches == [hatch]


def test_any_sequence_of_hatches_is_taken():
    one, two = _FakeLaunchHatch(), _FakeLaunchHatch('named')
    with Sandbox(hatch=collections.deque([one, two])) as sandbox:
        assert sandbox._hatches == [one, two]


@pytest.mark.parametrize('text', ['grpc', b'grpc'])
def test_a_string_is_refused_whole_and_not_as_a_sequence_of_hatches(text):
    with pytest.raises(TypeError, match=f'a GrpcHatch, a UnixSocketHatch or a TcpSocketHatch, got {text!r}'):
        Sandbox(hatch=text)


@pytest.mark.parametrize('not_a_hatch', ['/run/x.sock', 8080, object()])
def test_something_that_is_not_a_hatch_is_refused(not_a_hatch):
    with pytest.raises(TypeError, match='a GrpcHatch, a UnixSocketHatch or a TcpSocketHatch'):
        Sandbox(hatch=[_FakeLaunchHatch(), not_a_hatch])


def test_the_unnamed_hatch_has_the_fixed_socket_and_env_var():
    binds, env = _wiring(_FakeLaunchHatch())
    assert binds == ['--ro-bind', '/host/0.sock', _GUEST_SOCK]
    assert env == {'POSTERN_HATCH': _GUEST_SOCK}


def test_two_unnamed_hatches_are_rejected():
    with pytest.raises(ValueError, match='unnamed'):
        Sandbox(hatch=[_FakeLaunchHatch(), _FakeLaunchHatch()])


# -- named hatches: several of a kind, one socket per resource --------------- #
def test_several_named_hatches_are_allowed():
    # The point of naming: a Unix socket hatch per resource, which a single-hatch
    # sandbox could not express.
    hatches = [UnixSocketHatch(name, _never_called) for name in ('repo_a', 'repo_b', 'repo_c')]
    with Sandbox(hatch=hatches) as sandbox:
        assert sandbox._hatches == hatches


def test_named_hatches_coexist_with_the_unnamed_one():
    with Sandbox(hatch=[_FakeLaunchHatch(), UnixSocketHatch('repo', _never_called)]):
        pass  # no ValueError: only the *unnamed* hatch is a singleton
    binds, env = _wiring(_FakeLaunchHatch(), _FakeLaunchHatch('repo'))
    assert env == {'POSTERN_HATCH': _GUEST_SOCK, 'POSTERN_HATCH_REPO': guest_socket_path('repo')}
    # Every guest path is distinct, or one bind would shadow another.
    bound = [binds[i + 2] for i in range(0, len(binds), 3)]
    assert len(set(bound)) == len(bound)


@pytest.mark.parametrize(
    'second',
    [UnixSocketHatch('repo', _never_called), _FakeLaunchHatch('repo')],
    ids=['two-unix', 'a-unix-and-a-launch-hatch'],
)
def test_duplicate_hatch_names_are_rejected(second):
    # Two hatches of the same name collide on every derived artefact at once; the
    # guest socket path is the one reported first because it is the one that would
    # have silently shadowed a bind.
    with pytest.raises(ValueError, match='must not share guest socket paths'):
        Sandbox(hatch=[UnixSocketHatch('repo', _never_called), second])


def test_a_unix_socket_hatch_named_for_the_unnamed_socket_is_rejected():
    with pytest.raises(ValueError, match='must not share guest socket paths'):
        Sandbox(hatch=[_FakeLaunchHatch(), UnixSocketHatch('hatch', _never_called)])


def test_names_that_differ_only_in_case_are_rejected():
    with pytest.raises(ValueError, match='must not share guest environment variables'):
        Sandbox(hatch=[UnixSocketHatch('repo', _never_called), UnixSocketHatch('REPO', _never_called)])


def test_env_var_and_socket_are_derived_from_the_name():
    assert guest_env_var('repo') == 'POSTERN_HATCH_REPO'
    assert guest_socket_path('repo') == '/run/postern/repo.sock'
    assert UnixSocketHatch('repo', _never_called).guest_env_var == 'POSTERN_HATCH_REPO'


@pytest.mark.parametrize('name', ['has-dash', '../escape', 'a/b', '', '1st', 'with space'])
def test_unusable_hatch_names_are_refused(name):
    # A name is a path component and an env-var tail, so anything that could
    # escape /run/postern or collide after upper-casing is refused outright.
    with pytest.raises(ValueError, match='identifier'):
        UnixSocketHatch(name, _never_called)
    with pytest.raises(ValueError, match='identifier'):
        Sandbox(hatch=_FakeLaunchHatch(name))


def test_a_unix_socket_hatch_needs_a_name_a_callable_and_a_backlog():
    with pytest.raises(TypeError, match=r'UnixSocketHatch\.name must be a str'):
        UnixSocketHatch(_never_called, 'repo')  # pyright: ignore[reportArgumentType]
    with pytest.raises(TypeError, match=r'pass postern\.handlers\.to_service\(path\)'):
        UnixSocketHatch('repo', '/run/x.sock')  # pyright: ignore[reportArgumentType]
    with pytest.raises(TypeError, match=r'UnixSocketHatch\.backlog must be an int'):
        UnixSocketHatch('repo', _never_called, backlog=1.5)  # pyright: ignore[reportArgumentType]
    with pytest.raises(ValueError, match='must not be negative'):
        UnixSocketHatch('repo', _never_called, backlog=-1)


# -- the in-guest connector -------------------------------------------------- #
def test_connector_is_bound_only_when_a_hatch_asks_for_it():
    binds, env = _wiring(_FakeLaunchHatch('repo'))
    assert GUEST_CONNECT not in binds
    assert 'POSTERN_CONNECT' not in env

    binds, env = _wiring(UnixSocketHatch('repo', _never_called))
    assert env['POSTERN_CONNECT'] == GUEST_CONNECT
    assert binds[-3:] == ['--ro-bind', binds[-2], GUEST_CONNECT]


def test_connector_is_bound_once_for_many_hatches():
    binds, _ = _wiring(UnixSocketHatch('a', _never_called), UnixSocketHatch('b', _never_called))
    assert binds.count(GUEST_CONNECT) == 1


def test_hatch_wiring_follows_the_order_of_the_hatches():
    binds, env = _wiring(_FakeLaunchHatch('repo'), _FakeLaunchHatch())
    assert binds == ['--ro-bind', '/host/0.sock', guest_socket_path('repo'), '--ro-bind', '/host/1.sock', _GUEST_SOCK]
    assert set(env) == {'POSTERN_HATCH_REPO', 'POSTERN_HATCH'}


# -- TCP socket hatches ------------------------------------------------------ #
def test_two_tcp_socket_hatches_cannot_name_one_port():
    with pytest.raises(ValueError, match=r'TCP socket hatches name guest ports more than once: \[8080\]'):
        Sandbox(hatch=[TcpSocketHatch(8080, _never_called), TcpSocketHatch(8080, _never_called)])


def test_a_sandbox_takes_at_most_as_many_tcp_socket_hatches_as_the_port_opener_opens():
    with Sandbox(hatch=[TcpSocketHatch(8000 + n, _never_called) for n in range(64)]):
        pass
    with pytest.raises(ValueError, match='at most 64 TCP socket hatches, got 65'):
        Sandbox(hatch=[TcpSocketHatch(8000 + n, _never_called) for n in range(65)])


def test_a_tcp_socket_hatch_has_no_socket_on_the_host_and_a_handoff_to_make():
    hatch = TcpSocketHatch(8080, _never_called)
    with Sandbox(hatch=hatch) as sandbox, contextlib.ExitStack() as launch:
        sockets, handoffs = sandbox._serve_hatches(launch, b'')
        assert sockets == []
        assert [(each.handler, each.name, each.guest_port, each.listener) for each in handoffs] == [
            (_never_called, None, 8080, None)
        ]


# -- a launch's sockets ------------------------------------------------------ #
def test_each_socket_is_bound_in_a_directory_only_the_controller_can_enter():
    unnamed, named, unix = _FakeLaunchHatch(), _FakeLaunchHatch('repo'), UnixSocketHatch('files', _never_called)
    with Sandbox(hatch=[unnamed, named, unix]) as sandbox, contextlib.ExitStack() as launch:
        sockets, handoffs = sandbox._serve_hatches(launch, b'launch-7')
        paths = [path for _, path in sockets]
        directory = os.path.dirname(paths[0])
        assert [hatch for hatch, _ in sockets] == [unnamed, named, unix]
        assert [os.path.relpath(path, directory) for path in paths] == ['hatch.sock', 'repo.sock', 'files.sock']
        assert unnamed.served == [(paths[0], b'launch-7')]
        assert named.served == [(paths[1], b'launch-7')]
        held = os.stat(directory)
        assert (held.st_uid, stat.S_IMODE(held.st_mode)) == (os.geteuid(), 0o700)
        for path in paths:
            bound = os.stat(path)
            assert (bound.st_uid, stat.S_IMODE(bound.st_mode)) == (os.geteuid(), 0o600)
        binds, env = sandbox._hatch_wiring(sockets)
        assert binds[:9] == [
            *('--ro-bind', paths[0], _GUEST_SOCK),
            *('--ro-bind', paths[1], guest_socket_path('repo')),
            *('--ro-bind', paths[2], guest_socket_path('files')),
        ]
        assert set(env) == {'POSTERN_HATCH', 'POSTERN_HATCH_REPO', 'POSTERN_HATCH_FILES', 'POSTERN_CONNECT'}
        assert len(handoffs) == 1
    assert not os.path.exists(directory)


def test_a_unix_socket_hatch_is_listening_before_its_handler_is_called():
    hatch = UnixSocketHatch('repo', _never_called, backlog=3)
    with Sandbox(hatch=hatch) as sandbox, contextlib.ExitStack() as launch:
        sockets, handoffs = sandbox._serve_hatches(launch, b'')
        (pending,) = handoffs
        assert (pending.handler, pending.name, pending.guest_port) == (_never_called, 'repo', None)
        assert pending.listener is not None
        assert pending.listener.getsockname() == sockets[0][1]
        with socket.socket(socket.AF_UNIX) as guest:
            guest.connect(sockets[0][1])  # waits in the backlog until a handler accepts it
    assert pending.listener.fileno() == -1, 'a launch that ends before the handoff closes the listener it bound'


def test_a_host_uid_set_after_the_sandbox_was_built_is_refused_before_a_socket_is_made_over_to_it(monkeypatch):
    profile = SandboxProfile()
    with Sandbox(profile, hatch=UnixSocketHatch('repo', _never_called)) as sandbox, contextlib.ExitStack() as launch:
        profile.host_uid = 65534
        monkeypatch.setattr(os, 'geteuid', lambda: 1000)
        monkeypatch.setattr(tempfile, 'mkdtemp', lambda **_options: pytest.fail('a socket directory was made'))
        with pytest.raises(IsolationError, match='host_uid=65534 needs a root controller'):
            sandbox._serve_hatches(launch, b'')


def test_handoffs_are_made_in_the_order_of_the_hatches():
    hatches = [
        TcpSocketHatch(8080, _never_called),
        UnixSocketHatch('repo', _never_called),
        _FakeLaunchHatch(),
        TcpSocketHatch(9418, _never_called),
    ]
    with Sandbox(hatch=hatches) as sandbox, contextlib.ExitStack() as launch:
        _, handoffs = sandbox._serve_hatches(launch, b'')
        assert [(each.name, each.guest_port) for each in handoffs] == [(None, 8080), ('repo', None), (None, 9418)]


def test_each_launch_gets_a_directory_of_its_own():
    hatch = _FakeLaunchHatch()
    with Sandbox(hatch=hatch) as sandbox, contextlib.ExitStack() as one, contextlib.ExitStack() as two:
        (first,), _ = sandbox._serve_hatches(one, b'1')
        (second,), _ = sandbox._serve_hatches(two, b'2')
        assert os.path.dirname(first[1]) != os.path.dirname(second[1])
        one.close()
        assert not os.path.exists(os.path.dirname(first[1]))
        assert os.path.exists(second[1])


def test_a_hatch_that_cannot_serve_stops_the_ones_before_it():
    class _Unservable:
        guest_name = 'broken'

        @contextlib.contextmanager
        def serving(self, socket_path, launch_token):
            raise OSError(f'cannot serve {launch_token!r} at {socket_path}')
            yield

    first = _FakeLaunchHatch()
    with (
        Sandbox(hatch=[first, _Unservable()]) as sandbox,
        contextlib.ExitStack() as launch,
        pytest.raises(OSError, match='cannot serve'),
    ):
        sandbox._serve_hatches(launch, b'')
    assert not os.path.exists(os.path.dirname(first.served[0][0]))


@pytest.mark.parametrize(
    'hatch', [_FakeLaunchHatch(), UnixSocketHatch('repo', _never_called)], ids=['launch-hatch', 'unix-socket-hatch']
)
def test_a_socket_path_too_long_to_bind_fails_the_launch_and_names_tmpdir(tmp_path, monkeypatch, hatch):
    deep = tmp_path / ('d' * 100)
    deep.mkdir()
    monkeypatch.setattr(tempfile, 'tempdir', str(deep))
    with Sandbox(hatch=hatch) as sandbox:
        with contextlib.ExitStack() as launch, pytest.raises(OSError, match='point TMPDIR at a shorter directory') as e:
            sandbox._serve_hatches(launch, b'')
        assert e.value.errno == errno.ENAMETOOLONG
    assert getattr(hatch, 'served', []) == []
    assert os.listdir(deep) == []
