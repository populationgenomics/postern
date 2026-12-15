"""`Sandbox.verify` and the guest init: the version check, inside the sandbox only.

The host never executes the init: the version check reads the init's own
``--version`` from a run inside the sandbox.
The "inits" here are stand-in scripts that only answer with a version.
"""

from __future__ import annotations

import pathlib
import stat

import pytest

from postern import IsolationError, Sandbox, SandboxProfile, _sandbox, available, build_init

needs_bwrap = pytest.mark.skipif(not available(), reason='requires Linux + bubblewrap')


def _fake_init(tmp_path: pathlib.Path, version: str, *, marker: pathlib.Path | None = None) -> pathlib.Path:
    init = tmp_path / 'postern-init'
    # A host path a run on the host could write to; inside the sandbox it is not bound.
    leave_marker = f'echo ran > {marker} 2>/dev/null\n' if marker else ''
    init.write_text(f'#!/bin/sh\n{leave_marker}echo {version}\n')
    init.chmod(init.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return init


def test_a_profile_cannot_name_an_init():
    with pytest.raises(TypeError, match='init'):
        SandboxProfile(init='/opt/postern-init')  # pyright: ignore[reportCallIssue]


def test_the_builder_writes_nowhere_but_the_package(capsys):
    with pytest.raises(SystemExit) as refused:
        build_init.main(['--in-place', '/opt/postern-init'])
    assert refused.value.code == 2
    assert 'unrecognized arguments: /opt/postern-init' in capsys.readouterr().err


@needs_bwrap
def test_verify_refuses_an_init_from_another_version(tmp_path, monkeypatch):
    monkeypatch.setattr(_sandbox, '_PACKAGED_INIT', _fake_init(tmp_path, '0.0.1-not-this-one'))
    with (
        Sandbox(SandboxProfile()) as sandbox,
        pytest.raises(IsolationError, match=r'was built from postern 0\.0\.1-not-this-one'),
    ):
        sandbox.verify()


@needs_bwrap
def test_verify_refuses_an_init_that_cannot_launch(tmp_path, monkeypatch):
    init = tmp_path / 'postern-init'
    init.write_bytes(b'')
    init.chmod(0o644)
    monkeypatch.setattr(_sandbox, '_PACKAGED_INIT', init)
    with Sandbox(SandboxProfile()) as sandbox, pytest.raises(IsolationError, match='failed to launch'):
        sandbox.verify()


@needs_bwrap
def test_verify_never_executes_the_init_on_the_host(tmp_path, monkeypatch):
    marker = tmp_path / 'ran-on-the-host'
    monkeypatch.setattr(_sandbox, '_PACKAGED_INIT', _fake_init(tmp_path, '0.0.1-not-this-one', marker=marker))
    with Sandbox(SandboxProfile()) as sandbox, pytest.raises(IsolationError, match='was built from postern'):
        sandbox.verify()
    assert not marker.exists()


def test_a_launch_without_an_init_fails_loudly(tmp_path, monkeypatch):
    # None carried by the install: there is nothing to fall back to.
    monkeypatch.setattr(_sandbox, '_PACKAGED_INIT', tmp_path / 'no-init-here')
    with pytest.raises(IsolationError, match='carries no guest init'):
        Sandbox(SandboxProfile()).run(['true'])
