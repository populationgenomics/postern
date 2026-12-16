# How a launch works

This document follows one launch in chronological order, from `Sandbox.run()` to its last thread exiting: what the
caller writes, which OS processes run under which restrictions, and what starts and tears down each resource on which
thread. [`README.md`](../README.md) covers usage; [`CONTEXT.md`](../CONTEXT.md) defines the domain vocabulary.

## The governing rule: launches share nothing

Consider a controller configuring a `Sandbox` with all three hatch kinds and running a guest:

```python
import postern
from postern import grpc, handlers, tcp, unix

kv_hatch = grpc.GrpcHatch(allowlist={'/kv.Store/Get'})
kv_hatch.add_servicer(kv_pb2_grpc.add_StoreServicer_to_server, store)

with postern.Sandbox(
  postern.SandboxProfile(host_uid=65534),  # root controller only; omit host_uid when non-root
  hatch=[
    kv_hatch,
    unix.UnixSocketHatch('repo', handlers.to_stdio(['git', 'upload-pack', '/srv/repo.git'])),
    tcp.TcpSocketHatch(8080, handlers.to_service('/run/files/control.sock')),
  ],
) as sandbox:
  result = sandbox.run(['/usr/bin/my-tool'], launch_token=b'job-42', timeout=30)
```

Every hatch object (`GrpcHatch`, `UnixSocketHatch`, `TcpSocketHatch`) is stateless configuration: constructing `sandbox`
binds no socket, starts no server and spawns no thread. Each call to `sandbox.run(...)` (or `start*` / `astart*`) creates
its own sockets, servers and threads, records them on a single `contextlib.ExitStack` (`resources`), and hands that stack
to the resulting `postern.Process` so `Process.close()` tears everything down.

Two concurrent launches on `sandbox` share no hatch state. Aside from the callbacks or servicers you passed in
(`handle`, `choose`, or a servicer registered with `add_servicer`), the only process-wide state they touch is
`_Spawner` — one helper thread (`postern-spawner`), its work queue, and the lock that guards starting that thread
(covered in [Phase 2](#2-spawning-the-sandbox)).

A full launch passes through five phases, in order:

1. **Prepare host sockets** on the caller's thread (`Sandbox._serve_hatches`).
2. **Spawn the sandbox** via `postern-start`, `postern-spawner`, `postern-launch`, `bwrap` and `postern-init`.
3. **Hold the guest and hand off listeners** while `postern-init --hold` pauses the guest command (`_hand_off`).
4. **Serve guest connections** while the guest runs (`GrpcHatch`, `on_thread`, `to_stdio`, `to_stdio_of`, `to_service`).
5. **Stop the guest and unwind hatches** when `Process.close()` runs.

Which phases run depends on which hatches the `Sandbox` carries:

| Hatch configuration | Phases that run | Why |
| --- | --- | --- |
| No hatches | 2 → 5 | No sockets or handlers exist; `bwrap` spawns, runs until the command exits (or `Process` stops it), and is reaped in `Process.close()`. |
| `GrpcHatch` | 1 → 2 → 4 → 5 | Phase 1 binds the Unix socket and starts this launch's `grpc.Server` before `bwrap` starts, so no `--hold` barrier (Phase 3) is needed. |
| `UnixSocketHatch` | 1 → 2 → 3 → 4 → 5 | Phase 1 binds the Unix socket on disk so `bwrap --ro-bind` can mount it, while calling `handler(handoff)` is deferred to Phase 3 (`--hold`) so a failed `bwrap` setup invokes no handler and mixed socket hatches run in declaration order (skipping only `postern-listen`). |
| `TcpSocketHatch` | 2 → 3 → 4 → 5 | No host socket file exists before `bwrap` starts; Phase 3 runs `postern-listen` inside the guest's new network namespace and calls `handler(handoff)`. |

---

## Process boundaries and restrictions

A launch involves processes on both sides of the sandbox wall. Knowing which side each process runs on — and what
restrictions bind it — clarifies why the helper binaries and defaults look the way they do.

### Inside the sandbox (untrusted side)

| Process | Role | Namespaces & network | UID & capabilities | Filesystem, syscalls & limits |
| --- | --- | --- | --- | --- |
| `postern-init` (`_init.c`, started via `bwrap --as-pid-1`) | PID 1 of the guest: `--hold` barrier, signal forwarding to the command's process group, zombie reaping | New `user`, `mnt`, `pid`, `net` (loopback only, no egress), `ipc`, `uts`, and `cgroup` (unless `cgroup_namespace=False`) | `guest_uid`/`guest_gid` (`65534` default) inside userns; `host_uid` (or controller's uid) on the host; `--cap-drop ALL`; `--new-session`; `--die-with-parent` | Read-only system binds (`/usr`, `/lib*`, … from host or `profile.rootfs`), read-only hatch sockets (`0600`), fresh `/proc` (with sensitive paths re-bound read-only) and `/dev` mounts, `1777` `/tmp` tmpfs, one writable `/workspace` (checked not to be `cgroupfs`), `--clearenv` (`profile.env` + hatch vars only), seccomp-BPF denylist (`seccomp=True`). Calls `prctl(PR_SET_DUMPABLE, 0)` and closes `--hold` before forking the command so same-uid guest code cannot read `/proc/1` or touch the hold socket. |
| **Guest command** (forked by `postern-init`) | Runs `run`'s `argv`, `run_bash`'s shell, or `run_python`'s `_guest.py` shim | Inherited from `postern-init` | Inherited from `postern-init`, in its own process group (`setpgid(0, 0)`) with default signal dispositions and an empty signal mask | Inherited mounts, clean env and seccomp filter, plus `RLIMIT_NPROC` (`rlimit_nproc`, `1024` default) and optional `RLIMIT_AS` (`rlimit_as`; applied before `exec` for `run`/`run_bash`, or inside `_guest.py` after interpreter startup for `run_python`). |

### On the host (trusted side)

| Process | Role | Where it runs & what restricts it |
| --- | --- | --- |
| **Controller** | Python process calling `Sandbox`; also runs `GrpcHatch` servicers (`postern-grpc` threads) and `on_thread` functions | Host namespaces, controller's uid, full host filesystem, network and environment. Every byte arriving over a hatch is untrusted guest input; `GrpcHatch` enforces its method `allowlist` before user code runs. |
| `postern-launch` (`_launch.c`) | Transient single-threaded host wrapper between `os.posix_spawn` and `bwrap` (or `postern-listen`) | Host namespaces. Closes all fds above the explicit inherited slots (`close_range`), drops to `host_uid`/`host_gid` with empty supplementary groups when configured (verifying `setuid(0)` fails), and `exec`s its target. |
| `postern-listen` (`_listen.c`) | Transient host helper that opens `TcpSocketHatch` listeners (Phase 3) | Spawned on the host via `postern-launch` (so at `bwrap`'s `host_uid`), **never** inside the container's mount, PID, IPC, UTS or cgroup namespaces, seccomp filter or rlimits. Calls `setns` into only two namespaces: the outer user namespace that *owns* the guest's network namespace (`NS_GET_USERNS`, granting bind capability including ports `< 1024` without entering the guest's inner userns) and the guest's network namespace (`CLONE_NEWNET`). Binds the TCP sockets, returns them via `SCM_RIGHTS`, and exits before the guest command starts. |
| **`to_stdio` / `to_stdio_of` command** | Host subprocess spawned per guest connection (Phase 4) | Host namespaces and controller's (or service's) uid — its purpose is granting a fixed host capability such as `git upload-pack`. Hardened by `_stdio.py`: `shell=False`, own session/process group (`start_new_session=True`), `cwd='/'` default, minimal `PATH`-only `env` (no controller secrets inherited), guest socket on `stdin`/`stdout`, and `stderr=DEVNULL` (`PIPE` and `STDOUT` refused). Adopting a caller-spawned process via `handlers.Process.from_popen` bypasses the `cwd`, `env` and `stderr` defaults. |
| **External `service`** (`Receiver`) | Separate long-lived host process receiving listeners from `to_service` | Operator-deployed process with whatever uid, filesystem view or container isolation the deployment gives it; postern reaches it only over its `0600` `AF_UNIX` `SOCK_SEQPACKET` control socket. |

---

## 1. Preparing host sockets

Every entry point (`run`, `run_bash`, `run_python`, `start*`, `astart*`) enters `Sandbox._supervised`, which builds the
`postern-init` command line and runs `Sandbox._serve_hatches` on the caller's thread before `bwrap` starts.

In the opening example, `kv_hatch` (`GrpcHatch`) and `'repo'` (`UnixSocketHatch`) both need socket files on the host so
`bwrap` can bind-mount them into the sandbox, while port `8080` (`TcpSocketHatch`) is recorded as a pending entry for
Phase 3 because the guest's network namespace does not exist yet.

When at least one `GrpcHatch` or `UnixSocketHatch` is present, `_serve_hatches` prepares them in strict order:

1. **Verify `host_uid` credentials** (`bwrap_credentials`) before touching the filesystem, raising `IsolationError` if a
   non-root controller has `host_uid` set.
2. **Create a per-launch socket directory** under `TMPDIR`, mode `0700` and owned by the controller.
3. **Bind each Unix socket inside it.** For `kv_hatch`, `GrpcHatch.serving(socket_path, launch_token)` builds this
   launch's `grpc.Server` and `postern-grpc` thread pool, registers its servicers, binds `hatch.sock` and starts the
   server. For `'repo'`, `_serve_hatches` binds and listens on `repo.sock` (`AF_UNIX`, `SOCK_STREAM`).
4. **Restrict each socket** to mode `0600` and, when `host_uid` is set, `chown` it to `host_uid` (`65534` in the
   example) — the one host uid the guest's processes run as.
5. **Open directory traversal (`0711`) if `host_uid` is set**, and only after every socket inside is `0600`, so no
   socket is ever traversable while permissive.
6. **Emit `--ro-bind` arguments and guest environment variables** (`Sandbox._hatch_wiring`): `$POSTERN_HATCH` for an
   unnamed hatch, `$POSTERN_HATCH_REPO` for `'repo'`. `connect()` needs no write permission on the mount, and a
   read-only bind prevents a guest whose uid owns the socket from changing its mode.

---

## 2. Spawning the sandbox

`Sandbox.run(...)` is `Sandbox.start(...)` followed by `Process.communicate(...)`. Callers that stream output or control
lifetime directly call `start*` (or `await astart*` for asyncio):

```python
with sandbox.start(['/usr/bin/my-tool'], launch_token=b'job-42') as proc:
  for stream, chunk in proc.output():
    ...
```

Once Phase 1's host sockets exist, `Sandbox._start` hands the rest of launch setup to a dedicated thread
(`postern-start`) and waits for that `postern.Process` to come back.

```mermaid
sequenceDiagram
    participant C as caller thread
    participant S as postern-start
    participant Q as postern-spawner
    participant L as postern-launch
    participant B as bwrap
    participant I as postern-init

    C->>S: Sandbox._start (via _Job)
    S->>S: preflight checks, seccomp fd, bwrap argv
    S->>Q: _spawner.call(spawn)
    Q->>L: os.posix_spawn
    Q-->>S: Launch (pid, pidfd, stdout/stderr pipes)
    L->>L: close stray fds, optional drop to host_uid
    L->>B: execve bwrap
    B-->>S: child-pid JSON on --info-fd
    S->>S: _hold_init opens pidfd, verifies PPid is bwrap
    B->>B: mounts, user/net/pid/ipc/uts/cgroup setup
    B->>I: execve postern-init (PID 1 in guest)
```

Four design constraints shape this chain:

1. **Why a per-launch `postern-start` thread (`_Job`).** In Python, `KeyboardInterrupt` is delivered only to the main
   thread. Running `_launch` on `postern-start` prevents an interrupt from splitting a launch between "`bwrap` is
   running" and "`Process` owns it". Once `postern-start` begins, it owns `resources`: if `_launch` fails,
   `postern-start` kills anything started and closes `resources`; if the caller is interrupted while waiting, `_Job`
   marks the result abandoned and `postern-start` kills and closes the `Process` the moment `_launch` produces it. (For
   `astart*`, `start*` runs in the event loop's executor and an abandoned `Process` is closed on a `postern-discard`
   thread.)
2. **Why one permanent `postern-spawner` thread (`_Spawner`).** `bwrap` runs with `--die-with-parent` so a crashed
   controller leaves no orphan guests. Linux implements `--die-with-parent` with `PR_SET_PDEATHSIG`, which fires when
   the *thread* that created the child exits, not the process. `postern-spawner` is a daemon thread that never exits and
   runs only the `os.posix_spawn` call itself — waiting on `bwrap`, opening pidfds and calling handlers all stay on
   `postern-start` so one slow launch cannot block another. `postern-spawner` also blocks `SIGTERM` in its thread signal
   mask; `postern-launch`, `bwrap` and `postern-init` inherit that mask, keeping an early `proc.terminate()` signal
   pending until `postern-init` installs its handler (otherwise the kernel drops `SIGTERM` sent to a namespace PID 1
   with default disposition).
3. **Why `posix_spawn` into `postern-launch` (`_launch.c`) instead of `fork`.** Controllers are typically multithreaded
   servers. Forking a multithreaded process copies one thread into an address space locked by others and triggers
   library `pthread_atfork` handlers (gRPC's can abort the child). `_spawn` checks that `pidfd_open` works
   (`_require_init_control`) and that the host libc is not a glibc older than 2.24 (`_require_spawn_without_fork` —
   from 2.24 glibc's `posix_spawn` uses `CLONE_VM | CLONE_VFORK` rather than `fork`, and musl's never forks), then
   `posix_spawn`s `postern-launch` to close stray fds, apply `host_uid`/`host_gid` if configured, and `exec` `bwrap`.
4. **Why `_hold_init` verifies the PID through a `pidfd`.** `bwrap` writes `postern-init`'s host PID to `--info-fd` as
   soon as it creates the namespaces — *before* mounting anything — and can reap `postern-init` if setup fails. To guard
   against PID recycling, `_hold_init` opens a `pidfd` on the reported PID, reads `PPid` from `/proc/<pid>/status`, and
   probes the `pidfd` (`pidfd_send_signal(0)`) to prove the process was alive across the `/proc` read. If `/proc` does
   not show `bwrap` as its parent, postern `SIGKILL`s the `pidfd` and raises `IsolationError`.

If the launch has **no socket hatches** (either no hatches at all, or only `GrpcHatch`), launch setup is complete here:
`postern-start` returns `Process` to the caller while `bwrap` finishes mounting the sandbox and `exec`s `postern-init`
to run the guest command. When socket hatches (`UnixSocketHatch` or `TcpSocketHatch`) are present, `postern-start`
continues into Phase 3 before returning `Process`.

---

## 3. Holding the guest and handing off listeners

Any callable taking a `handlers.Handoff` can serve a `UnixSocketHatch` or `TcpSocketHatch`. The shipped handlers
(`on_thread`, `to_stdio`, `to_stdio_of`, `to_service`) satisfy this contract, as does a custom handler that starts its
own background worker and returns promptly:

```python
import contextlib
import threading
from postern import handlers, tcp


def serve_launch(handoff: handlers.Handoff) -> None:
  with handoff.accept_connections() as conns:  # closes handoff when the launch ends or block exits
    for conn in conns:
      with conn, contextlib.suppress(OSError):  # a guest reset drops this connection, not the hatch
        conn.sendall(b'hello ' + handoff.token)


def custom_handler(handoff: handlers.Handoff) -> None:
  threading.Thread(target=serve_launch, args=(handoff,), daemon=True).start()


hatch = tcp.TcpSocketHatch(8080, custom_handler)
```

`bwrap` writes `--info-fd` before mounting the sandbox and emits nothing when setup finishes. Yet `custom_handler` (and
every shipped handler) must run in the window *after* the sandbox exists (so the guest network namespace is ready and a
failed `bwrap` setup calls no handler) and *before* the guest command starts (so every socket and port is served on the
guest's first `connect()`).

`postern-init` supplies that barrier. `bwrap` `exec`s `postern-init` as its last step; when socket hatches are present,
postern passes `--hold <fd>` to `postern-init`, which writes one ready byte on that socketpair and blocks waiting for
one byte back before forking the guest command.

```mermaid
sequenceDiagram
    participant S as postern-start
    participant B as bwrap
    participant I as postern-init (--hold)
    participant P as postern-listen
    participant H as handler

    B->>B: finish mounts and isolation
    B->>I: execve postern-init --hold
    I-->>S: 1 byte on hold socket (sandbox is ready)
    Note over I: paused before starting guest command
    opt launch has TcpSocketHatch
        S->>P: run via postern-launch with init pid and pidfd
        P->>P: join owning userns and guest netns, bind ports
        P-->>S: listening TCP fds via SCM_RIGHTS
    end
    loop each socket hatch in declaration order
        S->>H: handlers.handing(handler, listener, token)
        H-->>S: returns promptly
    end
    S->>I: 1 byte on hold socket (go)
    I->>I: fork, apply rlimits, exec guest command
```

While `postern-init` is held, `_hand_off` runs three steps on `postern-start`:

1. **Open TCP ports inside the guest namespace (`_open_ports` → `postern-listen`).** If any `TcpSocketHatch` is
   configured, postern runs `postern-listen` through `postern-launch`: single-threaded (required by `setns` into a user
   namespace) and at `bwrap`'s uid (`host_uid`, required by ptrace checks on `/proc/<pid>/ns/net`). `postern-listen`
   verifies via `--pidfd` that `postern-init` has not exited, joins the owning user namespace and guest network
   namespace, binds dual-stack wildcard listeners for each port, sends them back via `SCM_RIGHTS`, and exits.
2. **Create each `Handoff` and invoke its handler (`handlers.handing`).** Entering `handing` creates a `control`
   socketpair, wraps the non-blocking `listener`, one end of `control`, `launch_token`, and the hatch's `name` or
   `guest_port` in a `Handoff`, and calls `handler(handoff)`. `handing` keeps the other end of `control` and stays
   entered on `resources` for the lifetime of the launch:

   ```text
   controller (handing)                         hatch consumer (handler or service)
   --------------------                         -----------------------------------
   ours  ---------------- control ------------> Handoff.control   (hangs up at close)
                                                Handoff.listener  <-- guest dials here
   ```

   `control` carries no bytes; hanging it up in Phase 5 tells the consumer the launch has ended (a guest namespace
   disappearing does not close a listening socket held by another process). Once `handler(handoff)` returns, the
   `Handoff` belongs to that handler to close; `handing` closes it only if `handler` raised.
3. **Release `--hold`.** After every handler returns, `_spawn` sends one byte on the hold socket; `postern-init` closes
   the hold socket, marks itself non-dumpable, and forks the guest command, while `postern-start` returns `Process` to
   the caller.

Three off-nominal paths during Phase 3 have defined outcomes:

| Condition | Outcome |
| --- | --- |
| `bwrap` fails to build the sandbox (missing required bind, disallowed namespace) | `postern-init` never runs; the hold socket closes with EOF, `_init_runs` returns `False`, no handler is called, and `Process` reports `bwrap`'s exit status and stderr. |
| A handler raises | `handing` closes that `Handoff`, `_spawn` kills and reaps the held guest, `_start` unwinds any earlier `handing` contexts on `resources`, and the exception propagates unchanged to the caller. |
| `postern-init` is killed externally while held | With a `TcpSocketHatch`, `postern-listen` sees the `pidfd` readable and no handler is called; otherwise handlers run and the release byte hits `BrokenPipeError` (suppressed). Either way `Process` returns and reports the killed status. |

---

## 4. Serving guest connections

While the guest command runs, bytes travel directly between the guest and whatever serves the hatch: postern pumps no
connection bytes on the host, and no relay runs inside the guest (aside from the small stdlib connector bound at
`$POSTERN_CONNECT`, which a guest invokes only when given a `unix.git_url` `ext::` URL so `git` can speak over a Unix
socket).

### `GrpcHatch`: in-controller gRPC server

```python
from postern import grpc

hatch = grpc.GrpcHatch(allowlist={'/kv.Store/Get'}, max_workers=8)
hatch.add_servicer(kv_pb2_grpc.add_StoreServicer_to_server, shared_store)
hatch.add_servicer_factory(
  audit_pb2_grpc.add_AuditServicer_to_server,
  lambda token: AuditServicer(launch_token=token),
)
```

The per-launch `grpc.Server` started in Phase 1 accepts calls on `unix:$POSTERN_HATCH` and dispatches them onto this
launch's `postern-grpc` thread pool (up to `max_workers` threads). A server interceptor rejects any method outside
`allowlist` with `PERMISSION_DENIED`. `shared_store` (`add_servicer`) is called concurrently across launches' pools;
`AuditServicer` (`add_servicer_factory`) is instantiated once per launch during Phase 1 with that launch's token.

### `on_thread(handle)`: function per connection

```python
from postern import handlers, unix


def handle_kv(conn, launch_token: bytes) -> None:
  key = conn.recv(256)
  conn.sendall(sessions[launch_token].get(key, b''))


hatch = unix.UnixSocketHatch('kv', handlers.on_thread(handle_kv, max_conns=4))
```

In Phase 3, `on_thread`'s handler constructed a `_Connections` pool — starting one daemon accept thread
(`postern-<hatch>-accept`) — and returned immediately.

```mermaid
sequenceDiagram
    participant A as postern-kv-accept
    participant W as postern-kv-conn
    participant G as guest

    loop until Handoff.control hangs up
        A->>A: acquire max_conns semaphore slot
        G->>A: connect()
        A->>A: Handoff.accept()
        A->>W: spawn thread with accepted socket
        W->>W: handle(connection, launch_token)
        W->>W: close connection, release semaphore slot
    end
```

The accept thread acquires a semaphore slot *before* calling `Handoff.accept()`. At `max_conns` active connections it
stops accepting, leaving further guest `connect()` calls in the kernel listen backlog where they consume zero host
file descriptors (accepting into an in-process queue would let a guest exhaust `EMFILE`). Each accepted connection runs
on its own daemon thread (`postern-<hatch>-conn`), which closes `conn` when `handle_kv` returns. An exception from
`handle_kv` logs at `WARNING` (or `DEBUG` if the peer disconnected early or the launch already ended), drains unread
guest bytes briefly so the guest reads clean `EOF` rather than `ECONNRESET`, and drops only that connection.

### `to_stdio(argv)` and `to_stdio_of(choose)`: command per connection

```python
from postern import handlers, unix


def choose_repo(stream: handlers.Stream) -> handlers.Process | None:
  repo_id = stream.read_preamble(64, 2.0).strip()
  path = allowed_repos.get((stream.token, repo_id))
  if path is None:
    return None  # guest reads clean EOF
  return handlers.Process(['git', 'upload-pack', path])


hatch = unix.UnixSocketHatch('git', handlers.to_stdio_of(choose_repo, max_conns=4, grace=5.0))
```

`to_stdio_of` uses the same `_Connections` accept and connection threads, running `_stdio.Commands.serve` on each
connection thread (`to_stdio(argv)` is `to_stdio_of` with a `choose` that always returns `handlers.Process(argv)`).

```mermaid
sequenceDiagram
    participant W as postern-git-conn
    participant X as host command (own pgrp)
    participant G as guest

    W->>W: choose(stream) returns handlers.Process(argv) or None
    W->>X: spawn with accepted socket as fds 0 and 1
    G->>X: stream bytes via kernel socket buffer
    X->>G: stream bytes via kernel socket buffer
    X->>X: leader exits
    W->>W: observe exit without reaping leader
    W->>X: SIGKILL process group, then reap leader
    W->>W: close connection, release slot
```

`Stream.read_preamble` polls readiness via a selector rather than `socket.settimeout`, leaving the descriptor in
ordinary blocking mode for the child process. Once `choose` returns a `handlers.Process`, the accepted socket is
duplicated directly onto the child's `stdin` and `stdout`, so data moves straight through the kernel and half-close
works natively. Each command starts in its own session/process group; when the leader exits, postern observes the exit
*without* reaping the PID (`os.waitid(..., WNOWAIT)` on Linux and Python 3.13+ macOS, `kqueue` `EVFILT_PROC` on older
macOS/BSDs, falling back to `Popen.poll()`), sends `SIGKILL` to the process group while the leader's PID still anchors
the PGID against reuse, and only then reaps the leader so background children cannot hold the guest's socket open.

### `to_service(path)` and `Receiver`: out-of-process service

```python
from postern import handlers, tcp

# In the separate service process:
with handlers.Receiver('/run/files/control.sock') as receiver:
  receiver.serve(handlers.on_thread(handle_file))

# In the controller:
hatch = tcp.TcpSocketHatch(8080, handlers.to_service('/run/files/control.sock'))
```

In Phase 3, `to_service` connected to the service's `AF_UNIX` `SOCK_SEQPACKET` control socket at `path`, sent one atomic
message containing the hatch metadata, `launch_token`, and `listener` (`SCM_RIGHTS`), closed the controller's copy of
`listener`, and registered the `SOCK_SEQPACKET` connection on `handoff._endings` so it stays open as the launch's
control link until Phase 5 (`SOCK_SEQPACKET` delivers the frame whole or not at all).

```mermaid
sequenceDiagram
    participant S as postern-start (controller)
    participant R as Receiver.serve (service)
    participant T as postern-8080-launch (service)
    participant H as handler (service)

    S->>R: connect + sendmsg(hatch, token, SCM_RIGHTS listener)
    S->>S: close local listener, keep control socket open
    R->>R: Receiver.receive() validates frame and listener socket
    R->>T: spawn per-launch watcher thread
    T->>H: enter handing(handler, listener, token)
    Note over T: poll(launch control socket, service stop socket)
    S->>T: Process.close() hangs up launch control socket
    T->>H: exit handing, stop accepting, shut down conns, reap and join
```

On the service side, `Receiver` offers two levels:

- **`Receiver.serve(handler)`** mirrors the controller's lifecycle. For each received handoff it spawns a watcher thread
  (`postern-<hatch>-launch`) that enters the same `handlers.handing(handler, listener, token)` used in Phase 3 and
  polls both the controller's control connection and a service-wide stop socketpair. When either hangs up (the launch
  ended, or `Receiver.close()` / a signal stopped `serve`), leaving `handing` runs the exact same teardown, so
  `on_thread`, `to_stdio` and `to_stdio_of` behave identically in a service.
- **`Receiver.receive()`** returns the raw `Handoff` to a service running its own accept loop
  (`handoff.accept_connections()`) or event loop (registering `handoff.listener` and `handoff.control`).

---

## 5. Closing the launch

A launch closes when `Sandbox.run()`'s `communicate()` finishes, when a `with sandbox.start(...) as proc:` block exits
(including early exit after `proc.terminate()` or an exception), or when `proc.close()` is called explicitly:

```python
with sandbox.start(['/usr/bin/my-tool']) as proc:
  for stream, chunk in proc.output():
    if b'READY' in chunk:
      proc.terminate(grace=2.0)  # leaving `with` finishes stopping and runs proc.close()
      break
```

`Process.close()` stops the guest and unwinds `resources` in LIFO order.

```mermaid
sequenceDiagram
    participant C as closing thread
    participant I as postern-init + guest
    participant K as handing (socket hatches, LIFO)
    participant A as accept + conn threads
    participant V as external service
    participant R as GrpcHatch server

    C->>I: SIGTERM via init pidfd (SIGKILL after 1 s)
    I-->>C: bwrap exits and is reaped
    Note over I: guest fds closed by kernel, open streams read EOF
    C->>C: set Process._stopped
    C->>K: exit handing contexts (reverse hatch order)
    K->>A: _hang_up(control), stop accepting, shutdown open conns, reap commands
    A-->>K: join hatch threads (up to 5 s)
    K->>V: _hang_up(service control socket)
    C->>R: server.stop(0), abort active RPCs, join pool (up to 5 s)
    C->>C: rmtree per-launch socket directory
```

Each step in that order removes a class of race or hang:

1. **Stop and reap the guest first.** Killing the sandbox closes every guest socket descriptor in the kernel, so active
   handlers and commands read `EOF` immediately and most finish before forced teardown begins.
2. **Mark the run stopped (`Process._stopped`) and release `Process._lock` before unwinding hatches.** A second
   concurrent `close()` waits only for `_stopped`, not for hatch teardown, and hatch thread joins run unlocked. That
   allows an in-flight `handle` or gRPC servicer method to call `proc.terminate()`, `proc.kill()` or `proc.close()` on
   its own launch without deadlocking against the 5 s join waiting for that thread to return (`_threads.outliving` also
   skips `threading.current_thread()` when the hatch thread itself is the first `close()` caller).
3. **Unwind each socket hatch (`handing` exit, reverse declaration order).**
   - `handing` hangs up its end of `control` using `shutdown(SHUT_RDWR)` before `close()` (`_hang_up`), acting on the
     kernel socket object itself so `poll()` wakes even if a child forked elsewhere holds an inherited fd copy.
   - For `on_thread` and `to_stdio*`, `_Connections.end` stops accepting, shuts down any still-open connections, sends
     `SIGTERM` to all live command groups at once over a single shared `grace` window before `SIGKILL` + reap (so
     teardown time cannot scale with guest connection count), and joins the accept and connection threads.
   - `Handoff.close()` shuts down `control` to wake any thread blocked in `Handoff.accept()`'s `poll()` and closes the
     `listener` and `control` descriptors only once the active `accept()` waiter count reaches zero, preventing
     fd-number reuse underneath a concurrent `poll()`.
   - For `to_service`, `_hang_up` closes the `SOCK_SEQPACKET` control connection to the service.
4. **Stop each `GrpcHatch` server** (`server.stop(0)` aborts in-flight RPCs) and join its `postern-grpc` pool threads.
5. **Remove the per-launch socket directory.**

Every wait during `Process.close()` is bounded; a thread that outlives its join budget logs at `WARNING` and is left to
return on its own (`postern-start`, `postern-spawner` and the socket-hatch threads are `daemon=True`; `postern-discard`
and the `postern-grpc` pool workers are non-daemon, so a gRPC servicer method that never returns still keeps the
interpreter from exiting):

| Teardown wait | Bound |
| --- | --- |
| Guest exit after `SIGTERM` | `1 s`, then `SIGKILL` |
| All live commands on one socket hatch | `grace` (`5 s` default), shared across commands |
| Accept and connection threads on one socket hatch | `5 s` |
| `GrpcHatch` server stop and servicer pool join | `5 s` |

Because `resources` unwinds sequentially, hatch bounds are additive across the hatches configured on one launch.

---

## Reference

### Partial-failure cleanup (`resources` ownership)

At every point during startup, `resources` has a single owner responsible for unwinding it on failure. The first
callback pushed onto `resources` is `_close_unhanded`, which closes any bound `UnixSocketHatch` listener whose handler
was never reached.

| Failure point | What already exists | Who unwinds it |
| --- | --- | --- |
| `_serve_hatches` raises (Phase 1) | Partial socket dir, sockets or gRPC servers | `_supervised` closes `resources` on the caller's thread. |
| `postern-start` thread cannot start | Socket dir, Unix listeners, gRPC servers | `_start` closes `resources` on the caller's thread (`RuntimeError`). |
| Anything raises on `postern-start` (Phases 2–3) | Possibly `bwrap`, `postern-init` and earlier handoffs | `_spawn` discards any spawned `Launch`, `handing` closes any failing `Handoff`, and `_start` closes `resources` on `postern-start`. |
| Caller receives `KeyboardInterrupt` while waiting | Launch still running on `postern-start` | `postern-start` finishes `_launch`, sees `_Job` abandoned, and kills and closes the `Process` (caller never touches `resources` concurrently). |

### Threads

| Thread name | Scope | Daemon | Lifetime | Role |
| --- | --- | --- | --- | --- |
| `postern-spawner` | 1 per controller process | Yes | Process lifetime | Calls `os.posix_spawn` on `postern-launch` with `SIGTERM` masked. |
| `postern-start` | 1 per launch | Yes | Until `Sandbox._start` returns `Process` | Runs `_launch`, `_hold_init`, `_open_ports` and every `handler(handoff)`. |
| `postern-discard` | 1 per cancelled `astart*` | No | Until abandoned `Process.close()` finishes | Tears down a launch whose asyncio task was cancelled during startup. |
| `postern-<hatch>-accept` | 1 per launch per in-process socket hatch | Yes | Until launch ends | Gated by `max_conns` semaphore; calls `Handoff.accept()`. |
| `postern-<hatch>-conn` | 1 per active guest connection | Yes | Connection duration | Runs `handle(conn, token)` or `_stdio.Commands.serve(conn)`. |
| `postern-grpc_0`, `postern-grpc_1`, … | Up to `max_workers` per launch per `GrpcHatch` | No (`atexit`-joined pool) | Until launch ends | Executes gRPC servicer methods. |
| `postern-<hatch>-launch` | 1 per active launch in `Receiver.serve` | Yes | Until launch ends or `Receiver` closes | Enters `handing` in the service and polls launch control + receiver stop sockets. |

### Locks and `fork()`

Postern's locks each guard in-memory bookkeeping on a single object (`Handoff` and `Receiver` waiter counts,
`_Connections` and `_stdio.Commands` live-connection tables, `Process` lifecycle flags, `Launch._reap_lock`, `_Job`
handoff state), plus the thread-startup lock on `_Spawner`. Several are held across non-blocking syscalls
(`waitpid(..., WNOHANG)`, `shutdown()`, `pidfd_send_signal`), while none is ever held across a blocking wait for a
guest, command or thread to finish.

Because `fork()` duplicates locks and descriptors without copying other threads:

- **Postern never forks the controller** (`posix_spawn` for `postern-launch`, `vfork`-backed `subprocess` on Linux for
  `to_stdio` commands).
- **Pre-forking an idle controller works:** `os.register_at_fork` calls `_Spawner.reset_after_fork` in the child,
  replacing `_Spawner`'s lock, queue and thread pointer so a child forked after an idle boot check such as
  `Sandbox.verify()` can launch its own guests.
- **Do not `fork()` while any launch is running or starting:** a forked child inherits open launch pipes, control
  sockets and `Process` objects (`O_CLOEXEC` closes only on `exec`), and closing an inherited `Process` in the child
  kills the parent's guest. Likewise, avoid `Popen` arguments that force `subprocess` to `fork()` the controller in
  `handlers.Process.from_popen` (`preexec_fn`, `user=`, `group=`, `extra_groups=`); wrap `argv` with `prlimit` or
  `setpriv` instead.

### Code map

| Mechanism | Entry points in `src/postern/` |
| --- | --- |
| Phase 1 & 2 launch orchestration | `Sandbox._supervised`, `Sandbox._serve_hatches`, `Sandbox._start`, `_Spawner`, `_spawn`, `_hold_init` in `_sandbox.py`; `_launch.c` |
| Phase 3 `--hold` & TCP port opening | `hold()` in `_init.c`; `_init_runs`, `_hand_off`, `_open_ports` in `_sandbox.py`; `_listen.c` |
| `Handoff`, `on_thread`, `to_service`, `Receiver` | `Handoff`, `handing`, `_Connections`, `on_thread`, `to_service`, `Receiver.serve`, `_serve_launch` in `handlers.py` |
| `to_stdio` / `to_stdio_of` & group reaping | `Process`, `Stream`, `Commands.serve`, `_reap` in `_stdio.py` |
| `GrpcHatch` | `GrpcHatch.serving` in `grpc.py` |
| Phase 5 close & thread joins | `Process.close`, `Process._release` in `_process.py`; `outliving` in `_threads.py` |
