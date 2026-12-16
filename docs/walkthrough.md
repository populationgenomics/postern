# How a launch works

This document follows one launch in chronological order, from `Sandbox.run()` to its last thread exiting: what starts
what, on which thread, and why each step happens where it does. [`README.md`](../README.md) covers usage;
[`CONTEXT.md`](../CONTEXT.md) defines the domain vocabulary.

## The governing rule: launches share nothing

A hatch (`GrpcHatch`, `UnixSocketHatch`, `TcpSocketHatch`) is stateless configuration: it holds no socket, server or
thread. Every launch creates its own sockets, servers and threads, records them on a single `contextlib.ExitStack`
(`resources`), and hands that stack to the resulting `postern.Process` so `Process.close()` tears everything down.

Two launches on the same `Sandbox` share no runtime state in postern and take no lock against each other. They share
only the callbacks or servicers you passed in (`handle`, `choose`, or a servicer registered with `add_servicer`) and one
process-wide helper thread that invokes `posix_spawn` (`postern-spawner`, covered in [Phase 2](#2-spawning-the-sandbox)).

Every launch passes through up to five phases, in order:

1. **Prepare host sockets** on the caller's thread (`Sandbox._serve_hatches`).
2. **Spawn the sandbox** via `postern-start`, `postern-spawner`, `postern-launch`, `bwrap` and `postern-init`.
3. **Open TCP ports and hand off listeners** while `postern-init --hold` pauses the guest command (`_hand_off`).
4. **Serve guest connections** while the guest runs (`GrpcHatch`, `on_thread`, `to_stdio`, `to_stdio_of`, `to_service`).
5. **Stop the guest and unwind hatches** when `Process.close()` runs.

A launch with no hatches skips Phases 1, 3 and 4; a launch with only a `GrpcHatch` skips Phase 3.

---

## 1. Preparing host sockets

Every entry point (`run`, `run_bash`, `run_python`, `start*`, `astart*`) enters `Sandbox._supervised`, which builds the
`postern-init` command line and runs `Sandbox._serve_hatches` on the caller's thread before `bwrap` starts.

Host-backed Unix sockets (`GrpcHatch` and `UnixSocketHatch`) must exist as files on the host so `bwrap` can bind-mount
them into the sandbox. A `TcpSocketHatch` listens on loopback inside the guest's network namespace, which does not exist
until `bwrap` creates it, so Phase 1 records it as pending for Phase 3 and creates nothing on disk for it.

When at least one `GrpcHatch` or `UnixSocketHatch` is configured, `_serve_hatches` sets up their sockets in strict
order:

1. **Create a per-launch socket directory** under `TMPDIR`, mode `0700` and owned by the controller.
2. **Bind each Unix socket inside it.** For a `GrpcHatch`, `GrpcHatch.serving(socket_path, launch_token)` builds this
   launch's `grpc.Server` and `postern-grpc` thread pool, registers its servicers, binds the socket and starts the
   server. For a `UnixSocketHatch`, `_serve_hatches` binds and listens on an `AF_UNIX` `SOCK_STREAM` socket.
3. **Restrict each socket** to mode `0600` and, if `SandboxProfile.host_uid` drops privileges, `chown` it to `host_uid`
   — the sole uid that connects from inside the sandbox.
4. **Open directory traversal (`0711`) if `host_uid` is set**, and only after every socket inside is `0600`, so no
   socket is ever traversable while permissive.
5. **Emit `--ro-bind` arguments and guest environment variables** (`Sandbox._hatch_wiring`): `$POSTERN_HATCH` for an
   unnamed hatch, `$POSTERN_HATCH_<NAME>` for a named one. `connect()` needs no write permission on the mount, and a
   read-only bind prevents a guest whose uid owns the socket from changing its mode.

---

## 2. Spawning the sandbox

Once any host sockets are ready, `Sandbox._start` hands the rest of launch setup to a dedicated thread (`postern-start`)
and waits for the `Process` to come back.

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
   asyncio, `astart*` runs `start*` in the event loop's executor and closes an abandoned `Process` on a
   `postern-discard` thread.)
2. **Why one permanent `postern-spawner` thread (`_Spawner`).** `bwrap` runs with `--die-with-parent` so a crashed
   controller leaves no orphan guests. Linux implements `--die-with-parent` with `PR_SET_PDEATHSIG`, which fires when
   the *thread* that created the child exits, not the process. `postern-spawner` is a daemon thread that never exits and
   runs only the `os.posix_spawn` call itself — waiting on `bwrap`, opening pidfds and calling handlers all stay on
   `postern-start` so one slow launch cannot block another. `postern-spawner` also blocks `SIGTERM` in its thread signal
   mask; `postern-launch`, `bwrap` and `postern-init` inherit that mask, keeping an early `Process.terminate()` signal
   pending until `postern-init` installs its handler (otherwise the kernel drops `SIGTERM` sent to a namespace PID 1
   with default disposition).
3. **Why `posix_spawn` into `postern-launch` (`_launch.c`) instead of `fork`.** Controllers are typically multithreaded
   servers. Forking a multithreaded process copies one thread into an address space locked by others and triggers
   library `pthread_atfork` handlers (gRPC's can abort the child). `_spawn` verifies that `pidfd_open` works
   (`_require_init_control`) and that glibc's `posix_spawn` uses `CLONE_VM | CLONE_VFORK` rather than `fork`
   (`_require_spawn_without_fork`), then `posix_spawn`s the static C binary `postern-launch`. Running single-threaded
   after `exec`, `postern-launch` closes every fd above the explicit inherited slots, drops to `host_uid`/`host_gid` if
   configured, and `exec`s `bwrap`.
4. **Why `_hold_init` verifies the PID through a `pidfd`.** `bwrap` writes `postern-init`'s host PID to `--info-fd` as
   soon as it creates the namespaces — *before* mounting anything — and can reap `postern-init` if setup fails. To guard
   against PID recycling, `_hold_init` opens a `pidfd` on the reported PID, reads `PPid` from `/proc/<pid>/status`, and
   probes the `pidfd` (`pidfd_send_signal(0)`) to prove the process was alive across the `/proc` read. If `/proc` does
   not show `bwrap` as its parent, postern `SIGKILL`s the `pidfd` and raises `IsolationError`.

If the launch has **no socket hatches** (`UnixSocketHatch` or `TcpSocketHatch`), launch setup is complete:
`postern-start` wraps the `Launch` and `resources` in a `Process` and returns it to the caller while `bwrap` finishes
building the sandbox and `exec`s `postern-init`, which forks the guest command under `RLIMIT_NPROC` and `RLIMIT_AS`.
`Sandbox.run()` is `start()` followed by `Process.communicate()`.

If the launch **does** have socket hatches, `postern-start` must wire their handlers after `bwrap` finishes setup and
before the guest command runs — Phase 3.

---

## 3. Holding the guest and handing off listeners

`bwrap` writes `--info-fd` before mounting the sandbox and emits nothing when setup finishes. Yet a socket hatch's
handler must run in the narrow window *after* the sandbox exists (so the guest network namespace is ready and a failed
`bwrap` setup calls no handler) and *before* the guest command starts (so every socket and port is already served on the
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

1. **Open TCP ports inside the guest namespace (`_open_ports` → `postern-listen`, `_listen.c`).** If any
   `TcpSocketHatch` is configured, postern runs the static C binary `postern-listen` through `postern-launch`. Two
   kernel rules dictate why it is a separate binary started through `postern-launch`: `setns()` into a user namespace
   requires a single-threaded process, and opening `/proc/<pid>/ns/net` is ptrace-gated so `postern-listen` must run at
   `bwrap`'s uid (`host_uid`). `postern-listen` opens `/proc/<pid>/ns/net`, confirms via the `pidfd` that the init has
   not exited, joins the owning user namespace and guest network namespace, binds dual-stack wildcard listeners for each
   port, and sends the fds back over a socketpair (`SCM_RIGHTS`).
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
3. **Release `--hold`.** After every handler returns, `_spawn` sends one byte on the hold socket, `postern-init` starts
   the guest command, and `postern-start` returns the `Process` to the caller.

Three off-nominal paths during Phase 3 have defined outcomes:

| Condition | Outcome |
| --- | --- |
| `bwrap` fails to build the sandbox (missing required bind, disallowed namespace) | `postern-init` never runs; the hold socket closes with EOF, `_init_runs` returns `False`, no handler is called, and `Process` reports `bwrap`'s exit status and stderr. |
| A handler raises | `handing` closes that `Handoff`, `_launch` kills the held guest and unwinds any earlier `handing` contexts on `resources`, and the exception propagates unchanged to the caller. |
| `postern-init` is killed externally while held | With a `TcpSocketHatch`, `postern-listen` sees the `pidfd` readable and no handler is called; otherwise handlers run and the release byte hits `BrokenPipeError` (suppressed). Either way `Process` returns and reports the killed status. |

---

## 4. Serving guest connections

While the guest command runs, every byte on a hatch travels directly between the guest and whatever serves that hatch —
no relay runs inside the guest, and postern pumps no connection bytes.

### `GrpcHatch`: in-controller gRPC server

The per-launch `grpc.Server` started in Phase 1 accepts calls on `unix:$POSTERN_HATCH` and dispatches them onto this
launch's `postern-grpc` thread pool (up to `max_workers` threads). A server interceptor rejects any method outside
`allowlist` with `PERMISSION_DENIED`. Servicers registered via `add_servicer` are shared across launches' pools; those
registered via `add_servicer_factory(token)` are instantiated once per launch during Phase 1.

### `on_thread(handle)`: function per connection

In Phase 3, `on_thread`'s handler constructed a `_Connections` pool — starting one daemon accept thread
(`postern-<hatch>-accept`) — and returned immediately.

```mermaid
sequenceDiagram
    participant A as postern-<hatch>-accept
    participant W as postern-<hatch>-conn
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
on its own daemon thread (`postern-<hatch>-conn`), which closes the socket on return. An exception from `handle` logs at
`WARNING` (or `DEBUG` if the peer disconnected early or the launch already ended), drains unread guest bytes briefly so
the guest reads clean `EOF` rather than `ECONNRESET`, and drops only that connection.

### `to_stdio(argv)` and `to_stdio_of(choose)`: command per connection

`to_stdio_of` uses the same `_Connections` accept and connection threads, running `_stdio.Commands.serve` on each
connection thread (`to_stdio` is `to_stdio_of` with a `choose` that always returns the same `handlers.Process(argv)`
verdict — distinct from `postern.Process`, the running sandbox).

```mermaid
sequenceDiagram
    participant W as postern-<hatch>-conn
    participant X as host command (own pgrp)
    participant G as guest

    W->>W: choose(stream) -> handlers.Process(argv) or None
    W->>X: spawn with accepted socket as fds 0 and 1
    G->>X: stream bytes via kernel socket buffer
    X->>G: stream bytes via kernel socket buffer
    X->>X: leader exits
    W->>W: observe exit without reaping leader
    W->>X: SIGKILL process group, then reap leader
    W->>W: close connection, release slot
```

Because the accepted socket is duplicated directly onto the child's `stdin` and `stdout` (`stderr` defaults to
`DEVNULL`, and `PIPE`/`STDOUT` are refused to prevent deadlocks and host-path leaks), data flows straight through the
kernel and TCP/Unix half-close works natively. Each command starts in its own session/process group; when the leader
exits, postern observes the exit *without* reaping the PID (`waitid(..., WNOWAIT)` / `/proc`), sends `SIGKILL` to the
process group while the leader's PID still anchors the PGID against reuse, and only then reaps the leader so background
children cannot hold the guest's socket open.

### `to_service(path)` and `Receiver`: out-of-process service

In Phase 3, `to_service` connected to the service's `AF_UNIX` `SOCK_SEQPACKET` control socket at `path`, sent one atomic
message containing the hatch metadata, `launch_token`, and `listener` (`SCM_RIGHTS`), closed the controller's copy of
`listener`, and registered the `SOCK_SEQPACKET` connection on `handoff._endings` so it stays open as the launch's
control link until Phase 5 (`SOCK_SEQPACKET` delivers the frame whole or not at all).

```mermaid
sequenceDiagram
    participant S as postern-start (controller)
    participant R as Receiver.serve (service)
    participant T as postern-<hatch>-launch (service)
    participant H as handler (service)

    S->>R: connect + sendmsg(hatch, token, SCM_RIGHTS listener)
    S->>S: close local listener, keep control socket open
    R->>R: Receiver.receive() validates frame and listener socket
    R->>T: spawn per-launch watcher thread
    T->>H: enter handing(handler, listener, token)
    Note over T: poll(launch control socket, service stop socket)
    S->>T: Process.close() hangs up launch control socket
    T->>H: exit handing -> stop accepting, shut down conns, reap & join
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

Closing the `Process` — via `Sandbox.run()`'s `communicate()`, exiting `with sandbox.start(...) as proc:`, or calling
`proc.close()` directly — stops the guest and unwinds `resources` in LIFO order.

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
exit on its own (every background thread postern starts is `daemon=True`, so an unclosed launch or stuck handler never
hangs interpreter exit):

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
| Anything raises on `postern-start` (Phases 2–3) | Possibly `bwrap`, `postern-init` and earlier handoffs | `postern-start` kills any spawned `Launch`, closes any unhanded `Handoff`, and closes `resources`. |
| Caller receives `KeyboardInterrupt` while waiting | Launch still running on `postern-start` | `postern-start` finishes `_launch`, sees `_Job` abandoned, and kills and closes the `Process` (caller never touches `resources` concurrently). |

### Threads

| Thread name | Scope | Lifetime | Role |
| --- | --- | --- | --- |
| `postern-spawner` | 1 per controller process | Process lifetime | Calls `os.posix_spawn` on `postern-launch` with `SIGTERM` masked. |
| `postern-start` | 1 per launch | Until `Sandbox._start` returns `Process` | Runs `_launch`, `_hold_init`, `_open_ports` and every `handler(handoff)`. |
| `postern-discard` | 1 per cancelled `astart*` | Until abandoned `Process.close()` finishes | Tears down a launch whose asyncio task was cancelled during startup. |
| `postern-<hatch>-accept` | 1 per launch per in-process socket hatch | Until launch ends | Gated by `max_conns` semaphore; calls `Handoff.accept()`. |
| `postern-<hatch>-conn` | 1 per active guest connection | Connection duration | Runs `handle(conn, token)` or `_stdio.Commands.serve(conn)`. |
| `postern-grpc_0`, `postern-grpc_1`, … | Up to `max_workers` per launch per `GrpcHatch` | Until launch ends | Executes gRPC servicer methods. |
| `postern-<hatch>-launch` | 1 per active launch in `Receiver.serve` | Until launch ends or `Receiver` closes | Enters `handing` in the service and polls launch control + receiver stop sockets. |

### Locks and `fork()`

Postern's locks each guard in-memory bookkeeping on a single object (`Handoff` and `Receiver` waiter counts,
`_Connections` and `_stdio.Commands` live-connection tables, `Process` lifecycle flags, `_Job` handoff state), plus the
thread-startup lock on `_Spawner`. None is held across I/O, subprocess reaping or thread joins.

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
