# postern

Run untrusted Python in an OS-isolated sandbox whose **only** exit is what the
host opens: a set of typed gRPC methods, one raw stream per resource, or a TCP
port served from the host.

A postern is the small guarded gate through an otherwise sealed wall. That is the
model: guest code runs with no network, no filesystem beyond a workspace, no
capabilities — and reaches the outside world only through the hatches the host
opens. The security boundary is what those expose,
not a coarse permission flag.

```python
from postern import Sandbox, SandboxProfile
from postern.grpc import GrpcHatch
import greeter_pb2_grpc

hatch = GrpcHatch(allowlist={'/greeter.Greeter/SayHello'})
hatch.add_servicer(greeter_pb2_grpc.add_GreeterServicer_to_server, MyGreeter())

profile = SandboxProfile.with_venv('/opt/analysis-env')   # pandas, grpcio, stubs
result = Sandbox(profile, hatch=hatch).run_python(guest_code)
# guest dials unix:$POSTERN_HATCH with the generated stub; a non-allowlisted
# method → PERMISSION_DENIED; there is no network.
```

[`docs/walkthrough.md`](docs/walkthrough.md) explains how a launch works, step by step and with diagrams: what starts
what, on which thread, and how a launch ends.

## Why

Coarse sandbox permissions (`--allow-net`, `--allow-read`) are the wrong grain
for untrusted agent/tool code: you rarely want "the network", you want "this one
method that fetches this one resource". postern inverts the default — the guest
gets **nothing** except the host methods you allowlist, each a typed proto shape.
Whatever a method can reach (a database, a credentialed API, a compute backend)
the guest reaches only through that shape, never directly.

This is the design [enclave](https://github.com/populationgenomics/enclave-py)
prototyped over WebAssembly (WASI-compiled CPython). postern delivers the same
"fine-grained function injection is the boundary" promise over a different
substrate — OS isolation (bubblewrap) plus a hatch over a Unix socket — so the
guest is real CPython with arbitrary third-party packages, no custom toolchain,
and the arguments and results are typed and language-neutral.

## Isolation

`Sandbox` launches the guest under [bubblewrap](https://github.com/containers/bubblewrap):

- **empty network namespace** — no egress of any kind (a socket can be created
  but has no route). The user and cgroup namespaces are unshared **strictly**
  (`--unshare-user`/`--unshare-cgroup`, not `--unshare-all`'s best-effort `-try`
  variants), so a host that can't provide a user namespace is a hard launch
  failure rather than a silent fall-through to a real-root guest.
  `SandboxProfile(cgroup_namespace=False)` leaves the guest in the controller's
  cgroup namespace and never attempts one, for a kernel that has none to give;
  the guest then reads the controller's cgroup path in `/proc/self/cgroup`;
- **surgical filesystem** — read-only base system dirs + one writable
  `/workspace`; no `/etc`, `/home`, `/root`, or host application code. A launch
  refuses a workspace that is on a cgroupfs or has one mounted beneath it, and
  binds each hatch socket read-only, so the guest never holds a writable
  cgroupfs and cannot change a socket's mode or owner. bwrap's
  fresh `--proc` re-exposes the procfs sysctl surface writable and discards the
  runtime's mask, so `/proc/sys` (and `/proc/sysrq-trigger`, `/proc/irq`,
  `/proc/kcore`, …) are re-masked read-only — without it a guest whose mapped
  kernel uid is root can write `core_pattern`/`modprobe` and gain init-namespace
  root (a full host escape);
- **`--cap-drop ALL`**, **`--new-session`** (anti terminal-injection),
  **`--die-with-parent`**, **`--clearenv`**;
- **`--as-pid-1`** — postern's guest init *is* PID 1 of the guest's PID namespace.
  A resident bwrap there would share the guest uid, putting its `/proc/1` (cmdline,
  maps, read/write mem, env) within reach from inside. What the init does with that
  role: see [PID 1 and the resource backstops](#pid-1-and-the-resource-backstops)
  below;
- **non-root guest** — the guest runs as uid/gid `65534` (`nobody`), so it holds
  no capabilities inside its user namespace, and if the userns fails to
  materialise under a root controller it still drops to a non-root real uid
  (`SandboxProfile(guest_uid=None)` restores the legacy uid-0-in-userns). That
  is the guest's uid inside its user namespace. Its uid in the host's namespace
  (`host_uid`) is bwrap's *own* real uid, which bwrap maps `--uid` to: the
  controller's by default, so a root controller's guest has kernel uid 0.
  `SandboxProfile(host_uid=…)` makes a root controller run bwrap at another uid
  (defense in depth beyond the `/proc/sys` mask), and raises `IsolationError`
  under a controller that is not root, which cannot apply it — off by default
  because the deploy must then make every bind source reachable by that uid,
  including the files postern binds from its own install (the init, `run_python`'s
  shim, a Unix socket hatch's connector), which a `0700` home directory above a
  virtualenv hides;
- a **seccomp denylist** blocking escape-enabling syscalls (`unshare`, `setns`,
  `mount`, `ptrace`, `bpf`, `keyctl`, `io_uring_setup`, …). `socket` is
  deliberately *not* blocked — network isolation is the netns's job, and the guest
  needs `socket(AF_UNIX)` for the hatch.

The hatch UDS is bind-mounted in as the single controlled opening. Because the
RPC rides that socket, the guest's own stdin/stdout/stderr stay free.

### PID 1 and the resource backstops

Everything above is a bwrap flag, so every entrypoint gets it. The rlimits and the
init role are not flags: they come from the guest's **init**, which postern binds in
and makes the entrypoint for **every** run.

The init is a small static C program (`_init.c`, ~230 lines) that the Linux wheels
carry, built for the wheel's architecture and stamped with its version; a profile
uses it with no configuration. It needs nothing from the guest's rootfs, so the only
things that need a Python interpreter in the sandbox are `run_python` and the Unix
socket hatch's `git_url` connector, and a rootfs for `run`/`run_bash` need not carry one. A
bare launch (`run_bash('true')`) costs about 2.9 ms.

The init is a real PID 1. It marks *itself* `PR_SET_DUMPABLE=0` so a co-uid process
the guest spawns cannot read it, forks the work, reaps orphaned descendants that
reparent to it, forwards termination signals to the work's whole *process group*,
and propagates the work's exit status, as 128+N for death by signal N. The forked child applies
**`RLIMIT_NPROC`** (`SandboxProfile(rlimit_nproc=1024)`) as a fork-bomb backstop
and, when set, **`RLIMIT_AS`** (`SandboxProfile(rlimit_as=...)`, off by default; a
cgroup `memory.max` at the deploy layer is the real memory isolation), then `exec`s
the work. Setting the limits before the `exec` is what carries them to a program
that would not set them itself.

What the child execs is the only difference between the entrypoints:

- **`Sandbox.run`** execs the caller's argv, and **`Sandbox.run_bash`** execs
  `shell -c script` (`bash` by default). Neither has to tolerate being PID 1 or
  manage its own limits. A program the init cannot exec is a `returncode` of 127,
  not an exception.
- **`Sandbox.run_python`** execs `profile.python` on the shim, which runs the code
  in that fresh interpreter. `RLIMIT_AS` is applied after the interpreter is up,
  because a bare CPython's *virtual* size at startup can exceed a cap that its
  resident use never approaches, and capping before the `exec` would abort the
  startup.

**Running from a source checkout?** An editable install (`pip install -e`,
`uv sync`) carries none of postern's three static binaries: the init, the
[launcher](#how-bwrap-is-started) and the TCP port opener (`postern-listen`). A
launch without the first two raises `IsolationError`, as does one with a TCP
socket hatch without the third; there is no fallback. Build all three into the
package from the source it ships (a C compiler and static libc, e.g. Debian's
`gcc libc6-dev`):

```bash
python -m postern.build_init --in-place
```

Each binary is stamped with the postern version it was built from, and `verify()`
refuses a mismatch. The check reads the init's own `--version` from a run *inside*
the sandbox: postern never executes the init on the host, which runs only its own
launcher and port opener, and bwrap. postern binds the init in at `/run/postern/init`. Like the
launcher, it is never configurable: what it takes in its argv is postern's own
contract with it, and changes with postern.

### How bwrap is started

A controller is usually a threaded server, and starting a child from a threaded
process with `fork` is fragile: the child is a copy of one thread in an address
space the others were using, and every handler a library registered with
`pthread_atfork` runs in it before the `exec`. gRPC's handler, for one, starts a
thread in the child; when the child then closes its inherited descriptors, that
thread finds its epoll descriptor gone and aborts the child
([grpc/grpc#43055](https://github.com/grpc/grpc/issues/43055)).

So postern never forks to start bwrap. It uses `posix_spawn`, which glibc
implements with `clone(CLONE_VM|CLONE_VFORK)` and which runs no atfork handler,
through a small static program the Linux wheels carry next to the init,
`postern-launch` (`_launch.c`). The spawn places stdio, the `--info-fd` pipe, the
seccomp filter and, with a socket hatch, the init's `--hold` socket at the lowest
descriptors; the launcher closes every descriptor above them that a library left
without `O_CLOEXEC`, drops to `host_uid`/`host_gid`
with no supplementary groups when the profile asks for it (by number: a static
binary resolving names would load the host's NSS modules), checks the drop cannot
be undone, and execs bwrap. A failure there raises `IsolationError` with the
launcher's reason, which it reports on the `--info-fd` pipe before bwrap starts.
The launcher is never configurable: it runs on the host as the controller, root
included, so postern runs only the copy installed with its own code.

Two things in the controller can defeat this. glibc before 2.24 forks
inside `posix_spawn` itself, so a launch refuses to run on one. And postern reaps
bwrap itself, so a process-wide reaper (a `SIGCHLD` set to `SIG_IGN`, a
`waitpid(-1)` loop) makes a run raise `ChildProcessError` rather than report a
status it never saw.

**A process that forks.** postern starts every bwrap from one long-lived thread:
`--die-with-parent` follows the thread that started bwrap, not the process. A
fork (`os.fork()`, or `multiprocessing` with its `fork` start method) copies that
thread's lock and queue and not the thread, so postern resets them in the child
(`os.register_at_fork`), and the child launches for itself.

That is all postern repairs in the child. A fork also copies every open
descriptor (`O_CLOEXEC` acts on `exec`, not on `fork`) and every object. So fork
only while no launch is running and no hatch is serving: a pre-forking server
forks its workers once `verify()` has returned, before anything is launched or
served. A child forked across a running launch holds that launch's pipes and
control sockets, so a close in the parent is not always seen at the other end
while the child lives; and it holds the launch's `Process`, whose `close()`
there kills the parent's guest and raises `ChildProcessError`. A process that
is already launching, or that uses a `GrpcHatch`, starts its workers with
`multiprocessing`'s `forkserver` or `spawn` start method instead: gRPC registers
a fork handler of its own, as above.

**Fail-closed boot check.** Every control is enforced on the launch path: the
strict `--unshare-*` flags make bwrap abort if it can't create the namespaces,
apply `--uid`, or drop capabilities, and the seccomp loader refuses an uncovered
architecture — so a successful launch *is* the proof, and there is no runtime
probe. `Sandbox(profile).verify()` triggers one trivial launch at startup so a
broken platform (no user namespace, gVisor, uncovered arch) raises
`IsolationError` there rather than on the first request. Call it at controller startup
and refuse to serve if it raises, as `examples/worker.py` does.

### Streaming and stopping a run

`run`, `run_bash` and `run_python` block until the run ends. `start`, `start_bash`
and `start_python` return a `Process` at once, which streams the output as the
guest writes it and can be stopped:

```python
with sandbox.start_bash('make test') as process:
    for stream, chunk in process.output():   # stream is 'stdout' or 'stderr'
        show(stream, chunk)
        if user_pressed_stop():
            process.terminate(grace=5)       # SIGTERM now, SIGKILL after 5 s
status = process.returncode
```

The same run for asyncio comes from `astart`, `astart_bash` and `astart_python`:

```python
async with await sandbox.astart_bash('make test') as process:
    async for stream, chunk in process.output():
        await show(stream, chunk)
    status = await process.wait()
```

- **One way to read output.** `output()` yields `(stream, bytes)` chunks from both
  pipes in the order they arrive; a chunk can end mid-line or mid-character. There
  are deliberately no separate stdout and stderr readers: draining one while the
  other's pipe fills stalls the guest. For a single stream, write `2>&1`.
  `communicate(timeout)` collects whatever `output()` has not into a `ProcResult`,
  which is all `run*` does.
- **Stopping is graceful.** bwrap does not forward signals, so `terminate()`
  signals the guest's init directly, through a pidfd on the host pid bwrap reports
  on `--info-fd` (so a recycled pid is never signalled). The init forwards the
  SIGTERM to the command's whole process group, which can trap it
  and clean up; if it is still running after `grace`, the init is killed through
  the same pidfd and the kernel kills the rest of its namespace with it. A launch
  raises `IsolationError` where pidfds do not work (before Linux 5.3, or under a
  seccomp profile blocking `pidfd_open`) or `/proc` cannot vouch for the init (a
  `/proc` from another pid namespace, `hidepid`), since a stop could not then be
  sure of reaching it. A SIGTERM sent before the init is ready for it is held
  pending until it is, not dropped: bwrap is launched with SIGTERM blocked, and
  the init inherits that. bwrap therefore ignores SIGTERM itself (`pkill -TERM
  bwrap` does nothing); a SIGTERM to the whole cgroup or process group still
  reaches the init, which forwards it. `terminate()` returns at once and is safe
  from another thread, so keep reading to see what the command says on its way
  out. `kill()` skips the grace.
- **Leaving early stops it too.** Leaving the `with` block while the run is still
  going (on an exception, a `break`, or an asyncio task cancellation) terminates it
  with a 1 s grace, discarding its remaining output. Close the `Process` (the
  `with` block does) to release the run's hatches, which serve until then.
- **When the loop ends.** `output()` ends when both pipes close, which is normally
  when the run ends: the init's exit takes everything else in the namespace with
  it, so a backgrounded straggler cannot hold the loop open. A command that closes
  its own output ends the loop early; `wait()` gives the status either way.
- **No threads for asyncio.** `AsyncProcess` reads the non-blocking pipes with loop
  readers and waits for the exit on a pidfd on bwrap. One reader per process:
  `terminate()` and `kill()` are the calls meant to come from elsewhere.

## The environment (getting pandas etc. in)

The sandbox has no egress, so packages are provisioned **ahead of time** and
mounted read-only — never `pip install`ed at run time.

- `SandboxProfile.with_venv('/opt/env')` binds a venv read-only (at its own path,
  so its `site.py` resolution works) and runs its interpreter. The venv holds the
  guest's libraries **and** its hatch client (grpcio + the generated stubs).
- `SandboxProfile(rootfs='/opt/guest-root')` binds a curated base directory as the
  guest's system dirs *instead of the host's* — hiding the host userland
  entirely. Build it at image-build time (build-time Docker is fine; only
  *runtime* container engines are excluded): `docker export` a container into a
  dir, or ship a single squashfs/erofs image file mounted read-only via FUSE
  (`squashfuse`, unprivileged, Cloud-Run-compatible) and point `rootfs` at the
  mountpoint. `bwrap --ro-overlay` can stack OCI layer dirs without flattening.
  The rootfs needs `profile.python` only for `run_python` and `git_url`.

## Requirements

Linux with **bubblewrap** and unprivileged user namespaces (a Cloud Run gen2 Job,
or any such host). `postern.available()` reports whether a sandbox can launch.
The seccomp filter is a prebuilt multi-arch BPF blob (x86_64, x86, x32, aarch64,
arm); on any other architecture it would be a default-allow no-op, so `Sandbox`
**refuses to launch** there (fail-closed) rather than run with an unenforced
filter — set `SandboxProfile(seccomp=False)` to override deliberately. Not
runnable on macOS except against a Linux target — `import postern` works
anywhere, `Sandbox.run*` needs the OS.

**Ubuntu 23.10+ / 24.04** restrict unprivileged user namespaces by default
(`kernel.apparmor_restrict_unprivileged_userns=1`), which bubblewrap needs —
the symptom is `bwrap: setting up uid map: Permission denied` or `loopback:
Failed RTM_NEWADDR`. Lift it with `sudo sysctl -w
kernel.apparmor_restrict_unprivileged_userns=0`, or install an AppArmor profile
that grants bwrap `userns`. Cloud Run gen2 does not have this restriction.

The bare `Sandbox` has **no third-party dependencies and no cloud dependency** —
it is a Linux primitive. The gRPC hatch pulls `grpcio` via the `grpc` extra; the
Unix and TCP socket hatches (below) are stdlib-only.

## gRPC hatch

A `GrpcHatch` is configuration: an allowlist and the servicers behind it. It
serves nothing itself, so there is nothing to start or close, and one hatch may
be given to any number of sandboxes and launches, concurrent ones included.

Every launch is served by a `grpc.Server` of its own, with its own listener and
thread pool, from before the guest's command starts until the launch's `Process`
is closed. Two launches share none of it, so one guest cannot starve another's
pool or reach another's listener.

```python
hatch = GrpcHatch(allowlist={'/greeter.Greeter/SayHello'})
# One servicer object for every launch:
hatch.add_servicer(greeter_pb2_grpc.add_GreeterServicer_to_server, MyGreeter())
# Or a servicer per launch, made from the token the caller gave the launch:
hatch.add_servicer_factory(
    greeter_pb2_grpc.add_GreeterServicer_to_server,
    lambda launch_token: MyGreeter(session=sessions.get(launch_token)),  # b'' from verify()
)
Sandbox(profile, hatch=hatch).run_python(guest_code, launch_token=b'session-4')
```

Like a TCP socket hatch's, the token names a launch and is not a credential: the
caller chooses it, and postern gives it to nothing in the guest. What it buys a
servicer is knowing which launch is calling, without trusting anything the guest
sends.

**Threads.** A servicer's methods run on its launch's pool, up to `max_workers`
(8) at once. A servicer registered with `add_servicer` is shared, so concurrent
launches call it from their own pools at the same time. A factory runs on the
thread that starts the launch, and an exception from it fails that launch
unchanged. Register every servicer before the first launch. None of these
threads may `os.fork()`.

**Closing.** Closing a launch's `Process` aborts the guest's calls and waits up to
5 seconds for the servicer methods still running to return, so a closed launch
has nothing of its own left running. A method that outlives the wait is logged
at `WARNING` and returns on its thread whenever it does. A method that closes its
own launch is not waited for by itself, whether or not another thread is already
closing it: a second `close()` returns once the run is stopped, and leaves
releasing the hatches to the first.

**The socket.** Each launch's socket is bound in a directory made for that launch
under `TMPDIR`, which only the controller can enter (mode 0700). The socket is
mode 0600 and owned by the guest's host uid, the one uid that has to connect to
it, and is bound into the guest read-only. With `host_uid=`, bwrap runs at
another uid than the controller and has to traverse the directory, so it is
opened to traversal (0711) once the socket is restricted; `TMPDIR` itself must
then be traversable by that uid. The directory is removed when the launch's
`Process` is closed. A launch raises `OSError` (`ENAMETOOLONG`) when `TMPDIR` is
so deep that the socket's path would not fit in a `sockaddr_un` (108 bytes).

## Socket hatches and their handlers

A `TcpSocketHatch` is a TCP port on the guest's loopback, and a `UnixSocketHatch`
a named Unix socket in the guest. Each is configuration: the port or the name,
and a **handler**. For every launch postern makes the listening socket the guest
will connect to and calls the handler with it, as a `Handoff`:

```python
handler(handoff) -> None
```

A handler is called once bwrap has set the launch's sandbox up and before the
guest's command starts, in the order of the hatches. It decides where the
guest's connections are served, and it must return promptly, because the
command waits for it. An exception from it fails the launch, unchanged, and the
command never runs. A launch that bwrap cannot set up calls none. `postern.handlers`
ships the handlers for the three places a connection can be served:

| Handler | Serves each connection | Use it for |
|---|---|---|
| `to_service(path)` | in another process, which takes the listener over its control socket at `path` | a file server or proxy that already runs, perhaps at another uid |
| `to_stdio(argv)` | in a command started for it, with the connection as the command's stdin and stdout | `git upload-pack`; anything that speaks on stdio |
| `on_thread(handle)` | by calling `handle(connection, launch_token)` on a thread in the controller, or in a service that gives it to `Receiver.serve` | policy written in Python |

```python
from postern import Sandbox, SandboxProfile
from postern.handlers import on_thread, to_service, to_stdio
from postern.tcp import TcpSocketHatch
from postern.unix import UnixSocketHatch

def handle(connection, launch_token):     # one guest connection; closed for you on return
    connection.sendall(lookup(launch_token, connection.recv(4096)))

sandbox = Sandbox(SandboxProfile(), hatch=[
    TcpSocketHatch(8080, to_service('/run/files/control.sock')),
    UnixSocketHatch('repo', to_stdio(['git', 'upload-pack', '/srv/repo.git'])),
    UnixSocketHatch('lookup', on_thread(handle)),
])
sandbox.run(argv, launch_token=b'session-4/call-17')
```

Any handler serves either kind of hatch. `to_stdio_of(choose)` is `to_stdio`
with the command chosen per connection: `choose(stream)` returns a
`Process(argv)` or `None` to refuse, and may read a bounded preamble first. Any
other callable taking a `Handoff` is a handler too. The handoff is the
handler's once it returns: it closes it when the launch ends, or gives it to
what will, and postern waits for nothing such a handler starts. A handoff whose
handler raises is closed by postern.

**Threads.** Nothing is shared between two launches: no listener, no thread, no
lock.

- A handler is called on the thread postern runs the launch on (`postern-start`),
  not the thread that called `run()` or `start()`, which waits for it.
- `to_stdio`, `to_stdio_of` and `on_thread` start one thread per launch and
  hatch to accept connections, and one per connection being served, at most
  `max_conns` (8) at once. Further connections wait in the kernel's backlog,
  unaccepted, so `max_conns` bounds the descriptors, threads and commands one
  guest can hold in the controller. `handle` and `choose` run on those threads,
  so one function given to a hatch is called concurrently by one launch's
  connections and by concurrent launches.
- A `GrpcHatch` servicer runs on its launch's own pool ([above](#grpc-hatch)).
- None of these threads may `os.fork()`: a fork copies only the forking thread,
  and whatever lock another thread held stays held in the child. postern itself
  starts bwrap and the port opener with `posix_spawn`, and a `to_stdio` command
  with `subprocess`, which on Linux starts it with `vfork`: neither runs Python
  or a `pthread_atfork` handler in the child. A `Popen` of your own given to
  `Process.from_popen` is a fork if it has a `preexec_fn`, which also runs Python
  in the child, or a `user=`, `group=` or `extra_groups=`.

**Closing.** Closing a launch's `Process` (which `run()` does) stops the guest
first, so every open connection reads end-of-stream. postern then hangs up each
handoff's control connection, which is how a handler of your own or a service
learns the launch has ended, and ends what `to_stdio`, `to_stdio_of` and
`on_thread` started: each stops accepting, shuts down the connections still open, reaps the
commands behind them (`SIGTERM` to all, then `SIGKILL` after `grace` seconds), and waits
up to 5 seconds for the launch's threads to finish. A thread that outlives the
wait is logged at `WARNING` and left to finish. So a closed launch has nothing of
its own still running unless that warning says so, and a controller that has
closed its launches has no postern thread left serving one. The waits add up,
one hatch after another: a close can take `grace` and then 5 seconds for the
threads of each socket hatch, however many commands were still running, and 5
seconds for each gRPC hatch. The threads are
daemons, so a launch that is never closed does not keep the interpreter from
exiting. `handle` need not
watch for the launch ending; a `handle` that closes its own launch is not waited
for by itself. postern closes no handoff a handler took: those three close
theirs, and `to_service` closes its own once the service has the listener.

A `handle` or `choose` runs on guest input. An exception from one drops that
connection, with the guest reading end-of-stream, and is logged at `WARNING`
([Logging](#logging)); the hatch serves on.

**The token.** `launch_token`, up to 256 bytes, is a name the caller gives a
launch. `on_thread` passes it to `handle`, `to_stdio_of` gives it to `choose` as
`stream.token`, and a service reads it as `handoff.token`. postern chooses
nothing in it and checks nothing of its meaning: it says which launch a
connection came from, and is not a credential.

## TCP socket hatches

A tool that speaks HTTP or another TCP protocol, and cannot be pointed at a Unix
socket, reaches the host through a **TCP socket hatch**. Here its handler is
`to_service`, which hands each launch's listener to a long-lived **service**, a
host process the caller runs:

```python
from postern import Sandbox, SandboxProfile
from postern.handlers import Receiver, on_thread, to_service
from postern.tcp import TcpSocketHatch

# The service, in a process of its own:
def handle(connection, launch_token):
    ...                                                  # an ordinary TCP connection, closed on return

with Receiver('/run/files/control.sock') as receiver:   # mode 0600
    receiver.serve(on_thread(handle))                    # until the receiver is closed

# The controller:
sandbox = Sandbox(SandboxProfile(), hatch=TcpSocketHatch(8080, to_service('/run/files/control.sock')))
sandbox.run(['curl', 'http://127.0.0.1:8080/x'])
```

`Receiver.serve(handler)` is the service's side of a launch. It calls `handler`
for each launch's handoff, on a thread of that launch's, and ends what the
handler started when the launch ends or the receiver is closed, as closing the
launch's `Process` does in the controller. So `on_thread`, `to_stdio` and
`to_stdio_of` serve in a service as they do in the controller, with the same
cap, the same closing of each connection and the same bounded waits. It returns
once another thread has closed the receiver and every launch it was serving has
been ended; an exception raised in the calling thread (a `KeyboardInterrupt`, or
what a signal handler raises) ends them too and passes through. A signal handler
must not call `close()` itself, since it runs in the thread that may hold the
receiver's lock. A launch whose handler raises is logged at
`WARNING` and its listener closed; the service serves the others.

A service with an accept loop of its own takes each handoff with
`Receiver.receive()` and then owns it:

```python
import threading

from postern.handlers import HandoffError, Receiver

with Receiver('/run/files/control.sock') as receiver:
    while True:
        try:
            handoff = receiver.receive()                 # one per launch
        except HandoffError:
            continue                                     # one bad control connection
        threading.Thread(target=serve, args=(handoff,)).start()

def serve(handoff):
    with handoff.accept_connections() as connection_queue:   # closes the handoff on leaving
        for connection in connection_queue:                  # ends once the launch's Process is closed
            with connection:
                try:
                    ...                                      # an ordinary TCP connection
                except OSError:
                    pass                                     # the guest reset it: not the hatch's end
```

Two network namespaces cannot be joined by a connection: a TCP connection lives in
one. So postern opens the port inside the guest's namespace from the host and
gives the listening socket to the handler, and whatever the handler chose accepts
the guest's connections on it directly. No byte passes through postern or a
relay in the guest. Per launch:

1. bwrap reports the init's pid on `--info-fd` as every launch's does: once it
   has created the guest's namespaces, before it mounts anything. So the pid
   arrives before the sandbox exists. bwrap execs the init as its last step, and
   with a socket hatch of either kind the init (`--hold`) tells postern that it
   runs and holds the command until postern answers.
2. postern runs `postern-listen` (`_listen.c`) through `postern-launch`, so at
   the same uid as bwrap, which owns the guest: `/proc/<pid>/ns` is ptrace-gated,
   and a root controller whose bwrap drops to `host_uid` would otherwise need
   `CAP_SYS_PTRACE`. It opens `/proc/<pid>/ns/net`, confirms through the init's
   pidfd (not yet readable, so not exited) that the pid is still the init's, joins
   the user namespace that owns the guest's network namespace (bwrap nests the guest's own inside it, and
   only the owner's gives the capability to join), joins the network namespace,
   opens one listener per port on the dual-stack wildcard `::` (`0.0.0.0` on a
   kernel without IPv6), and sends them back over a socket pair. So `127.0.0.1`
   and `::1` both reach it. A wildcard rather than a loopback address because
   one socket cannot be bound to both; loopback is the guest's only interface
   either way.
3. postern calls each hatch's handler with its listener, then lets the init
   start the command. `to_service` connects to the service's control socket and
   sends the listener (`SCM_RIGHTS`), the guest port and the launch's token; a
   service that cannot be reached within `timeout` (10 s) fails the launch with
   `ConnectionError` before the guest runs. Reached means its control socket
   listens and has room in its backlog: postern does not wait for the service to
   take the handoff. A launch that bwrap cannot set up (a
   required bind whose source is missing, a namespace it may not create) starts
   no init, so no handler is called for it: a handoff means that the launch's
   sandbox was set up. Such a launch is reported as any launch's is, with
   bwrap's status and its own error.
4. When the run is closed, postern ends each handoff. For `to_service` that
   closes the launch's control connection, which the service sees closed:
   `Handoff.accept_connections()` yields no more and `Handoff.accept()` returns `None`.
   A namespace that goes away does not close a socket in it, so this is the
   service's only signal.

`Handoff.accept_connections()`, as above, is for a service with a thread per launch.
Each connection it yields is one `Handoff.accept()` returned, which polls the
listener and the control connection, and accepts from the listener once a
connection waits there. A service on an event loop uses neither: it registers
`handoff.listener` with its loop to accept connections and `handoff.control` to
learn the launch has ended, then closes the handoff. With asyncio:

```python
async def serve(handoff, handle):
    loop = asyncio.get_running_loop()
    ended = loop.create_future()
    # Readable until closed, so the callback can run again once ended is set.
    loop.add_reader(handoff.control, lambda: ended.done() or ended.set_result(None))
    server = await asyncio.start_server(handle, sock=handoff.listener)
    try:
        await ended                       # the launch has ended
    finally:
        loop.remove_reader(handoff.control)
        server.close()
        await server.wait_closed()
        handoff.close()
```

`Receiver.receive()` blocks, so such a service calls it in a thread
(`await asyncio.to_thread(receiver.receive)`). Nothing here caps the connections:
`asyncio.start_server` accepts every one the guest opens, where `on_thread` stops
accepting at `max_conns`. Bound them in `handle`.

The listener lives in one launch's namespace, so only that launch's guest can
connect, and two launches' connections arrive on two `Handoff`s, each with its
launch's token. Anything that can reach a control socket can send any token, so
a token names a launch for a service and proves nothing. A service serving
several launches at once tells their listeners apart by it, or looks it up in
what the caller registered with the service before the launch. A `Handoff` says
which launch, not whose: one control socket grants the same authority to every
launch pointed at it. Give each scope of authority (one session's files, say) a
`Receiver` of its own. A port below 1024 needs no capability in the guest:
postern-listen binds it as the namespace's owner. The listener is dual-stack, so
a guest's 127.0.0.1 arrives as `::ffff:127.0.0.1`. The service is a server for
untrusted clients, and the control socket is its own: anything that can reach it
can hand it listeners, so `Receiver` makes it mode 0600 and its directory should
admit only the controller. Each accepted connection is a descriptor in the
service, and the guest decides how many it opens, so bound the connections
served per `Handoff`.

Like the launcher, postern-listen runs on the host as the controller and is never
configurable. `verify()` checks its version when a TCP socket hatch is
configured. Its trivial launch serves every hatch like any launch, with an empty
token: it proves at startup that the ports open, and each handler is called with
a handoff that ends at once, so a `to_service` handler's service must be
listening by then.

## Unix socket hatch

Some protocols are neither typed RPC nor request/response. `UnixSocketHatch` gives
the guest **one socket** and nothing else: a raw bidirectional stream, served by
the hatch's handler. The motivating case is git, whose native wire protocol is
pkt-line over a raw bidirectional stream and whose `ext::` transport carries that
over a command's stdin/stdout, which is what `to_stdio` serves a connection with.

```python
from postern import Sandbox, SandboxProfile
from postern.handlers import to_stdio
from postern.unix import UnixSocketHatch, git_url

hatch = UnixSocketHatch('repo', to_stdio(['git', 'upload-pack', '/srv/repo.git']))
profile = SandboxProfile()
sandbox = Sandbox(profile, hatch=hatch)
sandbox.run(['git', '-c', 'protocol.ext.allow=always', 'clone',
             git_url('repo', profile=profile), 'work'])
```

Pass `profile=` to `git_url`: the in-guest interpreter comes from
`profile.python`, the same place `run_python` gets it, so the URL cannot disagree
with the sandbox it runs in. Without it the default is a bare `python3` off the
guest `PATH`, which is wrong for `with_venv` or a curated `rootfs`. The connector
is Python, so this needs an interpreter in the rootfs.

**The socket is the capability.** The same access could be brokered through an
HTTP forward proxy with a handler policing each request; a bound stream socket
served by `to_stdio` differs in four ways.

- *Capability by descriptor, not policy by parser.* Through a proxy the guest
  names a URL, so "only this one repository" means validating request targets in
  a handler — a parser in the policy path, fed attacker-controlled input. One
  socket per resource makes the wrong resource unrepresentable. The service is
  fixed too: a hatch bound to `git upload-pack` cannot be talked into
  `receive-pack`.
- *No body buffering, and no copying.* A proxy that inspects request bodies has to
  buffer them, and so has to cap them. Here the socket **is** the command's stdin
  and stdout, so the kernel moves every byte and postern is not on the data path.
  The kernel also propagates the command's disposition: a command that consumed
  its input and exited gives the guest end-of-stream, one that died mid-request
  gives it a reset — the only failure signal a stream with no framing of its own
  has.
- *No protocol translation.* The host side runs a subprocess and splices its
  stdio, rather than decoding framing and re-emitting headers to reach the same
  subprocess.
- *It works with `Sandbox.run`.* A hatch needs nothing in-guest, so a plain `git`
  entrypoint reaches it, not only a `run_python` guest. Every entrypoint binds and
  serves every configured hatch.

Unix socket hatches are **named**, so a sandbox carries as many as it has resources:
each binds at `/run/postern/<name>.sock` and is exported as
`$POSTERN_HATCH_<NAME>`, while the unnamed `GrpcHatch` keeps `$POSTERN_HATCH`.
On the host, each launch's socket is bound in that launch's own directory, mode
0600 and owned by the guest's host uid, as a `GrpcHatch`'s is
([above](#grpc-hatch)); the caller names no host path. `backlog=` (64) is the
socket's listen backlog: past `max_conns + backlog` pending connections the
kernel refuses the guest's dial. The in-guest connector that bridges a
command's stdio to the socket is bound in at `$POSTERN_CONNECT` — stdlib-only,
one blocking thread per direction, leaving with `os._exit` rather than finalising,
because finalising the interpreter around a reader still parked on a descriptor
git has torn down aborts the connector (`python3 died of signal 6`). git gates `ext::` behind `protocol.ext.allow` because an `ext::` URL is
command execution; inside the sandbox that gate protects nothing, since the guest
is already running untrusted code, so enable it per invocation with `-c` and leave
the host's git config alone.

With `to_stdio`, guest bytes reach a host-side process only as its **stdin** —
never its argv, env, cwd, or a dial's destination, all fixed when the handler is
made. `to_stdio` gives the process a fixed minimal `PATH` and a fixed `cwd`
rather than the controller's, so ambient host state cannot decide what the capability
is, and discards its stderr, because a command's diagnostics quote host paths.
`max_conns` gates *accepting* rather than dispatch: a stream connection is
long-lived, so a queue of accepted-but-unserved connections would be a queue of
host file descriptors. Past the cap, dials wait in the kernel backlog.

**Teardown has two known holes.** Per connection postern waits for the command
and then signals its whole process *group*, because a child the command left
behind inherits the guest's socket and would otherwise hold the connection open
for ever. Two things bound that:

- *Another reaper in your process voids it.* If the controller reaps
  arbitrary children — a supervisor loop calling `waitpid(-1)`, `multiprocessing`,
  an asyncio child watcher, `SIGCHLD` set to `SIG_IGN` — then `Popen` synthesises
  an exit status of `0` on `ECHILD`, which is indistinguishable from a clean exit,
  and the group signal is skipped. Declining is the answer to that ambiguity: the
  foreign reap freed the pid, so signalling anyway could land on a recycled one.
  What leaks is the command's *children*; the connection's thread and the slot
  come back. If your controller has its own reaper, keep the outer
  `Sandbox.run(timeout=...)` short.
- *A grandchild that calls `setsid()` escapes it*, because it is no longer in the
  group. A shell's `&` child stays and is collected; a daemonising sidecar does
  not. Prefer a command that does not daemonise.

`postern._stdio`'s module docstring covers the mechanism under "Teardown and its
caveats", including which platforms can observe a command's exit without reaping
it (`waitid` on Linux, and on darwin from CPython 3.13; `kqueue` on macOS and the
BSDs) and what a platform with neither loses.

**The command's stdin grammar is part of the capability.** A fixed argv means
guest bytes never become *that* process's argv. It does not stop them becoming a
*downstream* process's argv or a shell command, and `to_stdio` cannot
check a grammar for you. `git upload-pack` grants nothing beyond the repository.
`sqlite3` — even `-readonly` — has `.shell`, so splicing it is host command
execution; so are `psql` (`\!`, `COPY … FROM PROGRAM`), `mysql` (`system`),
`redis-cli`, `ftp`, `gdb` and `ed`.

`stderr=DEVNULL` covers fd 2 and nothing else: a command that multiplexes
diagnostics onto *stdout* routes around it (`git upload-archive` reports
`fatal: '<path>' does not appear to be a git repository` on its pkt-line
sideband), so pass `cwd` and a bare basename rather than an absolute host path.

## Logging

postern logs through the stdlib and configures nothing. Each module logs to
`logging.getLogger('postern.<module>')`; the package attaches a `NullHandler` to
`postern` and adds no handler, sets no level and installs no format. Wiring the
sink is the application's job — on Cloud Run, structured stdout is ingested, so a
`logging.basicConfig` (or the app's own JSON formatter) is the whole integration.
There is no `google-cloud-logging` dependency and no OpenTelemetry: tracing is a
separate concern and a separate dependency decision.

```python
logging.getLogger('postern').setLevel(logging.INFO)     # each launch's hatches starting and stopping
logging.getLogger('postern').setLevel(logging.DEBUG)    # every guest-driven event
```

**The level split is a security property.** A guest reaches the hatch, so a
per-event line on a guest-driven path is an amplifier whose rate the guest sets,
for as long as the run lives: until its `timeout` for `run*`, and until the
caller stops it for `start*`.

- **`WARNING`** — evidence about the *host*: a handler that raised, with the
  exception type and message, so a host bug is not indistinguishable from the
  guest's clean end-of-stream; a reap or dispose that failed and therefore leaked
  a subprocess; closing an unclosed `Workspace` failing; `accept()` failing
  because the process serving a hatch is out of descriptors, or a connection
  having no thread to be served on (bounded at `1/_ACCEPT_RETRY_S` = 20
  lines/second, and out of the guest's reach past `max_conns`). Also a
  gRPC method called that is not on the allowlist: in correct operation the guest
  only calls what the host allowlisted, so it is either a misconfigured allowlist
  or a guest probing the boundary. And what outlives a closed launch: a gRPC
  server that has not stopped, a servicer method that has not returned, or a
  thread still serving a socket hatch's connection, 5 seconds after the launch
  ended, which the close does not wait past: one line per hatch per launch at
  most.
- **`INFO`** — a hatch starting and stopping: two lines per hatch per launch,
  for every kind (`postern.grpc`, and `postern.handlers` for the socket
  hatches). A hatch that failed to start logs neither.
- **`DEBUG`** — what a well-behaved guest drives at its own rate: a `choose`
  refusing by policy (that is it working), a connection in flight when its
  launch ends, a `handle` that raised because the guest went away mid-connection
  (`BrokenPipeError`, `ConnectionResetError`, `ConnectionAbortedError`), and the
  traceback behind a `WARNING` handler failure.

Nothing is rate-limited or aggregated: every event gets a line.

**A handler failure is the one WARNING a guest can drive.** `to_stdio_of`'s
`choose` and `on_thread`'s `handle` run on guest input, so one that raises on
malformed input logs once per connection at the default level. That is
deliberate — a host bug that only fires on hostile input is exactly what you
want to see — but it means a `choose` should refuse by returning `None`
(`DEBUG`), a `handle` by returning, and either raise only when something is
genuinely wrong. A `handle` does its own I/O on the connection, so the errors a
departing guest causes there, and anything it raises once its launch has ended,
are `DEBUG`.

**Guest-derived values are never interpolated raw, tracebacks included.** A gRPC
method name, and a handler exception's type, message and traceback, are passed to
the log call wrapped in `postern._log.Guest`, which renders them escaped and
length-capped when the record is formatted, so a newline cannot start what reads
like a new host-attributed entry in an aggregated stream. Wrapping is the call
site's job: nothing does it for a value passed bare. Nothing on a guest-reachable
path is handed to `exc_info`; the traceback is wrapped and logged at `DEBUG`
instead.

## Install

```bash
pip install postern              # the bare sandbox + the socket hatches (no deps)
pip install 'postern[grpc]'      # + the gRPC hatch
```

The x86_64 and aarch64 Linux wheels carry the guest init, the bwrap launcher and
the TCP port opener. Any other install builds from the sdist: on Linux that
compiles all three and needs a C compiler and static libc; elsewhere it installs
without one, and no sandbox runs there anyway.

## Public API

- `Sandbox(profile=None, *, hatch=None)` — `.run(argv)`, `.run_bash(script, *, shell='bash')`, `.run_python(code)` → `ProcResult(returncode, stdout, stderr, ok)`; `.start(argv)`, `.start_bash(script, *, shell='bash')`, `.start_python(code)` → `Process`, and `await .astart(...)`, `.astart_bash(...)`, `.astart_python(...)` → `AsyncProcess` ([streaming and stopping](#streaming-and-stopping-a-run)); `.verify()` (fail-closed boot check, raises `IsolationError`, as does any launch with no guest init or launcher, or with a `TcpSocketHatch` and no port opener, whose launcher fails, on a glibc older than 2.24, where pidfds do not work, or whose workspace would bind a cgroupfs in writable, which includes one whose mount table cannot be read or whose workspace cannot be resolved). All three bind and serve every configured hatch, get the identical bwrap profile, and run under the guest init with the same rlimits and orphan reaping ([above](#pid-1-and-the-resource-backstops)); they differ only in what the init's child execs. `hatch` takes one hatch or a sequence of any kinds: at most one *unnamed* hatch, since that one owns a fixed guest env var, and at most 64 `TcpSocketHatch`s, with distinct guest ports; anything else is a `TypeError`. Every run and start method takes `launch_token=b''`, `bytes` of at most `postern.handlers.MAX_TOKEN` (256), which each socket hatch's handler receives with the launch's listener and each `GrpcHatch` servicer factory is called with; a sandbox with no hatch takes one and sends it nowhere.
- `Process` — `.output()` → iterator of `(stream, bytes)`; `.terminate(*, grace=5.0)`, `.kill()`, `.wait(timeout=None)`, `.communicate(timeout=None)` → `ProcResult`, `.close()`; `.pid`, `.returncode`, `.terminated`; a context manager. `AsyncProcess` is the same run for asyncio: `async for` over `.output()`, `await .wait()`, `await .communicate(timeout=None)`, `await .aclose()`, `async with`.
- `SandboxProfile(workspace=None, rootfs=None, python='python3', ro_binds=[], required_ro_binds=[], stubs=None, env=..., seccomp=True, cgroup_namespace=True, rlimit_nproc=1024, rlimit_as=None, guest_uid=65534, guest_gid=65534, host_uid=None, host_gid=None)` and `SandboxProfile.with_venv(venv, **kw)`. `ro_binds=` are `--ro-bind-try` (a missing source is skipped silently); `required_ro_binds=` are `--ro-bind` (a missing source fails the launch), for a bind the guest cannot run without. `host_uid=` is the uid the guest's processes have in the host's namespace, as `guest_uid=` is theirs in the sandbox's: `None` is the controller's own, and a root controller that sets it runs bwrap at that non-root uid, while a `Sandbox` built from it under any other controller raises `IsolationError`; the deploy must then make every bind source, and the files postern binds from its own install, reachable by it. The guest init is the one installed with postern ([above](#pid-1-and-the-resource-backstops)); a launch without it raises `IsolationError`. `verify()` checks the init and the launcher were built from this postern version. `stubs=` injects a dir or list of files at `/run/postern/stubs`, prepended to `PYTHONPATH`. `cgroup_namespace=False` launches without a cgroup namespace, for a kernel that has none ([isolation](#isolation)). `rlimit_nproc=`/`rlimit_as=` are applied by the guest init, so every entrypoint gets them.
- `postern.grpc.GrpcHatch(allowlist, *, max_workers=8)` — `.add_servicer(register, servicer)` serves one servicer to every launch; `.add_servicer_factory(register, factory)` serves each launch the servicer `factory(launch_token)` returns. Configuration only, with nothing to start or close: each launch gets a `grpc.Server`, socket and pool of `max_workers` threads of its own, from before the guest's command starts until its `Process` is closed. (`grpc` extra.)
- `postern.unix.UnixSocketHatch(name, handler, *, backlog=64)` — a raw bidirectional byte stream over a Unix socket in the guest, reached as a plain file at `$POSTERN_HATCH_<NAME>`, so `run()` works and not only `run_python()`. Named, so several coexist: one socket per resource. Configuration only: each launch binds the socket afresh and calls `handler` with its `Handoff`. `git_url(name, *, profile=None, python=None)` builds the `ext::` URL for the in-guest connector at `$POSTERN_CONNECT`. Stdlib-only.
- `postern.tcp.TcpSocketHatch(guest_port, handler)` — serve `guest_port` (1 to 65535) on the guest's loopback: each launch opens the port afresh and calls `handler` with its `Handoff`. Stdlib-only.
- `postern.handlers` — what a socket hatch's `handler` is: any callable taking a `Handoff`, or one of ([above](#socket-hatches-and-their-handlers)):
  - `to_service(path, *, timeout=10.0)` hands the listener to the service whose control socket is `path`.
  - `to_stdio(argv, *, cwd=None, env=None, stderr=DEVNULL, max_conns=8, grace=5.0)` runs `argv` per connection, with the connection as its stdin and stdout.
  - `to_stdio_of(choose, *, max_conns=8, grace=5.0)` does so with the command `choose(stream) -> Process | None` picks: return `Process(argv, cwd=None, env=None, stderr=DEVNULL)` to hand the connection to a subprocess as its stdio, or `None` to refuse. postern spawns it, so the descriptor is in ordinary-stdio shape (blocking, no signal-driven I/O, no socket timeouts) before there is a child to race. `Stream` is `.conn`, `.hatch` (the name, or a TCP port in decimal) and `.token`; `Stream.read_preamble(max_bytes, timeout)` bounds a preamble read without touching socket flags. Do not use `settimeout` for that: the command shares the descriptor.
  - `Process.from_popen(popen)` adopts a subprocess you spawned yourself, for what the declarative form does not cover (`pass_fds`). An already-spawned verdict can only be validated, and it has none of the declarative path's `stderr`/`env`/`cwd` defaults.
  - `stderr=PIPE` is refused because nothing drains it and the command would deadlock; `stderr=STDOUT` is refused because stdout is the guest socket, so it would relay host-path diagnostics to the guest. Checked when the handler or `Process(argv)` is made, and by detection for an adopted `Popen` where the platform allows, since `subprocess` keeps no record of the `stderr` it was passed.
  - `on_thread(handle, *, max_conns=8)` calls `handle(connection, launch_token)` per connection on a thread, and closes the connection when it returns.
  - A service's side: `Receiver(path, *, mode=0o600)` binds a service's control socket, a Unix `SOCK_SEQPACKET` socket so that each handoff is one message: `.serve(handler)` gives each launch's `Handoff` to `handler` on a thread of its own and ends what it started when the launch ends or the receiver is closed, so the three handlers above serve in a service as in the controller; `.receive()` → `Handoff` per launch, for a service with a loop of its own (raises `HandoffError` for one bad control connection, which the loop should skip); `.close()` removes the socket file and ends a `.receive()` waiting on it (which raises `OSError`) or a `.serve()` (which returns).
  - `Handoff` — `.name` for a Unix socket hatch or `.guest_port` for a TCP one, the other `None`; `.token`, the launch's `launch_token` (`b''` if none); `.listener` and `.control`, the sockets an event loop registers (a waiting connection, the launch's end); `.accept()` polls both for a thread per launch → the next connection, or `None` once the launch ends; `.accept_connections()` is a context manager giving an iterator of those connections, which closes the handoff on leaving; `.close()`, and a context manager itself. `handing(handler, listener, token, *, name=None, guest_port=None)` is the context manager a launch calls a handler through, for a test with a listener of its own. `check_token(token)` raises `TypeError` or `ValueError` unless `token` is `bytes` of at most `MAX_TOKEN` (256): the rule every launch and `Handoff` applies.
- `Sandbox.accessor()` / `postern.Workspace(dir)` — a reference-closed handle to a workspace; `WorkspacePath` is its `pathlib`-like facade. `.pack_tar(f, *, exclude=…)` and `.restore_tar(f, *, max_entries=…, max_bytes=…)` → `WorkspaceReport`; `ws / 'a/b'`, `.iterdir()`, `.walk()`, `.open()`, `.read_bytes()`. `reference_closed_filter` plugs into `tarfile.extractall(filter=...)`, member-vetting only — see below.
- `available()` — whether bubblewrap is on the PATH.

## Reading the workspace safely

The workspace is the one writable surface the guest and host share, and it
outlives the sandbox. Nothing stops the guest planting a reference that points
*outside* it — `ln -s /proc/self/environ doc`, `ln -s / root`, a FIFO. Inside the
jail these are inert; the danger is when the **host** later reads, tars, or
restores the tree in its own namespace and privileges and becomes a confused
deputy (exfiltrating its own secrets, or writing through the link to a host path).

postern guarantees the workspace is **reference-closed**: read, pack or restore it
through the host-side accessor and no guest-planted symlink, `..`, or special file
is ever followed out of the tree.

```python
with sandbox.accessor() as ws:                 # or Workspace(some_dir)
    # only regular files + dirs; symlinks/FIFOs and escaping hardlinks are
    # neutralized, and exclude drops paths a checkpoint persists elsewhere
    report = ws.pack_tar(open('snap.tar', 'wb'), exclude=lambda p: p == 'document.md')
    # report.skipped is the audit trail of what was neutralized (never silent)
    ws.restore_tar(open('snap.tar', 'rb'), max_entries=20_000, max_bytes=512 << 20)
    data = (ws / 'out' / 'result.json').read_bytes()
```

Every path resolves one component at a time with `O_NOFOLLOW` relative to a
directory fd (the model is Go's `os.Root` / Rust's `cap-std::Dir`); the accessor
never hands back a dereferenceable host path. Pure stdlib, no mount privilege, so
it runs on an unprivileged host such as a Cloud Run container. A sticky
world-writable workspace (`0o1777`) additionally stops the guest unlinking
host-written files to swap in escaping symlinks. `restore_tar`'s
`max_entries`/`max_bytes` bound a decompression bomb from an untrusted store.

`reference_closed_filter` plugs into stock `TarFile.extractall(filter=...)` for
consumers that keep `tarfile`, but it only **vets members** — stock extraction
still follows a symlink that already exists in the destination, so it is safe
only into a fresh host-controlled directory. To extract into a workspace a guest
may have touched, use `restore_tar`: it writes *through the confined root*, never
through an in-tree symlink, and reports what it neutralized.

`examples/e2e_greeter.py` is a runnable end-to-end example: a typed hatch call
plus pandas, on a Linux host.

## Deploy: bundle the rootfs into the Job image

For a Cloud Run Job you build an image anyway, so bundle the guest rootfs into it
and let postern bind it, with no runtime container engine. `examples/Dockerfile`
is the recipe: a three-stage build that generates the stubs, builds a minimal
guest rootfs (`python:3.12-slim` + grpcio + your data libs + the client stubs),
and assembles the controller (bubblewrap + `postern[grpc]` + your servicer) with the
guest rootfs copied to `/opt/guest-root`. `examples/worker.py` binds it with
`SandboxProfile(rootfs='/opt/guest-root')`, so the guest sees only that curated
image. Cloud Run gen2 provides the unprivileged user namespaces bubblewrap needs.

Cloud Run stops a task with SIGTERM to the container's entrypoint, then SIGKILL
10 s later. As the container's PID 1, a controller with no SIGTERM handler ignores
the SIGTERM, so its guests get no chance to clean up before the SIGKILL.
`examples/worker.py` installs one: it passes the stop on to the run with
`terminate()`, so the guest's own cleanup runs, and exits 143.

## Roadmap

Not implemented:

- **Checkpoint/restore** — a `Store` protocol and durable-glob workspace
  snapshots, sitting on the reference-closed `Workspace` accessor
  (`pack_tar`/`restore_tar`).
- **`overlay=` profile mode** — emit `bwrap --ro-overlay` to stack layers with a
  tmpfs upper, instead of a single `--ro-bind` rootfs.
- **Agent-runtime adapters** — drive the same sandbox from Anthropic Managed
  Agents, Google ADK, or MCP.

## License

MIT.
