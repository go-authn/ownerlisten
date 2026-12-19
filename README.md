# ownerlisten

A local listener that only one account can connect to: the user that runs the
program, or one uid / SID chosen by the caller.

```go
ln, err := ownerlisten.Listen(addr, ownerlisten.Options{
    OnRefuse: func(err error) { log.Print(err) },
})
if err != nil { ... }
for {
    c, err := ln.Accept() // only the allowed account gets here
    ...
}

c, err := ownerlisten.Dial(ctx, addr) // the client side
```

`addr` is an absolute socket path on Unix and `\\.\pipe\NAME` on Windows.

## Checks

| | Unix | Windows |
|---|---|---|
| Endpoint | directory `0700` made by `Listen` and owned by the process that serves (opened `O_NOFOLLOW`; a pre-existing directory is judged, never adopted or repaired: a symlink, another owner, or a mode other than `0700` is refused, and so is one owned by the principal). When root serves another uid the directory is `0700` while the socket is made and `0711` afterwards (traverse only), the socket is `0600` and owned by that uid. The ancestors of the directory must be owned by root or the process and not writable by others (sticky is accepted). | named pipe, protected DACL: the principal gets read and write-data only (no right to create a pipe instance, change the DACL or the owner), the account that runs the listener gets all access (go-winio opens a further instance per `Accept`); first instance only, `PIPE_REJECT_REMOTE_CLIENTS` (go-winio v0.6.4, `pipe.go`). The principal must be an account SID, not a group. |
| Stale endpoint | a dead socket is replaced, a live one is `ErrInUse`, a non-socket is `ErrUnsafePath` | a pipe name that exists is `ErrInUse` |
| After `Accept` | peer uid from the kernel ([peercred](https://github.com/go-authn/peercred)) must equal the principal | client token SID ([peercred](https://github.com/go-authn/peercred), `PipeClientSID`: the process found by the client's PID, a second line after the DACL) must equal the principal |
| Unidentifiable peer | refused | refused |
| `Dial` | the server's uid must be the caller's or root | no server check (see risks) |
| Other OS | `ErrUnsupported` | |

Supported systems: Linux, macOS, FreeBSD and Windows. On OpenBSD, NetBSD,
Solaris, illumos, DragonFly and AIX the package builds and `Listen` succeeds,
but the peer cannot be identified there, so every connection is refused
(`ErrUnsupported`); other systems are refused at `Listen`.

A Unix principal is a user name or a decimal uid; a decimal string is always a
uid, never looked up as a name, and `4294967295` is no uid. Serving a uid other
than the process's own needs root.

A refused connection is closed and reported to `Options.OnRefuse`; `Accept`
keeps serving. `Authorize(conn, opts)` makes the same check on a connection
you accepted yourself.

## Errors

All refusals are `*RefusedError`. Test with `errors.Is`:

| Error | Meaning |
|---|---|
| `ErrRefused` | any refused connection |
| `ErrWrongPeer` | the peer is identified and is somebody else (`Got`, `Want`) |
| `ErrUnidentified` | the system could not say who the peer is |
| `ErrInvalidPrincipal` | the principal is not a uid / user name (Unix, a different one needs root) or a string SID (Windows) |
| `ErrUnsafePath` | relative path, symlinked or open directory, non-socket at the address, bad pipe name |
| `ErrInUse` | somebody listens there already |
| `ErrUnsupported` | no way to identify a peer on this OS |

## Open risks

- Windows `Dial` cannot check who created the pipe. A process that took the
  name before the server started can talk to a client, and a client that is
  not an administrator cannot read the token of a service to find out. Start
  the server first, at boot, under its own account, and use a name only it
  uses. The access rights of the principal on the pipe are asserted from the
  security descriptor in the tests, not by a second account in CI.
- Unix: the package makes no `*at` system calls; the work in the socket
  directory is done by path. It is safe because the directory is private to
  the serving process (`0700` while it works; `0711` gives the principal
  traverse only) and because its ancestors are checked. A process of the same
  account, or root, is outside that guarantee. ACLs on the directory or its
  ancestors are not examined. The umask is not changed.
- Real-root behaviour (serving another uid) is tested by a dedicated `root`
  job in CI; on a developer machine those tests skip.
- A same-user attacker is the allowed account by definition: this package
  separates accounts, not processes of one account.

## Migration notes

- theca (`session/pipesid.go`, `session/pipe_windows.go`): `validSID`,
  `pipeSDDL`, `authorizeSID` and the `ListenPipe` call become
  `ownerlisten.Listen(name, Options{})` and `Authorize`.
- claimward (`pkg/helper/listen_*.go`, `peer_*.go`): the socket-directory
  checks and the peer check map directly. Its group model (root:group `0660`,
  SYSTEM + Administrators + group SDDL) is not a single-owner listener and
  stays outside this package.

## Bibliography

CreateNamedPipe (`FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`),
SDDL ACE strings, `unix(7)`, `SO_PEERCRED`, `LOCAL_PEERCRED`.

BSD-3-Clause.
