# Changelog

## Unreleased

- First version: `Listen`, `Dial`, `Authorize`, typed refusals.
- Unix: `0700` directory, `0600` socket, peer uid check.
- Unix, root serving another uid: the directory stays owned by the serving
  process (it is no longer handed to the principal) and is opened to the
  principal with mode `0711` once the socket exists. A pre-existing directory
  owned by the principal is now refused.
- Unix: a directory that already exists is judged, never adopted or repaired;
  the ancestors of the directory must be owned by root or the process and not
  writable by others (sticky accepted); the parent is resolved once.
- Unix: the process-wide umask is no longer changed.
- Unix: a decimal principal is always a uid; `4294967295` is no uid.
- Windows: first-instance named pipe, protected DACL, remote clients rejected,
  client SID check.
- Windows: the principal gets read and write-data on the pipe, not the right to
  create an instance, change the DACL or the owner; the listener's own account
  is named in the DACL (needed for every `Accept`); the principal must be an
  account SID, not a group; `Dial` asks for exactly the principal's rights.
- CI: a job running the tests as root, and a build of aix and android (ios is not built: its toolchain needs cgo).
- README: the table of systems where peers cannot be identified is corrected.
