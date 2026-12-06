# Changelog

## v0.3.10

Documentation only; no behaviour change.

- Docs: correction to the v0.3.9 entry below: the README already described the
  wider escaping rule at v0.3.8; v0.3.9 only wrapped that line.
- Docs: escapes are `\uXXXX` (four hex digits) for code points up to U+FFFF
  and `\UXXXXXXXX` (eight hex digits) above it, as in `escapeText`. The README
  and the v0.3.8 entry mention only the first form; the README now gives both.

## v0.3.9

Documentation only; no behaviour change.

- Docs: the v0.3.8 entry below says "invisible letters" and "invisible
  letter". The rule it describes is wider: it covers every default-ignorable
  code point (variation selectors, Khmer inherent vowels, Mongolian free
  variation selectors, unassigned ones) and, in names, the look-alikes of `@`,
  `/` and `\`. The code comment on `invisibleLetter` and the README line on
  escaped names now say so, and the README line is wrapped.

## v0.3.8

Residual findings of the v0.3.7 review (go-authn/kinit#20).

- Fixed: names and sentences now also escape the invisible letters U+034F,
  U+115F, U+1160, U+3164, U+FFA0 and U+2800 and every code point Unicode marks
  Other_Default_Ignorable or Variation_Selector (`\uXXXX`), and names escape
  these look-alikes of the separators: U+FF20 and U+FE6B for `@`, U+FF0F,
  U+2215, U+2044 and U+29F8 for `/`, U+FF3C, U+FE68, U+2216, U+29F5 and U+29F9
  for `\`. The list of look-alikes is a list, not a proof that no other exists.
- What the escaping guarantees: in a displayed name, a literal `@`, `/` or `\`
  is always the separator or escape it is, and no control, format, separator,
  invisible letter or invalid byte reaches the terminal raw. What it does NOT
  guarantee: a name can still contain other visually confusable characters
  (Cyrillic or Greek letters, other look-alike symbols), a leading combining
  mark can alter the character before it, a plain space can still imitate the
  ` for ` and `, until ` wording of the summary line, and an empty name prints
  as nothing. Compare names by their escaped form, not by eye.
- Docs: README describes the escaped output.

## v0.3.7

Residual findings of the v0.3.6 review (go-authn/kinit#19).

- Fixed: a KRB-CRED whose lengths are not spelled the DER way (X.690 10.1: a
  leading zero octet, or the long form for a length under 128) is refused, in
  the outer element or in any field. Two spellings of one length let a second
  reader see another element. This refuses what no conforming provider sends,
  hence a patch release.
- Fixed: a displayed principal or realm now writes `@`, `/` and `\` with a
  backslash (`alice\@univ.example`, the escape of RFC 4120 and MIT krb5), so a
  component `a@EVIL.ORG` or `krbtgt/X` cannot pass for another realm or for two
  components; and spaces other than U+0020 (no-break, ideographic, line and
  paragraph separators) are written as `\u` escapes like the other invisible
  characters. Sentences (error lines) keep `@`, `/` and `\`. **Output
  change:** the client of a ticket whose name holds an `@` is now shown with
  `\@`.
- Tests: every guard that only a panic used to catch (`derExtent` and
  `checkShape` on cut input, the TicketInfo count, the empty session key) has a
  test asserting its message, and `fetchTGT`'s issuer, request, failure and
  redirect rules are each asserted (a stub transport, no network). New fuzz
  seeds for non-minimal lengths.

## v0.3.6

Three defects found by the 2026-12-04 go-authn audit. The input here is a
KRB-CRED (RFC 4120 5.8, a `.kirbi` file), not an MIT ccache.

- Fixed: `load` read its file with no size limit, and gokrb5's decoder
  allocates up to about 230 times its input (measured: 15.2 MB for 1677
  minimal tickets in 64 KiB). A KRB-CRED is now at most 64 KiB
  (`maxCredSize`), enforced at the root: `readCredFile` refuses by size before
  reading (stat for a regular file, `io.LimitReader` for a device or FIFO),
  `describeCred` refuses an oversized input from any caller, and the
  provider's answer is refused rather than silently truncated. A bomb test
  (a sparse 4 GiB file under a 64 MiB memory limit) asserts the refusal and
  that nothing was allocated.
- Fixed: bytes after the end of the message were ignored by the decoder and
  passed on to the logon session. A KRB-CRED is one DER element, so trailing
  bytes after it, inside any constructed element of it, or after the
  EncKrbCredPart, are now refused. The decoder also skips well-formed extra
  elements (after the first child of an explicit tag, at the end of a
  SEQUENCE) and the header inside a Ticket's `[2]`, so the message and the
  EncKrbCredPart are also checked against the RFC 4120 shape (every field, in
  order, nothing else; depth-bounded).
- Fixed: a principal or realm holding an ESC or another control, format (bidi
  override, zero-width) or invalid-UTF-8 byte was printed as is, so a ticket
  could drive the terminal. Such bytes are written as `\u` / `\x` escapes,
  and so is every error line (a KRB-ERROR's text, a provider's refusal body)
  at the one place `main` prints it.
- `FuzzDescribeCred` now also asserts that no accepted name holds a control
  character; seeds for the new refusals are committed.

## v0.3.5

- Fixed: a malformed KRB-CRED no longer crashes `authn-kinit`. gokrb5's
  `messages.KRBCred.Unmarshal` indexes byte 1 of a one-byte tickets field
  (`messages/Ticket.go:134`, "index out of range [1] with length 1"); the
  answer of a provider or a credential file could trigger it. Both decoders in
  `describeCred` now run under a recover and the input is refused with an
  error. Regression test and a fuzz target (`FuzzDescribeCred`, corpus
  committed) cover it. Found by the 2026-12-04 go-authn security audit.

## v0.3.4

- Fixed (#14): `setup --kdc-proxy` no longer runs `ksetup /addkdc`. A
  `KdcNames` value for the realm makes Windows try only that address on port 88
  and never the MS-KKDCP proxy (`net use` 1223, event 302); deleting it made the
  proof pass on a fresh Windows 11. A `KdcNames` left by v0.3.0 is deleted, so
  running `setup --kdc-proxy` again repairs the machine.
- `--kdc` is optional with `--kdc-proxy` (and unused); without a proxy it is
  still required. A missing `--realm` now says "give --realm" instead of
  `realm ""`; the realm is not derived (a realm is not always its KDC's domain).

## v0.3.3

- `--cred-file` is written by `github.com/go-authn/harden/privfile` v0.2.0
  (the temporary-file, sync and rename code, and its Windows owner-only DACL,
  moved there from this module; `keygen --out` keeps its own exclusive create).
  Behaviour change: a directory that is a symlink, belongs to another user or
  is writable by group or others (for instance `/tmp` itself) is now refused
  for `--cred-file`, as the ticket could be swapped there.

## v0.3.2

- Fixed (#10): on Windows `--cred-file` and the `keygen --out` private key are
  created with a protected DACL that holds one ACE, an allow for the current
  account's SID (FILE_ALL_ACCESS), so they no longer take the folder's access
  list. The descriptor is passed in the SECURITY_ATTRIBUTES of `CreateFile`
  (`CREATE_NEW`), so the file is never readable by anyone else, not even for a
  moment; the temporary file written before the rename is made the same way.
  SYSTEM and Administrators get no entry: they can take ownership or use the
  backup privilege whatever the DACL says, and nothing needs them to read it.
  POSIX is unchanged (0600, `O_EXCL`, `os.CreateTemp`).
- Added: `golang.org/x/sys` as a dependency (windows only).
- Tested on `windows-latest`: the DACL is read back with
  `GetNamedSecurityInfo`; exactly one non-inherited allow ACE for the owner's
  SID, and `SE_DACL_PROTECTED` set.

## v0.3.1

Security audit 2026-11-21 (suspicions, go-authn/kinit).

- Fixed: `--cred-file` is written to a new file (`os.CreateTemp`, 0600) and
  renamed over the path. It used `os.WriteFile`, which writes into an existing
  file and keeps its mode (a 0644 file held the ticket until the chmod after),
  and follows a symlink (the ticket landed in the link's target).
- Documented: on Windows the 0600 mode is only the read-only attribute, so
  `--cred-file` takes the permissions of its folder; `keygen --out` too. Use a
  folder only the account can open. Not fixed in code: a DACL needs
  `golang.org/x/sys/windows`, which this module does not carry, and it cannot
  be tested on the machines this was audited from.
- Checked and left unchanged: `keygen` already creates its file with
  `O_EXCL` and 0600 on POSIX, so there is no looser-mode file to write into.

## v0.3.0

- Added: `setup --kdc-proxy https://HOST/KdcProxy` writes Windows' KdcProxy
  client policy (MS-KKDCP; `Kerberos.admx`: `KdcProxyServer_Enabled` and
  `KdcProxy\ProxyServers`), so the KDC is reached through port 443.
- Fixed: `setup` is idempotent (#5). It reads `KdcNames` and `SpnMappings`
  first and adds only what is missing; `--remove` skips what is already gone.

## Unreleased (v0.2.0)

- **Breaking: the install path changed.** The program moved from the module
  root to `cmd/authn-kinit`. v0.1.0's `go install github.com/go-authn/kinit@v0.1.0`
  built `kinit` / `kinit.exe`, colliding with MIT and Heimdal `kinit` and with
  the `kinit.exe` of MIT Kerberos for Windows and of Java runtimes. Use
  `go install github.com/go-authn/kinit/cmd/authn-kinit@latest`; the binary is
  `authn-kinit`. A test and a CI step keep it so.
- golang.org/x/net v0.7.0 -> v0.63.0 and golang.org/x/crypto v0.6.0 -> v0.59.0.

## v0.1.0

- First version: interactive login (loopback flow), unattended machine key
  (private_key_jwt), `keygen`, `setup` (ksetup), ticket loaded with
  `KerbSubmitTicketMessage`.
