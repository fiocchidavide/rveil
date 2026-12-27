<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-white.png">
    <img src="docs/logo.png" alt="rveil" width="400">
  </picture>
</p>

# rveil

Encrypted, padded archives of your files and folders on an rclone remote,
with the keys in 1Password.

- **Each archive has its own key**, derived from a master key and the
  archive's id. You can hand out one archive's passphrase and nothing else
  is exposed.
- **The remote learns almost nothing**: not the content, not the names, and
  not the exact sizes (Padmé padding leaves only a size bucket).
- **Every upload is verified**: while sealing, the archive is decrypted again
  in-process, and the remote's SHA-256 must match the bytes sent. That proves
  the copy on the remote opens to your content, without downloading it back.
- **Stock tools can recover everything**: `age -d | zstd -d | tar x`. The
  format is in [docs/FORMAT.md](docs/FORMAT.md).
- **One fixed construction, no options:** HKDF-SHA256, then age
  (ChaCha20-Poly1305), then zstd. It's symmetric throughout, so a future
  quantum computer doesn't help anyone who stored the ciphertext.

## Install

Build with Go 1.24 or newer:

```sh
go install davidefiocchi.com/rveil@latest
```

rveil needs **rclone**, **bsdtar** (from libarchive: built into macOS; on
Debian/Ubuntu `apt install libarchive-tools`) and, for the default key store,
the **1Password CLI** (`op`).

Shell completion comes from `rveil completion zsh` (or `bash`, `fish`). For
zsh, put it on your `$fpath` as `_rveil`:

```sh
rveil completion zsh > "${fpath[1]}/_rveil"
```

It works offline: `push` completes staged archives, `open` `.age` files,
and `-C` folders. Archive names elsewhere don't complete, since that would
need 1Password and the remote on every Tab.

## Setup

1. **An rclone remote.** rveil needs a remote that reports SHA-256, such as
   Google Drive or a local folder. For Drive, create a remote named `rveil`
   with `rclone config`. The `drive.file` scope is the safest choice:
   rveil's token then reaches only the files rveil created. Archives go in
   the folder `rveil` on it, which rclone creates on the first upload.
2. **A master key:** `rveil keys new`. This creates the 1Password vault
   `rveil` if it's missing.

Settings, all optional, come from the environment:

| Variable | Default | |
| --- | --- | --- |
| `RVEIL_KEYSTORE` | `op:rveil` | `op:<1Password vault>` or `file:<path>` (a 0600 JSON file) |
| `RVEIL_REMOTE` | `rveil:rveil` | rclone path of the archive folder; any rclone path, including a local folder |
| `RVEIL_STAGING` | `~/.local/share/rveil/staging` | where `put` seals archives before `push` |

## Use

```sh
rveil put ~/Documents/"tax docs 2019"   # seal into staging
rveil push                              # upload, verify, clear staging
rveil put --direct /Volumes/Ext/Photos  # or stream straight to the remote
rveil ls                                # date, key, size, name
rveil get tax                           # download and extract here
```

- **Archives are found** by their id, or by any piece of their name (case
  doesn't matter). If several match, rveil lists them and you pick one by id.
- **Nothing is overwritten**: `get` extracts into the current folder (`-C`
  for another), and if the name is taken, into `<name>.unsealed`.
- **Your originals are never touched.** Delete them yourself once `push`
  reports the upload verified.
- **Only names are recorded**, not where things came from, so an archive
  means the same thing on any machine. Name folders for what they are.

| Command | |
| --- | --- |
| `put [--direct] <path>…` | seal into staging, or with `--direct` straight to the remote |
| `push [match…]` | upload staged archives; each staged copy goes once its upload is verified |
| `ls [-l] [--staged] [match]` | list archives (`-l`: with ids; `--staged`: those waiting for `push`, read offline) |
| `get [-C dir] <match>` | download, verify, extract |
| `key <match\|id>` / `key --index` | print a passphrase, for stock tools |
| `keys` / `keys new` | list keys, newest (current) first / create one |
| `rekey [-y] --from <key> \| <match>…` | re-encrypt under the current key, remote to remote |
| `rm [-y] <match>…` | delete from the index, then from the remote |
| `check [--deep] [-y]` | compare the index with the remote, offer fixes; `--deep` decrypts everything |
| `share [--windows] <match>` | public link + message for a friend (`--windows`: one on Windows) |
| `seal [-o out] <path>` / `open [-C dir] [-k -] <file>` | local archives, not indexed |

`rm`, `rekey` and `check`'s fixes ask first; `-y` skips the question, and
without a terminal they refuse.

### Output and logging

Data goes to stdout: listings, passphrases, extracted paths, and the id of
each archive `put` and `push` handle (`--json` on `ls`, `keys`, `put` and
`push`: the full records, as JSON lines). The log goes to stderr and, as
with rclone, shows only notices and errors unless asked:

| Flag | Log |
| --- | --- |
| (none) | `NOTICE` and `ERROR` |
| `-q` | `ERROR` only |
| `-v` | also `INFO`: each step as it starts, each outcome, transfer progress every `--stats` (5s) |
| `-vv` | also `DEBUG`: each step's end and duration, every `rclone` and `op` command run |
| `--use-json-log` | the same lines as JSON, with fields for programs |

```
2026/10/24 14:54:57 INFO  : src: uploading hilmih.….age.partial
2026/10/24 14:54:57 INFO  : src: uploaded: 29.0 MiB / 29.0 MiB, 100%, 427.3 MiB/s
```

To put a front end on rveil, run it with `-vv --use-json-log` (and
`--stats 500ms` for smooth progress) and read stderr. Each line is an
object with `time`, `level`, `msg` and an `event`:

- **`start` / `end`** bracket a step, named in `step`; `end` carries
  `seconds`, and `error` if it failed. Steps: `unlock_keys`, `create_key`,
  `check_sha256`, `read_index`, `list_remote`, `download_index`,
  `decrypt_index`, `save_index`, `check_index`, `seal`, `upload`,
  `verify_upload`, `move`, `restore`, `open`, `rewrap`, `delete`, `link`,
  `verify`, `read_orphan`.
- **`progress`** reports a transfer: `step`, `bytes`, `total`,
  `bytes_per_second`, `eta_seconds`.
- **`exec`** is a command about to run: `command`, `args`.
- **Outcomes** name what happened: `sealed`, `sizes`, `pushed`,
  `restored`, `extracted`, `rekeyed`, `deleted`, `key_created`, `shared`,
  `verified`, `readded`, `dropped`, `repaired`, and for problems
  `failed`, `fatal`, `missing`, `orphan`, `partial`, `hash_mismatch`,
  `skipped` (an entry that wasn't unpacked, with its `path` and `reason`).

Events about an archive carry `id`, `archive` (its name), `kind`, `key`
and `size`.

### Rotating keys

`rveil keys new` makes a new key current: new archives and the index use it
from then on. Older archives stay readable. Move them with
`rveil rekey --from <old key>`. A rekey swaps only the encryption: the
content isn't recompressed and never touches your disk. Each new archive is
verified before the index switches to it and the old one is deleted.

### When something is off

`rveil check` compares the index with the remote:

- **Unfinished uploads** (`*.partial`) are deleted.
- **Orphans**, archives on the remote that the index doesn't list (after an
  interrupted rekey, or if an older index was put back), are read and
  re-added. Their name is inside the archive, so nothing is lost.
- **Entries whose archive is gone** are dropped.

`check --deep` also downloads and decrypts every archive.

### Sharing

`rveil share <match>` makes an anyone-with-the-link URL for an archive and
prints a message to send: the link, that archive's passphrase, and a line to
paste into Terminal:

```sh
curl -fsSL https://davidefiocchi.com/rveil/<version>/open.sh | bash -s -- <passphrase> <id>.age
```

The script downloads that release's rveil, checks it against the checksum
written into the script, and opens the file next to where it was downloaded.
The friend needs only bash, curl and any tar, on macOS or Linux.

For a friend on Windows, `rveil share --windows <match>` prints a line for
PowerShell instead:

```powershell
powershell -NoProfile -c "& ([scriptblock]::Create((irm https://github.com/fiocchidavide/rveil/releases/download/<version>/open.ps1))) '<passphrase>' <id>.age"
```

`open.ps1` does what `open.sh` does. The line works pasted into PowerShell or
into a command prompt, and the friend needs nothing but Windows 10 or 11. On
Windows rveil unpacks the archive itself, since the tar that ships with
Windows can't write names outside the system's code page. Links inside an
archive are left out there, and reported.

The passphrase opens that one archive. `rveil rm` deletes it and the link;
`rveil rekey` cuts the passphrase off.

## Threat model

- **The remote (Google, or anyone with your Drive) sees** archive ids, the
  key id each was made under, the number of archives, padded sizes and
  upload times. Everything else is encrypted and authenticated: it can't
  read or alter anything without the decryption failing.
- **The remote could** delete archives, or put back an older index.
  `rveil check` notices both, and repairs the index from the archives
  themselves.
- **Master keys live in 1Password**, and only in memory for the life of one
  command. They reach `op` as JSON on stdin, never in argv or the
  environment.
- **A shared passphrase** opens only its archive. It ends up in the
  recipient's shell history.
- **Archives made on macOS** carry AppleDouble `._` entries with their
  metadata. On Linux these extract as `._` files; on Windows rveil leaves
  them out.

## Development

```sh
go vet ./... && go test -race ./...        # integration tests need rclone and bsdtar
uvx --from shellcheck-py shellcheck share/open.sh scripts/render-open.sh
```

The integration tests drive the built binary against a key file and a local
folder as the remote. With `age`, `age-plugin-batchpass`, `zstd` and
OpenSSL 3 installed, they also check recovery with stock tools. With GNU
tar, they check extraction on a machine without bsdtar.

On Windows rveil only has to open what `share --windows` sends, and that is
all that is tested there: CI pastes the line into cmd, Windows PowerShell
and PowerShell 7, on an archive sealed on a Mac (`testdata/from-macos`).

Releases are cut by pushing a `v*` tag. CI builds the six binaries, fills
their checksums into `open.sh` and `open.ps1`, publishes them as a GitHub
release, and then opens that archive on Windows with the published
`open.ps1`. Enable immutable releases in the repository settings, so a
published opener and its binaries can't change.

## License

MIT
