# winget packaging (written by Muse)

Manifests for `winget install Alen1115.MATD`, prepared but **not
yet submitted**. Submission is a pull request to
[microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs)
and must be opened by the project owner (it needs a fork under
the owner's GitHub account).

## Submit (owner, one time)

1. Fork `microsoft/winget-pkgs` on GitHub.
2. Copy `manifests/a/Alen1115/MATD/0.1.2/` from this folder into
   the same path in the fork.
3. Optional local check on Windows:
   `winget validate --manifest manifests\a\Alen1115\MATD\0.1.2`
   and `winget install --manifest manifests\a\Alen1115\MATD\0.1.2`.
4. Open a pull request to `microsoft/winget-pkgs` titled
   `New package: Alen1115.MATD version 0.1.2`.
5. The winget bot validates the installer URL and SHA256, then a
   moderator reviews. After merge, anyone can run
   `winget install Alen1115.MATD`.

## New version later

Copy the `0.1.2` folder to the new version, update
`PackageVersion`, `InstallerUrl` and `InstallerSha256` (from the
release `.sha256` asset), and open another PR. The portable
installer type means winget places the single `matd` command on
PATH; `matd update` keeps working afterwards.
