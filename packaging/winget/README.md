# winget packaging (written by Muse)

Manifests for `winget install Alen1115.MATD`. Submitted as
[microsoft/winget-pkgs PR #524344](https://github.com/microsoft/winget-pkgs/pull/524344)
(version 0.1.9, CLA signed by the owner); awaiting Microsoft
review. Until it merges, `winget install Alen1115.MATD` finds
nothing — that is expected.

The folders here are the submitted history (`0.1.2`, `0.1.6`);
the PR branch carries the current version. Do not submit these
old folders again.

## New version later

Copy the latest version folder in the fork to the new version,
update `PackageVersion`, `InstallerUrl` and `InstallerSha256`
(from the release `.sha256` asset), and open another PR titled
`New package: Alen1115.MATD version <x.y.z>`. The portable
installer type means winget places the single `matd` command on
PATH; `matd update` keeps working afterwards.
