# LC + SideStore: manual memory capability build

This personal fork builds LiveContainer with the LC-adapted SideStore nightly source and the Increased Memory Limit patch for free Apple accounts.

## Manual build only

Open Actions → Build LC + SideStore (memory fix, manual only) → Run workflow. There are no push, pull-request, scheduled, release, or workflow-run triggers. All original workflows are preserved outside the workflow directory in .github/upstream-workflows-disabled. Actions are disabled in both dependency forks.

The workflow uses the official GitHub-hosted xcode-27 macOS runner and Xcode 27.2 by default; an installed Xcode version can be selected manually. It requires no Apple account, certificate, provisioning profile or repository secret. Source versions are pinned:

- LiveContainer base: 5e25b29094b47cce3112de078d5cf63ac363bb8d
- LC-adapted SideStore base: 6c257acf15ef95a47759aaf4ff73819d5305d03a
- Patched SideStore: 542087d830874c0d64b47b91b97e69d0555684b1
- Patched SideSign: 8badac4418a577fe13defb4f6a6a1f756922e4ee
- Upstream patch: https://github.com/SideStore/SideSign/pull/4 (head 9d89dac1d391c934e5c69be1fadbb090d9a7f944)

The SideSign fork merges the patch onto current upstream main; existing authentication/2FA fixes are retained. The SideStore fork retains the latest LiveContainerSupport source, dependency pins and authentication defaults.

## Download and install

Download the LiveContainer-SideStore-memory-fix artifact. It includes LiveContainer+SideStore.ipa, SHA256SUMS and build-provenance.json. The standalone SideStore IPA is also available as a build artifact.

These are ad-hoc packaged IPAs for re-signing, not App Store or developer-signed distribution builds. Install the combined IPA over existing LC using the same Apple account and original bundle ID. Back up important guest data and do not delete LC first. Do not change to the standalone LC package when updating.

After installing, use built-in SideStore to re-import the original Andarium IPA as an independent iOS app with its existing App ID. A simple profile refresh may not restore an entitlement already missing from the installed signature. Verify the missing Increased Memory Limit warning disappears, boot the VM, then refresh and check again.

CI tests use mocked Apple responses; they do not prove Apple has granted the entitlement to a real account. Real account/device validation remains necessary. Extended Virtual Addressing is not enabled by this patch.

The packaging script requires the freshly built SideStore IPA and has no fallback to upstream nightly downloads, so a successful build cannot silently package an unpatched SideStore.
