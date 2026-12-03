# Building and publishing a PacketLens release

This repository includes `.github/workflows/build-release.yml`.

## Publish a release

1. Commit and push the project, including the workflow and release instruction files.
2. Create and push a version tag, for example:

   ```bash
   git tag v1.0.0
   git push origin v1.0.0
   ```

3. Open the repository's **Actions** tab and wait for **Build PacketLens release** to finish.
4. The workflow runs the test suite and builds a separate executable on Windows and Ubuntu 22.04. When triggered by a `v*` tag, it publishes both ZIP files to a GitHub Release.
5. Open **Releases**, verify that both `PacketLens-Windows.zip` and `PacketLens-Linux.zip` are attached, and test the downloads before submitting the release URL as the Crossroads demo.

## Important platform note

PyInstaller builds are platform-specific. The Windows executable is built on a Windows runner; the Linux executable is built on Ubuntu 22.04. The Linux build is intended for modern Linux distributions, including Kali Linux, but should still be tested in the target Kali VM before publication.

The workflow does not change PacketLens analysis code. It packages `main.py` and the existing Python modules into standalone executables.
