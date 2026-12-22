# Storage PR split

The storage PR (4634) is split into four branches. Open the PRs in this order:

1. `feat/program-cache` and `feat/phone-storage-setting`, in either order
2. `feat/hook-root-files`, on top of the program cache
3. `feat/phone-folder-bridge`, on top of the other three

- [x] `feat/program-cache`: private program copies and Go patching. Checked and pushed.
- [ ] `feat/phone-storage-setting`: None / Chosen / Everything. Pre-PR check, then push.
- [ ] `feat/hook-root-files`: owners, chmod, mknod. Pre-PR check and the apt and Flatpak results, then push.
- [ ] `feat/phone-folder-bridge`: chosen folders without All files access. Pre-PR check, then push.
- [ ] Open the four PRs, with screenshots of the settings page in the setting's PR.

# What the maintainer asked for

- [x] Rename `foo` to `Foo`: it failed, fixed
- [x] Add a file from the phone while Linux has the folder open: it did not show up, fixed
- [x] tar with the hook changes: works, and keeps file owners
- [ ] apt installs with the hook changes, old and new code compared on Ubuntu 26.04
- [ ] Flatpak installs with the hook changes, compared the same way
- [ ] Try the phone folders on a real phone: only emulators so far (Android 14, 10 and 8, 30 tests pass)

# Still open

- [ ] Android 10 and older: a rename can overwrite a file created at that same moment
- [ ] Check the remaining CodeRabbit findings on 4634's code
- [ ] Check the CodeRabbit findings on the AppImage PR (4635)
- [ ] Have native speakers check the storage setting's translations
