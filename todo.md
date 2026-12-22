# Storage PR split

The storage PR (4634) is split into four branches. Open the PRs in this order:

1. `feat/program-cache` and `feat/phone-storage-setting`, in either order
2. `feat/hook-root-files`, on top of the program cache
3. `feat/phone-folder-bridge`, on top of the other three

- [x] `feat/program-cache`: private program copies and Go patching. Checked and pushed.
- [x] `feat/phone-storage-setting`: None / Chosen / Everything. Checked and pushed.
- [x] `feat/hook-root-files`: owners, chmod, mknod. Checked and pushed.
- [x] `feat/phone-folder-bridge`: chosen folders without All files access. Checked and pushed.
- [ ] Open the four PRs, with screenshots of the settings page in the setting's PR.

# What the maintainer asked for

- [x] Rename `foo` to `Foo`: it failed, fixed
- [x] Add a file from the phone while Linux has the folder open: it did not show up, fixed
- [x] tar with the hook changes: works, and keeps file owners
- [x] apt installs with the hook changes, on Ubuntu 26.04: the same result as the old code. Most packages install; dbus does not with either (no `messagebus` group), so polkitd and libpam-systemd are left unconfigured
- [ ] Find out whether that dbus failure also happens in DroidDeck's own Ubuntu, or only in the bare test image
- [x] Flatpak installs with the hook changes: install, repair check and uninstall work, as with the old code
- [ ] Try the phone folders on a real phone: only emulators so far (Android 14, 10 and 8, 30 tests pass)

# Still open

- [ ] Android 10 and older: a rename can overwrite a file created at that same moment
- [ ] Check the remaining CodeRabbit findings on 4634's code
- [x] AppImage PR (4635): closed, replaced by 4766
- [ ] Have native speakers check the storage setting's translations

# AppImages from Steam (4766)

- [x] Unpack the real files of pkgforge AppImages, not the small image in front of them: fixed, tested in the VM and pushed to 4766
- [ ] Without proot, programs with no shared libraries now see their own path and Linux's files and tools: pkgforge AppImages (scrcpy, Ghostty, Galculator, xterm) start. Try it on a real phone, then make its own PR, after `feat/program-cache`; 4766 can merge before or after it.
- [ ] Those programs and Go's do not see DroidDeck's mounts yet (`DDNATV_BINDS`: `/run/droiddeck`, chosen folders outside the rootfs). The apps that such a starter starts do.
- [x] Start AppImages with proot: ARM and pkgforge AppImages start on an emulated ARM machine, not yet on a phone
- [ ] Start an x86 AppImage with FEX and the Steam runtime installed
- [ ] Try 4766 on a real phone, started from Steam
- [ ] Look at CI and CodeRabbit's review of the latest push to 4766
