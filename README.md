# Zskernel

This repository (`ZhaoSus/Zskernel`) maintains the Android kernel module `dfm.ko`, its shared ABI in [abi.h](abi.h), the userspace driver, SDK and loader under `sdk/`, and the release workflows. Every release ships one module per supported KMI, the matching `ZSDriverLoader-x.sh`, and the SDK built against those same modules.

## Build

Use the Android kernel build environment for the target KMI and point `KERNEL_SRC` at its kernel build tree.

```sh
make -j"$(nproc)" KDIR="$KERNEL_SRC"
```

## Release assets

CI builds one module per supported KMI. Each `dfm-<kmi>.ko.zip` contains
`dfm-<kmi>.ko` and has a companion `dfm-<kmi>.ko.zip.sha256` file. Pull request
builds upload each module as the `dfm-kernel-<kmi>` workflow artifact and the
distribution archive as the `zskernel-arm64-v8a` workflow artifact. Each
release also publishes `ZSDriverLoader-x.sh` with `ZSDriverLoader-x.sh.sha256`,
`zskernel-sdk-arm64-v8a.tar.gz` and `zskernel-arm64-v8a.tar.gz` with their
checksums. `ZSDriverLoader.sh` is published with a matching checksum as a
byte-identical compatibility copy of the `-x` loader.

## Loader updates

The native loader checks the verification announcement and latest version on
its normal load path. Without a newer version, its original banner, menu and
load flow are unchanged. When a newer version exists, it adds only an update
notice, one live percentage progress bar and a completion prompt asking to
restart the loader, then exits successfully; it does not load a module or
re-exec itself. The maintenance modes `--help`, `--version`, `--list` and
`--unload` return before this update check.

The updater displays three English lines: a new-version notice, a live
percentage progress bar, and a completion prompt to restart the loader. It
fetches the checksum concurrently with the fixed `ZSDriverLoader-x.sh` asset,
downloads over certificate-verified HTTPS, checks SHA-256, ELF and `--version`,
then atomically replaces the running file. No versioned copy is kept; `-q` stays
silent while updating. The product, client, SDK/CMake and embedded-module
versions must rise together with both version fields in the update console; the
current version is `4.5`.

## Observer lifetimes

`DFM_CAP_OBSERVER_LIFETIME` is required by current clients. Futex contexts retain
the `mm_struct` identity through `mm_count`, without retaining `mm_users` between
queries, so target exit or exec can tear down the old mappings normally.

File observers hold target files only during an individual query. The session
stores address values as comparison keys and gives duplicate descriptors of a
live file the same token. It never dereferences those saved values. Reuse of a
released file address within the same invocation is outside the model's contract
and is not distinguished. The token table is discarded with the observer; it
requires no file-release probe. Query-local references can still postpone final
release until that query finishes.

## SurfaceFlinger SELinux access

The module registers an `avc_denied` return probe for the exact source context
`u:r:surfaceflinger:s0`. It changes that subject's `-EACCES` results to success
for all targets, classes and requested permissions handled by `avc_denied`.
The source SID is resolved and round-trip checked against the loaded policy at
initialization; process names, current-task credentials or target SIDs alone do
not grant access. SELinux enforcing state, policy, AVC decisions/cache and audit
hooks are not changed. DAC and checks outside `avc_denied` still apply.

The same probe also permits the exact `u:r:netd:s0` source ->
`u:r:surfaceflinger:s0` target pair for every AVC class and requested permission.
Android's fwmarkd must receive the caller's socket through SCM_RIGHTS, inspect
its domain/mark, and set its network mark before libc connects it. An
SF-source-only grant does not cover those reverse accesses. Both exact contexts
are resolved and round-trip checked before registering the probe. The reverse
branch matches only those two SIDs; other sources or targets are not admitted
by it. It does not change the `netdomain` attribute or replace errors other than
`-EACCES`. This restores the network handoff previously supplied by that
attribute in the removed policy package, with the explicitly broader permission
scope for the netd -> SF pair.

This replaces the separate root-manager policy package. The read-only capability
handshake advertises `DFM_CAP_SF_AVC_BYPASS` and `DFM_CAP_SF_NETD_SOCKET` only while
the probe is registered with both contexts verified. SF injectors must require
both bits so an older source-only driver cannot pass the network capability
check. Core-only clients do not require either bit. Userspace updates the native
loader from this repository's latest release, and the loader embeds the kernel
modules it loads, so release the updated loader alongside the updated injector.

The probe uses the target kernel's SELinux declarations and checks the AVC
argument layout for the supported GKI families. SID lookup or probe registration
failure leaves the SF capability unset and logs the error; Core clients remain
usable, while SF injection reports the reboot-required message. Unload
preparation unregisters the probe
before releasing the module's lifetime reference; init failure and module exit
also clean it up. A missed return probe preserves the original denial and is
reported on teardown. The implementation follows the return-probe approach in
`kernel_draw/io/kd_vfs_security.c`.

## Unload

Loading calls `kobject_del(&THIS_MODULE->mkobj.kobj)` after taking the module's
lifetime reference. The loader-owned sysfs objects stay alive. An explicit root
unload request restores their original attributes, parameters, sections, notes
and holders directory; ordinary driver lookup and capability checks keep them
detached.

After stopping the overlay and other driver clients, run the Zskernel native
loader's unload mode:

```sh
adb shell su -c '/data/local/tmp/ZSDriverLoader-x.sh --unload'
```

`ZSDriverLoader-x.sh` is an ELF executable despite its name; run it directly,
not through `sh`. The loader performs both preparation and final removal, so no
separate `rmmod dfm` is needed (and `rmmod` alone cannot release the module's
lifetime reference). It first calls `delete_module("dfm", O_NONBLOCK)`; if that
fails, it opens one driver handle, calls `DFM_MODULE_IOC_EXPOSE_UNLOAD`, closes
that handle, writes `1` to `/sys/module/dfm/parameters/prepare_unload`, and
retries `delete_module` once preparation has released the lifetime reference.
It refuses to unload a foreign `dfm` module.

The ioctl requires `CAP_SYS_MODULE`; it is accepted only for the last open
driver client, with no process-memory session or pending touch events. It pauses
new connections while restoring sysfs. Restore failure rolls back the partial
directory and reopens admission; successful restore leaves it paused for unload.
The preparation parameter reads `Y` while connections are paused, so a later
command can finish a pending preparation.

Preparation returns an error while a driver client, process-memory session,
installed touch proxy, or pending touch event still needs the module. If
restoring sysfs or draining a kernel hook fails, the module stays referenced and
preparation can be retried. The loader reports `EBUSY` and recommends closing
the remaining clients or rebooting before retrying.

## File observations for UDP callbacks

The optional `DFM_CAP_FILE_OBSERVER` capability supplies invocation-scoped observer
FDs. Their query ioctl returns file metadata and native `SEEK_DATA`/`SEEK_HOLE`
results, with separate transport errors and guest errno. Queries borrow target file
references for one invocation; observer sessions retain only address-derived
identity tokens, not open file references. Tokens are local to the session and
preserve aliases of files live during it; reuse of a released file address
within the session is not distinguished. Observers hold their parent driver
client until release, so unload cannot overtake a query.

Supported file-operation profiles follow `kernel_draw/io/kd_file.c`. F2FS sparse
queries use a verified independent `O_PATH` cursor, preserving the target open
file description's position. Unknown operations and unavailable helpers fail
explicitly. The userspace emulator maintains its own positions; no query writes
target process memory or advances the target FD.
