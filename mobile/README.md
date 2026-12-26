# DataPlus mobile

The app uses Supabase password authentication and the authenticated DataPlus
device-peer API. Runtime configuration is supplied at build/run time; never add
the server `service_role` key to Flutter defines or mobile files.

Required compile-time values:

- `SUPABASE_URL`
- `SUPABASE_ANON_KEY` (the public client key only)
- `DATAPLUS_API_BASE_URL`

For example, provide these values through your local Flutter launch
configuration or `--dart-define` arguments. The API URL must use HTTPS except
for loopback addresses used by local tests.

After signing in, the app can enroll this installation, retain its WireGuard
identity in platform secure storage, start a tunnel, restore the associated
session, and revoke the device. Only Android VPN startup is enabled until the
iOS Packet Tunnel extension target, Network Extension entitlement, bundle ID,
and signing configuration are added and verified in Xcode.

The client considers a tunnel connected only after the backend observes a
fresh WireGuard handshake. The current lab configuration routes only the lab
subnet; it does not provide general Internet access.

Run local checks with `flutter test` and `flutter analyze`. No private key,
service-role key, or user credential belongs in the repository or logs.

## WireGuard key verification

`test/wireguard_key_generator_test.dart` contains platform-independent X25519
checks, including key lengths, private-key clamping, Dart public-key derivation,
and the RFC 7748 known vector. These tests do not invoke WSL or `wg`.

The Linux interoperability test generates a new ephemeral key in Dart, sends
it to the real `wg pubkey` process through stdin, and compares the returned
public key exactly with Dart's result. It does not write the private key to a
file, log it, or send it to the backend. Run it locally on Ubuntu with:

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends wireguard-tools
cd mobile
flutter test test/wireguard_key_generator_linux_integration_test.dart
```

The `WireGuard Linux interoperability` GitHub Actions workflow performs the
same check on an Ubuntu runner as part of the full Flutter test suite. This
proves Dart-to-`wg pubkey` interoperability on Linux; it does **not** validate
the Windows/Dart/WSL process bridge, an Android VPN tunnel, or device
connectivity.

### Windows/WSL diagnostic integration

The Windows/WSL checks remain separate, opt-in integration tests. On a
configured Windows machine with an Ubuntu WSL distribution and
`wireguard-tools`, run the existing process-pipe test with:

```powershell
$env:DATAPLUS_RUN_WSL_WIREGUARD_TEST = '1'
flutter test test\wireguard_key_generator_wsl_integration_test.dart `
  --plain-name 'WireGuard integration: Dart key derives identically with WSL wg pubkey'
```

The file-input/inherited-stdio prototype can be run separately with:

```powershell
$env:DATAPLUS_RUN_WSL_FILE_TEST = '1'
flutter test test\wireguard_key_generator_wsl_integration_test.dart `
  --plain-name 'WireGuard integration: inherited stdio and protected files derive the Dart key'
```

The stdin transport diagnostic is also opt-in:

```powershell
$env:DATAPLUS_RUN_WSL_STDIN_DIAGNOSTIC = '1'
flutter test test\wireguard_key_generator_wsl_integration_test.dart `
  --plain-name 'WSL stdin diagnostic: Dart input reaches a Linux process and closes'
```

**Previous Windows 11 observation:** on the original local machine, WSL commands start
from Dart but do not complete before the process deadline. The failure was
reproduced with stdin pipes, file-based input/output, inherited stdio, and
simple Linux commands (`cat` and `/bin/echo`); `Process.run` was also observed
to time out. WSL and WireGuard commands work when invoked from PowerShell.
These observations localize the issue to the process/WSL boundary but do not
establish its internal root cause. The opt-in tests are expected to report
their actual result; do not treat a timeout as a pass. Linux CI is an
independent WireGuard interoperability check, not a workaround or validation
of this Windows/WSL limitation.

The dedicated [Windows validation](../.github/workflows/phase9-wsl.yml) uses a
fresh Windows Server runner with a real Ubuntu WSL2 kernel. It now passes
arguments via `--exec` to avoid premature expansion by the login shell.
See [the validation guide](../docs/phase9-validation.md) for the scope of the
three Dart tests and the separate two-peer Node test.
