import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:dataplus_mobile/security/wireguard_key_generator.dart';

const _processTimeout = Duration(seconds: 10);
const _cleanupTimeout = Duration(seconds: 2);

void main() {
  test(
    'Linux wg pubkey derives the same public key as Dart X25519',
    () async {
      final pair = await WireGuardKeyGenerator().generate();
      final privateKeyBytes = base64Decode(pair.privateKey);
      final publicKeyBytes = base64Decode(pair.publicKey);

      expect(privateKeyBytes, hasLength(32));
      expect(publicKeyBytes, hasLength(32));
      expect(await _derivePublicKeyWithWg(pair.privateKey), pair.publicKey);
    },
    skip: Platform.isLinux ? false : 'Runs on Linux with wireguard-tools.',
  );
}

Future<String> _derivePublicKeyWithWg(String privateKey) async {
  final clock = Stopwatch()..start();
  Duration remaining() {
    final value = _processTimeout - clock.elapsed;
    if (value <= Duration.zero) {
      throw TimeoutException('Linux wg pubkey deadline expired.');
    }
    return value;
  }

  var stage = 'process-start';
  Process? process;
  Future<Process>? starting;
  Future<void>? lateStartCleanup;
  Future<String>? stdoutFuture;
  Future<String>? stderrFuture;
  Future<int>? exitCodeFuture;

  try {
    starting = Process.start('wg', const ['pubkey'], runInShell: false);
    try {
      process = await starting.timeout(remaining());
    } on TimeoutException {
      lateStartCleanup = starting.then<void>((lateProcess) async {
        lateProcess.kill();
        try {
          await lateProcess.exitCode.timeout(_cleanupTimeout);
        } on TimeoutException {
          // The test reports the unconfirmed termination below.
        }
      }, onError: (Object _) {});
      rethrow;
    }

    stdoutFuture = utf8.decoder.bind(process.stdout).join();
    stderrFuture = utf8.decoder.bind(process.stderr).join();
    exitCodeFuture = process.exitCode;

    stage = 'stdin-write';
    process.stdin.write('$privateKey\n');
    await process.stdin.flush().timeout(remaining());

    stage = 'stdin-close';
    await process.stdin.close().timeout(remaining());

    stage = 'process-termination';
    await Future.wait<void>([
      stdoutFuture.then<void>((_) {}),
      stderrFuture.then<void>((_) {}),
      exitCodeFuture.then<void>((_) {}),
    ]).timeout(remaining());

    final exitCode = await exitCodeFuture;
    stage = 'wg-exit-code';
    if (exitCode != 0) {
      throw StateError('wg pubkey exited with code $exitCode.');
    }
    return (await stdoutFuture).trim();
  } catch (error, stackTrace) {
    if (process != null) {
      process.kill();
      final pending = <Future<void>>[
        if (stdoutFuture != null) stdoutFuture.then<void>((_) {}),
        if (stderrFuture != null) stderrFuture.then<void>((_) {}),
        if (exitCodeFuture != null) exitCodeFuture.then<void>((_) {}),
      ];
      try {
        await Future.wait(pending).timeout(_cleanupTimeout);
      } on TimeoutException {
        // Preserve the original failure; the test reports this bounded cleanup.
      } catch (_) {
        // A stream error during cleanup must not replace the original failure.
      }
    } else if (lateStartCleanup != null) {
      try {
        await lateStartCleanup.timeout(_cleanupTimeout);
      } on TimeoutException {
        // Preserve the original failure; the test reports this bounded cleanup.
      }
    }

    Error.throwWithStackTrace(
      StateError(
        'Linux wg pubkey failed at $stage '
        '(errorType=${error.runtimeType}; processStarted=${process != null}).',
      ),
      stackTrace,
    );
  }
}
