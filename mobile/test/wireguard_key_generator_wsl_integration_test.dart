import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:dataplus_mobile/security/wireguard_key_generator.dart';

// With '--', the WSL login shell can expand Bash positional parameters
// before the inner command sees its protected file paths. Pass argv directly.
const _defaultTimeoutMs = 12000;
const _maximumTimeoutMs = 20000;
const _cleanupTimeout = Duration(seconds: 3);
const _maximumOutputLength = 4096;
const _stdinProbe = 'dataplus-wsl-stdin-probe\n';

void main() {
  final integrationEnabled =
      Platform.isWindows &&
      Platform.environment['DATAPLUS_RUN_WSL_WIREGUARD_TEST'] == '1';
  final stdinDiagnosticEnabled =
      Platform.isWindows &&
      Platform.environment['DATAPLUS_RUN_WSL_STDIN_DIAGNOSTIC'] == '1';
  final fileBasedIntegrationEnabled =
      Platform.isWindows &&
      Platform.environment['DATAPLUS_RUN_WSL_FILE_TEST'] == '1';

  test(
    'WireGuard integration: Dart key derives identically with WSL wg pubkey',
    () async {
      final timeoutMs = _configuredTimeoutMs();
      final pair = await WireGuardKeyGenerator().generate();
      await _verifyPublicKey(pair.privateKey, pair.publicKey, timeoutMs);
    },
    skip: integrationEnabled
        ? false
        : 'Set DATAPLUS_RUN_WSL_WIREGUARD_TEST=1 on Windows with Ubuntu WSL and wireguard-tools.',
  );

  test(
    'WSL stdin diagnostic: Dart input reaches a Linux process and closes',
    () async {
      final result = await _runWithDeadline(
        'stdin-diagnostic',
        'wsl.exe',
        const ['--distribution', 'Ubuntu', '--exec', 'cat'],
        _configuredTimeoutMs(),
        stdinText: _stdinProbe,
      );
      expect(result.stdout, _stdinProbe);
      expect(result.exitCode, 0);
    },
    skip: stdinDiagnosticEnabled
        ? false
        : 'Set DATAPLUS_RUN_WSL_STDIN_DIAGNOSTIC=1 to diagnose redirected WSL stdin.',
  );

  test(
    'WireGuard integration: inherited stdio and protected files derive the Dart key',
    () async {
      final pair = await WireGuardKeyGenerator().generate();
      await _verifyPublicKeyWithFiles(
        pair.privateKey,
        pair.publicKey,
        _configuredTimeoutMs(),
      );
    },
    skip: fileBasedIntegrationEnabled
        ? false
        : 'Set DATAPLUS_RUN_WSL_FILE_TEST=1 on Windows with Ubuntu WSL and wireguard-tools.',
  );
}

int _configuredTimeoutMs() {
  final configured = Platform.environment['DATAPLUS_WSL_WG_TIMEOUT_MS'];
  if (configured == null) return _defaultTimeoutMs;

  final value = int.tryParse(configured);
  if (value == null || value < 1000 || value > _maximumTimeoutMs) {
    throw StateError(
      'DATAPLUS_WSL_WG_TIMEOUT_MS must be between 1000 and $_maximumTimeoutMs.',
    );
  }
  return value;
}

Future<void> _verifyPublicKey(
  String privateKey,
  String expectedPublicKey,
  int timeoutMs,
) async {
  final clock = Stopwatch()..start();
  final timeout = Duration(milliseconds: timeoutMs);
  Directory? privateDirectory;
  File? privateKeyFile;
  Object? failure;
  StackTrace? failureStack;
  var stage = 'temporary-directory-create';

  void log(String message) {
    // Never log stdin, command output, or private-key file contents.
    // ignore: avoid_print
    print('[wireguard-wsl] +${clock.elapsedMilliseconds}ms $message');
  }

  Duration remaining() {
    final value = timeout - clock.elapsed;
    if (value <= Duration.zero) {
      throw TimeoutException('Global WSL integration deadline expired.');
    }
    return value;
  }

  try {
    log('creating isolated key directory');
    privateDirectory = await Directory.systemTemp
        .createTemp('dataplus-wg-key-')
        .timeout(remaining());

    stage = 'windows-user-sid';
    final identity = await _windowsUserSid(remaining, log);
    stage = 'directory-acl';
    await _setPrivateAcl(
      privateDirectory.path,
      identity,
      isDirectory: true,
      remaining: remaining,
      log: log,
    );

    privateKeyFile = File(
      '${privateDirectory.path}${Platform.pathSeparator}wireguard.key',
    );
    stage = 'key-file-create';
    await privateKeyFile.create(exclusive: true).timeout(remaining());
    stage = 'key-file-acl';
    await _setPrivateAcl(
      privateKeyFile.path,
      identity,
      isDirectory: false,
      remaining: remaining,
      log: log,
    );

    stage = 'key-file-write';
    log('writing key inside ACL-protected temporary file');
    await privateKeyFile
        .writeAsString('$privateKey\n', encoding: utf8, flush: true)
        .timeout(remaining());

    final linuxPath = _toWslPath(privateKeyFile.path);
    stage = 'wg-pubkey';
    final result = await _runWithRemaining(
      'wg-pubkey',
      'wsl.exe',
      [
        '--distribution',
        'Ubuntu',
        '--user',
        'root',
        '--exec',
        'bash',
        '-c',
        'wg pubkey < "\$1"',
        'dataplus-wg-pubkey',
        linuxPath,
      ],
      remaining,
      log,
    );

    if (result.exitCode != 0) {
      throw StateError(
        'wg pubkey exited with code ${result.exitCode}; '
        'stderrBytes=${result.stderrBytes}.',
      );
    }

    stage = 'public-key-comparison';
    log('comparing WSL public key with Dart result');
    if (result.stdout.trim() != expectedPublicKey) {
      throw StateError(
        'WSL wg pubkey output does not match the Dart-derived key.',
      );
    }
  } catch (error, stackTrace) {
    final failedStage = error is _ProcessFailure
        ? '${error.label}:${error.stage}'
        : stage;
    failure = _VerificationFailure(failedStage, error.runtimeType);
    failureStack = stackTrace;
    log(
      'verification failed stage=$failedStage errorType=${error.runtimeType}',
    );
  }

  Object? cleanupFailure;
  try {
    await _removePrivateKey(privateKeyFile, privateDirectory, log);
  } catch (error) {
    cleanupFailure = error;
    log('temporary key cleanup failed errorType=${error.runtimeType}');
  }

  if (failure != null) {
    if (cleanupFailure != null) {
      log('verification and temporary-file cleanup both failed');
    }
    Error.throwWithStackTrace(failure, failureStack!);
  }
  if (cleanupFailure != null) {
    throw StateError('The ACL-protected temporary key could not be removed.');
  }
}

Future<void> _verifyPublicKeyWithFiles(
  String privateKey,
  String expectedPublicKey,
  int timeoutMs,
) async {
  final clock = Stopwatch()..start();
  final timeout = Duration(milliseconds: timeoutMs);
  Directory? directory;
  File? privateKeyFile;
  File? publicKeyFile;
  File? stderrFile;
  Object? failure;
  StackTrace? failureStack;
  var stage = 'temporary-directory-create';

  void log(String message) {
    // Never log private-key contents or captured command output.
    // ignore: avoid_print
    print('[wireguard-wsl-files] +${clock.elapsedMilliseconds}ms $message');
  }

  Duration remaining() {
    final value = timeout - clock.elapsed;
    if (value <= Duration.zero) {
      throw TimeoutException('Global WSL file integration deadline expired.');
    }
    return value;
  }

  try {
    log('creating isolated key directory');
    directory = await Directory.systemTemp
        .createTemp('dataplus-wg-file-key-')
        .timeout(remaining());
    final identity = await _windowsUserSid(remaining, log);
    await _setPrivateAcl(
      directory.path,
      identity,
      isDirectory: true,
      remaining: remaining,
      log: log,
    );

    privateKeyFile = File(
      '${directory.path}${Platform.pathSeparator}wireguard.key',
    );
    publicKeyFile = File(
      '${directory.path}${Platform.pathSeparator}wireguard.pub',
    );
    stderrFile = File('${directory.path}${Platform.pathSeparator}wg.stderr');

    stage = 'private-key-file-create';
    await privateKeyFile.create(exclusive: true).timeout(remaining());
    stage = 'private-key-acl';
    await _setPrivateAcl(
      privateKeyFile.path,
      identity,
      isDirectory: false,
      remaining: remaining,
      log: log,
    );
    stage = 'result-file-create';
    await publicKeyFile.create(exclusive: true).timeout(remaining());
    await stderrFile.create(exclusive: true).timeout(remaining());
    stage = 'private-key-file-write';
    log('writing ephemeral key after ACL restriction');
    await privateKeyFile
        .writeAsString('$privateKey\n', encoding: utf8, flush: true)
        .timeout(remaining());

    final linuxPrivateKeyPath = _toWslPath(privateKeyFile.path);
    final linuxPublicKeyPath = _toWslPath(publicKeyFile.path);
    final linuxStderrPath = _toWslPath(stderrFile.path);
    final commandTimeoutSeconds = (remaining().inSeconds - 2).clamp(1, 15);
    stage = 'wsl-process-start';
    final exitCode = await _runWslWithInheritedStdio(
      [
        '--distribution',
        'Ubuntu',
        '--exec',
        'bash',
        '-c',
        'umask 077; timeout --signal=TERM --kill-after=1s '
            '${commandTimeoutSeconds}s wg pubkey < "\$1" > "\$2" 2> "\$3"',
        'dataplus-wg-file-test',
        linuxPrivateKeyPath,
        linuxPublicKeyPath,
        linuxStderrPath,
      ],
      remaining,
      log,
    );

    stage = 'wg-exit-code';
    if (exitCode != 0) {
      final stderrLength = await stderrFile.length().timeout(remaining());
      throw StateError(
        'WSL wg pubkey exited with code $exitCode; '
        'stderrBytes=$stderrLength.',
      );
    }

    stage = 'public-key-file-read';
    final derivedPublicKey = await publicKeyFile
        .readAsString(encoding: utf8)
        .timeout(remaining());
    stage = 'public-key-comparison';
    log('comparing WSL public key with Dart result');
    if (derivedPublicKey.trim() != expectedPublicKey) {
      throw StateError(
        'WSL wg pubkey output does not match the Dart-derived key.',
      );
    }
    log('public-key comparison succeeded');
  } catch (error, stackTrace) {
    failure = error;
    failureStack = stackTrace;
    final failedStage = error is _ProcessFailure
        ? '${error.label}:${error.stage}'
        : stage;
    log(
      'verification failed stage=$failedStage errorType=${error.runtimeType}',
    );
    for (final entry in [
      ('result', publicKeyFile),
      ('command-stderr', stderrFile),
    ]) {
      final file = entry.$2;
      if (file != null && await file.exists()) {
        log('${entry.$1} file state bytes=${await file.length()}');
      }
    }
  }

  Object? cleanupFailure;
  try {
    await _removePrivateKey(privateKeyFile, directory, log);
  } catch (error) {
    cleanupFailure = error;
    log('temporary file cleanup failed errorType=${error.runtimeType}');
  }

  if (failure != null) {
    if (cleanupFailure != null) {
      log('verification and temporary-file cleanup both failed');
    }
    Error.throwWithStackTrace(failure, failureStack!);
  }
  if (cleanupFailure != null) {
    throw StateError('The ACL-protected temporary files could not be removed.');
  }
}

Future<int> _runWslWithInheritedStdio(
  List<String> arguments,
  Duration Function() remaining,
  void Function(String) log,
) async {
  var stage = 'process-start';
  Process? process;
  Future<void>? lateStartCleanup;
  try {
    log('starting wsl.exe with inherited stdio; no Dart pipe streams');
    final starting = Process.start(
      'wsl.exe',
      arguments,
      mode: ProcessStartMode.inheritStdio,
      runInShell: false,
    );
    try {
      process = await starting.timeout(remaining());
    } on TimeoutException {
      lateStartCleanup = starting.then<void>(
        (lateProcess) async {
          log(
            'late wsl.exe start completed pid=${lateProcess.pid}; terminating',
          );
          lateProcess.kill();
          try {
            final exitCode = await lateProcess.exitCode.timeout(
              _cleanupTimeout,
            );
            log('late wsl.exe termination confirmed exitCode=$exitCode');
          } on TimeoutException {
            log('late wsl.exe termination was not confirmed');
          }
        },
        onError: (Object startError) {
          log('late wsl.exe start failed errorType=${startError.runtimeType}');
        },
      );
      rethrow;
    }
    log('wsl.exe started pid=${process.pid}');
    stage = 'process-termination';
    log('waiting for wsl.exe exit code');
    final exitCode = await process.exitCode.timeout(remaining());
    log('wsl.exe terminated exitCode=$exitCode');
    return exitCode;
  } catch (error) {
    log(
      'WSL inherited-stdio failure stage=$stage errorType=${error.runtimeType}',
    );
    if (process != null) {
      log('requesting wsl.exe termination pid=${process.pid}');
      final killSent = process.kill();
      log('wsl.exe termination requested killSent=$killSent');
      try {
        final exitCode = await process.exitCode.timeout(_cleanupTimeout);
        log('wsl.exe termination confirmed exitCode=$exitCode');
      } on TimeoutException {
        log('wsl.exe termination was not confirmed');
      }
    } else if (lateStartCleanup != null) {
      try {
        await lateStartCleanup.timeout(_cleanupTimeout);
      } on TimeoutException {
        log('late wsl.exe start or termination was not confirmed');
      }
    }
    throw _ProcessFailure('wsl-file-test', stage, error.runtimeType);
  }
}

Future<String> _windowsUserSid(
  Duration Function() remaining,
  void Function(String) log,
) async {
  final result = await _runWithRemaining(
    'windows-user-sid',
    'whoami.exe',
    const ['/user', '/fo', 'csv', '/nh'],
    remaining,
    log,
  );
  if (result.exitCode != 0) {
    throw StateError('Could not resolve the Windows user SID.');
  }

  final match = RegExp(r'S-1-\d+(?:-\d+)+').firstMatch(result.stdout);
  if (match == null) throw StateError('Windows did not return a user SID.');
  return match.group(0)!;
}

Future<void> _setPrivateAcl(
  String path,
  String userSid, {
  required bool isDirectory,
  required Duration Function() remaining,
  required void Function(String) log,
}) async {
  final permission = isDirectory ? '(OI)(CI)F' : 'F';
  final result = await _runWithRemaining(
    'private-acl',
    'icacls.exe',
    [
      path,
      '/inheritance:r',
      '/grant:r',
      '*$userSid:$permission',
      '*S-1-5-18:$permission',
      '*S-1-5-32-544:$permission',
    ],
    remaining,
    log,
  );
  if (result.exitCode != 0) {
    throw StateError('icacls could not restrict the temporary key path.');
  }
}

String _toWslPath(String windowsPath) {
  final match = RegExp(r'^([A-Za-z]):\\(.*)$').firstMatch(windowsPath);
  if (match == null) {
    throw StateError('The temporary key path is not on a Windows drive.');
  }
  return '/mnt/${match.group(1)!.toLowerCase()}/'
      '${match.group(2)!.replaceAll('\\', '/')}';
}

Future<_ProcessResult> _runWithDeadline(
  String label,
  String executable,
  List<String> arguments,
  int timeoutMs, {
  String? stdinText,
}) {
  final clock = Stopwatch()..start();
  final timeout = Duration(milliseconds: timeoutMs);
  Duration remaining() {
    final value = timeout - clock.elapsed;
    if (value <= Duration.zero) {
      throw TimeoutException('Global $label process deadline expired.');
    }
    return value;
  }

  return _runWithRemaining(label, executable, arguments, remaining, (message) {
    // ignore: avoid_print
    print('[wireguard-wsl] +${clock.elapsedMilliseconds}ms $message');
  }, stdinText: stdinText);
}

Future<_ProcessResult> _runWithRemaining(
  String label,
  String executable,
  List<String> arguments,
  Duration Function() remaining,
  void Function(String) log, {
  String? stdinText,
}) async {
  var stage = 'process-start';
  Process? process;
  Future<void>? lateProcessCleanup;
  _CapturedOutput? stdout;
  _CapturedOutput? stderr;

  void report(String message) => log('$label $message');

  Future<T> withinDeadline<T>(Future<T> operation) =>
      operation.timeout(remaining());

  try {
    report('process start requested');
    final starting = Process.start(executable, arguments, runInShell: false);
    late Process launched;
    try {
      launched = await withinDeadline(starting);
      process = launched;
    } on TimeoutException {
      lateProcessCleanup = starting.then<void>(
        (lateProcess) async {
          report('late process start completed; requesting termination');
          lateProcess.kill();
          try {
            final code = await lateProcess.exitCode.timeout(_cleanupTimeout);
            report('late process terminated exitCode=$code');
          } on TimeoutException {
            report('late process termination was not confirmed');
          }
        },
        onError: (Object error) {
          report('late process start failed errorType=${error.runtimeType}');
        },
      );
      rethrow;
    }

    report('process started pid=${launched.pid}');
    stdout = _CapturedOutput('$label stdout', report)..attach(launched.stdout);
    stderr = _CapturedOutput('$label stderr', report)..attach(launched.stderr);
    final exitCodeFuture = launched.exitCode;

    if (stdinText != null) {
      stage = 'stdin-write';
      report('stdin write started');
      launched.stdin.write(stdinText);
      await withinDeadline(launched.stdin.flush());
      report('stdin write completed');
    }

    stage = 'stdin-close';
    report('stdin close started');
    await withinDeadline(launched.stdin.close());
    report('stdin closed');

    stage = 'process-termination';
    report('waiting for process termination');
    final exitCode = await withinDeadline(exitCodeFuture);
    report('process terminated exitCode=$exitCode');

    stage = 'output-drain';
    await withinDeadline(Future.wait([stdout.done.future, stderr.done.future]));

    if (stdout.error != null) {
      throw _ProcessFailure(
        label,
        'stdout-reception',
        stdout.error.runtimeType,
      );
    }
    if (stderr.error != null) {
      throw _ProcessFailure(
        label,
        'stderr-reception',
        stderr.error.runtimeType,
      );
    }
    if (stdout.exceededLimit || stderr.exceededLimit) {
      throw _ProcessFailure(label, stage, 'output-limit-exceeded');
    }
    if (exitCode != 0) {
      throw _ProcessFailure(
        label,
        'process-exit-check',
        'exitCode=$exitCode stderrBytes=${stderr.length}',
      );
    }

    return _ProcessResult(exitCode, stdout.text, stderr.length);
  } catch (error) {
    report('failure stage=$stage errorType=${error.runtimeType}');
    if (process != null) {
      await _terminateAndDrain(process, stdout, stderr, report);
    } else if (lateProcessCleanup != null) {
      try {
        await lateProcessCleanup.timeout(_cleanupTimeout);
      } on TimeoutException {
        report('late process cleanup exceeded its bounded wait');
      }
    }
    if (error is _ProcessFailure) rethrow;
    throw _ProcessFailure(label, stage, error.runtimeType);
  }
}

Future<void> _terminateAndDrain(
  Process process,
  _CapturedOutput? stdout,
  _CapturedOutput? stderr,
  void Function(String) log,
) async {
  final cleanupClock = Stopwatch()..start();

  Duration cleanupRemaining() {
    final value = _cleanupTimeout - cleanupClock.elapsed;
    return value.isNegative ? Duration.zero : value;
  }

  log('requesting process termination pid=${process.pid}');
  final sent = process.kill();
  log('termination requested killSent=$sent');

  Future<void>? inputClose;
  try {
    inputClose = process.stdin.close().then<void>(
      (_) {},
      onError: (Object error) {
        log('stdin cleanup errorType=${error.runtimeType}');
      },
    );
  } catch (error) {
    log('stdin cleanup errorType=${error.runtimeType}');
  }

  try {
    final exitCode = await process.exitCode.timeout(cleanupRemaining());
    log('process terminated after interruption exitCode=$exitCode');
  } on TimeoutException {
    log('process termination after interruption was not confirmed');
  }

  if (inputClose != null) {
    try {
      await inputClose.timeout(cleanupRemaining());
    } on TimeoutException {
      log('stdin cleanup was not confirmed');
    }
  }

  final streams = [
    if (stdout != null) stdout.done.future,
    if (stderr != null) stderr.done.future,
  ];
  if (streams.isNotEmpty) {
    try {
      await Future.wait(streams).timeout(cleanupRemaining());
      log('stdout/stderr drained after interruption');
    } on TimeoutException {
      log(
        'output drain after interruption incomplete '
        'stdoutClosed=${stdout?.closed ?? false} '
        'stderrClosed=${stderr?.closed ?? false}',
      );
    }
  }
}

Future<void> _removePrivateKey(
  File? keyFile,
  Directory? directory,
  void Function(String) log,
) async {
  if (keyFile != null && await keyFile.exists()) {
    try {
      await keyFile.writeAsString('${'0' * 44}\n', encoding: utf8, flush: true);
    } catch (error) {
      log('temporary key overwrite failed errorType=${error.runtimeType}');
    }
    await keyFile.delete();
    log('temporary key file deleted');
  }
  if (directory != null && await directory.exists()) {
    await directory.delete(recursive: true);
    log('temporary key directory deleted');
  }
}

class _ProcessResult {
  const _ProcessResult(this.exitCode, this.stdout, this.stderrBytes);

  final int exitCode;
  final String stdout;
  final int stderrBytes;
}

class _ProcessFailure implements Exception {
  const _ProcessFailure(this.label, this.stage, this.reason);

  final String label;
  final String stage;
  final Object reason;

  @override
  String toString() => '$label failed at $stage (reason=$reason).';
}

class _VerificationFailure extends Error {
  _VerificationFailure(this.stage, this.errorType);

  final String stage;
  final Type errorType;

  @override
  String toString() =>
      'WireGuard integration failed at $stage (errorType=$errorType).';
}

class _CapturedOutput {
  _CapturedOutput(this.name, this.log);

  final String name;
  final void Function(String) log;
  final StringBuffer _text = StringBuffer();
  final Completer<void> done = Completer<void>();
  Object? error;
  bool received = false;
  bool closed = false;
  bool exceededLimit = false;
  int length = 0;

  String get text => _text.toString();

  void attach(Stream<List<int>> stream) {
    stream
        .transform(utf8.decoder)
        .listen(
          (chunk) {
            if (!received) {
              received = true;
              log('$name data received');
            }
            length += utf8.encode(chunk).length;
            final remaining = _maximumOutputLength - _text.length;
            if (remaining > 0) {
              _text.write(
                chunk.length <= remaining
                    ? chunk
                    : chunk.substring(0, remaining),
              );
            }
            if (chunk.length > remaining) exceededLimit = true;
          },
          onError: (Object streamError) {
            error = streamError;
            log('$name read errorType=${streamError.runtimeType}');
          },
          onDone: () {
            closed = true;
            log('$name closed bytes=$length');
            if (!done.isCompleted) done.complete();
          },
        );
  }
}
