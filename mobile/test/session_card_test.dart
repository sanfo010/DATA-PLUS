import 'package:dataplus_mobile/device_peers/device_peer_client.dart';
import 'package:dataplus_mobile/device_peers/session_card.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const data = <String, dynamic>{
    'id': 'short',
    'user_id': 'u',
    'device_id': 'd',
    'peer_id': 'p',
    'status': 'connected',
    'gateway_mode': 'device_peer',
    'rx_bytes': '9007199254740993',
    'tx_bytes': 7,
  };
  testWidgets('exact gateway counters stay readable on a small screen', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(320, 640));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: MediaQuery(
            data: const MediaQueryData(textScaler: TextScaler.linear(1.6)),
            child: ListView(
              children: [
                SessionCard(
                  session: DevicePeerSession.fromJson(data),
                  stale: false,
                ),
              ],
            ),
          ),
        ),
      ),
    );
    expect(find.textContaining('9 007 199 254 741 000'), findsOneWidget);
    expect(find.textContaining('Connecté'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets('missing or unsafe counters never appear as zero', (
    tester,
  ) async {
    for (final value in [
      null,
      '2.1',
      '18446744073709551616',
      '-1',
      1.5,
      9007199254740992,
    ]) {
      final s = DevicePeerSession.fromJson({...data, 'rx_bytes': value});
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(body: SessionCard(session: s, stale: false)),
        ),
      );
      expect(find.textContaining('indisponible'), findsOneWidget);
    }
  });

  testWidgets('lost contact hides the connected badge and the counters', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SessionCard(
            session: DevicePeerSession.fromJson(data),
            stale: true,
          ),
        ),
      ),
    );
    expect(find.textContaining('Connecté'), findsNothing);
    expect(find.textContaining('9 007'), findsNothing);
    expect(find.textContaining('non vérifié'), findsOneWidget);
  });
}
