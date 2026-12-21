import 'dart:convert';
import 'dart:io';

import 'package:dataplus_mobile/device_peers/device_peer_client.dart';
import 'package:dataplus_mobile/security/wireguard_identity_store.dart';
import 'package:dataplus_mobile/security/wireguard_key_generator.dart';
import 'package:flutter_test/flutter_test.dart';

class MemoryIdentityVault implements WireGuardIdentityVault {
  final identities = <String, StoredWireGuardIdentity>{};
  final pending = <String, StoredWireGuardIdentity>{};
  final sessions = <String, String>{};

  @override
  Future<void> save(
    String userId,
    String deviceId,
    StoredWireGuardIdentity identity,
  ) async {
    identities['$userId:$deviceId'] = identity;
  }

  @override
  Future<StoredWireGuardIdentity?> read(String userId, String deviceId) async =>
      identities['$userId:$deviceId'];

  @override
  Future<List<String>> listDeviceIds(String userId) async => identities.keys
      .where((key) => key.startsWith('$userId:'))
      .map((key) => key.substring(userId.length + 1))
      .toList();

  @override
  Future<void> savePending(
    String userId,
    String idempotencyKey,
    StoredWireGuardIdentity identity,
  ) async {
    pending['$userId:$idempotencyKey'] = identity;
  }

  @override
  Future<StoredWireGuardIdentity?> readPending(
    String userId,
    String idempotencyKey,
  ) async => pending['$userId:$idempotencyKey'];

  @override
  Future<void> clearPending(String userId, String idempotencyKey) async {
    pending.remove('$userId:$idempotencyKey');
  }

  @override
  Future<String?> readSessionId(String userId, String deviceId) async =>
      sessions['$userId:$deviceId'];

  @override
  Future<void> saveSessionId(
    String userId,
    String deviceId,
    String sessionId,
  ) async {
    sessions['$userId:$deviceId'] = sessionId;
  }

  @override
  Future<void> clearSessionId(String userId, String deviceId) async {
    sessions.remove('$userId:$deviceId');
  }

  @override
  Future<void> delete(String userId, String deviceId) async {
    identities.remove('$userId:$deviceId');
    sessions.remove('$userId:$deviceId');
  }
}

void main() {
  test(
    'revocation only erases the identity of the confirmed device and owner',
    () async {
      const device = '10000000-0000-4000-8000-000000000001';
      const owner = '20000000-0000-4000-8000-000000000001';
      const confirmed = {
        'id': device,
        'user_id': owner,
        'status': 'revoked',
        'revoked_at': '2026-01-01T12:00:00Z',
      };
      final vault = MemoryIdentityVault();
      const identity = StoredWireGuardIdentity(
        privateKey: 'test-local',
        publicKey: 'test-public',
      );
      await vault.save(owner, device, identity);
      await vault.saveSessionId(owner, device, 'saved-session');
      var reply = confirmed;
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((request) async {
        expect(request.method, 'POST');
        expect(request.uri.path, '/api/v1/devices/$device/revoke');
        expect(await utf8.decoder.bind(request).join(), '{}');
        request.response.write(jsonEncode({'data': reply}));
        await request.response.close();
      });
      final client = DevicePeerClient(
        apiBaseUri: Uri.parse('http://127.0.0.1:${server.port}'),
        accessTokenProvider: () async => 'test-token',
        identityStore: vault,
      );
      try {
        for (reply in [
          {'status': 'revoked'},
          {...confirmed, 'user_id': 'other'},
          {...confirmed, 'id': 'other'},
          {...confirmed, 'status': 'revoking'},
          {...confirmed, 'revoked_at': 'invalid'},
        ]) {
          await expectLater(
            client.revokeDevice(device, owner),
            throwsFormatException,
          );
          expect(await vault.read(owner, device), same(identity));
          expect(await vault.readSessionId(owner, device), 'saved-session');
        }
        reply = confirmed;
        await client.revokeDevice(device, owner);
        expect(await vault.read(owner, device), isNull);
        expect(await vault.readSessionId(owner, device), isNull);
      } finally {
        client.close();
        await server.close(force: true);
      }
    },
  );

  test(
    'a stale session response cannot replace the selected session',
    () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((request) async {
        request.response.write(
          jsonEncode({
            'data': {
              'id': 'other',
              'user_id': 'owner',
              'device_id': 'device',
              'peer_id': 'peer',
              'gateway_mode': 'device_peer',
              'status': 'connected',
            },
          }),
        );
        await request.response.close();
      });
      final client = DevicePeerClient(
        apiBaseUri: Uri.parse('http://127.0.0.1:${server.port}'),
        accessTokenProvider: () async => 'test-token',
      );
      try {
        await expectLater(client.getSession('current'), throwsFormatException);
      } finally {
        client.close();
        await server.close(force: true);
      }
    },
  );

  test(
    'polling rejects an unexpected owner, device or peer for the same session',
    () async {
      const expected = DevicePeerSession(
        id: 'current',
        userId: 'owner',
        deviceId: 'device',
        peerId: 'peer',
        status: 'connecting',
      );
      var override = <String, String>{};
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((request) async {
        request.response.write(
          jsonEncode({
            'data': {
              'id': 'current',
              'user_id': 'owner',
              'device_id': 'device',
              'peer_id': 'peer',
              'gateway_mode': 'device_peer',
              'status': 'connected',
              ...override,
            },
          }),
        );
        await request.response.close();
      });
      final client = DevicePeerClient(
        apiBaseUri: Uri.parse('http://127.0.0.1:${server.port}'),
        accessTokenProvider: () async => 'test-token',
      );
      try {
        expect((await client.refreshSession(expected)).status, 'connected');
        for (final field in ['user_id', 'device_id', 'peer_id']) {
          override = {field: 'other'};
          await expectLater(
            client.refreshSession(expected),
            throwsFormatException,
          );
        }
      } finally {
        client.close();
        await server.close(force: true);
      }
    },
  );

  test(
    'device-peer API refuses to send bearer tokens over public HTTP',
    () async {
      var tokenRequested = false;
      final client = DevicePeerClient(
        apiBaseUri: Uri.parse('http://dataplus.example.test'),
        accessTokenProvider: () async {
          tokenRequested = true;
          return 'test-token';
        },
      );

      try {
        await expectLater(
          client.getSession('10000000-0000-4000-8000-000000000001'),
          throwsA(isA<StateError>()),
        );
        expect(tokenRequested, isFalse);
      } finally {
        client.close();
      }
    },
  );

  test(
    'enrollment sends only the public key and keeps private key local',
    () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final receivedBodies = <String, Map<String, dynamic>>{};
      final serverDone = server.listen((request) async {
        expect(
          request.headers.value(HttpHeaders.authorizationHeader),
          'Bearer test-token',
        );
        final bodyText = await utf8.decoder.bind(request).join();
        if (bodyText.isNotEmpty) {
          receivedBodies[request.uri.path] =
              jsonDecode(bodyText) as Map<String, dynamic>;
        }

        request.response.headers.contentType = ContentType.json;
        if (request.uri.path == '/api/v1/devices') {
          request.response.write(
            jsonEncode({
              'data': {
                'id': '10000000-0000-4000-8000-000000000001',
                'user_id': '00000000-0000-4000-8000-000000000001',
              },
            }),
          );
        } else {
          request.response.write(
            jsonEncode({
              'data': {'status': 'active'},
            }),
          );
        }
        await request.response.close();
      });

      final vault = MemoryIdentityVault();
      final client = DevicePeerClient(
        apiBaseUri: Uri.parse('http://127.0.0.1:${server.port}'),
        accessTokenProvider: () async => 'test-token',
        identityStore: vault,
        generateKeyPair: () async => const WireGuardKeyPair(
          privateKey: 'local-private-key',
          publicKey: 'only-public-key',
        ),
      );

      try {
        final deviceId = await client.enrollDevice(
          userId: '00000000-0000-4000-8000-000000000001',
          deviceName: 'Local test phone',
          platform: 'android',
          idempotencyKey: '20000000-0000-4000-8000-000000000001',
        );

        expect(deviceId, '10000000-0000-4000-8000-000000000001');
        expect(
          receivedBodies['/api/v1/devices/10000000-0000-4000-8000-000000000001/wireguard'],
          {'public_key': 'only-public-key'},
        );
        expect(
          jsonEncode(receivedBodies).contains('local-private-key'),
          isFalse,
        );
        expect(
          (await vault.read(
            '00000000-0000-4000-8000-000000000001',
            deviceId,
          ))?.privateKey,
          'local-private-key',
        );
        expect(
          await client.enrolledDeviceIds(
            '00000000-0000-4000-8000-000000000001',
          ),
          [deviceId],
        );
      } finally {
        client.close();
        server.close(force: true);
        serverDone.cancel();
      }
    },
  );
}
