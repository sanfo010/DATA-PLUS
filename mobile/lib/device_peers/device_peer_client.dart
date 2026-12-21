import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:wireguard_flutter/wireguard_flutter_platform_interface.dart';

import '../security/wireguard_identity_store.dart';
import '../security/wireguard_key_generator.dart';

typedef AccessTokenProvider = Future<String> Function();

class DevicePeerConfiguration {
  const DevicePeerConfiguration._({
    required this.peerId,
    required this.address,
    required this.serverPublicKey,
    required this.endpoint,
    required this.allowedIps,
  });

  final String peerId;
  final String address;
  final String serverPublicKey;
  final String endpoint;
  final List<String> allowedIps;

  // The server only issues the device lab route. Never expand a response
  // into additional wg-quick directives, peers, DNS settings or default routes.
  static bool _validKey(String value) {
    if (value.length != 44 ||
        !RegExp(r'^[A-Za-z0-9+/]{43}=$').hasMatch(value)) {
      return false;
    }
    try {
      final bytes = base64Decode(value);
      return bytes.length == 32 &&
          bytes.any((b) => b != 0) &&
          base64Encode(bytes) == value;
    } on FormatException {
      return false;
    }
  }

  static bool _validEndpoint(String value) {
    if (value.length > 259) return false;
    final match = RegExp(
      r'^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+):([0-9]{1,5})$',
    ).firstMatch(value);
    if (match == null || match.end != value.length) return false;
    final port = int.parse(match[2]!);
    if (port < 1 || port > 65535) return false;
    final host = match[1]!;
    if (host.startsWith('[')) {
      return InternetAddress.tryParse(
            host.substring(1, host.length - 1),
          )?.type ==
          InternetAddressType.IPv6;
    }
    if (RegExp(r'^[0-9.]+$').hasMatch(host)) {
      return InternetAddress.tryParse(host)?.address == host;
    }
    final label = RegExp(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$');
    return host.length <= 253 && host.split('.').every(label.hasMatch);
  }

  factory DevicePeerConfiguration.fromJson(Map<String, dynamic> json) {
    final routes = json['allowed_ips'];
    final peer = json['peer_id'];
    final serverKey = json['server_public_key'];
    final endpoint = json['endpoint'];
    final address = json['address'];
    final ip = address is String && address.endsWith('/32')
        ? InternetAddress.tryParse(address.substring(0, address.length - 3))
        : null;
    if (peer is! String ||
        !RegExp(
          r'^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$',
        ).hasMatch(peer) ||
        address is! String ||
        ip == null ||
        ip.type != InternetAddressType.IPv4 ||
        '${ip.address}/32' != address ||
        !address.startsWith('10.78.0.') ||
        ip.rawAddress.last < 10 ||
        ip.rawAddress.last > 254 ||
        serverKey is! String ||
        !_validKey(serverKey) ||
        endpoint is! String ||
        !_validEndpoint(endpoint) ||
        routes is! List ||
        routes.length != 1 ||
        routes.single != '10.78.0.0/24') {
      throw const FormatException(
        'WireGuard configuration response is invalid.',
      );
    }
    return DevicePeerConfiguration._(
      peerId: peer,
      address: address,
      serverPublicKey: serverKey,
      endpoint: endpoint,
      allowedIps: const ['10.78.0.0/24'],
    );
  }

  String toWgQuickConfig(String privateKey) {
    if (!_validKey(privateKey)) {
      throw const FormatException('Invalid local WireGuard identity.');
    }
    return '''
[Interface]
PrivateKey = $privateKey
Address = $address

[Peer]
PublicKey = $serverPublicKey
AllowedIPs = ${allowedIps.join(', ')}
PersistentKeepalive = 25
Endpoint = $endpoint
''';
  }
}

class DevicePeerSession {
  const DevicePeerSession({
    required this.id,
    required this.userId,
    required this.deviceId,
    required this.peerId,
    required this.status,
    this.observedBytes,
  });

  final String id;
  final String userId;
  final String deviceId;
  final String peerId;
  final String status;
  final BigInt? observedBytes;

  static BigInt? _counter(Object? value) {
    if (value is int && value >= 0 && value <= 9007199254740991) {
      return BigInt.from(value);
    }
    if (value is! String ||
        !RegExp(r'^(0|[1-9][0-9]{0,19})$').hasMatch(value)) {
      return null;
    }
    final n = BigInt.parse(value);
    return n.bitLength <= 64 ? n : null;
  }

  factory DevicePeerSession.fromJson(Map<String, dynamic> json) {
    if (json['id'] is! String ||
        json['user_id'] is! String ||
        json['device_id'] is! String ||
        json['peer_id'] is! String ||
        json['status'] is! String ||
        json['gateway_mode'] != 'device_peer') {
      throw const FormatException('Device-peer session response is invalid.');
    }
    final rx = _counter(json['rx_bytes']);
    final tx = _counter(json['tx_bytes']);
    return DevicePeerSession(
      observedBytes: rx == null || tx == null ? null : rx + tx,
      id: json['id'] as String,
      userId: json['user_id'] as String,
      deviceId: json['device_id'] as String,
      peerId: json['peer_id'] as String,
      status: json['status'] as String,
    );
  }
}

class DevicePeerClient {
  DevicePeerClient({
    required this.apiBaseUri,
    required this.accessTokenProvider,
    WireGuardIdentityVault? identityStore,
    Future<WireGuardKeyPair> Function()? generateKeyPair,
    HttpClient? httpClient,
  }) : _identityStore = identityStore ?? WireGuardIdentityStore(),
       _generateKeyPair = generateKeyPair ?? WireGuardKeyGenerator().generate,
       _httpClient = httpClient ?? HttpClient();

  final Uri apiBaseUri;
  final AccessTokenProvider accessTokenProvider;
  final WireGuardIdentityVault _identityStore;
  final Future<WireGuardKeyPair> Function() _generateKeyPair;
  final HttpClient _httpClient;

  Future<String> enrollDevice({
    required String userId,
    required String deviceName,
    required String platform,
    required String idempotencyKey,
  }) async {
    var identity = await _identityStore.readPending(userId, idempotencyKey);
    if (identity == null) {
      final generated = await _generateKeyPair();
      identity = StoredWireGuardIdentity(
        privateKey: generated.privateKey,
        publicKey: generated.publicKey,
      );
      await _identityStore.savePending(userId, idempotencyKey, identity);
    }

    final device = await _request(
      '/api/v1/devices',
      method: 'POST',
      body: {
        'device_name': deviceName,
        'platform': platform,
        'idempotency_key': idempotencyKey,
      },
    );
    final deviceId = device['id'];
    if (deviceId is! String || device['user_id'] != userId) {
      throw const FormatException('Device registration response is invalid.');
    }

    await _identityStore.save(userId, deviceId, identity);
    await _request(
      '/api/v1/devices/$deviceId/wireguard',
      method: 'POST',
      body: {'public_key': identity.publicKey},
    );
    await _identityStore.clearPending(userId, idempotencyKey);
    return deviceId;
  }

  Future<DevicePeerConfiguration> getConfiguration(String deviceId) async {
    final response = await _request(
      '/api/v1/devices/$deviceId/wireguard/configuration',
    );
    return DevicePeerConfiguration.fromJson(response);
  }

  Future<DevicePeerSession> createSession({
    required String deviceId,
    required String idempotencyKey,
  }) async {
    final response = await _request(
      '/api/v1/device-peer-sessions',
      method: 'POST',
      body: {'device_id': deviceId, 'idempotency_key': idempotencyKey},
    );
    return DevicePeerSession.fromJson(response);
  }

  Future<DevicePeerSession> getSession(String sessionId) async {
    final response = await _request('/api/v1/device-peer-sessions/$sessionId');
    final session = DevicePeerSession.fromJson(response);
    if (session.id != sessionId) {
      throw const FormatException('Unexpected session identifier.');
    }
    return session;
  }

  Future<DevicePeerSession> refreshSession(DevicePeerSession expected) async {
    final next = await getSession(expected.id);
    _checkSession(next, expected);
    return next;
  }

  void _checkSession(DevicePeerSession next, DevicePeerSession expected) {
    if (next.id != expected.id ||
        next.userId != expected.userId ||
        next.deviceId != expected.deviceId ||
        next.peerId != expected.peerId) {
      throw const FormatException('Session identity changed.');
    }
  }

  Future<List<String>> enrolledDeviceIds(String userId) =>
      _identityStore.listDeviceIds(userId);

  Future<DevicePeerSession?> restoreSession({
    required String userId,
    required String deviceId,
  }) async {
    final sessionId = await _identityStore.readSessionId(userId, deviceId);
    if (sessionId == null) return null;
    final session = await getSession(sessionId);
    if (session.userId != userId || session.deviceId != deviceId) {
      throw const FormatException(
        'Restored session ownership does not match this device.',
      );
    }
    if (session.status == 'stopped' || session.status == 'failed') {
      if (await _identityStore.readSessionId(userId, deviceId) == sessionId) {
        await _identityStore.clearSessionId(userId, deviceId);
      }
    }
    return session;
  }

  Future<DevicePeerSession> connect({
    required String userId,
    required String deviceId,
    required String sessionIdempotencyKey,
    required String interfaceName,
    required String providerBundleIdentifier,
    required WireGuardFlutterInterface tunnel,
  }) async {
    final identity = await _identityStore.read(userId, deviceId);
    if (identity == null) {
      throw StateError('This device has no locally stored WireGuard identity.');
    }
    final session = await createSession(
      deviceId: deviceId,
      idempotencyKey: sessionIdempotencyKey,
    );
    if (session.userId != userId || session.deviceId != deviceId) {
      throw const FormatException(
        'Session ownership does not match this device.',
      );
    }
    if (!const {
      'connecting',
      'connected',
      'authorized',
    }.contains(session.status)) {
      throw StateError('La session ne permet pas de démarrer un tunnel.');
    }
    await _identityStore.saveSessionId(userId, deviceId, session.id);
    var vpnStartRequested = false;
    try {
      final configuration = await getConfiguration(deviceId);
      if (configuration.peerId != session.peerId) {
        throw const FormatException('Session and WireGuard peer do not match.');
      }

      final config = configuration.toWgQuickConfig(identity.privateKey);
      await tunnel.initialize(interfaceName: interfaceName);
      vpnStartRequested = true;
      await tunnel.startVpn(
        serverAddress: configuration.endpoint,
        wgQuickConfig: config,
        providerBundleIdentifier: providerBundleIdentifier,
      );
      final deadline = DateTime.now().add(const Duration(seconds: 20));
      while (DateTime.now().isBefore(deadline)) {
        final current = await refreshSession(session);
        if (current.status == 'connected') return current;
        if (current.status == 'interrupted' ||
            current.status == 'failed' ||
            current.status == 'stopped') {
          throw StateError(
            'The gateway did not verify the device-peer tunnel.',
          );
        }
        await Future<void>.delayed(const Duration(seconds: 1));
      }
      throw TimeoutException('No fresh device-peer handshake was observed.');
    } catch (_) {
      try {
        if (vpnStartRequested && await tunnel.isConnected()) {
          await tunnel.stopVpn();
        }
      } finally {
        await _request(
          '/api/v1/device-peer-sessions/${session.id}/stop',
          method: 'POST',
          body: const {},
        );
      }
      rethrow;
    }
  }

  Future<void> disconnect({
    required DevicePeerSession expected,
    required WireGuardFlutterInterface tunnel,
  }) async {
    if (await tunnel.isConnected()) await tunnel.stopVpn();
    final response = await _request(
      '/api/v1/device-peer-sessions/${expected.id}/stop',
      method: 'POST',
      body: const {},
    );
    final session = DevicePeerSession.fromJson(response);
    _checkSession(session, expected);
    if (session.status == 'stopped' &&
        await _identityStore.readSessionId(session.userId, session.deviceId) ==
            session.id) {
      await _identityStore.clearSessionId(session.userId, session.deviceId);
    }
  }

  Future<void> revokeDevice(String deviceId, String userId) async {
    final response = await _request(
      '/api/v1/devices/$deviceId/revoke',
      method: 'POST',
      body: const {},
    );
    final revokedAt = response['revoked_at'];
    if (response['status'] != 'revoked' ||
        response['id'] != deviceId ||
        response['user_id'] != userId ||
        revokedAt is! String ||
        DateTime.tryParse(revokedAt) == null) {
      throw const FormatException('Device revocation was not confirmed.');
    }
    await _identityStore.delete(userId, deviceId);
  }

  void close() => _httpClient.close(force: true);

  Future<Map<String, dynamic>> _request(
    String path, {
    String method = 'GET',
    Map<String, Object?>? body,
  }) async {
    final uri = apiBaseUri.resolve(path);
    final parsedHost = InternetAddress.tryParse(uri.host);
    final isLoopback =
        uri.host.toLowerCase() == 'localhost' ||
        (parsedHost?.isLoopback ?? false);
    if (uri.scheme != 'https' && !(uri.scheme == 'http' && isLoopback)) {
      throw StateError('DataPlus API requests require HTTPS.');
    }
    final token = await accessTokenProvider();
    final request = await _httpClient.openUrl(method, uri);
    request.followRedirects = false;
    request.headers.set(HttpHeaders.authorizationHeader, 'Bearer $token');
    if (body != null) {
      request.headers.contentType = ContentType.json;
      request.write(jsonEncode(body));
    }
    final response = await request.close();
    final text = await utf8.decoder.bind(response).join();
    final decoded = jsonDecode(text);
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw HttpException(
        'DataPlus device-peer request failed (${response.statusCode}).',
      );
    }
    if (decoded is! Map<String, dynamic> ||
        decoded['data'] is! Map<String, dynamic>) {
      throw const FormatException('DataPlus response is invalid.');
    }
    return decoded['data'] as Map<String, dynamic>;
  }
}

String newIdempotencyKey([Random? random]) {
  final source = random ?? Random.secure();
  final bytes = List<int>.generate(16, (_) => source.nextInt(256));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  final hex = bytes
      .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
      .join();
  return '${hex.substring(0, 8)}-${hex.substring(8, 12)}-'
      '${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20)}';
}
