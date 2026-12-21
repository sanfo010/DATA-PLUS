import 'dart:convert';

import 'package:dataplus_mobile/device_peers/device_peer_client.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  final template = <String, dynamic>{
    'peer_id': '11223344-5566-4777-8888-9999aabbccdd',
    'address': '10.78.0.10/32',
    'allowed_ips': ['10.78.0.0/24'],
    'server_public_key': base64Encode(List.filled(32, 2)),
    'endpoint': 'gateway.example.org:51821',
  };

  test('only render a single allowed lab route even after input mutation', () {
    for (final endpoint in [
      'gateway.example.org:51821',
      '[2001:db8::1]:51821',
      '192.0.2.1:51821',
    ]) {
      final routes = ['10.78.0.0/24'];
      final config = DevicePeerConfiguration.fromJson({
        ...template,
        'endpoint': endpoint,
        'allowed_ips': routes,
      });
      routes.add('0.0.0.0/0');
      final text = config.toWgQuickConfig(base64Encode(List.filled(32, 3)));
      expect(text.contains('AllowedIPs = 10.78.0.0/24\n'), isTrue);
      expect(text.contains('Endpoint = $endpoint\n'), isTrue);
      expect(() => config.allowedIps.add('::/0'), throwsUnsupportedError);
    }
  });

  for (final entry in <String, List<Object>>{
    'allowed_ips': [
      [],
      ['0.0.0.0/0'],
      ['10.78.0.0/24', '::/0'],
      ['10.78.0.0/24\nDNS = 192.0.2.1'],
    ],
    'address': [
      '10.78.0.1/32',
      '10.78.0.9/32',
      '10.78.0.255/32',
      '10.78.0.10/24',
      '10.78.0.010/32',
      '10.78.0.10/32\r\nPostUp = test',
    ],
    'endpoint': [
      'a:0',
      'a:65536',
      'a:51821\n',
      'a:80\n[Peer]',
      'user@host:443',
      '[::::]:123',
      '1.1.1.999:80',
      'a..b:80',
      'https://example.org:443',
    ],
    'server_public_key': [
      'invalid',
      base64Encode(List.filled(32, 0)),
      '${template['server_public_key']}\n',
    ],
    'peer_id': ['', 'invalid'],
  }.entries) {
    test('reject untrusted ${entry.key} outside the single-peer contract', () {
      for (final value in entry.value) {
        expect(
          () =>
              DevicePeerConfiguration.fromJson({...template, entry.key: value}),
          throwsFormatException,
        );
      }
    });
  }
  test('a malformed local key cannot add a field to wg-quick', () {
    final c = DevicePeerConfiguration.fromJson(template);
    expect(
      () => c.toWgQuickConfig('invalid\nDNS = test'),
      throwsFormatException,
    );
  });
}
