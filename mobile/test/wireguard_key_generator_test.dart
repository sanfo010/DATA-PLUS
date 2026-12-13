import 'dart:convert';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:dataplus_mobile/security/wireguard_key_generator.dart';

void main() {
  test('generates a valid WireGuard X25519 key pair', () async {
    final pair = await WireGuardKeyGenerator().generate();
    final privateKeyBytes = base64Decode(pair.privateKey);
    final publicKeyBytes = base64Decode(pair.publicKey);

    expect(privateKeyBytes, hasLength(32));
    expect(publicKeyBytes, hasLength(32));
    expect(privateKeyBytes[0] & 0x07, 0);
    expect(privateKeyBytes[31] & 0x80, 0);
    expect(privateKeyBytes[31] & 0x40, isNonZero);

    final derivedPair = await X25519().newKeyPairFromSeed(privateKeyBytes);
    try {
      final derivedPublicKey = await derivedPair.extractPublicKey();
      expect(base64Encode(derivedPublicKey.bytes), pair.publicKey);
    } finally {
      derivedPair.destroy();
    }
  });

  test('X25519 public derivation matches the RFC 7748 test vector', () async {
    const privateKeyHex =
        '77076d0a7318a57d3c16c17251b26645'
        'df4c2f87ebc0992ab177fba51db92c2a';
    const expectedPublicKeyHex =
        '8520f0098930a754748b7ddcb43ef75a'
        '0dbf3a0d26381af4eba4a98eaa9b4e6a';
    final privateKey = _decodeHex(privateKeyHex);
    final keyPair = await X25519().newKeyPairFromSeed(privateKey);
    try {
      final publicKey = await keyPair.extractPublicKey();

      expect(_encodeHex(publicKey.bytes), expectedPublicKeyHex);
    } finally {
      keyPair.destroy();
    }
  });
}

List<int> _decodeHex(String value) => [
  for (var index = 0; index < value.length; index += 2)
    int.parse(value.substring(index, index + 2), radix: 16),
];

String _encodeHex(List<int> value) =>
    value.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
