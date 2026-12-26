import 'package:dataplus_mobile/security/wireguard_identity_store.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late WireGuardIdentityStore store;
  const identity = StoredWireGuardIdentity(
    publicKey: 'test-public',
    privateKey: 'test-private',
  );

  setUp(() {
    FlutterSecureStorage.setMockInitialValues({});
    store = WireGuardIdentityStore();
  });

  test('deletion on an empty installation can run twice', () async {
    await store.delete('lab', 'probe');
    await store.delete('lab', 'probe');
    expect(await store.read('lab', 'probe'), isNull);
    expect(await store.listDeviceIds('lab'), isEmpty);
  });

  test('cleanup of an orphan works even without a device index', () async {
    FlutterSecureStorage.setMockInitialValues({
      'wireguard.identity.lab.probe':
          '{"public_key":"test-public","private_key":"test-private"}',
      'wireguard.session.lab.probe': 'temporary',
    });
    expect(await store.read('lab', 'probe'), isNotNull);
    await store.delete('lab', 'probe');
    expect(await store.read('lab', 'probe'), isNull);
    expect(await store.readSessionId('lab', 'probe'), isNull);
    expect(await store.listDeviceIds('lab'), isEmpty);
  });

  test('deletion preserves unrelated devices and accounts', () async {
    await store.save('lab', 'probe', identity);
    await store.save('lab', 'second', identity);
    await store.save('other', 'probe', identity);
    await store.saveSessionId('lab', 'second', 'retained');
    await store.delete('lab', 'probe');
    await store.delete('lab', 'probe');
    expect(await store.listDeviceIds('lab'), ['second']);
    expect(await store.read('lab', 'probe'), isNull);
    expect(await store.read('lab', 'second'), isNotNull);
    expect(await store.readSessionId('lab', 'second'), 'retained');
    expect(await store.read('other', 'probe'), isNotNull);
  });
}
