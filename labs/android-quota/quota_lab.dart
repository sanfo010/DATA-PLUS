import 'dart:async';
import 'dart:convert';
import 'quota_blocks.dart';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:wireguard_flutter/wireguard_flutter.dart';
import 'device_peers/device_peer_client.dart' show newIdempotencyKey;
import 'security/wireguard_identity_store.dart';
import 'security/wireguard_key_generator.dart';

const bridge = MethodChannel('dataplus/usb');
const labPackage = 'com.dataplus.dataplus_mobile.quotausb';
const host = '10.78.0.1';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(MaterialApp(
    debugShowCheckedModeBanner: false,
    theme: ThemeData(colorSchemeSeed: const Color(0xff135f73)),
    home: const UsbTest(),
  ));
}

class UsbTest extends StatefulWidget {
  const UsbTest({super.key});
  @override
  State<UsbTest> createState() => _UsbTestState();
}

class _UsbTestState extends State<UsbTest> {
  String heading = 'Lier ce téléphone · v4';
  String info = 'Sur le même Wi-Fi privé, scanne le QR de ton PC. La caméra lit le code sur ce téléphone sans enregistrer de photo. Compare les repères avant d’autoriser le test de 1 Mo fictif. '
      'Seule cette application utilisera le VPN de test vers 10.78.0.1. '
      'Aucun accès Internet par le tunnel. Utilise ce téléphone avec l’accord de son propriétaire.';
  bool busy = false;
  bool finished = false;
  bool passed = false;
  bool removedForRetry = false;
  void show(String title, String text) {
    if (mounted) setState(() {heading = title; info = text;});
  }

  Future<void> run() async {
    if (busy || finished) return;
    setState(() {busy = true;});
    final wg = WireGuardFlutter.instance;
    final store = WireGuardIdentityStore();
    const user = 'wifi-qr-only';
    const device = 'local-probe';
    Socket? control;
    RawDatagramSocket? probe;
    var stage = 'préparation Wi-Fi';
    var requested = false;
    var mayHaveWritten = false;

    var stopped = true;
    var removed = true;
    var waitForWifi=false;
    var stats = '';
    var verifiedBlocks=0;
    var failure='PREPARATION';
    try {
      if(await bridge.invokeMethod<bool>('wifi')!=true){
        waitForWifi=true;
        if(mounted){
          setState(() {busy=false;});
          show('Vérifie le Wi-Fi', 'Débranche le câble USB, désactive tout autre VPN et vérifie ton Wi-Fi privé. Attends deux secondes puis touche de nouveau le bouton.');
        }
        return;
      }
      stage='lecture du QR';
      final ticket=LocalTicket.parse(await bridge.invokeMethod<String>('scan'));
      if(ticket==null || await bridge.invokeMethod<bool>('local',ticket.ip)!=true ||
          await bridge.invokeMethod<bool>('wifi')!=true) {
        waitForWifi=true;
        show('Scan à reprendre','Vérifie la permission caméra, le QR de ton PC et le Wi-Fi privé. Aucun VPN ouvert.');
        return;
      }
      final nonce=ticket.token;
      if (await bridge.invokeMethod<bool>('active') != false) {
        stage = 'un autre VPN est actif';
        throw StateError('VPN busy');
      }
      stage = 'identité locale';
      final pair = await WireGuardKeyGenerator().generate();
      // A save can fail after persisting the key but before updating the index.
      mayHaveWritten = true;
      await store.save(user, device, StoredWireGuardIdentity(
          publicKey: pair.publicKey, privateKey: pair.privateKey));
      final saved = await store.read(user, device);
      if (saved == null || saved.publicKey != pair.publicKey || saved.privateKey != pair.privateKey) {
        throw StateError('Local key mismatch');
      }

      stage='liaison Wi-Fi avec le PC';
      failure='WIFI';
      show('Connexion Wi-Fi','Vérification de la passerelle locale…');
      bool matches(X509Certificate cert) => ticket.matches(cert.der);
      final tcp=await SecureSocket.connect(InternetAddress(ticket.ip),ticket.port,
          timeout:const Duration(seconds:12),
          context:SecurityContext(withTrustedRoots:false),
          onBadCertificate:matches);
      control=tcp;
      final peer=tcp.peerCertificate;
      if(peer==null || !matches(peer)){
        tcp.destroy();
        control=null;
        throw StateError('Wrong PC');
      }
      tcp.setOption(SocketOption.tcpNoDelay,true);
      final server = Completer<String>();
      final cut = Completer<String>();
      final result = Completer<String>();
      var closed = false;
      void end() {
        closed = true;
        if (!server.isCompleted) server.complete('');
        if (!cut.isCompleted) cut.complete('');
        if (!result.isCompleted) result.complete('');
      }
      tcp.cast<List<int>>().transform(utf8.decoder).transform(const LineSplitter()).listen((line) {
        if (line.length > 4096) {end(); return;}
        if (line.startsWith('KEY ') && !server.isCompleted) {
          server.complete(line.substring(4));
        } else if (line.startsWith('CUT ') && !cut.isCompleted) {
          cut.complete(line.substring(4));
        } else if (line == 'PASS' && !result.isCompleted) {
          result.complete(line);
        }
      }, onError: (_) => end(), onDone: end);
      tcp.writeln('HELLO $nonce ${saved.publicKey}');
      stage='autorisation du propriétaire';
      failure='APPROBATION';
      show(ticket.mark(saved.publicKey),'Compare ce repère avec le PC. Autorise uniquement si les deux sont identiques. En cas de différence, refuse sur le PC.');
      final pub = await server.future.timeout(const Duration(seconds: 75));
      if (!RegExp(r'^[A-Za-z0-9+/]{43}=$').hasMatch(pub) || base64Encode(base64Decode(pub)) != pub) {
        throw StateError('Gateway unavailable');
      }

      stage = 'autorisation VPN';
      failure='VPN';
      show('Autorisation VPN', 'Confirme la demande Android pour ce test uniquement. Tu peux aussi la refuser.');
      if (await bridge.invokeMethod<bool>('prepare').timeout(const Duration(seconds: 60)) != true || closed) {
        throw StateError('Permission denied');
      }
      if(await bridge.invokeMethod<bool>('wifi')!=true) throw StateError('Wi-Fi required');
      stage = 'ouverture WireGuard';
      await wg.initialize(interfaceName: 'DataPlusQuota').timeout(const Duration(seconds: 10));
      requested = true;
      await wg.startVpn(serverAddress: '${ticket.ip}:${ticket.port}', providerBundleIdentifier: '',
          wgQuickConfig: '''[Interface]
PrivateKey = ${saved.privateKey}
Address = 10.78.0.10/32
IncludedApplications = $labPackage

[Peer]
PublicKey = $pub
Endpoint = ${ticket.ip}:${ticket.port}
AllowedIPs = 10.78.0.1/32
PersistentKeepalive = 0
''').timeout(const Duration(seconds: 12));

      stage = 'interface Android';
      for (var i = 0; i < 30; i++) {
        if (await bridge.invokeMethod<bool>('active') == true) break;
        await Future<void>.delayed(const Duration(milliseconds: 300));
      }
      if (await bridge.invokeMethod<bool>('active') != true) throw StateError('No device VPN');
      stage = 'transfert WireGuard';
      failure='SOCKET';
      await Future<void>.delayed(const Duration(milliseconds: 500));
      show('Quota de 1 Mo', 'Réception de 1 000 blocs dans le tunnel…');
      final socket = await RawDatagramSocket.bind('10.78.0.10', 0);
      probe = socket;
      final batch = QuotaBlocks();
      final received = Completer<void>();
      final session = newIdempotencyKey();
      bool unexpected = false;
      bool send(int index) {
        final payload = utf8.encode('WINDOW $session $index');
        if (closed) throw StateError('No transport');
        return socket.send(payload, InternetAddress(host), 37900) == payload.length;
      }
      void fail(String reason) {
        unexpected=true;
        failure=reason;
        if(!received.isCompleted) received.complete();
      }
      var retries=0;
      void ask() {
        failure=batch.count==0?'DEBUT':'TRANSFERT';
        if(!send(batch.start)) failure='ENVOI';
      }
      socket.listen((event) {
        if (event != RawSocketEvent.read || closed || unexpected) return;
        try {
          final d=socket.receive();
          if(d==null || d.address.address!=host || d.port!=37900) return;
          final previous=batch.start;
          if(!batch.accept(d.data)) return;
          retries=0;
          verifiedBlocks=batch.count;
          if (batch.complete) {
            received.complete();
          } else {
            if(batch.count==1 || batch.count%25==0) {
              show('Quota de 1 Mo', '${batch.count} blocs reçus sur 1 000.');
            }
            if(previous!=batch.start) ask();
          }
        } catch (_) {fail('BLOC');}
      }, onError: (_) => fail('SOCKET'));
      ask();
      var last=0;
      final timer=Timer.periodic(const Duration(milliseconds: 900), (_) {
        if (received.isCompleted) return;
        if (closed) {fail('LIAISON');return;}
        if (batch.count!=last) {last=batch.count;return;}
        if (++retries>12) {fail('ATTENTE');return;}
        show('Reprise du transfert', '${batch.count} blocs reçus sur 1 000. Essai $retries sur 12.');
        try {ask();} catch (_) {fail('ENVOI');}
      });
      try {
        await received.future.timeout(const Duration(seconds: 145),onTimeout:()=>fail('DELAI'));
      } finally {timer.cancel();}
      if (!batch.complete || unexpected || closed) throw StateError('Transfer incomplete');
      failure='RECU';
      stage='confirmation de réception';
      show('1 Mo reçu', 'Vérification du contenu et de la coupure…');
      final digest=await batch.receipt();
      tcp.writeln('RECEIPT $digest');
      final counters = await cut.future.timeout(const Duration(seconds: 8));
      if (!RegExp(r'^[1-9][0-9]* [1-9][0-9]*$').hasMatch(counters)) throw StateError('Missing counters');
      stage='contrôle de la coupure';
      failure='COUPURE';
      for (var n = 0; n < 4; n++) {
        if(!send(1000+n)) throw StateError('Check not sent');
        await Future<void>.delayed(const Duration(milliseconds: 500));
      }
      if (unexpected) throw StateError('Unexpected reply');
      tcp.writeln('CHECK');
      if (await result.future.timeout(const Duration(seconds: 5)) != 'PASS' || unexpected) {
        throw StateError('Cutoff not confirmed');
      }
      stats = '1 000 000 octets utiles reçus et vérifiés dans WireGuard. Aucune réponse après la coupure.';
    } catch (_) {
      // Never print raw VPN errors, configuration, keys or the QR invitation.
    } finally {
      probe?.close();
      if (requested) {
        try {
          await wg.stopVpn().timeout(const Duration(seconds: 8));
          for (var n = 0; n < 15 && await bridge.invokeMethod<bool>('active') == true; n++) {
            await Future<void>.delayed(const Duration(milliseconds: 250));
          }
          stopped = await bridge.invokeMethod<bool>('active') == false;
        } catch (_) {stopped = false;}
      }
      if (mayHaveWritten) {
        try {
          await store.delete(user, device);
          removed = await store.read(user, device) == null;
        } catch (_) {removed = false;}
      }
      removedForRetry=stopped&&removed;
      passed = stats.isNotEmpty && stopped && removed;
      try {
        if(!stopped || !removed) failure='NETTOYAGE';
        control?.writeln(passed ? 'CLOSED' : 'ERROR $failure $verifiedBlocks');
        await control?.flush().timeout(const Duration(seconds: 2));
        await control?.close().timeout(const Duration(seconds: 2));
      } catch (_) {}
      control?.destroy();
      finished = !waitForWifi;
      busy = false;
      if (waitForWifi) {
        if(mounted) setState(() {});
      } else if (!stopped) {
        show('Arrêt à vérifier', 'Ouvre les réglages VPN Android et déconnecte uniquement DataPlus Quota si nécessaire.');
      } else if (!removed) {
        show('Nettoyage incomplet', 'Étape – $stage. La suppression de la clé de test locale reste à vérifier.');
      } else if (passed) {
        show('Test réussi', '$stats VPN arrêté et clé de test supprimée.');
      } else {
        show('Test interrompu', 'Étape en cause – $stage. $verifiedBlocks blocs sur 1 000. Code $failure. VPN arrêté et clé supprimée.');
      }
    }
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    backgroundColor: const Color(0xfff1f7f7),
    body: SafeArea(child: Center(child: SingleChildScrollView(padding: const EdgeInsets.all(28),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        const Text('DataPlus   /   Quota Wi-Fi', style: TextStyle(color: Color(0xff135f73),fontWeight: FontWeight.bold)),
        const SizedBox(height: 30),
        Icon(busy ? Icons.sync : (passed ? Icons.check_circle_outline : Icons.qr_code_scanner),
          size: 48, color: const Color(0xff135f73)),
        const SizedBox(height: 18),
        Text(heading, style: const TextStyle(fontSize: 30,fontWeight: FontWeight.bold)),
        const SizedBox(height: 16),
        Text(info, style: const TextStyle(fontSize: 17,height: 1.45)),
        const SizedBox(height: 28),
        if (busy) const LinearProgressIndicator(),
        if (finished && !passed && removedForRetry) FilledButton(onPressed: () {finished=false;run();}, child: const Text('Scanner un nouveau QR')),
        if (!busy && !finished) FilledButton(onPressed: run, child: const Text('Scanner le QR du PC')),
      ]),
    ))),
  );
}
