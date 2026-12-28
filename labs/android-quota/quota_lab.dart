import 'dart:async';
import 'dart:convert';
import 'quota_blocks.dart';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:wireguard_flutter/wireguard_flutter.dart';
import 'device_peers/device_peer_client.dart' show newIdempotencyKey;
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
  String heading='Reconnecter ce téléphone · v5';
  String info='Sur le même Wi-Fi privé, scanne un seul QR. Compare le repère du PC. Garde cet écran ouvert pendant les redémarrages du service. '
    'La caméra lit le QR localement sans photo enregistrée. Les clés de test restent en mémoire pendant cet essai. '
    'Seule cette application utilise le VPN vers 10.78.0.1 pour 1 Mo fictif, sans Internet. Utilise cet appareil avec l’accord de son propriétaire.';
  WireGuardKeyPair? identity;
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
    String? token;
    SecureSocket? control;
    RawDatagramSocket? probe;
    var stage='préparation Wi-Fi';
    var requested=false;
    var waitForWifi=false;
    var failure='PREPARATION';
    var verifiedBlocks=0;
    var success=false;
    Future<bool> stopTunnel() async {
      try {
        if(requested){
          await wg.stopVpn().timeout(const Duration(seconds: 8));
          for(var i=0;i<20 && await bridge.invokeMethod<bool>('active')==true;i++){
            await Future<void>.delayed(const Duration(milliseconds:250));
          }
          if(await bridge.invokeMethod<bool>('active')!=false)return false;
          requested=false;
        }
        return true;
      }catch(_){return false;}
    }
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
      identity=await WireGuardKeyGenerator().generate();
      for (var round=0;round<3;round++){
        final size=round==0?600:400;
        final offset=round==0?0:600;
        stage=round==0?'liaison Wi-Fi avec le PC':round==1?'reconnexion au PC':'vérification de la révocation';
        failure='WIFI';
        show(round==0?'Connexion Wi-Fi':round==1?'600 000 octets reçus':'1 Mo vérifié',
          round==0?'Vérification du PC…':round==1?'Le service redémarre. Reconnexion automatique sans nouveau QR…':'Le PC a révoqué cet appareil. Vérification du refus…');
        if(round>0)await Future<void>.delayed(const Duration(milliseconds:1200));
        SecureSocket? attempt;
        for(var i=0;i<(round==0?1:14);i++){
          if(await bridge.invokeMethod<bool>('wifi')!=true || await bridge.invokeMethod<bool>('local',ticket.ip)!=true)throw StateError('Network changed');
          try{
            attempt=await SecureSocket.connect(InternetAddress(ticket.ip),ticket.port,
              timeout:Duration(seconds:round==0?12:3),context:SecurityContext(withTrustedRoots:false),
              onBadCertificate:(cert)=>ticket.matches(cert.der));
            break;
          } on SocketException {
            if(round==0)rethrow;
            await Future<void>.delayed(const Duration(milliseconds:650));
          }
        }
        if(attempt==null)throw StateError('Unavailable');
        final SecureSocket tcp=attempt;
        control=tcp;
        final peer=tcp.peerCertificate;
        if(peer==null||!ticket.matches(peer.der))throw StateError('Wrong PC');
        tcp.setOption(SocketOption.tcpNoDelay,true);
        final server=Completer<String>();
        final cut=Completer<String>();
        final result=Completer<String>();
        final next=Completer<String>();
        var closed=false;
        void end(){
          closed=true;
          for(final c in [server,cut,result,next]){
            if(!c.isCompleted)c.complete('');
          }
        }
        tcp.cast<List<int>>().transform(utf8.decoder).transform(const LineSplitter()).listen((line){
          if(line.length>256){end();return;}
          if(!server.isCompleted && (line.startsWith('KEY ')||line=='REVOKED')){
            server.complete(line);
          }else if(line.startsWith('CUT ')&&!cut.isCompleted){
            cut.complete(line.substring(4));
          }else if(line=='PASS'&&!result.isCompleted){
            result.complete(line);
          }else if((line=='NEXT'||line=='DONE')&&!next.isCompleted){
            next.complete(line);
          }else{end();}
        },onError:(_)=>end(),onDone:end);
        final saved=identity;
        if(saved==null)throw StateError('Identity missing');
        if(round==0){
          tcp.writeln('HELLO $nonce ${saved.publicKey}');
          failure='APPROBATION';
          stage='autorisation du propriétaire';
          show(ticket.mark(saved.publicKey),'Compare les deux repères. Autorise sur le PC uniquement s’ils sont identiques.');
        }else{
          failure=round==1?'REPRISE':'REVOCATION';
          if(token==null)throw StateError('Missing session');
          tcp.writeln('RESUME $token ${saved.publicKey}');
        }
        final reply=await server.future.timeout(const Duration(seconds:85));
        if(closed)throw StateError('Closed');
        if(round==2){
          if(reply!='REVOKED'||verifiedBlocks!=1000||requested||await bridge.invokeMethod<bool>('active')!=false)throw StateError('Revocation missing');
          identity=null;
          token=null;
          tcp.writeln('CLEAN');
          await tcp.flush();
          if(await next.future.timeout(const Duration(seconds:10))!='DONE')throw StateError('No receipt');
          success=true;
          break;
        }
        final grant=Grant.parse(reply,size);
        if(token==grant.next)throw StateError('Reused session');
        token=grant.next;
        final pub=grant.key;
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
      show('Quota de 1 Mo', 'Réception de $size blocs dans ce tunnel…');
      final socket = await RawDatagramSocket.bind('10.78.0.10', 0);
      probe = socket;
      final batch = QuotaBlocks(size);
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
          verifiedBlocks=offset+batch.count;
          if (batch.complete) {
            received.complete();
          } else {
            if(batch.count==1 || batch.count%25==0) {
              show('Quota de 1 Mo', '$verifiedBlocks blocs reçus sur 1 000.');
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
        show('Reprise du transfert', '$verifiedBlocks blocs reçus sur 1 000. Essai $retries sur 12.');
        try {ask();} catch (_) {fail('ENVOI');}
      });
      try {
        await received.future.timeout(const Duration(seconds: 145),onTimeout:()=>fail('DELAI'));
      } finally {timer.cancel();}
      if (!batch.complete || unexpected || closed) throw StateError('Transfer incomplete');
      failure='RECU';
      stage='confirmation de réception';
      show('Segment reçu', 'Vérification du contenu et de la coupure…');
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
        socket.close();
        probe=null;
        failure='NETTOYAGE';
        stage='fermeture du tunnel';
        if(!await stopTunnel())throw StateError('Tunnel active');
        tcp.writeln('CLOSED');
        await tcp.flush();
        if(await next.future.timeout(const Duration(seconds:16))!='NEXT')throw StateError('No restart');
        tcp.destroy();
        control=null;
      }
    }catch(_){
      // Never log an invitation, VPN key or reconnection token.
    }finally{
      probe?.close();
      final stopped=await stopTunnel();
      identity=null;
      token=null;
      if(!stopped)failure='NETTOYAGE';
      try{
        if(!success)control?.writeln('ERROR $failure $verifiedBlocks');
        await control?.flush().timeout(const Duration(seconds:2));
      }catch(_){}
      control?.destroy();
      removedForRetry=stopped;
      passed=success&&stopped;
      finished=!waitForWifi;
      busy=false;
      if(waitForWifi){
        if(mounted)setState((){});
      }else if(!stopped){
        show('Arrêt à vérifier','Dans les réglages VPN, déconnecte uniquement DataPlus Quota.');
      }else if(passed){
        show('Test réussi','Un QR, deux tunnels. 600 000 puis 400 000 octets reçus. Reconnexion refusée après révocation. VPN arrêté, clés de test libérées.');
      }else{
        show('Test interrompu','Étape en cause – $stage. $verifiedBlocks blocs sur 1 000. Code $failure. Aucun tunnel de test maintenu.');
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
