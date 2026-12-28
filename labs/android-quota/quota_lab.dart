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
const labPackage = 'com.dataplus.dataplus_mobile.quotamobile6';
const host = '10.78.0.1';

// Supply the port explicitly. The WebSocket adapter may pass an implicit
// WSS port through to a custom HttpClient factory as HTTPS port zero.
String relayUrl(String domain) => 'wss://$domain:443/mobile';

void checkRelay(String domain, Uri uri, String? proxyHost, int? proxyPort) {
  if (uri.scheme!='https' || uri.host!=domain || uri.port!=443 ||
      uri.userInfo.isNotEmpty || uri.path!='/mobile' || uri.query.isNotEmpty ||
      uri.fragment.isNotEmpty || proxyHost!=null || proxyPort!=null) {
    throw StateError('Unexpected relay');
  }
}

Future<ConnectionTask<SecureSocket>> dialRelay(
  String domain, Uri uri, String? proxyHost, int? proxyPort,
) {
  checkRelay(domain,uri,proxyHost,proxyPort);
  return SecureSocket.startConnect(domain,443);
}

// A private TLS stream and WireGuard packets share the temporary transport.
// Only the QR-selected server can authenticate the inner TLS connection.
class MobileLink {
  final WebSocket stream;
  final ServerSocket local;
  final RawDatagramSocket udp;
  final HttpClient client;
  Socket? back;
  int? peer;
  bool closed=false;
  int bytes=0;
  int get port=>udp.port;
  MobileLink(this.stream,this.local,this.udp,this.client);

  static Future<MobileLink> open(LocalTicket ticket,int round) async {
    final client=HttpClient()..connectionTimeout=const Duration(seconds:12);
    client.findProxy=(_)=>'DIRECT';
    client.connectionFactory=(uri,host,port)=>dialRelay(ticket.domain,uri,host,port);
    WebSocket? ws;
    ServerSocket? listener;
    RawDatagramSocket? packets;
    try{
      ws=await WebSocket.connect(relayUrl(ticket.domain),customClient:client,
        compression:CompressionOptions.compressionOff).timeout(const Duration(seconds:20));
      ws.pingInterval=const Duration(seconds:18);
      listener=await ServerSocket.bind(InternetAddress.loopbackIPv4,0);
      packets=await RawDatagramSocket.bind(InternetAddress.loopbackIPv4,listener.port,reuseAddress:false);
      final link=MobileLink(ws,listener,packets,client);
      await link.start(ticket.pass(round));
      return link;
    }catch(_){
      packets?.close();
      await listener?.close();
      unawaited(ws?.close());
      client.close(force:true);
      rethrow;
    }
  }
  Future<void> start(String pass) async {
    final ready=Completer<bool>();
    void stop(){
      if(!ready.isCompleted)ready.complete(false);
      close();
    }
    stream.listen((dynamic message){
      if(closed)return;
      try{
        if(!ready.isCompleted){
          if(message!='READY')throw StateError('Rejected');
          ready.complete(true);
          return;
        }
        if(message is! List<int> || message.length<2 || message.length>65537)throw StateError('Invalid');
        bytes+=message.length;
        if(bytes>3200000)throw StateError('Limit');
        final body=message.sublist(1);
        if(message.first==0 && back!=null){
          back!.add(body);
        }else if(message.first==1 && peer!=null && body.length>=32 && body.length<=2048){
          if(udp.send(body,InternetAddress.loopbackIPv4,peer!)!=body.length)stop();
        }else{stop();}
      }catch(_){stop();}
    },onError:(_)=>stop(),onDone:stop);
    stream.add('DP6 $pass');
    if(!await ready.future.timeout(const Duration(seconds:9)))throw StateError('No link');
    local.listen((s){
      if(back!=null || closed){s.destroy();return;}
      back=s;
      s.setOption(SocketOption.tcpNoDelay,true);
      s.listen((data){
        if(!closed)stream.add(Uint8List.fromList([0,...data]));
      },onError:(_)=>stop(),onDone:stop);
    },onError:(_)=>stop());
    udp.listen((event){
      if(closed || event!=RawSocketEvent.read)return;
      final d=udp.receive();
      if(d==null || d.address.address!='127.0.0.1'||d.data.length<32 || d.data.length>2048)return;
      if(peer==null && d.data.length==148 && d.data.first==1)peer=d.port;
      if(d.port==peer)stream.add(Uint8List.fromList([1,...d.data]));
    },onError:(_)=>stop());
  }
  void close(){
    if(closed)return;
    closed=true;
    udp.close();
    back?.destroy();
    unawaited(local.close());
    unawaited(stream.close());
    client.close(force:true);
  }
}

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
  String heading='Essai mobile · v6.2';
  String info='Coupe le Wi-Fi, active les données mobiles et débranche le câble. '
    'Attends que le grand QR apparaisse sur le PC avant de lancer la caméra. Compare les repères avant d’accepter. '
    'Le test passe par Cloudflare qui voit les adresses IP et le volume. Prévois 1 Mo utile plus les échanges techniques sur ton forfait. '
    'Seule cette application utilise le VPN vers 10.78.0.1. Aucun accès Internet dans le VPN. La caméra ne conserve pas de photo.';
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
    MobileLink? link;
    RawDatagramSocket? probe;
    var stage='préparation mobile';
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
      if(await bridge.invokeMethod<bool>('mobile')!=true){
        waitForWifi=true;
        if(mounted){
          setState(() {busy=false;});
          show('Données mobiles requises', 'Débranche le câble USB, désactive tout autre VPN et coupe le Wi-Fi et active les données mobiles. Attends deux secondes puis touche de nouveau le bouton.');
        }
        return;
      }
      stage='lecture du QR';
      final ticket=LocalTicket.parse(await bridge.invokeMethod<String>('scan'));
      if(ticket==null || 
          await bridge.invokeMethod<bool>('mobile')!=true) {
        waitForWifi=true;
        show('Scan à reprendre','Vérifie la permission caméra, le QR de ton PC et les données mobiles. Aucun VPN ouvert.');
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
        stage=round==0?'liaison mobile avec le PC':round==1?'reconnexion au PC':'vérification de la révocation';
        failure='WIFI';
        show(round==0?'Connexion mobile':round==1?'600 000 octets reçus':'1 Mo vérifié',
          round==0?'Vérification du PC…':round==1?'Le service redémarre. Reconnexion automatique sans nouveau QR…':'Le PC a révoqué cet appareil. Vérification du refus…');
        if(round>0)await Future<void>.delayed(const Duration(milliseconds:1200));
        if(await bridge.invokeMethod<bool>('mobile')!=true)throw StateError('Network changed');
        stage='relais temporaire';
        late final MobileLink current;
        try {
          current=await MobileLink.open(ticket,round);
        } on WebSocketException {
          failure='WEBSOCKET';
          rethrow;
        } on StateError catch(e) {
          failure=e.message=='Unexpected relay'?'DESTINATION':'ACCUEIL';
          rethrow;
        } on HandshakeException {
          failure='TLS';
          rethrow;
        } on SocketException {
          failure='RESEAU';
          rethrow;
        } on TimeoutException {
          failure='DELAI';
          rethrow;
        } catch (_) {
          failure='RELAIS';
          rethrow;
        }
        link=current;
        stage='certificat du PC';
        final tcp=await SecureSocket.connect(InternetAddress.loopbackIPv4,current.port,
          timeout:const Duration(seconds:18),context:SecurityContext(withTrustedRoots:false),
          onBadCertificate:(cert)=>ticket.matches(cert.der));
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
      if(await bridge.invokeMethod<bool>('mobile')!=true) throw StateError('Cellular required');
      stage = 'ouverture WireGuard';
      await wg.initialize(interfaceName: 'DataPlusTest6').timeout(const Duration(seconds: 10));
      requested = true;
      await wg.startVpn(serverAddress: '127.0.0.1:${current.port}', providerBundleIdentifier: '',
          wgQuickConfig: '''[Interface]
PrivateKey = ${saved.privateKey}
Address = 10.78.0.10/32
IncludedApplications = $labPackage

[Peer]
PublicKey = $pub
Endpoint = 127.0.0.1:${current.port}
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
        current.close();
        link=null;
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
      link?.close();
      removedForRetry=stopped;
      passed=success&&stopped;
      finished=!waitForWifi;
      busy=false;
      if(waitForWifi){
        if(mounted)setState((){});
      }else if(!stopped){
        show('Arrêt à vérifier','Dans les réglages VPN, déconnecte uniquement DataPlus Mobile Test.');
      }else if(passed){
        show('OK DP122-MOBILE','Un QR, deux tunnels. 600 000 puis 400 000 octets reçus. Reconnexion refusée après révocation. VPN arrêté, clés de test libérées.');
      }else{
        show('Test interrompu',"Étape en cause – $stage. $verifiedBlocks blocs sur 1 000. Code ${failure=='WIFI'?'MOBILE':failure}. Aucun tunnel de test maintenu.");
      }
    }
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    backgroundColor: const Color(0xfff1f7f7),
    body: SafeArea(child: Center(child: SingleChildScrollView(padding: const EdgeInsets.all(28),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        const Text('DataPlus   /   Essai mobile', style: TextStyle(color: Color(0xff135f73),fontWeight: FontWeight.bold)),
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
