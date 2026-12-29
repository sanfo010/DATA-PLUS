import 'dart:async';
import 'dart:convert';
import 'quota_blocks.dart';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:wireguard_flutter/wireguard_flutter.dart';
import 'dart:math' show Random;
import 'security/wireguard_key_generator.dart';

const bridge = MethodChannel('dataplus/usb');
const labPackage = 'com.dataplus.dataplus_mobile.relais116b';
const host = '10.78.0.1';
Future<String> readDiagnostic(Grant grant,int round,{required void Function(String) step}) =>
    exchangeDiagnostic(grant,round,InternetAddress(host),4433,InternetAddress('10.78.0.10'),step);

// Production uses the fixed tunnel tuple. Only loopback pairs are permitted for local tests.
// Socket.address on an outgoing Dart socket may describe the destination, even
// with sourceAddress set. The listener checks the actual peer before accepting TLS.
Future<String> exchangeDiagnostic(Grant grant,int round,InternetAddress endpoint,int port,
    InternetAddress source,void Function(String) step)async{
  final tunnel=endpoint.address==host&&port==4433&&source.address=='10.78.0.10';
  final local=endpoint.address=='127.0.0.1'&&source.address=='127.0.0.2';
  if(!tunnel&&!local)throw StateError('Interface');
  step('connexion TCP dans WireGuard');
  final rng=Random.secure();
  final nonce=List.generate(16,(_)=>rng.nextInt(256).toRadixString(16).padLeft(2,'0')).join();
  final raw=await Socket.connect(endpoint,port,sourceAddress:source,timeout:const Duration(seconds:18));
  SecureSocket? secured;
  try{
    if(raw.remoteAddress.address!=endpoint.address||raw.remotePort!=port)throw StateError('Destination');
    step('négociation TLS avec le PC');
    final socket=await SecureSocket.secure(raw,host:endpoint.address,context:SecurityContext(withTrustedRoots:false),
      onBadCertificate:(cert)=>grant.matches(cert.der)).timeout(const Duration(seconds:15));
    secured=socket;
    step('certificat du PC');
    final cert=socket.peerCertificate;
    if(cert==null||!grant.matches(cert.der))throw StateError('Gateway');
    step('envoi du diagnostic');
    socket.write(diagnosticRequest(nonce));
    await socket.flush();
    step('réponse HTTPS du PC');
    final data=<int>[];
    await for(final chunk in socket.timeout(const Duration(seconds:24))){
      data.addAll(chunk);
      if(data.length>512)throw StateError('Size');
      final text=ascii.decode(data);
      final split=text.indexOf('\r\n\r\n');
      if(split>=0 && text.length>=split+4+70){step('vérification de la réponse');return verifyReply(text,nonce,round);}
    }
    throw StateError('Short response');
  }finally{if(secured!=null){secured.destroy();}else{raw.destroy();}}
}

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
    stream.add('DP116N $pass');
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
  String heading='Relais HTTPS · 11.6b R2';
  String info='Coupe le Wi-Fi, active les données mobiles et débranche le câble. '
    'Attends que le grand QR apparaisse sur le PC avant de lancer la caméra. Compare les repères avant d’accepter. '
    'Le relais passe par ngrok qui voit les adresses IP et le volume. Le test utilise ton forfait mobile. '
    'Seule cette application utilise le VPN vers 10.78.0.1. Deux diagnostics HTTPS vers le PC, qui interroge uniquement Cloudflare. La caméra ne conserve pas de photo.';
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
    var checks=0;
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
        stage=round==0?'liaison mobile avec le PC':round==1?'reconnexion au PC':'vérification de la révocation';
        failure='WIFI';
        show(round==0?'Connexion mobile':round==1?'Premier contrôle reçu':'Deux contrôles reçus',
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
          if(reply!='REVOKED'||checks!=2||requested||await bridge.invokeMethod<bool>('active')!=false)throw StateError('Revocation missing');
          identity=null;
          token=null;
          tcp.writeln('CLEAN');
          await tcp.flush();
          if(await next.future.timeout(const Duration(seconds:10))!='DONE')throw StateError('No receipt');
          success=true;
          break;
        }
        final grant=Grant.parse(reply,round);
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
      await wg.initialize(interfaceName: 'DPRelais116b').timeout(const Duration(seconds: 10));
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
      stage='diagnostic HTTPS dans WireGuard';
      failure='HTTPS';
      await Future<void>.delayed(const Duration(milliseconds:700));
      show('Contrôle ${round+1} sur 2','Le PC vérifie sa sortie Internet via le diagnostic de Cloudflare.');
      final digest=await readDiagnostic(grant,round,step:(value){stage=value;});
      checks++;
      failure='RECU';
      stage='confirmation de réception';
      final socket=await RawDatagramSocket.bind('10.78.0.10',0);
      probe=socket;
      bool unexpected=false;
      socket.listen((event){
        if(event==RawSocketEvent.read && socket.receive()!=null)unexpected=true;
      },onError:(_){unexpected=true;});
      bool send(int index){
        final payload=ascii.encode('CLOSED $index');
        return socket.send(payload,InternetAddress(host),37900)==payload.length;
      }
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
        if(!success)control?.writeln('ERROR $failure $checks');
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
        show('Arrêt à vérifier','Dans les réglages VPN, déconnecte uniquement DataPlus Relais Test.');
      }else if(passed){
        show('OK DP11-6B-NG-WG','Deux diagnostics HTTPS reçus dans WireGuard. Reconnexion refusée après révocation. VPN arrêté.');
      }else{
        show('Test interrompu',"Étape en cause – $stage. $checks contrôles sur 2. Code ${failure=='WIFI'?'MOBILE':failure}. Aucun tunnel de test maintenu.");
      }
    }
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    backgroundColor: const Color(0xfff1f7f7),
    body: SafeArea(child: Center(child: SingleChildScrollView(padding: const EdgeInsets.all(28),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        const Text('DataPlus   /   Relais Test', style: TextStyle(color: Color(0xff135f73),fontWeight: FontWeight.bold)),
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
