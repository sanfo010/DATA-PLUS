import 'dart:convert';
import 'dart:io';
import 'package:dataplus_mobile/quota_lab.dart' show checkRelay, dialRelay, relayUrl;
import 'dart:typed_data';
import 'package:dataplus_mobile/quota_blocks.dart';
import 'package:flutter_test/flutter_test.dart';

Uint8List packet(int i){
  final data=Uint8List(1004);
  ByteData.sublistView(data).setUint32(0,i);
  return data;
}
void main(){
  test('Inspect the URI passed by the actual WSS adapter without dialing a host',()async{
    const host='test-one.trycloudflare.com';
    Future<Uri> capture(String url)async{
      final client=HttpClient()..findProxy=(_)=>'DIRECT';
      Uri? seen;
      client.connectionFactory=(uri,proxy,port){
        seen=uri;
        throw StateError('Captured locally');
      };
      try{
        await expectLater(Future.sync(()=>WebSocket.connect(url,customClient:client)),throwsA(anything));
        return seen!;
      } finally {client.close(force:true);}
    }
    final old=await capture('wss://$host/mobile');
    expect(old.port,0);
    expect(()=>checkRelay(host,old,null,null),throwsStateError);
    final fixed=await capture(relayUrl(host));
    expect(fixed.port,443);
    checkRelay(host,fixed,null,null);
  });

  test('The explicit WSS URL reaches READY over a loopback-only TLS WebSocket',()async{
    const host='test-one.trycloudflare.com';
    final tmp=await Directory.systemTemp.createTemp('dp-mobile-tls-');
    addTearDown(()=>tmp.delete(recursive:true));
    final crt='${tmp.path}/local.crt';
    final key='${tmp.path}/local.key';
    final result=await Process.run('openssl',['req','-new','-x509','-nodes','-days','1',
      '-newkey','rsa:2048','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1,DNS:localhost',
      '-keyout',key,'-out',crt]);
    expect(result.exitCode,0);
    final ctx=SecurityContext()..useCertificateChain(crt)..usePrivateKey(key);
    final server=await HttpServer.bindSecure(InternetAddress.loopbackIPv4,0,ctx);
    addTearDown(()=>server.close(force:true));
    server.listen((req) async {
      expect(req.uri.path,'/mobile');
      expect(req.headers.value('origin'),isNull);
      final peer=await WebSocketTransformer.upgrade(req);
      peer.listen((msg){if(msg=='DP6 fake'){peer.add('READY');peer.close();}});
    });
    final trust=SecurityContext(withTrustedRoots:false)..setTrustedCertificates(crt);
    final client=HttpClient()..findProxy=(_)=>'DIRECT';
    addTearDown(()=>client.close(force:true));
    client.connectionFactory=(uri,proxy,port){
      checkRelay(host,uri,proxy,port);
      return SecureSocket.startConnect('127.0.0.1',server.port,context:trust);
    };
    final socket=await WebSocket.connect(relayUrl(host),customClient:client,
      compression:CompressionOptions.compressionOff).timeout(const Duration(seconds:8));
    socket.add('DP6 fake');
    expect(await socket.single.timeout(const Duration(seconds:5)),'READY');
  });
  test('Only TLS to the exact QR authority and WebSocket path is allowed',(){
    const host='test-one.trycloudflare.com';
    Future<ConnectionTask<SecureSocket>> dial(String url, [String? proxy]) =>
        dialRelay(host,Uri.parse(url),proxy,null);
    for (final url in ['http://$host:443/mobile','https://$host:8443/mobile',
      'https://other.trycloudflare.com/mobile','https://$host/mobile?x',
      'https://$host/other','https://user@$host/mobile']) {
      expect(()=>dial(url),throwsStateError);
    }
    expect(()=>dial('https://$host/mobile','localhost'),throwsStateError);
  });
  test('Public transport is bound to a single temporary host and separate passes',(){
    final token=List.filled(32,'b').join();
    final pin=List.filled(64,'a').join();
    final t=LocalTicket.parse('DP6~test-one~$token~$pin')!;
    expect(t.domain,'test-one.trycloudflare.com');
    expect(t.pass(0),isNot(t.pass(1)));
    expect(t.pass(0).length,64);
    for(final bad in ['127.0.0.1','a.b','name@evil','evil:80','hi/path',' dns','-public','abc-']){
      expect(LocalTicket.parse('DP6~$bad~$token~$pin'),isNull);
    }
    expect(LocalTicket.parse('DP5~test-one~$token~$pin'),isNull);
  });
  test('The QR binds the local server certificate and a device-specific mark',(){
    final nonce=List.filled(32,'b').join();
    final qr='DP6~example-test~$nonce~ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
    final t=LocalTicket.parse(qr)!;
    expect(t.matches([97,98,99]),isTrue);
    expect(t.matches([97,98,100]),isFalse);
    expect(t.mark('sample'),'1C1B1 109C0');
    expect(t.mark('other'),isNot(t.mark('sample')));
    expect(LocalTicket.parse(qr.substring(4)),isNull);
    expect(LocalTicket.parse('$qr~extra'),isNull);
    expect(LocalTicket.parse('https://invalid.example/'),isNull);
  });
  test('A lost first response can be retried without counting twice',(){
    final b=QuotaBlocks();
    for(var i=7;i>=1;i--){expect(b.accept(packet(i)),isTrue);}
    expect(b.start,0);
    expect(b.accept(packet(7)),isFalse);
    expect(b.count,7);
    expect(()=>b.accept(packet(7)..[10]=1),throwsStateError);
    expect(()=>b.accept(packet(8)),throwsStateError);
    expect(b.accept(packet(0)),isTrue);
    expect(b.start,8);
    expect(b.accept(packet(1)),isFalse);
    expect(b.count,8);
  });
  test('A complete ordered payload is required even when windows arrive in reverse order',()async{
    final b=QuotaBlocks();
    await expectLater(b.receipt(),throwsStateError);
    expect(()=>b.accept(Uint8List(1)),throwsStateError);
    expect(()=>b.accept(packet(1000)),throwsStateError);
    var requests=0;
    while(b.start<999){
      final from=b.start;
      requests++;
      for(int i=b.limit-1;i>=from;i--){
        final p=packet(i);
        p[4]=i%256;
        expect(b.accept(p),isTrue);
      }
    }
    expect(requests,125);
    expect(b.count,999);
    await expectLater(b.receipt(),throwsStateError);
    b.accept(packet(999)..[4]=999%256);
    expect(b.complete,isTrue);
    expect(await b.receipt(),'22bb490a65269933f070e5d67ddf66a7d22a09f56cb1418872fbcfd30c8556a7');
    expect(()=>b.accept(packet(999)),throwsStateError);
  });

  test('Two independent receipts, exact sizes and no duplicated charges',() async {
    for (final size in [600,400]){
      final b=QuotaBlocks(size);
      while(!b.complete){
        final start=b.start;
        for(int i=b.limit-1;i>=start;i--){
          expect(b.accept(packet(i)),true);
          if(!b.complete)expect(b.accept(packet(i)),false);
        }
      }
      expect(b.count,size);
      expect((await b.receipt()).length,64);
      expect(()=>b.accept(packet(size)),throwsStateError);
    }
    expect(()=>QuotaBlocks(601),throwsArgumentError);
  });
  test('A grant is bound to the current segment',(){
    final token=List.filled(64,'c').join();
    final message='KEY ${base64Encode(List.filled(32,5))} $token 600';
    expect(Grant.parse(message,600).next,token);
    for(final bad in ['REVOKED',message.replaceFirst(token,'short'),'${message}0',message.replaceFirst('600','400')]){
      expect(()=>Grant.parse(bad,600),throwsStateError);
    }
  });
}
