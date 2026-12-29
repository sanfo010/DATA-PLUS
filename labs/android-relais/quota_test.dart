import 'dart:convert';
import 'dart:io';
import 'package:crypto/crypto.dart' show sha256;
import 'package:dataplus_mobile/quota_lab.dart' show checkRelay, dialRelay, relayUrl, exchangeDiagnostic;

import 'package:dataplus_mobile/quota_blocks.dart';
import 'package:flutter_test/flutter_test.dart';

void main(){
  test('HTTPS with distinct source and destination, both rounds and rejected wrong pin',()async{
    final dir=await Directory.systemTemp.createTemp('dp-two-addresses-');
    addTearDown(()=>dir.delete(recursive:true));
    final crt='${dir.path}/local.crt';
    final key='${dir.path}/local.key';
    final result=await Process.run('openssl',['req','-new','-x509','-nodes','-days','1',
      '-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-subj','/CN=DataPlus-Sortie',
      '-addext','subjectAltName=IP:127.0.0.1','-addext','basicConstraints=critical,CA:FALSE',
      '-addext','extendedKeyUsage=serverAuth','-keyout',key,'-out',crt]);
    expect(result.exitCode,0);
    final pem=await File(crt).readAsLines();
    final der=base64Decode(pem.where((l)=>!l.startsWith('---')).join());
    final pin=sha256.convert(der).toString();
    final ctx=SecurityContext()..useCertificateChain(crt)..usePrivateKey(key);
    final destination=InternetAddress('127.0.0.1'),source=InternetAddress('127.0.0.2');
    final token='a'*64;
    final pub=base64Encode(List.filled(32,1));
    for(final i in [0,1,2]){
      final wrong=i==2;
      final round=i%2;
      final grant=Grant.parse('KEY $pub $token $round ${wrong?'0'*64:pin}',round);
      final server=await ServerSocket.bind(destination,0);
      addTearDown(()=>server.close());
      final port=server.port;
      var sawRequest=false;
      Future<String?> serve()async{
        final raw=await server.first;
        expect(raw.remoteAddress.address,source.address);
        SecureSocket? client;
        try{
          final tls=await SecureSocket.secureServer(raw,ctx);
          client=tls;
          var text='';
          await for(final part in tls.timeout(const Duration(seconds:5))){
            sawRequest=true;
            text+=ascii.decode(part);
            if(!text.contains('\r\n\r\n'))continue;
            final nonce=RegExp('X-Test: ([a-f0-9]{32})').firstMatch(text)!.group(1)!;
            expect(text,diagnosticRequest(nonce));
            final body='OK $round $nonce ${'b'*32}';
            tls.write('HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 70\r\nConnection: close\r\n\r\n$body');
            await tls.flush();
            await tls.close();
            return sha256.convert(ascii.encode(body)).toString();
          }
        }on IOException{
          if(!wrong)rethrow;
        }finally{if(client!=null){client.destroy();}else{raw.destroy();}}
        return null;
      }
      final pending=serve();
      final request=exchangeDiagnostic(grant,round,destination,port,source,(_){});
      if(wrong){
        await expectLater(request,throwsA(isA<HandshakeException>()));
        expect(await pending,isNull);
        expect(sawRequest,isFalse);
      }else{
        expect(await request,await pending);
        expect(sawRequest,isTrue);
      }
      await expectLater(exchangeDiagnostic(grant,round,destination,port,destination,(_){}),throwsStateError);
    }
  });
  test('Inspect the URI passed by the actual WSS adapter without dialing a host',()async{
    const host='test-one.ngrok-free.dev';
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
    const host='test-one.ngrok-free.dev';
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
      peer.listen((msg){if(msg=='DP116N fake'){peer.add('READY');peer.close();}});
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
    socket.add('DP116N fake');
    expect(await socket.single.timeout(const Duration(seconds:5)),'READY');
  });
  test('Only TLS to the exact QR authority and WebSocket path is allowed',(){
    const host='test-one.ngrok-free.dev';
    Future<ConnectionTask<SecureSocket>> dial(String url, [String? proxy]) =>
        dialRelay(host,Uri.parse(url),proxy,null);
    for (final url in ['http://$host:443/mobile','https://$host:8443/mobile',
      'https://other.ngrok-free.dev/mobile','https://$host/mobile?x',
      'https://$host/other','https://user@$host/mobile']) {
      expect(()=>dial(url),throwsStateError);
    }
    expect(()=>dial('https://$host/mobile','localhost'),throwsStateError);
  });
  test('Public transport is bound to a single temporary host and separate passes',(){
    final token=List.filled(32,'b').join();
    final pin=List.filled(64,'a').join();
    final t=LocalTicket.parse('DP116N~dtest-one~$token~$pin')!;
    expect(t.domain,'test-one.ngrok-free.dev');
    expect(LocalTicket.parse('DP116N~atest-one~$token~$pin')!.domain,'test-one.ngrok-free.app');
    expect(LocalTicket.parse('DP116B~test-one~$token~$pin'),isNull);
    expect(LocalTicket.parse('DP116N~dtest-one.ngrok-free.dev~$token~$pin'),isNull);
    expect(LocalTicket.parse('DP116N~xunknown~$token~$pin'),isNull);
    expect(t.pass(0),isNot(t.pass(1)));
    expect(t.pass(0).length,64);
    for(final bad in ['127.0.0.1','a.b','name@evil','evil:80','hi/path',' dns','-public','abc-','d-private','d','a','a..evil']){
      expect(LocalTicket.parse('DP116N~$bad~$token~$pin'),isNull);
    }
    expect(LocalTicket.parse('DP5~test-one~$token~$pin'),isNull);
  });
  test('The QR binds the local server certificate and a device-specific mark',(){
    final nonce=List.filled(32,'b').join();
    final qr='DP116N~dexample-test~$nonce~ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
    final t=LocalTicket.parse(qr)!;
    expect(t.matches([97,98,99]),isTrue);
    expect(t.matches([97,98,100]),isFalse);
    expect(t.mark('sample'),'617D4 CCFDE');
    expect(t.mark('other'),isNot(t.mark('sample')));
    expect(LocalTicket.parse(qr.substring(4)),isNull);
    expect(LocalTicket.parse('$qr~extra'),isNull);
    expect(LocalTicket.parse('https://invalid.example/'),isNull);
  });

  test('Only the approved round and separate gateway pin are accepted',(){
    final key=base64Encode(List.filled(32,1));
    final token=List.filled(64,'a').join();
    const pin='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
    final line='KEY $key $token 1 $pin';
    expect(Grant.parse(line,1).matches([97,98,99]),isTrue);
    expect(Grant.parse(line,1).matches([97,98,100]),isFalse);
    expect(()=>Grant.parse(line,0),throwsStateError);
    expect(()=>Grant.parse('$line extra',1),throwsStateError);
  });
  test('A single request, no URL selection, no extra headers',(){
    final nonce=List.filled(32,'b').join();
    expect(diagnosticRequest(nonce),'GET /diagnostic HTTP/1.1\r\nHost: 10.78.0.1:4433\r\nX-Test: $nonce\r\nConnection: close\r\n\r\n');
    expect(()=>diagnosticRequest('$nonce\r\n'),throwsStateError);
  });
  test('Reject malformed, replayed, redirected or cross-round replies',(){
    final nonce=List.filled(32,'a').join(),ref=List.filled(32,'b').join();
    final text='HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 70\r\nConnection: close\r\n\r\nOK 0 $nonce $ref';
    expect(verifyReply(text,nonce,0).length,64);
    expect(()=>verifyReply(text,ref,0),throwsStateError);
    expect(()=>verifyReply(text,nonce,1),throwsStateError);
    for(final bad in [text.replaceFirst('200','302'),text.replaceFirst('70','69'),'${text}x',text.substring(1)]){
      expect(()=>verifyReply(bad,nonce,0),throwsStateError);
    }
  });
}
