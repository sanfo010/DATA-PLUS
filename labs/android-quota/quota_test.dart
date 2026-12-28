import 'dart:typed_data';
import 'package:dataplus_mobile/quota_blocks.dart';
import 'package:flutter_test/flutter_test.dart';

Uint8List packet(int i){
  final data=Uint8List(1004);
  ByteData.sublistView(data).setUint32(0,i);
  return data;
}
void main(){
  test('Only a bounded local Wi-Fi ticket is usable',(){
    final token=List.filled(32,'b').join();
    final pin=List.filled(64,'a').join();
    final tail='~41400~$token~$pin';
    for(final ip in ['192.168.1.7','172.16.2.8','10.1.2.3']){
      expect(LocalTicket.parse('DP4~$ip$tail')?.port,41400);
    }
    for(final ip in ['127.0.0.1','198.51.100.2','::1','10.78.0.1','172.32.1.4','192.168.0.256','10.01.2.3']){
      expect(LocalTicket.parse('DP4~$ip$tail'),isNull);
    }
    expect(LocalTicket.parse('DP4~10.1.2.3~80~$token~$pin'),isNull);
    expect(LocalTicket.parse('DP4~10.1.2.3~41400~bad~$pin'),isNull);
    expect(LocalTicket.parse('DP4~10.1.2.3~41400~$token~'),isNull);
  });
  test('The QR binds the local server certificate and a device-specific mark',(){
    final nonce=List.filled(32,'b').join();
    final qr='DP4~192.168.1.2~35000~$nonce~ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
    final t=LocalTicket.parse(qr)!;
    expect(t.matches([97,98,99]),isTrue);
    expect(t.matches([97,98,100]),isFalse);
    expect(t.mark('sample'),'41631 8A7AF');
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
}
