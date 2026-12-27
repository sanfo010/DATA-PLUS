import 'dart:typed_data';
import 'package:dataplus_mobile/quota_blocks.dart';
import 'package:flutter_test/flutter_test.dart';

Uint8List packet(int i){
  final data=Uint8List(1004);
  ByteData.sublistView(data).setUint32(0,i);
  return data;
}
void main(){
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
