import 'dart:typed_data';
import 'package:dataplus_mobile/quota_blocks.dart';
import 'package:flutter_test/flutter_test.dart';

void main(){
  test('Only exactly one thousand ordered blocks complete the quota',()async{
    final blocks=QuotaBlocks();
    final data=Uint8List(1004);
    await expectLater(blocks.receipt(),throwsStateError);
    expect(()=>blocks.accept(Uint8List(1)),throwsStateError);
    blocks.accept(data);
    expect(()=>blocks.accept(data),throwsStateError);
    ByteData.sublistView(data).setUint32(0,4);
    expect(()=>blocks.accept(data),throwsStateError);
    for(int i=1;i<1000;i++){
      ByteData.sublistView(data).setUint32(0,i);
      blocks.accept(data);
    }
    expect(blocks.complete,isTrue);
    expect(await blocks.receipt(),'d29751f2649b32ff572b5e0a9f541ea660a50f94ff0beedfb0b692b924cc8025');
    expect(()=>blocks.accept(data),throwsStateError);
  });
}
