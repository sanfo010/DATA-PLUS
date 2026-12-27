import 'dart:typed_data';
import 'package:cryptography/cryptography.dart' show Sha256;

class QuotaBlocks {
  final Uint8List _bytes=Uint8List(1000000);
  int _next=0;
  int get next=>_next;
  bool get complete=>_next==1000;
  void accept(Uint8List packet) {
    if (complete || packet.length!=1004 ||
        ByteData.sublistView(packet).getUint32(0)!=_next) {
      throw StateError('Unexpected block');
    }
    _bytes.setRange(_next*1000,(_next+1)*1000,packet,4);
    _next++;
  }
  Future<String> receipt() async {
    if (!complete) throw StateError('Incomplete');
    final hash=await Sha256().hash(_bytes);
    return hash.bytes.map((v)=>v.toRadixString(16).padLeft(2,'0')).join();
  }
}
