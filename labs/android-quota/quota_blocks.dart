import 'dart:typed_data';
import 'package:cryptography/cryptography.dart' show Sha256;

/// One request covers at most eight blocks. Block 999 is always sent alone.
class QuotaBlocks {
  final Uint8List _bytes=Uint8List(1000000);
  final Uint8List _seen=Uint8List(1000);
  int _start=0;
  int _count=0;
  int get start=>_start;
  int get count=>_count;
  bool get complete=>_count==1000;
  int get limit => _start==999 ? 1000 : (_start+8).clamp(0,999).toInt();
  bool accept(Uint8List packet) {
    if (complete || packet.length!=1004) throw StateError('Unexpected block');
    final i=ByteData.sublistView(packet).getUint32(0);
    if (i>=limit) throw StateError('Outside window');
    final offset=i*1000;
    if (_seen[i]!=0) {
      for(var k=0;k<1000;k++) {
        if(_bytes[offset+k]!=packet[k+4]) throw StateError('Conflicting duplicate');
      }
      return false;
    }
    if(i<_start) throw StateError('Invalid history');
    _seen[i]=1;
    _bytes.setRange(offset,offset+1000,packet,4);
    _count++;
    if(_count==limit) _start=_count;
    return true;
  }
  Future<String> receipt() async {
    if (!complete) throw StateError('Incomplete');
    final hash=await Sha256().hash(_bytes);
    return hash.bytes.map((v)=>v.toRadixString(16).padLeft(2,'0')).join();
  }
}
