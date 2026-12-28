import 'dart:typed_data';
import 'dart:convert';
import 'package:crypto/crypto.dart' show sha256;
import 'package:cryptography/cryptography.dart' show Sha256;

/// One request covers at most eight blocks. Block 999 is always sent alone.
class QuotaBlocks {
  final int total;
  QuotaBlocks([this.total=1000]) {
    if(![400,600,1000].contains(total)) throw ArgumentError('Unsupported segment');
  }
  late final Uint8List _bytes=Uint8List(total*1000);
  final Uint8List _seen=Uint8List(1000);
  int _start=0;
  int _count=0;
  int get start=>_start;
  int get count=>_count;
  bool get complete=>_count==total;
  int get limit => _start==total-1 ? total : (_start+8).clamp(0,total-1).toInt();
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

class LocalTicket {
  final String ip;
  final int port;
  final String token;
  final String pin;
  LocalTicket._(this.ip,this.port,this.token,this.pin);
  bool matches(List<int> der) => sha256.convert(der).toString()==pin;
  String mark(String key) {
    final digest=sha256.convert(utf8.encode('DP5|$token|$key')).toString().toUpperCase();
    return '${digest.substring(0,5)} ${digest.substring(5,10)}';
  }
  static LocalTicket? parse(String? raw) {
    if(raw==null || raw.length>136 || !raw.startsWith('DP5~')) return null;
    final parts=raw.substring(4).split('~');
    if(parts.length!=4) return null;
    final fields=parts.first.split('.');
    if(fields.length!=4) return null;
    final values=<int>[];
    for(final field in fields){
      final n=int.tryParse(field);
      if(n==null || n<0 || n>255 || n.toString()!=field)return null;
      values.add(n);
    }
    final private=values[0]==10 || (values[0]==172 && values[1]>=16 && values[1]<=31) || (values[0]==192 && values[1]==168);
    final port=int.tryParse(parts[1]);
    if(!private || (values[0]==10 && values[1]==78 && values[2]==0) ||
       port==null || port<1024 || port>65535 || port.toString()!=parts[1] ||
       !RegExp(r'^[a-f0-9]{32}$').hasMatch(parts[2]) ||
       !RegExp(r'^[a-f0-9]{64}$').hasMatch(parts[3])) return null;
    return LocalTicket._(parts[0],port,parts[2],parts[3]);
  }
}

class Grant {
  final String key;
  final String next;
  Grant._(this.key,this.next);
  static Grant parse(String line,int expected) {
    final m=RegExp(r'^KEY ([A-Za-z0-9+/]{43}=) ([a-f0-9]{64}) (600|400)$').firstMatch(line);
    if(m==null || m[3]!=expected.toString() ||
        base64Encode(base64Decode(m[1]!))!=m[1] ||
        base64Decode(m[1]!).every((b)=>b==0)) throw StateError('Invalid grant');
    return Grant._(m[1]!,m[2]!);
  }
}
