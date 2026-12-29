import 'dart:convert';
import 'package:crypto/crypto.dart' show sha256;
class LocalTicket {
  final String domain;
  final String token;
  final String pin;
  LocalTicket._(this.domain,this.token,this.pin);
  bool matches(List<int> der) => sha256.convert(der).toString()==pin;
  String pass(int round)=>sha256.convert(utf8.encode('DP116NLINK|$token|$round')).toString();
  String mark(String key) {
    final digest=sha256.convert(utf8.encode('DP116N|$token|$key')).toString().toUpperCase();
    return '${digest.substring(0,5)} ${digest.substring(5,10)}';
  }
  static LocalTicket? parse(String? raw) {
    if(raw==null || raw.length>169 || raw.contains(RegExp(r'\s')))return null;
    final parts=raw.split('~');
    if(parts.length!=4 || parts[0]!='DP116N' ||
      !RegExp(r'^[da][a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$').hasMatch(parts[1]) ||
      !RegExp(r'^[a-f0-9]{32}$').hasMatch(parts[2]) ||
      !RegExp(r'^[a-f0-9]{64}$').hasMatch(parts[3])) return null;
    final zone=parts[1][0]=='d'?'dev':'app';
    return LocalTicket._('${parts[1].substring(1)}.ngrok-free.$zone',parts[2],parts[3]);
  }
}


class Grant {
  final String key, next, pin;
  Grant._(this.key,this.next,this.pin);
  static Grant parse(String line,int round) {
    final m=RegExp(r'^KEY ([A-Za-z0-9+/]{43}=) ([a-f0-9]{64}) ([01]) ([a-f0-9]{64})$').firstMatch(line);
    if(m==null || m[0]!=line || m[3]!=round.toString() ||
       base64Encode(base64Decode(m[1]!))!=m[1] ||
       base64Decode(m[1]!).every((b)=>b==0)) throw StateError('Invalid grant');
    return Grant._(m[1]!,m[2]!,m[4]!);
  }
  bool matches(List<int> der) => sha256.convert(der).toString()==pin;
}
String diagnosticRequest(String nonce){
  if(nonce.length!=32||!RegExp(r'^[a-f0-9]+$').hasMatch(nonce))throw StateError('Nonce');
  return 'GET /diagnostic HTTP/1.1\r\nHost: 10.78.0.1:4433\r\nX-Test: $nonce\r\nConnection: close\r\n\r\n';
}
String verifyReply(String response,String nonce,int round){
  final fields=response.split('\r\n\r\n');
  if(fields.length!=2)throw StateError('Malformed');
  final body=fields[1];
  if(fields[0]!='HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ${body.length}\r\nConnection: close')throw StateError('Headers');
  final m=RegExp(r'^OK ([01]) ([a-f0-9]{32}) ([a-f0-9]{32})$').firstMatch(body);
  if(m==null||m[0]!=body||m[1]!=round.toString()||m[2]!=nonce)throw StateError('Wrong response');
  return sha256.convert(ascii.encode(body)).toString();
}
