package com.dataplus.foyer113;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Base64;
import java.util.Locale;

final class Protocol {
  static void check(boolean value) {
    if (!value) throw new IllegalArgumentException("Invalid message");
  }
  static String hex(byte[] data) {
    StringBuilder out=new StringBuilder();
    for(byte b:data) out.append(String.format(Locale.ROOT,"%02x",b & 255));
    return out.toString();
  }
  static String hash(byte[] data) throws Exception {
    return hex(MessageDigest.getInstance("SHA-256").digest(data));
  }
  static String publicId(PublicKey key){
    return Base64.getUrlEncoder().withoutPadding().encodeToString(key.getEncoded());
  }
  static String device(PublicKey key)throws Exception {
    return hash(key.getEncoded()).substring(0,32);
  }
  static byte[] statement(String kind,String home,String boot,PublicKey key,String value)throws Exception{
    check(home.matches("[a-f0-9]{32}")&&boot.matches("[a-f0-9]{64}"));
    check((kind.equals("pair")&&value.matches("[0-9]{8}"))||
          (kind.equals("resume")&&value.matches("[a-f0-9]{64}"))||
          (kind.equals("compare")&&value.matches("[a-f0-9]{32}")));
    String[] items={"DataPlus/11.2","fiche",kind,home,boot,device(key),publicId(key),value};
    return ("[\""+String.join("\",\"",items)+"\"]").getBytes(StandardCharsets.UTF_8);
  }
  static String sign(PrivateKey key,byte[] content)throws Exception{
    Signature s=Signature.getInstance("SHA256withECDSA");
    s.initSign(key); s.update(content); return hex(s.sign());
  }
  static String mark(String home,String boot,PublicKey key,String ref)throws Exception{
    return hash(statement("compare",home,boot,key,ref)).substring(0,12).toUpperCase(Locale.ROOT);
  }
  static String[] parse(String input,String op,int count){
    check(input!=null&&input.length()<=2048);
    String[] fields=input.split(" ",-1);
    check(fields.length==count&&fields[0].equals(op));
    for(String f:fields)check(!f.isEmpty());
    return fields;
  }
}
