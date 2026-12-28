package com.dataplus.foyer113;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import static com.dataplus.foyer113.Protocol.*;
public class ProtocolTest {
  public static void main(String[] args)throws Exception{
    KeyPairGenerator k=KeyPairGenerator.getInstance("EC");
    k.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair pair=k.generateKeyPair();
    PublicKey p=pair.getPublic();
    String h="0".repeat(32),b="1".repeat(64),v="00345678",r="f".repeat(32);
    System.out.println(publicId(p));
    System.out.println(device(p));
    System.out.println(sign(pair.getPrivate(),statement("pair",h,b,p,v)));
    System.out.println(sign(pair.getPrivate(),statement("resume",h,b,p,b)));
    System.out.println(mark(h,b,p,r));
    for(String s:new String[]{"","PAIR","PAIR wrong","PAIR a b c","PAIR a  b"}){
      try{parse(s,"PAIR",3);throw new AssertionError();}catch(IllegalArgumentException good){}
    }
    try{statement("pair",h,b,p,"1234");throw new AssertionError();}catch(IllegalArgumentException good){}
    try{statement("resume",h,b,p,v);throw new AssertionError();}catch(IllegalArgumentException good){}
    parse("SHOWN","SHOWN",1);
  }
}
