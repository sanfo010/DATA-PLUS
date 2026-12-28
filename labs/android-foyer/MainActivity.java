package com.dataplus.foyer113;

import android.app.Activity;
import android.os.Bundle;
import android.graphics.Typeface;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.view.*;
import android.widget.*;
import android.security.keystore.*;
import java.io.*;
import java.net.*;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Locale;
import org.json.JSONObject;
import static com.dataplus.foyer113.Protocol.*;

public class MainActivity extends Activity {
  static final String ALIAS="dp11-3-lab";
  static final String INSTANCE=hex(seed());
  private static byte[] seed(){byte[] b=new byte[16];new SecureRandom().nextBytes(b);return b;}
  private TextView title,detail,code,label;
  private Button action;
  private volatile Socket conn;
  private volatile boolean ended;
  private String stage="OUVERTURE";
  private int px(int v){return Math.round(v*getResources().getDisplayMetrics().density);}
  private TextView text(LinearLayout l,int size,String color,boolean bold,int gap){
    TextView t=new TextView(this);
    t.setTextSize(size);t.setTextColor(Color.parseColor(color));t.setLineSpacing(px(3),1);
    if(bold)t.setTypeface(Typeface.DEFAULT_BOLD);
    t.setPadding(0,px(gap),0,0);l.addView(t);return t;
  }
  private void show(String caption,String heading,String body,String mark){
    runOnUiThread(()->{
      if(ended)return;
      label.setText(caption);title.setText(heading);detail.setText(body);
      code.setText(mark);code.setVisibility(mark.isEmpty()?View.GONE:View.VISIBLE);
    });
  }
  private static KeyStore store()throws Exception{
    KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);return ks;
  }
  private static synchronized void clearKey()throws Exception{
    KeyStore ks=store();
    if(ks.containsAlias(ALIAS))ks.deleteEntry(ALIAS);
    check(!store().containsAlias(ALIAS));
  }
  private static synchronized void createKey()throws Exception{
    check(!store().containsAlias(ALIAS));
    KeyPairGenerator gen=KeyPairGenerator.getInstance("EC","AndroidKeyStore");
    gen.initialize(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_SIGN|KeyProperties.PURPOSE_VERIFY)
      .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
      .setDigests(KeyProperties.DIGEST_SHA256).build());
    gen.generateKeyPair();
  }
  private void erase(){
    action.setEnabled(false);
    new Thread(()->{
      try{
        clearKey();
        show("NETTOYAGE","Clé de test absente","Tu peux fermer cette application.","");
      }catch(Exception e){show("ATTENTION","Clé à vérifier","Signale ARRET DP11-3-CLE au propriétaire du PC.","");}
    }).start();
  }
  @Override public void onCreate(Bundle state){
    super.onCreate(state);
    getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON|WindowManager.LayoutParams.FLAG_SECURE);
    ScrollView root=new ScrollView(this);
    root.setBackgroundColor(Color.parseColor("#F2F7F8"));
    LinearLayout l=new LinearLayout(this);l.setOrientation(LinearLayout.VERTICAL);
    l.setPadding(px(25),px(32),px(25),px(38));root.addView(l);
    text(l,22,"#12384B",true,4).setText("DataPlus    /    Foyer");
    label=text(l,13,"#08756A",true,38);
    title=text(l,27,"#12384B",true,12);
    code=text(l,25,"#00695F",true,18);code.setTypeface(Typeface.MONOSPACE,Typeface.BOLD);
    detail=text(l,17,"#3B5968",false,16);
    action=new Button(this);action.setTextColor(Color.WHITE);action.setTextSize(16);action.setAllCaps(false);
    GradientDrawable bg=new GradientDrawable();bg.setCornerRadius(px(13));bg.setColor(Color.parseColor("#08756A"));
    action.setBackground(bg);
    LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,px(56));lp.topMargin=px(24);l.addView(action,lp);
    text(l,13,"#55727F",false,34).setText("Pilote 11.3   •   Fiche fictive   •   Sans VPN");
    setContentView(root);
    String tag=getIntent().getStringExtra("dp");
    if(!(this instanceof UsbActivity)||tag==null||!tag.matches("[a-f0-9]{32}:[0-9]{4,5}:[12]")||state!=null){
      show("GESTION LOCALE","DataPlus Foyer Test","Lance le pilote depuis le PC. Après un arrêt imprévu, tu peux supprimer la clé de cette application ici.","");
      action.setText("Effacer la clé de test");action.setOnClickListener(v->erase());return;
    }
    String[] args=tag.split(":");
    if(args[2].equals("2")){begin(args);return;}
    show("ÉTAPE 1 SUR 2","Appairer ce téléphone","Avec l’accord du propriétaire, crée une clé de test sur cet appareil. Garde le câble branché. Le PC relancera cette application une fois.","");
    action.setText("Commencer le test USB");action.setOnClickListener(v->begin(args));
  }
  private void begin(String[] args){
    action.setEnabled(false);action.setVisibility(View.GONE);
    show("TEST USB","Connexion au PC…","Laisse le câble branché et garde cet écran ouvert.","");
    new Thread(()->runTest(args)).start();
  }
  private void send(BufferedWriter w,String s)throws Exception{
    w.write(s);w.write("\n");w.flush();
  }
  private String[] receive(BufferedReader r,String op,int count)throws Exception{
    StringBuilder b=new StringBuilder();
    for(int j=0;j<2049;j++){
      int v=r.read();if(v==10)return parse(b.toString(),op,count);
      check(v>=32&&v<=126);b.append((char)v);
    }
    throw new IOException();
  }
  private void runTest(String[] args){
    final boolean first=args[2].equals("1");
    boolean own=false;
    try(Socket sock=new Socket()){
      conn=sock;
      int port=Integer.parseInt(args[1]);check(port>=1024&&port<=65535);
      sock.connect(new InetSocketAddress("127.0.0.1",port),6000);
      sock.setSoTimeout(80000);sock.setTcpNoDelay(true);
      BufferedWriter w=new BufferedWriter(new OutputStreamWriter(sock.getOutputStream(),StandardCharsets.US_ASCII));
      BufferedReader r=new BufferedReader(new InputStreamReader(sock.getInputStream(),StandardCharsets.US_ASCII));
      send(w,"READY "+args[0]+" "+args[2]+" "+INSTANCE);
      String home=receive(r,"HOME",2)[1];check(home.matches("[a-f0-9]{32}"));
      stage="CLE";
      if(first){
        createKey();own=true;
        check(getSharedPreferences("pilot",0).edit().putString("home",home).commit());
      }else{
        check(home.equals(getSharedPreferences("pilot",0).getString("home",null)));
        own=true;
      }
      KeyStore ks=store();
      PrivateKey key=(PrivateKey)ks.getKey(ALIAS,null);
      check(key!=null&&key.getEncoded()==null);
      PublicKey pub=ks.getCertificate(ALIAS).getPublicKey();
      send(w,"KEY "+publicId(pub));
      if(first){
        stage="APPAIRAGE";
        String[] pair=receive(r,"PAIR",3);
        send(w,"PROOF "+sign(key,statement("pair",home,pair[1],pub,pair[2])));
        String ref=receive(r,"REF",2)[1],rep=mark(home,pair[1],pub,ref);
        show("VÉRIFICATION","Compare avec le PC","Confirme sur le PC uniquement si les deux groupes sont identiques. Garde ce repère privé.",rep.substring(0,6)+" "+rep.substring(6));
        send(w,"SHOWN");
      }
      for(int round=0;round<(first?1:2);round++){
        stage=round==1?"RETRAIT":"SIGNATURE";
        String[] login=receive(r,"LOGIN",3);
        send(w,"PROOF "+sign(key,statement("resume",home,login[1],pub,login[2])));
        if(round==1){
          receive(r,"REVOKED",1);
          stage="NETTOYAGE";
          clearKey();check(getSharedPreferences("pilot",0).edit().clear().commit());
          send(w,"CLEAN");receive(r,"DONE",1);
          show("ESSAI TERMINÉ","OK DP11-3-USB","Même clé après relance. Deux lectures confirmées. Reconnexion refusée après révocation. Clé de test supprimée.","");
          send(w,"FINAL");return;
        }
        stage="LECTURE";
        byte[] data=Base64.getDecoder().decode(receive(r,"DATA",2)[1]);
        JSONObject obj=new JSONObject(new String(data,StandardCharsets.UTF_8));
        check(data.length==146&&"Fiche du foyer".equals(obj.getString("titre"))&&"Exemple fictif".equals(obj.getString("source")));
        show(first?"PREMIÈRE LECTURE":"RECONNEXION SANS CODE",obj.getString("titre"),obj.getString("message")+"\n\n"+(first?"L’application va redémarrer. Ne touche à rien.":"Vérification de la révocation…"),"");
        send(w,"READ "+hash(data));
      }
      stage="REPRISE";
      receive(r,"RESTART",1);send(w,"WAIT");
    }catch(Exception e){
      boolean clean=false;
      if(own)try{clearKey();getSharedPreferences("pilot",0).edit().clear().commit();clean=true;}catch(Exception ignored){}
      show("ESSAI INTERROMPU","ARRET DP11-3-"+stage,clean?"Clé de test supprimée.":"Vérifie la clé de test avec le bouton ci-dessous.","");
      if(!clean)runOnUiThread(()->{action.setText("Effacer la clé de test");action.setEnabled(true);action.setVisibility(View.VISIBLE);action.setOnClickListener(v->erase());});
    }
  }
  @Override protected void onDestroy(){
    ended=true;
    if(conn!=null)try{conn.close();}catch(IOException ignored){}
    super.onDestroy();
  }
}
