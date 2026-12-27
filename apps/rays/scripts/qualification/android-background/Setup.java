package com.rays.qsqualification;
import android.app.Instrumentation;
import android.content.Context;
import android.os.Bundle;
import java.io.*;
import org.json.JSONObject;
public class Setup extends Instrumentation {
    private Bundle args;
    public void onCreate(Bundle args) { this.args=args; start(); }
    public void onStart() {
        Bundle result=new Bundle();
        try {
            Context target=getTargetContext();
            File root=target.getDataDir();
            if ("background".equals(args.getString("test"))) {
                background(target, result); finish(-1,result); return;
            }
            if(args.getString("mode")!=null) {
                File dir=new File(root,"client-settings"); dir.mkdirs(); dir.setReadable(false,false);dir.setExecutable(false,false);dir.setReadable(true,true);dir.setExecutable(true,true);
                JSONObject prefs=new JSONObject(); prefs.put("mode",args.getString("mode"));prefs.put("routingRules",new JSONObject("{\"bypass\":[]}"));prefs.put("applicationPolicy","all");prefs.put("applications",new org.json.JSONArray());
                File file=new File(dir,"preferences.json");try(FileOutputStream out=new FileOutputStream(file)){out.write(prefs.toString().getBytes("UTF-8"));}file.setReadable(false,false);file.setWritable(false,false);file.setReadable(true,true);file.setWritable(true,true);
            }
            if(Boolean.parseBoolean(args.getString("profile"))) {
                File dir=new File(root,"enrolled-client");dir.mkdirs(); dir.setReadable(false,false);dir.setExecutable(false,false);dir.setReadable(true,true);dir.setExecutable(true,true);
                File file=new File(dir,"profile.json");try(InputStream in=getContext().getAssets().open("profile.json");FileOutputStream out=new FileOutputStream(file)){byte[] bytes=new byte[8192];int n;while((n=in.read(bytes))>0)out.write(bytes,0,n);}
                file.setReadable(false,false);file.setWritable(false,false);file.setReadable(true,true);file.setWritable(true,true);
            }
            result.putString("result","Private fixture configured");finish(-1,result);
        }catch(Throwable e){result.putString("error",e.toString());finish(0,result);}
    }
    private JSONObject call(String method) throws Exception {
        Bundle response=getTargetContext().getContentResolver().call(android.net.Uri.parse("content://com.rays.connect.connection"),method,null,null);
        return new JSONObject(response.getString("status"));
    }
    private String state() throws Exception {return call("status").getString("state");}
    private void waitState(String expected) throws Exception {
        long deadline=System.currentTimeMillis()+65000;
        while(System.currentTimeMillis()<deadline){JSONObject response=call("status");String state=response.getString("state");if(expected.equals(state))return;if("failed".equals(state))throw new Exception("Native service failed: "+response.optString("error"));Thread.sleep(100);}
        throw new Exception("Timed out waiting for "+expected+"; got "+state());
    }
    private void startService(Context target) throws Exception {call("start");waitState("running");}
    private void stopService(Context target) throws Exception {
        call("stop");waitState("stopped");Thread.sleep(500);
        try(java.net.Socket socket=new java.net.Socket()){socket.connect(new java.net.InetSocketAddress("127.0.0.1",1080),1000);throw new Exception("SOCKS listener leaked after Disconnect");}catch(java.net.ConnectException expected){}
    }
    private void socksCheck() throws Exception {
        java.net.Proxy proxy=new java.net.Proxy(java.net.Proxy.Type.SOCKS,new java.net.InetSocketAddress("127.0.0.1",1080));
        try(java.net.Socket socket=new java.net.Socket(proxy)) {
            socket.connect(java.net.InetSocketAddress.createUnresolved("api.ipify.org",443),15000);socket.setSoTimeout(15000);
            try(javax.net.ssl.SSLSocket tls=(javax.net.ssl.SSLSocket)((javax.net.ssl.SSLSocketFactory)javax.net.ssl.SSLSocketFactory.getDefault()).createSocket(socket,"api.ipify.org",443,true)) {
                tls.startHandshake();tls.getOutputStream().write("GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n".getBytes("UTF-8"));
                ByteArrayOutputStream out=new ByteArrayOutputStream();byte[] bytes=new byte[4096];int n;while((n=tls.getInputStream().read(bytes))>0)out.write(bytes,0,n);
                String response=out.toString("UTF-8");if(!response.startsWith("HTTP/1.1 200")||(!args.getString("expectedExit", "").isEmpty()&&!response.contains(args.getString("expectedExit"))))throw new Exception("SOCKS response was not the expected exit");
            }
        }
    }
    private void background(Context target, Bundle result) throws Exception {
        startService(target);socksCheck();
        android.content.Intent launch=target.getPackageManager().getLaunchIntentForPackage(target.getPackageName());
        target.startActivity(launch);
        Thread.sleep(2000);
        android.app.ActivityManager manager=(android.app.ActivityManager)target.getSystemService(Context.ACTIVITY_SERVICE);
        for(android.app.ActivityManager.AppTask task:manager.getAppTasks())task.finishAndRemoveTask();
        Thread.sleep(2000);socksCheck();
        result.putString("windowRemoved","service and traffic remained active");
        stopService(target);Thread.sleep(2500);if(!"stopped".equals(state()))throw new Exception("Explicit stop restarted itself");
        result.putString("explicitStop","service stopped, listener closed, no restart");
        for(int i=0;i<3;i++){startService(target);socksCheck();stopService(target);}
        result.putString("restartCycles","3 passed without reopening the app");
        for(int i=0;i<5;i++){call("start");call("stop");waitState("stopped");}
        result.putString("cancelCycles","5 immediate start/stop cycles passed");
        result.putString("result","PASS");
    }

}
