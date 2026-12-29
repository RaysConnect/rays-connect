package com.rays.qualification;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Random;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

public final class ProbeActivity extends Activity {
    private static final String TAG = "RaysQualProbe";
    private final ExecutorService worker = Executors.newSingleThreadExecutor();

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        final Bundle args = getIntent().getExtras() == null ? Bundle.EMPTY : getIntent().getExtras();
        worker.execute(() -> runProbes(args));
    }

    private void runProbes(Bundle args) {
        String tcpHost = args.getString("tcp_host", "");
        int tcpPort = args.getInt("tcp_port", 0);
        String tcpMode = args.getString("tcp_mode", "echo");
        String tcpRequest = args.getString("tcp_request", "rays-qualification-tcp");
        String tcpExpected = args.getString("tcp_expected", "rays-qualification-response");
        if (!tcpHost.isEmpty() && tcpPort > 0) runTcp(tcpHost, tcpPort, tcpMode, tcpRequest, tcpExpected);
        String udpHost = args.getString("udp_host", "");
        int udpPort = args.getInt("udp_port", 0);
        String udpRequest = args.getString("udp_request", "rays-qualification-udp");
        String udpExpected = args.getString("udp_expected", udpRequest);
        if (!udpHost.isEmpty() && udpPort > 0) runUdp(udpHost, udpPort, udpRequest, udpExpected);
        String dnsHost = args.getString("dns_host", "");
        if (!dnsHost.isEmpty()) runDns(dnsHost);
        String httpsUrl = args.getString("https_url", "");
        if (!httpsUrl.isEmpty()) runHttps(httpsUrl, args.getString("https_expected", ""));
        runThroughput(args);
        Log.i(TAG, "probe suite complete");
        runOnUiThread(this::finish);
    }

    private void runTcp(String host, int port, String mode, String request, String expected) {
        int received = 0;
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), 5000);
            socket.setSoTimeout(5000);
            OutputStream out = socket.getOutputStream();
            String wire = mode.equals("http")
                ? "GET " + request + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
                : request;
            byte[] sent = wire.getBytes(StandardCharsets.UTF_8);
            out.write(sent);
            out.flush();
            ByteArrayOutputStream response = new ByteArrayOutputStream();
            InputStream in = socket.getInputStream();
            byte[] buffer = new byte[4096];
            int responseLimit = mode.equals("http") ? 65536 : sent.length;
            while (response.size() < responseLimit) {
                int n = in.read(buffer, 0, Math.min(buffer.length, responseLimit - response.size()));
                if (n < 0) break;
                response.write(buffer, 0, n);
                if (!mode.equals("http") && response.size() == sent.length) break;
            }
            byte[] bytes = response.toByteArray();
            received = bytes.length;
            String text = new String(bytes, StandardCharsets.UTF_8);
            boolean pass = mode.equals("http") ? text.startsWith("HTTP/") && text.contains(expected)
                    : bytes.length == sent.length && Arrays.equals(bytes, sent);
            Log.i(TAG, "tcp " + (pass ? "PASS" : "FAIL") + " rx_bytes=" + received);
        } catch (Exception e) {
            Log.i(TAG, "tcp FAIL rx_bytes=" + received);
        }
    }

    private void runUdp(String host, int port, String request, String expected) {
        int received = 0;
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(5000);
            InetAddress address = InetAddress.getByName(host);
            byte[] sent = request.getBytes(StandardCharsets.UTF_8);
            socket.connect(address, port);
            socket.send(new DatagramPacket(sent, sent.length, address, port));
            byte[] buffer = new byte[4096];
            DatagramPacket response = new DatagramPacket(buffer, buffer.length);
            socket.receive(response);
            received = response.getLength();
            byte[] expectedBytes = expected.getBytes(StandardCharsets.UTF_8);
            byte[] receivedBytes = Arrays.copyOfRange(response.getData(), response.getOffset(), response.getOffset() + received);
            Log.i(TAG, "udp " + (Arrays.equals(receivedBytes, expectedBytes) ? "PASS" : "FAIL") + " rx_bytes=" + received);
        } catch (Exception e) {
            Log.i(TAG, "udp FAIL rx_bytes=" + received);
        }
    }

    private void runDns(String host) {
        try {
            InetAddress[] addresses = InetAddress.getAllByName(host);
            Log.i(TAG, "dns " + (addresses.length > 0 ? "PASS" : "FAIL"));
        } catch (Exception e) {
            Log.i(TAG, "dns FAIL");
        }
    }

    private void runHttps(String url, String expected) {
        javax.net.ssl.HttpsURLConnection connection = null;
        try {
            connection = (javax.net.ssl.HttpsURLConnection) new java.net.URL(url).openConnection();
            connection.setConnectTimeout(10000);
            connection.setReadTimeout(10000);
            int code = connection.getResponseCode();
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            try (InputStream in = connection.getInputStream()) {
                byte[] buffer = new byte[1024];
                int n;
                while (body.size() < 65536 && (n = in.read(buffer)) > 0) body.write(buffer, 0, Math.min(n, 65536 - body.size()));
            }
            String text = new String(body.toByteArray(), StandardCharsets.UTF_8);
            Log.i(TAG, "https " + (code == 200 && text.contains(expected) ? "PASS" : "FAIL") + " status=" + code + " expected_body=" + text.contains(expected));
        } catch (Exception e) { Log.i(TAG, "https FAIL error=" + e.getClass().getSimpleName()); }
        finally { if (connection != null) connection.disconnect(); }
    }

    private void runThroughput(Bundle args) {
        int rounds = args.getInt("throughput_rounds", 1);
        if (rounds < 1 || rounds > 12) {
            Log.i(TAG, "throughput FAIL invalid_rounds");
            return;
        }
        String downloadUrl = args.getString("download_url", "");
        String uploadUrl = args.getString("upload_url", "");
        int downloadBytes = args.getInt("download_bytes", 0);
        int uploadBytes = args.getInt("upload_bytes", 0);
        if (args.getBoolean("duplex") && !downloadUrl.isEmpty() && !uploadUrl.isEmpty()) {
            ExecutorService downloader = Executors.newSingleThreadExecutor();
            try {
                for (int round = 1; round <= rounds; round++) {
                    int currentRound = round;
                    java.util.concurrent.Future<?> download = downloader.submit(
                        () -> transfer(downloadUrl, downloadBytes, currentRound, false)
                    );
                    transfer(uploadUrl, uploadBytes, round, true);
                    download.get();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (java.util.concurrent.ExecutionException e) {
                Log.i(TAG, "throughput FAIL download_worker");
            } finally {
                downloader.shutdownNow();
            }
        } else {
            for (int round = 1; round <= rounds && !Thread.currentThread().isInterrupted(); round++) {
                if (!downloadUrl.isEmpty()) transfer(downloadUrl, downloadBytes, round, false);
                if (!uploadUrl.isEmpty()) transfer(uploadUrl, uploadBytes, round, true);
            }
        }
    }

    private void transfer(String url, int expected, int round, boolean upload) {
        String direction = upload ? "upload" : "download";
        if (expected <= 0 || expected > 16 * 1024 * 1024) {
            Log.i(TAG, direction + " FAIL invalid_size");
            return;
        }
        javax.net.ssl.HttpsURLConnection connection = null;
        int moved = 0;
        long started = System.nanoTime();
        try {
            connection = (javax.net.ssl.HttpsURLConnection) new java.net.URL(url).openConnection();
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(15000);
            connection.setReadTimeout(60000);
            connection.setRequestProperty("Accept-Encoding", "identity");
            byte[] buffer = new byte[32 * 1024];
            if (upload) {
                connection.setRequestMethod("POST");
                connection.setDoOutput(true);
                connection.setFixedLengthStreamingMode(expected);
                connection.setRequestProperty("Content-Type", "application/octet-stream");
                new Random(round).nextBytes(buffer);
                try (OutputStream out = connection.getOutputStream()) {
                    while (moved < expected) {
                        int count = Math.min(expected - moved, buffer.length);
                        out.write(buffer, 0, count);
                        moved += count;
                    }
                }
            }
            int code = connection.getResponseCode();
            long headers = System.nanoTime();
            try (InputStream in = connection.getInputStream()) {
                if (!upload) {
                    while (moved < expected) {
                        int count = in.read(buffer, 0, Math.min(expected - moved, buffer.length));
                        if (count < 0) break;
                        moved += count;
                    }
                }
            }
            long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
            long headersMs = TimeUnit.NANOSECONDS.toMillis(headers - started);
            boolean passed = code >= 200 && code < 300 && moved == expected;
            Log.i(TAG, direction + " " + (passed ? "PASS" : "FAIL") + " round=" + round
                    + " status=" + code + " bytes=" + moved + " elapsed_ms=" + elapsed
                    + " headers_ms=" + headersMs);
        } catch (Exception e) {
            long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
            Log.i(TAG, direction + " FAIL round=" + round + " bytes=" + moved + " elapsed_ms=" + elapsed
                    + " error=" + e.getClass().getSimpleName());
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    @Override protected void onDestroy() {
        worker.shutdownNow();
        try { worker.awaitTermination(1, TimeUnit.SECONDS); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        super.onDestroy();
    }
}
