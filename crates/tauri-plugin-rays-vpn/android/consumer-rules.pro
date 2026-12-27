# Rust exports JNI symbols using this class and these method names. R8 must
# preserve them in optimized APKs or VPN startup fails with UnsatisfiedLinkError.
-keep class com.rays.connect.vpn.NativeBridge {
    *;
}
