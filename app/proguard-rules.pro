-keep class com.mypublicwifi.rust.RustBridge { *; }
-keepclassmembers class android.net.VpnService {
    public boolean protect(int);
}
