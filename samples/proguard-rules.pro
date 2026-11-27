# R8 / ProGuard rules sample
-keepattributes *Annotation*,Signature,InnerClasses
-keep class com.example.shopapp.model.** { *; }
-dontwarn okhttp3.**
-dontobfuscate
