# Breez SDK Spark é uma biblioteca nativa via JNA. Mantenha as classes
# públicas do binding para o R8 não quebrar os callbacks JNI/JNA.
-keep class breez_sdk_spark.** { *; }
-dontwarn com.sun.jna.**
-dontwarn kotlinx.coroutines.**
