#include <jni.h>
#include <stdint.h>

static int32_t mix_step(int32_t acc, int32_t value) {
    return ((acc * 31) + value) ^ 0x5A3C;
}

JNIEXPORT jint JNICALL
Java_com_autoreverse_nativejni_NativeBridge_computeChecksum(
    JNIEnv *env,
    jclass clazz,
    jint a,
    jint b,
    jint c
) {
    (void)env;
    (void)clazz;
    int32_t acc = 17;
    acc = mix_step(acc, (int32_t)a);
    acc = mix_step(acc, (int32_t)b);
    acc = mix_step(acc, (int32_t)c);
    return (jint)(acc & 0x7FFFFFFF);
}

JNIEXPORT jint JNICALL
Java_com_autoreverse_nativejni_NativeBridge_transformValue(
    JNIEnv *env,
    jclass clazz,
    jint input,
    jint factor
) {
    (void)env;
    (void)clazz;
    if (factor <= 0) {
        return -1;
    }
    int32_t result = (int32_t)input * (int32_t)factor;
    if ((input & 1) == 0) {
        result += 42;
    } else {
        result -= 7;
    }
    return (jint)result;
}
