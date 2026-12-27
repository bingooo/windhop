//go:build android

package main

/*
#include <jni.h>
#include <stdlib.h>

extern char* tsnet_start(char* controlURL, char* authKey, char* hostname, char* stateDir);
extern void tsnet_stop(void);
extern char* tsnet_status_json(void);
extern void tsnet_update_interfaces(char* ifacesJSON);
extern void tsnet_on_network_changed(void);
extern void tsnet_free_string(char* s);

static jstring cstr_to_jstring_and_free(JNIEnv* env, char* cstr) {
    if (cstr == NULL) {
        return (*env)->NewStringUTF(env, "");
    }
    jstring js = (*env)->NewStringUTF(env, cstr);
    tsnet_free_string(cstr);
    return js;
}

JNIEXPORT jstring JNICALL
Java_com_windhop_android_WindhopTailscale_nativeStart(
    JNIEnv* env, jclass clazz,
    jstring jControlUrl, jstring jAuthKey, jstring jHostname, jstring jStateDir
) {
    (void)clazz;
    const char* cControl = jControlUrl ? (*env)->GetStringUTFChars(env, jControlUrl, NULL) : "";
    const char* cAuth = jAuthKey ? (*env)->GetStringUTFChars(env, jAuthKey, NULL) : "";
    const char* cHost = jHostname ? (*env)->GetStringUTFChars(env, jHostname, NULL) : "";
    const char* cDir = jStateDir ? (*env)->GetStringUTFChars(env, jStateDir, NULL) : "";

    char* res = tsnet_start((char*)cControl, (char*)cAuth, (char*)cHost, (char*)cDir);

    if (jControlUrl && cControl) (*env)->ReleaseStringUTFChars(env, jControlUrl, cControl);
    if (jAuthKey && cAuth) (*env)->ReleaseStringUTFChars(env, jAuthKey, cAuth);
    if (jHostname && cHost) (*env)->ReleaseStringUTFChars(env, jHostname, cHost);
    if (jStateDir && cDir) (*env)->ReleaseStringUTFChars(env, jStateDir, cDir);

    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT void JNICALL
Java_com_windhop_android_WindhopTailscale_nativeStop(JNIEnv* env, jclass clazz) {
    (void)env;
    (void)clazz;
    tsnet_stop();
}

JNIEXPORT jstring JNICALL
Java_com_windhop_android_WindhopTailscale_nativeStatusJson(JNIEnv* env, jclass clazz) {
    (void)clazz;
    return cstr_to_jstring_and_free(env, tsnet_status_json());
}

JNIEXPORT void JNICALL
Java_com_windhop_android_WindhopTailscale_nativeUpdateInterfaces(
    JNIEnv* env, jclass clazz, jstring jIfaces
) {
    (void)clazz;
    if (!jIfaces) return;
    const char* cIfaces = (*env)->GetStringUTFChars(env, jIfaces, NULL);
    if (cIfaces) {
        tsnet_update_interfaces((char*)cIfaces);
        (*env)->ReleaseStringUTFChars(env, jIfaces, cIfaces);
    }
}

JNIEXPORT void JNICALL
Java_com_windhop_android_WindhopTailscale_nativeOnNetworkChanged(JNIEnv* env, jclass clazz) {
    (void)env;
    (void)clazz;
    tsnet_on_network_changed();
}
*/
import "C"
