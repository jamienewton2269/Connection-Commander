/* JNI adapter for one direct-only ICE agent. Callbacks never enter the JVM. */
#include <jni.h>
#include <juice/juice.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define CAPACITY 128
#define LIMIT 1200
struct event { unsigned char kind; size_t size; unsigned char data[LIMIT]; };
struct owner {
    pthread_mutex_t lock;
    juice_agent_t *agent;
    size_t first, count;
    int failed;
    struct event events[CAPACITY];
};

static struct owner *owner(jlong h) { return (struct owner *)(intptr_t)h; }
static void exception(JNIEnv *env, const char *message) {
    jclass type = (*env)->FindClass(env, "java/lang/IllegalStateException");
    if (type) (*env)->ThrowNew(env, type, message);
}
static void enqueue(struct owner *o, unsigned char kind, const void *data, size_t n) {
    pthread_mutex_lock(&o->lock);
    if (o->failed || n > LIMIT || o->count == CAPACITY) {
        o->failed = 1;
    } else {
        struct event *e = &o->events[(o->first + o->count) % CAPACITY];
        e->kind = kind;
        e->size = n;
        if (n) memcpy(e->data, data, n);
        ++o->count;
    }
    pthread_mutex_unlock(&o->lock);
}
static void state_cb(juice_agent_t *a, juice_state_t state, void *u) {
    (void)a;
    unsigned char value = (unsigned char)state;
    enqueue(u, 1, &value, 1);
}
static void candidate_cb(juice_agent_t *a, const char *s, void *u) {
    (void)a;
    enqueue(u, 2, s, strlen(s));
}
static void done_cb(juice_agent_t *a, void *u) { (void)a; enqueue(u, 3, NULL, 0); }
static void recv_cb(juice_agent_t *a, const char *data, size_t n, void *u) {
    (void)a;
    enqueue(u, 4, data, n);
}
static int healthy(JNIEnv *env, struct owner *o) {
    if (!o) { exception(env, "ICE closed"); return 0; }
    pthread_mutex_lock(&o->lock);
    int ok = !o->failed;
    pthread_mutex_unlock(&o->lock);
    if (!ok) exception(env, "ICE event queue overflow");
    return ok;
}

JNIEXPORT jlong JNICALL Java_xyz_jnsystems_commander_NativeIceAgent_nativeCreate(JNIEnv *env, jobject self, jstring bind) {
    (void)self;
    struct owner *o = calloc(1, sizeof *o);
    if (!o) { exception(env, "ICE allocation failed"); return 0; }
    if (pthread_mutex_init(&o->lock, NULL)) { free(o); exception(env, "ICE mutex failed"); return 0; }
    juice_config_t cfg = {0};
    cfg.concurrency_mode = JUICE_CONCURRENCY_MODE_THREAD;
    cfg.cb_state_changed = state_cb; cfg.cb_candidate = candidate_cb;
    cfg.cb_gathering_done = done_cb; cfg.cb_recv = recv_cb; cfg.user_ptr = o;
    /* No TURN, STUN, ICE-TCP or configurable servers at this lab stage. */
    const char *address = bind ? (*env)->GetStringUTFChars(env, bind, NULL) : NULL;
    if (bind && !address) { pthread_mutex_destroy(&o->lock); free(o); return 0; }
    cfg.bind_address = address; /* libjuice copies the address during creation. */
    o->agent = juice_create(&cfg);
    if (address) (*env)->ReleaseStringUTFChars(env, bind, address);
    if (!o->agent) {
        pthread_mutex_destroy(&o->lock); free(o); exception(env, "ICE creation failed"); return 0;
    }
    return (jlong)(intptr_t)o;
}
JNIEXPORT void JNICALL Java_xyz_jnsystems_commander_NativeIceAgent_nativeClose(JNIEnv *env, jobject self, jlong h) {
    (void)env; (void)self;
    struct owner *o = owner(h);
    if (!o) return;
    juice_destroy(o->agent);
    pthread_mutex_destroy(&o->lock);
    memset(o, 0, sizeof *o);
    free(o);
}
JNIEXPORT jint JNICALL Java_xyz_jnsystems_commander_NativeIceAgent_nativeCommand(JNIEnv *env, jobject self, jlong h, jint op, jstring text) {
    (void)self;
    struct owner *o = owner(h);
    if (!healthy(env,o)) return -1;
    if (op == 1) return juice_gather_candidates(o->agent);
    if (op == 2) return juice_set_remote_gathering_done(o->agent);
    if ((op != 3 && op != 4) || !text) return -1;
    const char *s = (*env)->GetStringUTFChars(env, text, NULL);
    if (!s) return -1;
    size_t n = strlen(s);
    int result = -1;
    if (op == 3 && n > 0 && n < JUICE_MAX_SDP_STRING_LEN)
        result = juice_set_remote_description(o->agent, s);
    if (op == 4 && n > 0 && n < JUICE_MAX_CANDIDATE_SDP_STRING_LEN)
        result = juice_add_remote_candidate(o->agent, s);
    (*env)->ReleaseStringUTFChars(env,text,s);
    return result;
}
JNIEXPORT jstring JNICALL Java_xyz_jnsystems_commander_NativeIceAgent_nativeDescription(JNIEnv *env, jobject self, jlong h) {
    (void)self;
    struct owner *o = owner(h);
    if (!healthy(env,o)) return NULL;
    char s[JUICE_MAX_SDP_STRING_LEN] = {0};
    if (juice_get_local_description(o->agent,s,sizeof s)) { exception(env,"ICE description failed"); return NULL; }
    return (*env)->NewStringUTF(env,s);
}
JNIEXPORT jint JNICALL Java_xyz_jnsystems_commander_NativeIceAgent_nativeState(JNIEnv *env, jobject self, jlong h) {
    (void)self;
    struct owner *o = owner(h);
    if (!healthy(env,o)) return -1;
    return juice_get_state(o->agent);
}
JNIEXPORT jobjectArray JNICALL Java_xyz_jnsystems_commander_NativeIceAgent_nativeSelected(JNIEnv *env, jobject self, jlong h) {
    (void)self;
    struct owner *o = owner(h);
    if (!healthy(env,o)) return NULL;
    char local[JUICE_MAX_CANDIDATE_SDP_STRING_LEN] = {0}, remote[JUICE_MAX_CANDIDATE_SDP_STRING_LEN] = {0};
    if (juice_get_selected_candidates(o->agent, local, sizeof local, remote, sizeof remote)) return NULL;
    jclass type = (*env)->FindClass(env,"java/lang/String");
    if (!type) return NULL;
    jobjectArray pair = (*env)->NewObjectArray(env,2,type,NULL);
    if (!pair) return NULL;
    jstring a = (*env)->NewStringUTF(env,local);
    if (!a) return NULL;
    jstring b = (*env)->NewStringUTF(env,remote);
    if (!b) return NULL;
    (*env)->SetObjectArrayElement(env,pair,0,a);
    (*env)->SetObjectArrayElement(env,pair,1,b);
    return pair;
}
JNIEXPORT jbyteArray JNICALL Java_xyz_jnsystems_commander_NativeIceAgent_nativePoll(JNIEnv *env, jobject self, jlong h) {
    (void)self;
    struct owner *o = owner(h);
    if (!o) { exception(env,"ICE closed"); return NULL; }
    struct event e;
    pthread_mutex_lock(&o->lock);
    if (o->failed) {
        pthread_mutex_unlock(&o->lock); exception(env,"ICE event queue overflow"); return NULL;
    }
    if (!o->count) { pthread_mutex_unlock(&o->lock); return NULL; }
    e = o->events[o->first];
    o->first = (o->first + 1) % CAPACITY; --o->count;
    pthread_mutex_unlock(&o->lock);
    jbyteArray value = (*env)->NewByteArray(env,(jsize)e.size+1);
    if (!value) return NULL;
    (*env)->SetByteArrayRegion(env,value,0,1,(const jbyte *)&e.kind);
    if (e.size) (*env)->SetByteArrayRegion(env,value,1,(jsize)e.size,(const jbyte *)e.data);
    return value;
}
JNIEXPORT jint JNICALL Java_xyz_jnsystems_commander_NativeIceAgent_nativeSend(JNIEnv *env, jobject self, jlong h, jbyteArray bytes) {
    (void)self;
    struct owner *o = owner(h);
    if (!healthy(env,o) || !bytes) return -1;
    jsize n = (*env)->GetArrayLength(env, bytes);
    if (n < 1 || n > LIMIT) return -1;
    char data[LIMIT];
    (*env)->GetByteArrayRegion(env,bytes,0,n,(jbyte *)data);
    if ((*env)->ExceptionCheck(env)) return -1;
    return juice_send(o->agent,data,(size_t)n);
}
