/* Disposable runtime fixture; no directory, STUN, TURN or real application data. */
#define _POSIX_C_SOURCE 200809L
#include <juice/juice.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define PAYLOAD 1200
struct endpoint {
    atomic_int gathered, received, bad;
    unsigned char expected[PAYLOAD];
};

static void gathering_done(juice_agent_t *agent, void *user) {
    (void)agent;
    struct endpoint *e = user;
    atomic_store(&e->gathered, 1);
}
static void receive(juice_agent_t *agent, const char *data, size_t size, void *user) {
    (void)agent;
    struct endpoint *e = user;
    if (size != PAYLOAD || memcmp(data, e->expected, PAYLOAD) != 0)
        atomic_store(&e->bad, 1);
    else
        atomic_fetch_add(&e->received, 1);
}
static void delay(void) {
    struct timespec t = {0, 20000000};
    nanosleep(&t, NULL);
}
static int direct(const char *candidate) {
    char foundation[96], transport[16], address[64], label[8], kind[16];
    unsigned component, priority, port;
    return sscanf(candidate, "%95s %u %15s %u %63s %u %7s %15s",
                  foundation, &component, transport, &priority, address,
                  &port, label, kind) == 8 &&
           (!strncmp(foundation,"candidate:",10) || !strncmp(foundation,"a=candidate:",12)) &&
           component == 1 && port >= 1 && port <= 65535 &&
           !strcasecmp(transport, "udp") && !strcmp(label, "typ") &&
           (!strcmp(kind, "host") || !strcmp(kind, "prflx"));
}
static int selected_direct(juice_agent_t *agent) {
    char local[JUICE_MAX_CANDIDATE_SDP_STRING_LEN] = {0};
    char remote[JUICE_MAX_CANDIDATE_SDP_STRING_LEN] = {0};
    return juice_get_selected_candidates(agent, local, sizeof local, remote, sizeof remote) == 0 &&
           direct(local) && direct(remote);
}
static int connected(juice_agent_t *agent) {
    juice_state_t state = juice_get_state(agent);
    return state == JUICE_STATE_CONNECTED || state == JUICE_STATE_COMPLETED;
}
int main(int argc, char **argv) {
    if (argc > 2) return 2;
    const char *bind_address = argc == 2 ? argv[1] : NULL;
    struct endpoint e[2] = {0};
    juice_agent_t *a[2] = {NULL, NULL};
    char sdp[2][JUICE_MAX_SDP_STRING_LEN];
    int status = 1;
    const char *stage = "create";
    juice_set_log_level(JUICE_LOG_LEVEL_ERROR);
    for (unsigned i=0; i<2; ++i) {
        atomic_init(&e[i].gathered, 0);
        atomic_init(&e[i].received, 0);
        atomic_init(&e[i].bad, 0);
        for (unsigned j=0; j<PAYLOAD; ++j)
            e[i].expected[j] = (unsigned char)((j + i * 113) % 251);
        juice_config_t config = {0};
        config.bind_address = bind_address;
        config.concurrency_mode = JUICE_CONCURRENCY_MODE_THREAD;
        config.cb_gathering_done = gathering_done;
        config.cb_recv = receive;
        config.user_ptr = &e[i];
        a[i] = juice_create(&config);
        if (!a[i]) goto cleanup;
    }
    stage = "gather";
    if (juice_gather_candidates(a[0]) || juice_gather_candidates(a[1])) goto cleanup;
    for (int i=0; i<500 && (!atomic_load(&e[0].gathered) || !atomic_load(&e[1].gathered)); ++i)
        delay();
    if (!atomic_load(&e[0].gathered) || !atomic_load(&e[1].gathered)) goto cleanup;

    stage = "exchange locally generated descriptions";
    for (unsigned i=0; i<2; ++i)
        if (juice_get_local_description(a[i], sdp[i], sizeof sdp[i])) goto cleanup;
    for (unsigned i=0; i<2; ++i)
        if (juice_set_remote_description(a[i], sdp[1-i]) ||
            juice_set_remote_gathering_done(a[i])) goto cleanup;
    stage = "direct candidate pair";
    for (int i=0; i<750 && (!connected(a[0]) || !connected(a[1])); ++i) delay();
    if (!connected(a[0]) || !connected(a[1])) {
        fprintf(stderr, "ICE states: %d,%d\n", juice_get_state(a[0]), juice_get_state(a[1]));
        goto cleanup;
    }
    stage = "selected pair direct validation";
    if (!selected_direct(a[0]) || !selected_direct(a[1])) goto cleanup;

    stage = "bidirectional exact datagrams";
    for (unsigned i=0; i<2; ++i)
        if (juice_send(a[i], (const char *)e[1-i].expected, PAYLOAD)) goto cleanup;
    for (int i=0; i<250 && (!atomic_load(&e[0].received) || !atomic_load(&e[1].received)); ++i) delay();
    if (atomic_load(&e[0].received) != 1 || atomic_load(&e[1].received) != 1 ||
        atomic_load(&e[0].bad) || atomic_load(&e[1].bad)) goto cleanup;
    if (!selected_direct(a[0]) || !selected_direct(a[1])) goto cleanup;
    status = 0;
cleanup:
    for (unsigned i=0; i<2; ++i)
        if (a[i]) juice_destroy(a[i]);
    if (status) fprintf(stderr, "FAIL: %s\n", stage);
    else puts("PASS: native direct ICE, exact 1200-byte UDP each direction, both agents destroyed");
    return status;
}
