/**
 @file  loss_recovery.c
 @brief Tests for enet_peer_loss_recovery on a simulated network
*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <enet/enet.h>
#include "enet_time.h"

/* ---- clock and random numbers ---- */

static enet_uint32 currentTime;

enet_uint32
enet_time_get (void)
{
    return currentTime;
}

static unsigned long long randomState;

static double
random_number (void)
{
    randomState = randomState * 6364136223846793005ULL + 1442695040888963407ULL;
    return (double) ((randomState >> 33) & 0x7FFFFFFF) / 2147483648.0;
}

/* ---- network: direction 0 is from the camera to the viewer, 1 is back ---- */

typedef struct _Datagram
{
    struct _Datagram * next;
    double arrival;
    size_t length;
    enet_uint8 data [ENET_PROTOCOL_MAXIMUM_MTU];
} Datagram;

typedef struct
{
    double kilobitsPerSecond; /* 0 drops everything */
    double delay, queueLimit, loss;
    double busyUntil;
    Datagram * first;
    unsigned long sentBytes, overflowBytes;
} Link;

static Link links [2];
static ENetAddress addresses [2];
static int dropDatagrams, delayDatagrams; /* applies to the next datagrams of direction 0 */
static double dropAbove;                  /* only count datagrams larger than this */

static void
link_send (int direction, const ENetBuffer * buffers, size_t bufferCount)
{
    Link * link = & links [direction];
    Datagram * datagram = (Datagram *) malloc (sizeof (Datagram)), ** position;
    size_t i;
    double wireLength;

    datagram -> length = 0;
    for (i = 0; i < bufferCount; ++ i)
    {
        memcpy (datagram -> data + datagram -> length, buffers [i].data, buffers [i].dataLength);
        datagram -> length += buffers [i].dataLength;
    }

    wireLength = datagram -> length + 28;
    link -> sentBytes += (unsigned long) wireLength;

    if (link -> busyUntil < currentTime)
      link -> busyUntil = currentTime;

    if (link -> kilobitsPerSecond <= 0)
    {
        free (datagram);
        return;
    }

    if (link -> busyUntil - currentTime > link -> queueLimit)
    {
        link -> overflowBytes += (unsigned long) wireLength;
        free (datagram);
        return;
    }

    link -> busyUntil += wireLength * 8 / link -> kilobitsPerSecond;
    datagram -> arrival = link -> busyUntil + link -> delay;

    if (direction == 0 && datagram -> length > dropAbove)
    {
        if (dropDatagrams > 0)
        {
            -- dropDatagrams;
            free (datagram);
            return;
        }
        if (delayDatagrams > 0)
        {
            -- delayDatagrams;
            datagram -> arrival += 2; /* two datagrams overtake it */
        }
    }

    if (random_number () < link -> loss)
    {
        free (datagram);
        return;
    }

    for (position = & link -> first; * position != NULL && (* position) -> arrival <= datagram -> arrival; position = & (* position) -> next);
    datagram -> next = * position;
    * position = datagram;
}

static ENetSocket test_socket_create (ENetSocketType type) { static int count; (void) type; return 100 + count ++ % 2; }
static int test_socket_bind (ENetSocket s, const ENetAddress * a) { (void) s; (void) a; return 0; }
static int test_socket_get_address (ENetSocket s, ENetAddress * a) { (void) s; (void) a; return -1; }
static int test_socket_wait (ENetSocket s, enet_uint32 * condition, enet_uint32 t) { (void) s; (void) t; * condition = 0; return 0; }
static int test_socket_set_option (ENetSocket s, ENetSocketOption o, int v) { (void) s; (void) o; (void) v; return 0; }
static int test_socket_get_option (ENetSocket s, ENetSocketOption o, int * v) { (void) s; (void) o; (void) v; return 0; }
static void test_socket_destroy (ENetSocket s) { (void) s; }

static int
test_socket_send (void * peer, ENetSocket s, const ENetAddress * address, const ENetBuffer * buffers, size_t bufferCount, const ENetAddress * localAddress)
{
    size_t i;
    int length = 0;

    (void) peer; (void) address; (void) localAddress;
    link_send (s - 100, buffers, bufferCount);
    for (i = 0; i < bufferCount; ++ i)
      length += (int) buffers [i].dataLength;
    return length;
}

static int
test_socket_receive (void * host, ENetSocket s, ENetAddress * address, ENetBuffer * buffers, size_t bufferCount, ENetAddress * localAddress)
{
    Link * link = & links [1 - (s - 100)];
    Datagram * datagram = link -> first;
    int length;

    (void) host; (void) bufferCount;
    if (datagram == NULL || datagram -> arrival > currentTime)
      return 0;

    link -> first = datagram -> next;
    length = (int) datagram -> length;
    memcpy (buffers -> data, datagram -> data, datagram -> length);
    * address = addresses [1 - (s - 100)];
    * localAddress = addresses [s - 100];
    free (datagram);
    return length;
}

static const ENetHostBIO testBIO =
{
    test_socket_create, test_socket_bind, test_socket_get_address, test_socket_send, test_socket_receive,
    test_socket_wait, test_socket_set_option, test_socket_get_option, test_socket_destroy
};

/* ---- a camera that sends to a viewer ---- */

enum { MAXIMUM_FRAMES = 20000, FRAME_SIZE_LIMIT = 40000 };

static ENetHost * hosts [2];
static ENetPeer * camera, * viewer;
static int cameraDisconnected, viewerDisconnected, outOfOrder, corrupted;
static enet_uint32 cameraDisconnectTime;
static int framesSent, framesReceived;
static enet_uint32 frameTime [MAXIMUM_FRAMES], lastFrameTime;
static float frameDelay [MAXIMUM_FRAMES];
static long frozenTime;

static void
start (unsigned long long seed, double kilobitsPerSecond, double delay, double queueLimit)
{
    int i;

    currentTime = 1000;
    randomState = seed * 7919 + 17;
    camera = viewer = NULL;
    cameraDisconnected = viewerDisconnected = outOfOrder = corrupted = 0;
    framesSent = framesReceived = 0;
    frozenTime = 0;
    dropDatagrams = delayDatagrams = 0;
    dropAbove = 500;

    for (i = 0; i < 2; ++ i)
    {
        memset (& links [i], 0, sizeof (Link));
        links [i].kilobitsPerSecond = kilobitsPerSecond;
        links [i].delay = delay;
        links [i].queueLimit = queueLimit;
        memset (& addresses [i], 0, sizeof (ENetAddress));
        addresses [i].host = in6addr_loopback;
        addresses [i].port = 1000 + i;
    }
    for (i = 0; i < 2; ++ i)
      hosts [i] = enet_host_create (& addresses [i], 2, 4, 0, 0, testBIO);

    viewer = enet_host_connect (hosts [1], & addresses [0], 4, 0, 0);
}

static void
stop (void)
{
    int i;

    for (i = 0; i < 2; ++ i)
    {
        enet_host_destroy (hosts [i]);
        while (links [i].first != NULL)
        {
            Datagram * datagram = links [i].first;
            links [i].first = datagram -> next;
            free (datagram);
        }
    }
}

/* One millisecond. */
static void
step (void)
{
    int i;

    ++ currentTime;
    for (i = 0; i < 2; ++ i)
    {
        ENetEvent event;

        if (currentTime % 10 != 0 && (links [1 - i].first == NULL || links [1 - i].first -> arrival > currentTime))
          continue;

        while (enet_host_service (hosts [i], & event, 0) > 0)
        switch (event.type)
        {
        case ENET_EVENT_TYPE_CONNECT:
            enet_peer_timeout (event.peer, 32, 10000, 15000);
            enet_peer_throttle_configure (event.peer, 5000, 2, 0);
            if (i == 0)
              camera = event.peer;
            break;

        case ENET_EVENT_TYPE_DISCONNECT:
            if (i == 0) { cameraDisconnected = 1; cameraDisconnectTime = currentTime; }
            else viewerDisconnected = 1;
            break;

        case ENET_EVENT_TYPE_RECEIVE:
            if (i == 1 && event.packet -> flags & ENET_PACKET_FLAG_RELIABLE)
            {
                enet_uint32 number;
                size_t k;

                memcpy (& number, event.packet -> data, sizeof (number));
                if ((int) number != framesReceived)
                  outOfOrder = 1;
                for (k = sizeof (number); k < event.packet -> dataLength; ++ k)
                  if (event.packet -> data [k] != (enet_uint8) (number + k))
                    corrupted = 1;
                if (number < MAXIMUM_FRAMES)
                  frameDelay [framesReceived ++] = (float) (currentTime - frameTime [number]);
                lastFrameTime = currentTime;
            }
            enet_packet_destroy (event.packet);
            break;

        default:
            break;
        }
    }
}

static void
run (int milliseconds)
{
    while (milliseconds -- > 0)
      step ();
}

static void
connect_hosts (int cameraRecovery, int viewerRecovery)
{
    int i;

    for (i = 0; i < 5000 && (camera == NULL || viewer -> state != ENET_PEER_STATE_CONNECTED); ++ i)
      step ();
    run (200);
    if (cameraRecovery)
      enet_peer_loss_recovery (camera, 1);
    if (viewerRecovery)
      enet_peer_loss_recovery (viewer, 1);
    /* settle the round trip time */
    for (i = 0; i < 20; ++ i)
    {
        enet_peer_ping (camera);
        run (100);
    }
    links [0].sentBytes = links [0].overflowBytes = 0;
    lastFrameTime = currentTime;
}

static void
send_frame (size_t length)
{
    static enet_uint8 data [FRAME_SIZE_LIMIT];
    enet_uint32 number = framesSent;
    ENetPacket * packet;
    size_t k;

    if (cameraDisconnected || framesSent >= MAXIMUM_FRAMES)
      return;
    memcpy (data, & number, sizeof (number));
    for (k = sizeof (number); k < length; ++ k)
      data [k] = (enet_uint8) (number + k);
    packet = enet_packet_create (data, length, ENET_PACKET_FLAG_RELIABLE);
    if (enet_peer_send (camera, 0, packet) < 0)
      enet_packet_destroy (packet);
    else
      frameTime [framesSent ++] = currentTime;
}

/* ---- an encoder that follows the backlog, as the apps do ---- */

typedef struct
{
    double kilobitsPerSecond, minimum, maximum, delivered;
    enet_uint32 lastUpdate, holdUntil, acknowledged, lowestRoundTripTime;
} Encoder;

static void
encoder_start (Encoder * encoder, double kilobitsPerSecond)
{
    memset (encoder, 0, sizeof (Encoder));
    encoder -> kilobitsPerSecond = kilobitsPerSecond;
    encoder -> delivered = kilobitsPerSecond;
    encoder -> minimum = 75;
    encoder -> maximum = 2400;
    encoder -> lastUpdate = currentTime;
    encoder -> acknowledged = camera -> reliableDataAcknowledged;
    encoder -> lowestRoundTripTime = camera -> roundTripTime;
}

static double
encoder_delay (const Encoder * encoder)
{
    return (camera -> reliableDataInQueue + camera -> reliableDataInTransit) * 8.0 / encoder -> kilobitsPerSecond - encoder -> lowestRoundTripTime;
}

static void
encoder_update (Encoder * encoder)
{
    enet_uint32 elapsed = currentTime - encoder -> lastUpdate;
    double delay;

    if (camera -> roundTripTime < encoder -> lowestRoundTripTime)
      encoder -> lowestRoundTripTime = camera -> roundTripTime;
    if (elapsed < 200)
      return;

    encoder -> delivered += 0.5 * ((camera -> reliableDataAcknowledged - encoder -> acknowledged) * 8.0 / elapsed - encoder -> delivered);
    encoder -> acknowledged = camera -> reliableDataAcknowledged;
    encoder -> lastUpdate = currentTime;

    delay = encoder_delay (encoder);
    if (delay > 250)
    {
        /* give a change time to take effect before the next one */
        if (ENET_TIME_GREATER_EQUAL (currentTime, encoder -> holdUntil) && 0.85 * encoder -> delivered < encoder -> kilobitsPerSecond)
        {
            encoder -> kilobitsPerSecond = 0.85 * encoder -> delivered;
            encoder -> holdUntil = currentTime + 300;
        }
    }
    else
    if (delay < 150)
      encoder -> kilobitsPerSecond *= 1 + 0.15 * elapsed / 1000;

    if (encoder -> kilobitsPerSecond > encoder -> maximum) encoder -> kilobitsPerSecond = encoder -> maximum;
    if (encoder -> kilobitsPerSecond < encoder -> minimum) encoder -> kilobitsPerSecond = encoder -> minimum;
}

/* ---- checks ---- */

static int failures;
static const char * testName;

#define CHECK(condition, ...) \
    do { if (! (condition)) { ++ failures; printf ("FAILED %s, line %d: %s: ", testName, __LINE__, # condition); printf (__VA_ARGS__); printf ("\n"); } } while (0)

static int
compare_delay (const void * a, const void * b)
{
    return * (const float *) a < * (const float *) b ? -1 : * (const float *) a > * (const float *) b;
}

static float
delay_percentile (double percentile)
{
    qsort (frameDelay, framesReceived, sizeof (float), compare_delay);
    return framesReceived > 0 ? frameDelay [(int) ((framesReceived - 1) * percentile)] : 1e9f;
}

static void
check_stream (void)
{
    CHECK (! outOfOrder && ! corrupted, "the data must arrive complete and in order");
}

/* ---- tests ---- */

static float
single_loss_delay (int recovery)
{
    int i;

    start (1, 10000, 50, 300);
    connect_hosts (recovery, 0);
    for (i = 0; i < 10; ++ i) { send_frame (1000); run (10); }
    dropDatagrams = 1;
    for (i = 0; i < 20; ++ i) { send_frame (1000); run (10); }
    run (1500);
    CHECK (framesReceived == 30, "%d frames", framesReceived);
    CHECK (! recovery || camera -> reliableDataLost == 1000, "%u bytes counted as lost", camera -> reliableDataLost);
    check_stream ();
    stop ();
    return delay_percentile (1);
}

static void
test_finds_a_loss_from_later_acknowledgements (void)
{
    float without = single_loss_delay (0), with = single_loss_delay (1);

    /* one way, three more packets, back, and one way again */
    CHECK (with <= 200, "%.0f ms with and %.0f ms without loss recovery", with, without);
    CHECK (with < without, "%.0f ms with and %.0f ms without loss recovery", with, without);
}

static void
test_tolerates_reordering (void)
{
    int i;

    start (1, 10000, 50, 300);
    connect_hosts (1, 0);
    for (i = 0; i < 200; ++ i)
    {
        if (i % 10 == 5) delayDatagrams = 1;
        send_frame (1000);
        if (i % 4 == 3) run (10);
    }
    run (500);
    CHECK (framesReceived == 200, "%d frames", framesReceived);
    CHECK (camera -> reliableDataLost == 0, "%u bytes sent twice", camera -> reliableDataLost);
    check_stream ();
    stop ();
}

static void
test_keeps_up_with_heavy_loss (void)
{
    int seed;

    for (seed = 1; seed <= 5; ++ seed)
    {
        int i;

        start (seed, 1500, 15, 150);
        connect_hosts (1, 0);
        links [0].loss = links [1].loss = 0.2;
        for (i = 0; i < 2400; ++ i) { send_frame (1100); run (i % 3 ? 17 : 16); }
        links [0].loss = links [1].loss = 0;
        run (1000);
        CHECK (! cameraDisconnected, "seed %d", seed);
        CHECK (framesReceived == framesSent && framesSent == 2400, "seed %d: %d of %d", seed, framesReceived, framesSent);
        CHECK (delay_percentile (0.95) < 400, "seed %d: %.0f ms", seed, delay_percentile (0.95));
        check_stream ();
        stop ();
    }
}

static void
test_does_not_burst_after_a_break (void)
{
    unsigned long before, previous;
    enet_uint32 breakTime, recovered;
    int i, mtu;

    start (1, 3000, 25, 300);
    connect_hosts (1, 1);
    mtu = camera -> mtu;
    for (i = 0; i < 300; ++ i) { send_frame (1100); run (10); }

    links [0].kilobitsPerSecond = links [1].kilobitsPerSecond = 0;
    breakTime = currentTime;
    for (i = 0; i < 300; ++ i) { send_frame (1100); run (10); }

    before = links [0].sentBytes;
    for (i = 0; i < 500; ++ i) { send_frame (1100); run (10); }
    CHECK (links [0].sentBytes - before <= 6u * 2 * (mtu + 28), "%lu bytes in the last 5 s of the break", links [0].sentBytes - before);
    CHECK (camera -> reliableDataInQueue > 65536, "%u bytes waiting", camera -> reliableDataInQueue);

    links [0].kilobitsPerSecond = links [1].kilobitsPerSecond = 3000;
    links [0].busyUntil = links [1].busyUntil = 0;
    i = framesReceived;
    while (framesReceived == i && currentTime - breakTime < 20000) step ();
    recovered = currentTime - breakTime - 8000;
    CHECK (recovered <= 1200, "first data %u ms after the break", recovered);

    /* what is sent per round trip may double, but not more */
    previous = 4 * mtu;
    for (i = 0; i < 4; ++ i)
    {
        before = links [0].sentBytes;
        run (50);
        CHECK (links [0].sentBytes - before <= 2 * previous + 2 * mtu, "%lu bytes after %lu", links [0].sentBytes - before, previous);
        previous = links [0].sentBytes - before > previous ? links [0].sentBytes - before : previous;
    }
    run (20000);
    CHECK (! cameraDisconnected && ! viewerDisconnected, "the connection must survive");
    CHECK (framesReceived == framesSent, "%d of %d", framesReceived, framesSent);
    check_stream ();
    stop ();
}

static void
test_disconnects_a_silent_peer (void)
{
    enet_uint32 silentTime;

    start (1, 3000, 25, 300);
    connect_hosts (1, 0);
    send_frame (1000);
    run (500);
    links [1].kilobitsPerSecond = 0;
    silentTime = currentTime;
    send_frame (1000);
    run (20000);
    CHECK (cameraDisconnected, "the peer never answered");
    CHECK (cameraDisconnectTime - silentTime >= 15000 && cameraDisconnectTime - silentTime < 15200, "after %u ms", cameraDisconnectTime - silentTime);
    stop ();
}

static void
test_finishes_a_delayed_disconnect (void)
{
    int i;

    start (3, 3000, 25, 300);
    connect_hosts (1, 0);
    links [0].loss = links [1].loss = 0.2;
    for (i = 0; i < 100; ++ i) send_frame (1000);
    enet_peer_disconnect_later (camera, 0);
    run (20000);
    CHECK (framesReceived == 100, "%d frames", framesReceived);
    CHECK (cameraDisconnected && viewerDisconnected, "both sides must disconnect");
    check_stream ();
    stop ();
}

static void
test_is_off_by_default (void)
{
    start (1, 3000, 25, 300);
    connect_hosts (0, 0);
    CHECK (camera -> lossRecovery == 0 && viewer -> lossRecovery == 0, "must be enabled explicitly");
    enet_peer_loss_recovery (camera, 1);
    enet_peer_reset (camera);
    CHECK (camera -> lossRecovery == 0, "a reused peer must start with the default");
    stop ();
}

/* Video at 30 frames per second. Returns the share of time without a new frame for more than 500 ms. */
static double
stream_video (int seconds, double startKilobits, void (* network) (int second))
{
    Encoder encoder;
    int millisecond, skipped = 0;

    encoder_start (& encoder, startKilobits);
    for (millisecond = 0; millisecond < seconds * 1000 && ! cameraDisconnected && ! viewerDisconnected; ++ millisecond)
    {
        if (network != NULL && millisecond % 1000 == 0)
          network (millisecond / 1000);
        encoder_update (& encoder);
        if (millisecond % 100 % 33 == 0 && millisecond % 100 < 99)
        {
            if (encoder_delay (& encoder) > 400)
              ++ skipped;
            else
            {
                size_t length = (size_t) (encoder.kilobitsPerSecond * 125 / 30 * (0.7 + 0.6 * random_number ()));
                send_frame (length < 64 ? 64 : length > FRAME_SIZE_LIMIT ? FRAME_SIZE_LIMIT : length);
            }
        }
        step ();
        if (currentTime - lastFrameTime > 500)
          ++ frozenTime;
    }
    return (double) frozenTime / (seconds * 1000);
}

static void
bandwidth_drop (int second)
{
    links [0].kilobitsPerSecond = second >= 20 && second < 40 ? 600 : 3000;
}

static void
test_video_survives_a_bandwidth_drop (void)
{
    static const double queues [] = { 100, 300, 1000 };
    int seed, queue;

    for (queue = 0; queue < 3; ++ queue)
    for (seed = 1; seed <= 5; ++ seed)
    {
        double frozen;

        start (seed, 3000, 25, queues [queue]);
        connect_hosts (1, 0);
        links [0].loss = links [1].loss = 0.002;
        frozen = stream_video (60, 1500, bandwidth_drop);
        CHECK (! cameraDisconnected && ! viewerDisconnected, "queue %.0f ms, seed %d", queues [queue], seed);
        CHECK (frozen < 0.06, "queue %.0f ms, seed %d: frozen for %.1f %%", queues [queue], seed, 100 * frozen);
        if (getenv ("ENET_TEST_VERBOSE"))
          printf ("  drop, queue %4.0f ms, seed %d: frozen %4.1f %%, 95 %% of frames within %5.0f ms, queue overflow %4.1f %%, %lu kbit/s\n",
                  queues [queue], seed, 100 * frozen, delay_percentile (0.95), 100.0 * links [0].overflowBytes / links [0].sentBytes, links [0].sentBytes / 7500);
        check_stream ();
        stop ();
    }
}

static void
test_video_survives_loss (void)
{
    static const double losses [] = { 0.005, 0.05, 0.1 };
    int seed, loss;

    for (loss = 0; loss < 3; ++ loss)
    for (seed = 1; seed <= 5; ++ seed)
    {
        double frozen;

        start (seed, 3000, 25, 300);
        connect_hosts (1, 0);
        links [0].loss = links [1].loss = losses [loss];
        frozen = stream_video (60, 300, NULL);
        CHECK (! cameraDisconnected && ! viewerDisconnected, "loss %.3f, seed %d", losses [loss], seed);
        CHECK (frozen < 0.01, "loss %.3f, seed %d: frozen for %.1f %%", losses [loss], seed, 100 * frozen);
        if (getenv ("ENET_TEST_VERBOSE"))
          printf ("  loss %4.1f %%, seed %d: frozen %4.1f %%, 95 %% of frames within %5.0f ms, %lu kbit/s\n",
                  100 * losses [loss], seed, 100 * frozen, delay_percentile (0.95), links [0].sentBytes / 7500);
        check_stream ();
        stop ();
    }
}

int
main (void)
{
    static const struct { const char * name; void (* function) (void); } tests [] =
    {
        { "is off by default", test_is_off_by_default },
        { "finds a loss from later acknowledgements", test_finds_a_loss_from_later_acknowledgements },
        { "tolerates reordering", test_tolerates_reordering },
        { "keeps up with heavy loss", test_keeps_up_with_heavy_loss },
        { "does not burst after a break", test_does_not_burst_after_a_break },
        { "disconnects a silent peer", test_disconnects_a_silent_peer },
        { "finishes a delayed disconnect", test_finishes_a_delayed_disconnect },
        { "video survives a bandwidth drop", test_video_survives_a_bandwidth_drop },
        { "video survives loss", test_video_survives_loss },
    };
    size_t i;

    for (i = 0; i < sizeof (tests) / sizeof (tests [0]); ++ i)
    {
        int before = failures;

        testName = tests [i].name;
        tests [i].function ();
        printf ("%s %s\n", failures == before ? "ok    " : "FAILED", testName);
    }
    return failures > 0;
}
