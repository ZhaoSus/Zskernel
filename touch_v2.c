#define pr_fmt(fmt) KBUILD_MODNAME ": touch-v2: " fmt

#include <linux/atomic.h>
#include <linux/errno.h>
#include <linux/hrtimer.h>
#include <linux/input.h>
#include <linux/input/mt.h>
#include <linux/irqflags.h>
#include <linux/ktime.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/random.h>
#include <linux/sched.h>
#include <linux/smp.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>
#include <linux/version.h>

#include "abi.h"
#include "touch_v2.h"
#include "dfm_log.h"

/*
 * Touch Aim V2: synthetic multi-touch is queued by the kernel aim thread (or
 * by an ioctl client) and spliced into the real touchscreen stream before its
 * next SYN_REPORT.  The read-proxy backend in touch.c remains independent.
 *
 * S-grade backend (wire-compatible with existing V2 callers):
 *  - the MT protocol is capability driven: optional TOOL_TYPE, PRESSURE,
 *    TOUCH_MAJOR and TOUCH_MINOR axes are only emitted when the bound panel
 *    actually advertises them, and every frame carries the full axis set;
 *  - each press gets a fresh tracking id from a randomized sequence instead
 *    of the fixed 666+slot range, and input.c filters our frames by the
 *    explicit in-flight flag rather than by tracking-id magic numbers;
 *  - the requested aim slot is a logical slot.  A free physical slot is picked
 *    at press time, avoiding real contacts and moving away if a real finger
 *    later takes the slot; up events are only ever sent for synthetic
 *    contacts that we actually announced, never for real slots;
 *  - pressure/area follow a ramp during touchdown and a bounded random walk
 *    around the mean of real values learned from this panel;
 *  - event-pool overflow deliberately lifts already-announced synthetic
 *    contacts instead of silently discarding a batch and leaving stuck
 *    fingers behind;
 *  - upstream PR #1 validation/calibration are layered on top: MT axes are
 *    clamped to the bound input_dev, optional contact axes follow a rolling
 *    window of observed hardware samples, tracking ids stay clear of observed
 *    hardware ids, and queued frames are drained from a snapshot with the
 *    pool lock released.
 */
#define TOUCH_V2_MAX_SLOTS  10
#define TOUCH_V2_MAX_EVENTS 2048
/* Tracking ids 666..675 were the legacy fixed ids; never reuse them. */
#define TOUCH_V2_TRACKING_BASE 666
#define TOUCH_V2_TRACKING_SPAN 65534U
#define TOUCH_V2_SAMPLE_RING 16U

struct touch_v2_cached_event {
    unsigned int type;
    unsigned int code;
    int value;
    int slot; /* physical MT slot this event belongs to */
};

struct touch_v2_axis {
    bool present;
    int minimum;
    int maximum;
};

struct touch_v2_stat {
    s64 sum;
    unsigned int count;
};

struct touch_v2_axis_ring {
    int samples[TOUCH_V2_SAMPLE_RING];
    unsigned int write_idx;
    unsigned int count;
    unsigned int read_idx;
};

struct touch_v2_contact {
    int tracking_id;
    int x;
    int y;
    unsigned int age;
    int pressure_bias;
    int major_bias;
    int minor_bias;
};

static DEFINE_SPINLOCK(g_touch_v2_pool_lock);
static struct touch_v2_cached_event
    g_touch_v2_events[TOUCH_V2_MAX_EVENTS];
/* Snapshot copied out under the pool lock before input_event() replay. */
static struct touch_v2_cached_event
    g_touch_v2_drain_events[TOUCH_V2_MAX_EVENTS];
static unsigned int g_touch_v2_event_count;
/* Set while replaying a snapshot if a real finger claims a physical slot, so
 * the remaining synthetic events for that slot are skipped. */
static bool g_touch_v2_drain_cancel[TOUCH_V2_MAX_SLOTS];

/*
 * Paced V2 mailbox.  aim.c runs at its own sampling rate, which is not the
 * touch panel's frame clock.  Instead of injecting one synthetic frame per
 * aim tick (and another whenever a real SYN happens to arrive), keep only the
 * newest requested finger state here and materialise it on a timer paced by
 * the cadence learned from real SYN_REPORT frames.  The timer touches only
 * the cached panel and never reads or writes game memory.
 */
static struct hrtimer g_touch_v2_pace_timer;
static bool g_touch_v2_pace_timer_initialized;
static bool g_touch_v2_pace_armed;
static bool g_touch_v2_pace_down;
static int g_touch_v2_pace_slot;
static int g_touch_v2_pace_x;
static int g_touch_v2_pace_y;
static bool g_touch_v2_frame_seen;
static ktime_t g_touch_v2_frame_last;
static u64 g_touch_v2_frame_period_ns = 8ULL * NSEC_PER_MSEC;

static enum hrtimer_restart touch_v2_pace_fn(struct hrtimer *timer);

/* Logical (caller) slot -> physical MT slot, and the reverse owner. */
static int g_touch_v2_map[TOUCH_V2_MAX_SLOTS];
static int g_touch_v2_owner[TOUCH_V2_MAX_SLOTS];
static struct touch_v2_contact g_touch_v2_contact[TOUCH_V2_MAX_SLOTS];
/* True while the input core holds one of our synthetic contacts in this slot. */
static bool g_touch_v2_panel_down[TOUCH_V2_MAX_SLOTS];

/* Real contacts observed on the bound touchscreen. */
static bool g_touch_v2_real_down[TOUCH_V2_MAX_SLOTS];
static int g_touch_v2_real_tid[TOUCH_V2_MAX_SLOTS];

static DEFINE_MUTEX(g_touch_v2_init_lock);
static atomic_t g_touch_v2_draining = ATOMIC_INIT(0);
/* CPU currently emitting cached events; only that CPU's recursive
 * input_event calls are synthetic.  A real touch arriving on another CPU
 * during kick() must still be observed so we never overwrite its slot. */
static int g_touch_v2_emit_cpu = -1;
static struct kprobe g_touch_v2_input_event_kp;
static struct kprobe g_touch_v2_input_inject_event_kp;
static bool g_touch_v2_input_event_registered;
static bool g_touch_v2_input_inject_event_registered;
static bool g_touch_v2_state_initialized;

/* aim.c's kthread may tick before userspace sends TOUCH_IOC_INIT_V2. */
static bool g_touch_v2_initialized;

/* Bound touchscreen device and its cached capabilities. */
static struct input_dev *g_touch_v2_panel_dev;
static int g_touch_v2_real_slot;
#define TOUCH_V2_RETIRED_MAX 4
static struct input_dev *g_touch_v2_retired[TOUCH_V2_RETIRED_MAX];
static int g_touch_v2_retired_count;
static struct work_struct g_touch_v2_put_work;
static bool g_touch_v2_work_initialized;
static int g_touch_v2_panel_x_min;
static int g_touch_v2_panel_x_max;
static int g_touch_v2_panel_y_min;
static int g_touch_v2_panel_y_max;
static int g_touch_v2_panel_max_slots = TOUCH_V2_MAX_SLOTS;
static bool g_touch_v2_panel_ready;
static bool g_touch_v2_report_tool_type;
static bool g_touch_v2_btn_supported;
static bool g_touch_v2_real_btn_down;
static bool g_touch_v2_btn_owned;
static struct touch_v2_axis g_touch_v2_ax_pressure;
static struct touch_v2_axis g_touch_v2_ax_major;
static struct touch_v2_axis g_touch_v2_ax_minor;
static struct touch_v2_stat g_touch_v2_stat_pressure;
static struct touch_v2_stat g_touch_v2_stat_major;
static struct touch_v2_stat g_touch_v2_stat_minor;
static struct touch_v2_axis_ring g_touch_v2_pressure_ring;
static struct touch_v2_axis_ring g_touch_v2_major_ring;
static struct touch_v2_axis_ring g_touch_v2_minor_ring;
static u32 g_touch_v2_rng_state;
static int g_touch_v2_next_tid;

static bool touch_v2_is_touchscreen(struct input_dev *dev)
{
    if (!dev)
        return false;

    /* MT axes only: some vendor touch drivers do not report
     * EV_KEY/BTN_TOUCH/BTN_TOOL_FINGER.  ABS_MT_SLOT stays mandatory because
     * injection isolates itself in a virtual slot. */
    return test_bit(EV_ABS, dev->evbit) &&
           test_bit(ABS_MT_SLOT, dev->absbit) &&
           test_bit(ABS_MT_TRACKING_ID, dev->absbit) &&
           test_bit(ABS_MT_POSITION_X, dev->absbit) &&
           test_bit(ABS_MT_POSITION_Y, dev->absbit);
}

/* Read-only visibility for the kinput probe (input.c): every event emitted by
 * touch_v2 while this is non-zero is synthetic and must not move the menu. */
bool touch_v2_is_injecting(void)
{
    return atomic_read(&g_touch_v2_draining) != 0 &&
           READ_ONCE(g_touch_v2_emit_cpu) == raw_smp_processor_id();
}

static u32 touch_v2_rng_locked(void)
{
    u32 x = g_touch_v2_rng_state;

    if (!x)
        x = 0x6d2b79f5U;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    if (!x)
        x = 0xa341316cU;
    g_touch_v2_rng_state = x;
    return x;
}

static int touch_v2_rand_range_locked(int low, int high)
{
    u32 span;

    if (high <= low)
        return low;
    span = (u32)(high - low + 1);
    return low + (int)(touch_v2_rng_locked() % span);
}

static void touch_v2_reset_slots_locked(void)
{
    int i;

    g_touch_v2_event_count = 0;
    memset(g_touch_v2_drain_cancel, 0, sizeof(g_touch_v2_drain_cancel));
    g_touch_v2_pace_down = false;
    for (i = 0; i < TOUCH_V2_MAX_SLOTS; ++i) {
        g_touch_v2_map[i] = -1;
        g_touch_v2_owner[i] = -1;
        memset(&g_touch_v2_contact[i], 0, sizeof(g_touch_v2_contact[i]));
        g_touch_v2_panel_down[i] = false;
        g_touch_v2_real_down[i] = false;
        g_touch_v2_real_tid[i] = -1;
    }
    g_touch_v2_real_slot = 0;
    g_touch_v2_real_btn_down = false;
    g_touch_v2_btn_owned = false;
}

static void touch_v2_reset_axis(struct input_dev *dev, unsigned int axis,
                                struct touch_v2_axis *out)
{
    memset(out, 0, sizeof(*out));
    if (!dev->absinfo || !test_bit(axis, dev->absbit))
        return;
    if (dev->absinfo[axis].maximum <= dev->absinfo[axis].minimum)
        return;
    out->present = true;
    out->minimum = dev->absinfo[axis].minimum;
    out->maximum = dev->absinfo[axis].maximum;
}

static int touch_v2_max_hw_slots_locked(void)
{
    int max_slots = g_touch_v2_panel_max_slots;

    if (max_slots <= 0 || max_slots > TOUCH_V2_MAX_SLOTS)
        max_slots = TOUCH_V2_MAX_SLOTS;
    return max_slots;
}

/* Clamp a value to the range advertised by the bound input_dev. */
static int touch_v2_clamp_axis(struct input_dev *dev, unsigned int code,
                               int fallback)
{
    int lo, hi;

    if (!dev || !dev->absinfo)
        return fallback;
    lo = input_abs_get_min(dev, code);
    hi = input_abs_get_max(dev, code);
    if (hi <= lo)
        return fallback;
    if (fallback < lo)
        return lo;
    if (fallback > hi)
        return hi;
    return fallback;
}

/* Default contact axis from the hardware range: a fraction of the advertised
 * span, guaranteed strictly above the minimum when the range allows it. */
static int touch_v2_default_axis(struct input_dev *dev, unsigned int code,
                                 int numerator, int denominator)
{
    int lo, hi;
    s64 span, val;

    if (!dev || !dev->absinfo)
        return 16;
    lo = input_abs_get_min(dev, code);
    hi = input_abs_get_max(dev, code);
    if (hi <= lo)
        return lo > 0 ? lo : 16;
    span = (s64)hi - lo;
    val = (s64)lo + (span * numerator) / denominator;
    if (val <= lo)
        val = (s64)lo + 1;
    if (val > hi)
        val = hi;
    return (int)val;
}

static void touch_v2_reset_axis_rings_locked(void)
{
    memset(&g_touch_v2_pressure_ring, 0, sizeof(g_touch_v2_pressure_ring));
    memset(&g_touch_v2_major_ring, 0, sizeof(g_touch_v2_major_ring));
    memset(&g_touch_v2_minor_ring, 0, sizeof(g_touch_v2_minor_ring));
}

static void touch_v2_record_ring(struct touch_v2_axis_ring *ring, int value)
{
    unsigned int idx;

    if (value <= 0)
        return;
    idx = READ_ONCE(ring->write_idx) % TOUCH_V2_SAMPLE_RING;
    WRITE_ONCE(ring->samples[idx], value);
    WRITE_ONCE(ring->write_idx, idx + 1U);
    if (READ_ONCE(ring->count) < TOUCH_V2_SAMPLE_RING)
        WRITE_ONCE(ring->count, READ_ONCE(ring->count) + 1U);
}

/* Round-robin over the rolling window of real hardware samples; fall back to
 * a hardware-range default when nothing has been observed yet. */
static int touch_v2_next_axis_sample(struct input_dev *dev,
                                     struct touch_v2_axis_ring *ring,
                                     unsigned int code,
                                     int numerator, int denominator)
{
    unsigned int cnt = READ_ONCE(ring->count);
    int sample;

    if (cnt > 0) {
        unsigned int idx = ring->read_idx % cnt;

        ring->read_idx = idx + 1U;
        sample = READ_ONCE(ring->samples[idx]);
        if (sample > 0)
            return touch_v2_clamp_axis(dev, code, sample);
    }
    return touch_v2_default_axis(dev, code, numerator, denominator);
}

static void touch_v2_append_locked(unsigned int type, unsigned int code,
                                   int value, int slot)
{
    struct touch_v2_cached_event *event;

    if (g_touch_v2_event_count >= TOUCH_V2_MAX_EVENTS)
        return;

    event = &g_touch_v2_events[g_touch_v2_event_count++];
    event->type = type;
    event->code = code;
    event->value = value;
    event->slot = slot;
}

static bool touch_v2_any_panel_down_locked(void)
{
    int i;

    for (i = 0; i < TOUCH_V2_MAX_SLOTS; ++i) {
        if (g_touch_v2_panel_down[i])
            return true;
    }
    return false;
}

/* Pool overflow recovery: forget queued transitions, then explicitly lift
 * every synthetic contact that is already live on the input core.  These up
 * events fit easily (at most 2 * MAX_SLOTS) and will be delivered on the next
 * kick/flush, so no synthetic finger can remain stuck. */
static void touch_v2_recover_overflow_locked(void)
{
    int i;

    dfm_warn_ratelimited("event pool full; releasing synthetic contacts\n");
    g_touch_v2_event_count = 0;
    for (i = 0; i < TOUCH_V2_MAX_SLOTS; ++i) {
        g_touch_v2_map[i] = -1;
        g_touch_v2_owner[i] = -1;
    }
    for (i = 0; i < TOUCH_V2_MAX_SLOTS; ++i) {
        if (g_touch_v2_panel_down[i]) {
            touch_v2_append_locked(EV_ABS, ABS_MT_SLOT, i, i);
            touch_v2_append_locked(EV_ABS, ABS_MT_TRACKING_ID, -1, i);
        }
        g_touch_v2_panel_down[i] = false;
        memset(&g_touch_v2_contact[i], 0, sizeof(g_touch_v2_contact[i]));
    }
}

static void touch_v2_make_room_locked(unsigned int needed)
{
    if (needed > TOUCH_V2_MAX_EVENTS)
        return;
    if (g_touch_v2_event_count + needed > TOUCH_V2_MAX_EVENTS)
        touch_v2_recover_overflow_locked();
}

static void touch_v2_learn_axis_locked(struct touch_v2_stat *stat,
                                       const struct touch_v2_axis *axis,
                                       int value)
{
    if (!axis->present || value <= axis->minimum || value > axis->maximum)
        return;
    if (stat->count == 0) {
        stat->sum = value;
        stat->count = 1;
    } else if (stat->count < 32) {
        stat->sum += value;
        stat->count++;
    } else {
        /* Smooth exponential average over real touches on this panel. */
        stat->sum += value - stat->sum / (s64)stat->count;
    }
}

static int touch_v2_clamp_int(int value, int low, int high)
{
    if (value < low)
        return low;
    if (value > high)
        return high;
    return value;
}

/* Contact axis value from the rolling hardware samples (or the learned mean
 * when the window is empty), with a bounded per-contact random walk (bias is
 * in per-mille) and an optional touchdown ramp.  The default fractions keep
 * the S-grade fallback baseline when the panel has not reported real data. */
static int touch_v2_axis_value_locked(struct input_dev *dev,
                                      const struct touch_v2_axis *axis,
                                      const struct touch_v2_stat *stat,
                                      struct touch_v2_axis_ring *ring,
                                      unsigned int code,
                                      int default_num, int default_den,
                                      int bias, int ramp_pct)
{
    s64 base, value;

    if (!axis->present || !dev)
        return 0;
    if (ring && READ_ONCE(ring->count))
        base = touch_v2_next_axis_sample(dev, ring, code,
                                         default_num, default_den);
    else if (stat->count)
        base = stat->sum / (s64)stat->count;
    else
        base = touch_v2_default_axis(dev, code, default_num, default_den);
    value = base * (s64)(1000 + bias) / 1000;
    value = value * (s64)ramp_pct / 100;
    if (value < axis->minimum)
        value = axis->minimum;
    if (value > axis->maximum)
        value = axis->maximum;
    return (int)value;
}

static void touch_v2_walk_bias_locked(int *bias, int step, int limit)
{
    int delta = touch_v2_rand_range_locked(-step, step);

    *bias = touch_v2_clamp_int(*bias + delta, -limit, limit);
}

static bool touch_v2_phys_slot_available_locked(struct input_dev *dev,
                                                int slot, int max_slots)
{
    if (slot < 0 || slot >= TOUCH_V2_MAX_SLOTS || slot >= max_slots)
        return false;
    if (g_touch_v2_real_down[slot] || g_touch_v2_owner[slot] >= 0)
        return false;
    if (dev && dev->mt && dev->mt->num_slots > 0) {
        if (slot >= dev->mt->num_slots)
            return false;
        if (input_mt_get_value(&dev->mt->slots[slot],
                               ABS_MT_TRACKING_ID) >= 0)
            return false;
    }
    return true;
}

static void touch_v2_queue_down_locked(int logical, int x, int y)
{
    struct input_dev *dev = g_touch_v2_panel_dev;
    struct touch_v2_contact *c;
    int phys, tid;
    int major_value = 0;
    bool first;

    /* Recovery may run here and clear every queued mapping, so the mapping is
     * inspected only after room has been guaranteed. */
    touch_v2_make_room_locked(8U);
    phys = g_touch_v2_map[logical];
    first = phys < 0;

    if (first) {
        int max_slots = touch_v2_max_hw_slots_locked();
        int i;

        phys = -1;
        for (i = 0; i < max_slots; ++i) {
            int candidate = (logical + i) % max_slots;

            if (touch_v2_phys_slot_available_locked(dev, candidate,
                                                    max_slots)) {
                phys = candidate;
                break;
            }
        }
        if (phys < 0)
            return;

        tid = -1;
        {
            int tries;

            for (tries = 0; tries < (int)TOUCH_V2_TRACKING_SPAN; ++tries) {
                int candidate = g_touch_v2_next_tid;
                bool used = false;
                int j;

                g_touch_v2_next_tid++;
                if (g_touch_v2_next_tid > (int)TOUCH_V2_TRACKING_SPAN)
                    g_touch_v2_next_tid = 1;
                if (candidate >= TOUCH_V2_TRACKING_BASE &&
                    candidate < TOUCH_V2_TRACKING_BASE + TOUCH_V2_MAX_SLOTS)
                    continue;
                for (j = 0; j < TOUCH_V2_MAX_SLOTS; ++j) {
                    if (g_touch_v2_real_down[j] &&
                        g_touch_v2_real_tid[j] == candidate) {
                        used = true;
                        break;
                    }
                    if (g_touch_v2_contact[j].tracking_id == candidate) {
                        used = true;
                        break;
                    }
                }
                if (!used && dev && dev->mt && dev->mt->num_slots > 0) {
                    int num_slots = dev->mt->num_slots;
                    int s;

                    if (num_slots > TOUCH_V2_MAX_SLOTS)
                        num_slots = TOUCH_V2_MAX_SLOTS;
                    for (s = 0; s < num_slots; ++s) {
                        if (input_mt_get_value(&dev->mt->slots[s],
                                               ABS_MT_TRACKING_ID) ==
                            candidate) {
                            used = true;
                            break;
                        }
                    }
                }
                if (!used) {
                    tid = candidate;
                    break;
                }
            }
        }
        if (tid < 0)
            return;

        g_touch_v2_map[logical] = phys;
        g_touch_v2_owner[phys] = logical;
        c = &g_touch_v2_contact[phys];
        memset(c, 0, sizeof(*c));
        c->tracking_id = tid;
        c->pressure_bias = touch_v2_rand_range_locked(-60, 60);
        c->major_bias = touch_v2_rand_range_locked(-50, 50);
        c->minor_bias = touch_v2_rand_range_locked(-50, 50);
    } else {
        c = &g_touch_v2_contact[phys];
        if (c->age < 0xffffffffU)
            c->age++;
        touch_v2_walk_bias_locked(&c->pressure_bias, 45, 180);
        touch_v2_walk_bias_locked(&c->major_bias, 35, 150);
        touch_v2_walk_bias_locked(&c->minor_bias, 35, 150);
    }
    c->x = x;
    c->y = y;

    touch_v2_append_locked(EV_ABS, ABS_MT_SLOT, phys, phys);
    if (first) {
        touch_v2_append_locked(EV_ABS, ABS_MT_TRACKING_ID,
                               c->tracking_id, phys);
        if (g_touch_v2_report_tool_type)
            touch_v2_append_locked(EV_ABS, ABS_MT_TOOL_TYPE,
                                   MT_TOOL_FINGER, phys);
    }
    touch_v2_append_locked(EV_ABS, ABS_MT_POSITION_X, x, phys);
    touch_v2_append_locked(EV_ABS, ABS_MT_POSITION_Y, y, phys);

    if (g_touch_v2_ax_pressure.present) {
        int ramp = c->age == 0 ? 72 : (c->age == 1 ? 90 : 100);
        int value = touch_v2_axis_value_locked(dev,
                                               &g_touch_v2_ax_pressure,
                                               &g_touch_v2_stat_pressure,
                                               &g_touch_v2_pressure_ring,
                                               ABS_MT_PRESSURE,
                                               40, 100,
                                               c->pressure_bias, ramp);

        touch_v2_append_locked(EV_ABS, ABS_MT_PRESSURE, value, phys);
    }
    if (g_touch_v2_ax_major.present) {
        int ramp = c->age == 0 ? 65 : (c->age == 1 ? 84 : 100);
        int value = touch_v2_axis_value_locked(dev,
                                               &g_touch_v2_ax_major,
                                               &g_touch_v2_stat_major,
                                               &g_touch_v2_major_ring,
                                               ABS_MT_TOUCH_MAJOR,
                                               18, 100,
                                               c->major_bias, ramp);

        major_value = value;
        touch_v2_append_locked(EV_ABS, ABS_MT_TOUCH_MAJOR, value, phys);
    }
    if (g_touch_v2_ax_minor.present) {
        int ramp = c->age == 0 ? 65 : (c->age == 1 ? 84 : 100);
        int value = touch_v2_axis_value_locked(dev,
                                               &g_touch_v2_ax_minor,
                                               &g_touch_v2_stat_minor,
                                               &g_touch_v2_minor_ring,
                                               ABS_MT_TOUCH_MINOR,
                                               14, 100,
                                               c->minor_bias, ramp);

        if (major_value > 0 && value > major_value)
            value = touch_v2_clamp_axis(dev, ABS_MT_TOUCH_MINOR,
                                        major_value);
        touch_v2_append_locked(EV_ABS, ABS_MT_TOUCH_MINOR, value, phys);
    }
}

static void touch_v2_queue_up_locked(int logical)
{
    int phys;

    touch_v2_make_room_locked(2U);
    phys = g_touch_v2_map[logical];
    if (phys < 0)
        return;
    touch_v2_append_locked(EV_ABS, ABS_MT_SLOT, phys, phys);
    touch_v2_append_locked(EV_ABS, ABS_MT_TRACKING_ID, -1, phys);
    g_touch_v2_map[logical] = -1;
    g_touch_v2_owner[phys] = -1;
    memset(&g_touch_v2_contact[phys], 0, sizeof(g_touch_v2_contact[phys]));
}

static void touch_v2_drop_queued_slot_locked(int slot)
{
    unsigned int i, out = 0;

    for (i = 0; i < g_touch_v2_event_count; ++i) {
        if (g_touch_v2_events[i].slot == slot)
            continue;
        if (out != i)
            g_touch_v2_events[out] = g_touch_v2_events[i];
        out++;
    }
    g_touch_v2_event_count = out;
}

static void touch_v2_note_real_down_locked(int slot, int tid)
{
    int logical;

    if (slot < 0 || slot >= TOUCH_V2_MAX_SLOTS)
        return;
    logical = g_touch_v2_owner[slot];

    g_touch_v2_real_down[slot] = true;
    g_touch_v2_real_tid[slot] = tid;

    /* A real finger now owns this physical slot.  Cancel synthetic events for
     * it that are already in a drain snapshot (including a pending up from a
     * completed logical contact) and drop anything still queued.  If the slot
     * still held a live synthetic contact, hand it over: forget the mapping so
     * the next aim tick picks a different free slot instead of overwriting
     * the user's touch. */
    WRITE_ONCE(g_touch_v2_drain_cancel[slot], true);
    if (logical >= 0) {
        g_touch_v2_map[logical] = -1;
        g_touch_v2_owner[slot] = -1;
        memset(&g_touch_v2_contact[slot], 0,
               sizeof(g_touch_v2_contact[slot]));
    }
    touch_v2_drop_queued_slot_locked(slot);
    g_touch_v2_panel_down[slot] = false;
}

static void touch_v2_observe_real_locked(struct input_dev *dev,
                                         unsigned int type,
                                         unsigned int code, int *value)
{
    int v = *value;

    if (dev != g_touch_v2_panel_dev || type != EV_ABS)
        return;
    switch (code) {
    case ABS_MT_SLOT:
        g_touch_v2_real_slot = v;
        break;
    case ABS_MT_TRACKING_ID:
        if (g_touch_v2_real_slot < 0 ||
            g_touch_v2_real_slot >= TOUCH_V2_MAX_SLOTS)
            break;
        if (v >= 0) {
            touch_v2_note_real_down_locked(g_touch_v2_real_slot, v);
            /* Learn the real hardware tracking-id sequence so fresh
             * synthetic ids stay clear of real ones and never use the
             * legacy 666..675 range. */
            if (v > 0 && v < (int)TOUCH_V2_TRACKING_SPAN) {
                int next = v + 1;

                if (next >= TOUCH_V2_TRACKING_BASE &&
                    next < TOUCH_V2_TRACKING_BASE +
                               TOUCH_V2_MAX_SLOTS)
                    next = TOUCH_V2_TRACKING_BASE +
                           TOUCH_V2_MAX_SLOTS;
                if (next > (int)TOUCH_V2_TRACKING_SPAN)
                    next = 1;
                if (v >= g_touch_v2_next_tid)
                    g_touch_v2_next_tid = next;
            }
        } else {
            g_touch_v2_real_down[g_touch_v2_real_slot] = false;
            g_touch_v2_real_tid[g_touch_v2_real_slot] = -1;
        }
        break;
    case ABS_MT_PRESSURE:
        touch_v2_learn_axis_locked(&g_touch_v2_stat_pressure,
                                   &g_touch_v2_ax_pressure, v);
        if (g_touch_v2_ax_pressure.present)
            touch_v2_record_ring(&g_touch_v2_pressure_ring, v);
        break;
    case ABS_MT_TOUCH_MAJOR:
        touch_v2_learn_axis_locked(&g_touch_v2_stat_major,
                                   &g_touch_v2_ax_major, v);
        if (g_touch_v2_ax_major.present)
            touch_v2_record_ring(&g_touch_v2_major_ring, v);
        break;
    case ABS_MT_TOUCH_MINOR:
        touch_v2_learn_axis_locked(&g_touch_v2_stat_minor,
                                   &g_touch_v2_ax_minor, v);
        if (g_touch_v2_ax_minor.present)
            touch_v2_record_ring(&g_touch_v2_minor_ring, v);
        break;
    default:
        break;
    }
}

/* Real BTN_TOUCH=0 must not release the button while a synthetic contact is
 * still on the panel.  The value is changed in the probed call's register;
 * otherwise the driver's own event would undo the held BTN_TOUCH. */
static void touch_v2_observe_btn_locked(struct input_dev *dev,
                                        unsigned int type,
                                        unsigned int code, int *value)
{
    if (dev != g_touch_v2_panel_dev || type != EV_KEY || code != BTN_TOUCH)
        return;
    if (!*value) {
        g_touch_v2_real_btn_down = false;
        if (g_touch_v2_btn_supported && g_touch_v2_btn_owned &&
            touch_v2_any_panel_down_locked()) {
            *value = 1;
            g_touch_v2_btn_owned = true;
        }
    } else {
        g_touch_v2_real_btn_down = true;
    }
}

static void touch_v2_put_workfn(struct work_struct *work)
{
    struct input_dev *retired[TOUCH_V2_RETIRED_MAX];
    unsigned long flags;
    int count;
    int i;

    (void)work;
    spin_lock_irqsave(&g_touch_v2_pool_lock, flags);
    count = g_touch_v2_retired_count;
    for (i = 0; i < count; ++i)
        retired[i] = g_touch_v2_retired[i];
    g_touch_v2_retired_count = 0;
    spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);

    for (i = 0; i < count; ++i)
        put_device(&retired[i]->dev);
}

/* Cache the bound touchscreen's capabilities and hold a device reference for
 * touch_v2_kick().  Called from kprobe pre-handlers (atomic): get_device() is
 * atomic-safe, put_device() is deferred to the put work. */
static void touch_v2_cache_panel(struct input_dev *dev)
{
    struct input_dev *old = NULL;
    bool schedule_put = false;
    unsigned long flags;

    if (!dev || !touch_v2_is_touchscreen(dev))
        return;

    spin_lock_irqsave(&g_touch_v2_pool_lock, flags);
    /* Never switch/reset slots in the middle of an injected gesture.  Input
     * stacks may create another touchscreen-looking device dynamically; it
     * must not orphan or release contacts on the panel we are driving. */
    if (g_touch_v2_panel_dev && g_touch_v2_panel_dev != dev &&
        (atomic_read(&g_touch_v2_draining) ||
         g_touch_v2_event_count || g_touch_v2_pace_down ||
         g_touch_v2_btn_owned || touch_v2_any_panel_down_locked())) {
        spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);
        return;
    }
    if (g_touch_v2_panel_dev && g_touch_v2_panel_dev != dev &&
        g_touch_v2_retired_count >= TOUCH_V2_RETIRED_MAX) {
        spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);
        return;
    }
    if (g_touch_v2_panel_dev != dev) {
        get_device(&dev->dev);
        old = g_touch_v2_panel_dev;
        g_touch_v2_panel_dev = dev;
        if (old)
            touch_v2_reset_slots_locked();
        touch_v2_reset_axis_rings_locked();
        if (dev->mt && dev->mt->num_slots > 0)
            g_touch_v2_panel_max_slots =
                dev->mt->num_slots < TOUCH_V2_MAX_SLOTS ?
                dev->mt->num_slots : TOUCH_V2_MAX_SLOTS;
        else
            g_touch_v2_panel_max_slots = TOUCH_V2_MAX_SLOTS;
        if (dev->absinfo) {
            g_touch_v2_panel_x_min = dev->absinfo[ABS_MT_POSITION_X].minimum;
            g_touch_v2_panel_x_max = dev->absinfo[ABS_MT_POSITION_X].maximum;
            g_touch_v2_panel_y_min = dev->absinfo[ABS_MT_POSITION_Y].minimum;
            g_touch_v2_panel_y_max = dev->absinfo[ABS_MT_POSITION_Y].maximum;
            WRITE_ONCE(g_touch_v2_panel_ready, true);
        } else {
            WRITE_ONCE(g_touch_v2_panel_ready, false);
        }
        memset(&g_touch_v2_stat_pressure, 0, sizeof(g_touch_v2_stat_pressure));
        memset(&g_touch_v2_stat_major, 0, sizeof(g_touch_v2_stat_major));
        memset(&g_touch_v2_stat_minor, 0, sizeof(g_touch_v2_stat_minor));
        touch_v2_reset_axis(dev, ABS_MT_PRESSURE, &g_touch_v2_ax_pressure);
        touch_v2_reset_axis(dev, ABS_MT_TOUCH_MAJOR, &g_touch_v2_ax_major);
        touch_v2_reset_axis(dev, ABS_MT_TOUCH_MINOR, &g_touch_v2_ax_minor);
        g_touch_v2_report_tool_type =
            test_bit(ABS_MT_TOOL_TYPE, dev->absbit) && dev->absinfo != NULL;
        g_touch_v2_btn_supported =
            test_bit(EV_KEY, dev->evbit) && test_bit(BTN_TOUCH, dev->keybit);
        g_touch_v2_real_btn_down = false;
        g_touch_v2_btn_owned = false;
        if (old) {
            if (g_touch_v2_retired_count < TOUCH_V2_RETIRED_MAX) {
                g_touch_v2_retired[g_touch_v2_retired_count++] = old;
                schedule_put = true;
            }
        }
    }
    spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);

    if (schedule_put && READ_ONCE(g_touch_v2_work_initialized))
        schedule_work(&g_touch_v2_put_work);
}

/* Decide the BTN_TOUCH transition for the events being published.  The caller
 * holds g_touch_v2_pool_lock; input_event() is issued after the lock drops. */
static int touch_v2_btn_action_locked(void)
{
    if (!g_touch_v2_btn_supported)
        return -1;
    if (touch_v2_any_panel_down_locked()) {
        g_touch_v2_btn_owned = true;
        return 1;
    }
    if (g_touch_v2_btn_owned && !g_touch_v2_real_btn_down) {
        g_touch_v2_btn_owned = false;
        return 0;
    }
    if (g_touch_v2_real_btn_down)
        g_touch_v2_btn_owned = false;
    return -1;
}

/* Caller owns emission: g_touch_v2_draining was acquired and
 * g_touch_v2_emit_cpu published for this CPU, and the pool lock is not held.
 *
 * Snapshot the pool under the lock, then replay the snapshot through
 * input_event() with the pool lock released.  Local IRQs stay disabled while
 * emitting so touch_v2_is_injecting() remains exact for recursive events on
 * this CPU; the loop re-checks the pool after each snapshot so events queued
 * while emitting are never stranded. */
static void touch_v2_emit_claimed(struct input_dev *dev, bool close_frame)
{
    unsigned long irq_flags;

    local_irq_save(irq_flags);
    for (;;) {
        unsigned int count;
        unsigned int i;
        int saved_slot;
        int max_slots;
        int panel_max_slots;
        int btn_action;
        bool emitted = false;
        bool frame = false;

        spin_lock(&g_touch_v2_pool_lock);
        count = g_touch_v2_event_count;
        if (!count) {
            WRITE_ONCE(g_touch_v2_emit_cpu, -1);
            atomic_set_release(&g_touch_v2_draining, 0);
            spin_unlock(&g_touch_v2_pool_lock);
            break;
        }
        memcpy(g_touch_v2_drain_events, g_touch_v2_events,
               count * sizeof(g_touch_v2_events[0]));
        g_touch_v2_event_count = 0;
        memset(g_touch_v2_drain_cancel, 0,
               sizeof(g_touch_v2_drain_cancel));
        panel_max_slots = touch_v2_max_hw_slots_locked();
        for (i = 0; i < count; ++i) {
            const struct touch_v2_cached_event *event =
                &g_touch_v2_drain_events[i];

            if (event->slot < 0 || event->slot >= TOUCH_V2_MAX_SLOTS ||
                event->slot >= panel_max_slots) {
                if (event->slot >= 0 &&
                    event->slot < TOUCH_V2_MAX_SLOTS)
                    WRITE_ONCE(g_touch_v2_drain_cancel[event->slot],
                               true);
                continue;
            }
            if (event->type == EV_ABS &&
                event->code == ABS_MT_TRACKING_ID)
                g_touch_v2_panel_down[event->slot] = event->value >= 0;
        }
        spin_unlock(&g_touch_v2_pool_lock);

        saved_slot = g_touch_v2_real_slot;
        max_slots = TOUCH_V2_MAX_SLOTS;
        if (dev->mt && dev->mt->num_slots > 0) {
            saved_slot = dev->mt->slot;
            max_slots = dev->mt->num_slots;
        }

        for (i = 0; i < count; ++i) {
            const struct touch_v2_cached_event *event =
                &g_touch_v2_drain_events[i];
            int val = event->value;

            if (event->slot < 0 ||
                event->slot >= TOUCH_V2_MAX_SLOTS ||
                event->slot >= panel_max_slots ||
                event->slot >= max_slots ||
                READ_ONCE(g_touch_v2_drain_cancel[event->slot]))
                continue;
            if (event->type == EV_ABS) {
                if (event->code == ABS_MT_SLOT) {
                    if (val < 0)
                        val = 0;
                    if (val >= max_slots)
                        val = max_slots - 1;
                } else {
                    if (event->code != ABS_MT_TRACKING_ID &&
                        !test_bit(event->code, dev->absbit))
                        continue;
                    if (event->code == ABS_MT_TRACKING_ID) {
                        if (val >= 0)
                            val = touch_v2_clamp_axis(dev,
                                                      ABS_MT_TRACKING_ID,
                                                      val);
                    } else if (event->code == ABS_MT_POSITION_X ||
                               event->code == ABS_MT_POSITION_Y ||
                               event->code == ABS_MT_PRESSURE ||
                               event->code == ABS_MT_TOUCH_MAJOR ||
                               event->code == ABS_MT_TOUCH_MINOR) {
                        val = touch_v2_clamp_axis(dev, event->code, val);
                    }
                }
            }
            input_event(dev, event->type, event->code, val);
            emitted = true;
        }

        spin_lock(&g_touch_v2_pool_lock);
        btn_action = touch_v2_btn_action_locked();
        if (btn_action >= 0) {
            /* Keep the BTN_TOUCH decision and its emission atomic with
             * respect to a real touch starting/ending on another CPU: the
             * recursive kprobe returns immediately (emit_cpu/draining), so
             * no pool-lock recursion occurs here. */
            input_event(dev, EV_KEY, BTN_TOUCH, btn_action);
            frame = true;
        }
        spin_unlock(&g_touch_v2_pool_lock);
        /* Hand the input core's current slot back to the real touch; in the
         * inline path the driver's own SYN_REPORT still to be processed
         * closes the frame.  kick()/timer have no following driver frame, so
         * they close it themselves. */
        if (emitted && saved_slot >= 0 && saved_slot < max_slots)
            input_event(dev, EV_ABS, ABS_MT_SLOT, saved_slot);
        if (emitted)
            frame = true;
        if (close_frame && frame)
            input_event(dev, EV_SYN, SYN_REPORT, 0);
    }
    local_irq_restore(irq_flags);
}

/* Learn the panel's real frame cadence without letting idle gaps pollute the
 * estimate.  Runs in process/softirq context under g_touch_v2_pool_lock for
 * every genuine SYN_REPORT of the bound panel (never our own synthetic one:
 * touch_v2_handle_real() already filters is_injecting()). */
static void touch_v2_note_real_frame_locked(void)
{
    ktime_t now = ktime_get();

    if (g_touch_v2_frame_seen) {
        u64 delta = (u64)ktime_to_ns(ktime_sub(now, g_touch_v2_frame_last));

        if (delta >= NSEC_PER_MSEC / 2 && delta <= 50ULL * NSEC_PER_MSEC) {
            u64 period = g_touch_v2_frame_period_ns;

            period = period - period / 4 + delta / 4;
            if (period < 2ULL * NSEC_PER_MSEC)
                period = 2ULL * NSEC_PER_MSEC;
            if (period > 20ULL * NSEC_PER_MSEC)
                period = 20ULL * NSEC_PER_MSEC;
            g_touch_v2_frame_period_ns = period;
        }
    }
    g_touch_v2_frame_last = now;
    g_touch_v2_frame_seen = true;
}

/* First deadline: align to the next predicted panel boundary when we have a
 * recent real frame, otherwise start one period from now. */
static ktime_t touch_v2_next_pace_expiry_locked(void)
{
    ktime_t now = ktime_get();
    ktime_t period = ns_to_ktime(g_touch_v2_frame_period_ns);
    ktime_t fallback = ktime_add(now, period);

    if (g_touch_v2_frame_seen) {
        ktime_t boundary = ktime_add(g_touch_v2_frame_last, period);

        if (ktime_after(boundary, now) && ktime_before(boundary, fallback))
            return boundary;
    }
    return fallback;
}

static enum hrtimer_restart touch_v2_pace_fn(struct hrtimer *timer)
{
    enum hrtimer_restart ret = HRTIMER_NORESTART;
    unsigned long flags;
    struct input_dev *dev;

    if (!READ_ONCE(g_touch_v2_initialized))
        return HRTIMER_NORESTART;

    spin_lock_irqsave(&g_touch_v2_pool_lock, flags);
    dev = g_touch_v2_panel_dev;
    if (!g_touch_v2_pace_down || !dev ||
        !READ_ONCE(g_touch_v2_initialized)) {
        g_touch_v2_pace_armed = false;
        goto out;
    }
    if (atomic_cmpxchg_acquire(&g_touch_v2_draining, 0, 1) != 0) {
        /* A real frame flush owns emission right now; keep the mailbox
         * pending and retry on the next panel period. */
        hrtimer_forward_now(timer, ns_to_ktime(g_touch_v2_frame_period_ns));
        ret = HRTIMER_RESTART;
        goto out;
    }

    WRITE_ONCE(g_touch_v2_emit_cpu, raw_smp_processor_id());
    touch_v2_queue_down_locked(g_touch_v2_pace_slot,
                               g_touch_v2_pace_x, g_touch_v2_pace_y);
    spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);

    touch_v2_emit_claimed(dev, true);

    /* Re-check the mailbox after the unlocked replay: inject(UP) may have
     * cleared pace_down or exit may have started while we were emitting. */
    spin_lock_irqsave(&g_touch_v2_pool_lock, flags);
    if (READ_ONCE(g_touch_v2_initialized) &&
        g_touch_v2_pace_down && g_touch_v2_panel_dev) {
        hrtimer_forward_now(timer, ns_to_ktime(g_touch_v2_frame_period_ns));
        g_touch_v2_pace_armed = true;
        ret = HRTIMER_RESTART;
    } else {
        g_touch_v2_pace_armed = false;
        ret = HRTIMER_NORESTART;
    }
    spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);
    return ret;
out:
    spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);
    return ret;
}

static void touch_v2_flush_on_sync(struct input_dev *dev)
{
    unsigned long flags;

    if (!touch_v2_is_touchscreen(dev))
        return;

    spin_lock_irqsave(&g_touch_v2_pool_lock, flags);
    /* Learn real frame cadence even when this frame has nothing to inject or
     * another CPU already owns emission. */
    touch_v2_note_real_frame_locked();
    if (!g_touch_v2_event_count) {
        spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);
        return;
    }
    if (atomic_cmpxchg_acquire(&g_touch_v2_draining, 0, 1) != 0) {
        spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);
        return;
    }
    WRITE_ONCE(g_touch_v2_emit_cpu, raw_smp_processor_id());
    spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);

    /* input_event() below re-enters the probed symbol. */
    touch_v2_emit_claimed(dev, false);
}

/* Shared by both probed entry points.  *value may be rewritten (BTN_TOUCH). */
static void touch_v2_handle_real(struct input_dev *dev, unsigned int type,
                                 unsigned int code, int *value)
{
    unsigned long flags;

    if (!dev || touch_v2_is_injecting())
        return;

    touch_v2_cache_panel(dev);
    if (dev != READ_ONCE(g_touch_v2_panel_dev))
        return;

    if (type == EV_SYN && code == SYN_REPORT) {
        touch_v2_flush_on_sync(dev);
        return;
    }

    spin_lock_irqsave(&g_touch_v2_pool_lock, flags);
    if (type == EV_ABS)
        touch_v2_observe_real_locked(dev, type, code, value);
    else if (type == EV_KEY && code == BTN_TOUCH)
        touch_v2_observe_btn_locked(dev, type, code, value);
    spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);
}

static int touch_v2_input_event_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct input_dev *dev = (struct input_dev *)regs->regs[0];
    unsigned int type = (unsigned int)regs->regs[1];
    unsigned int code = (unsigned int)regs->regs[2];
    int value = (int)regs->regs[3];

    (void)p;
    touch_v2_handle_real(dev, type, code, &value);
    regs->regs[3] = (unsigned long)value;
    return 0;
}

static int touch_v2_input_inject_event_pre(struct kprobe *p,
                                           struct pt_regs *regs)
{
    struct input_handle *handle = (struct input_handle *)regs->regs[0];
    unsigned int type = (unsigned int)regs->regs[1];
    unsigned int code = (unsigned int)regs->regs[2];
    int value = (int)regs->regs[3];

    (void)p;
    if (!handle)
        return 0;
    touch_v2_handle_real(handle->dev, type, code, &value);
    regs->regs[3] = (unsigned long)value;
    return 0;
}

static int touch_v2_register_hooks_locked(void)
{
    int event_ret = 0;
    int inject_ret = 0;

    if (g_touch_v2_input_event_registered ||
        g_touch_v2_input_inject_event_registered)
        return 0;

    memset(&g_touch_v2_input_event_kp, 0,
           sizeof(g_touch_v2_input_event_kp));
    g_touch_v2_input_event_kp.symbol_name = "input_event";
    g_touch_v2_input_event_kp.pre_handler = touch_v2_input_event_pre;
    event_ret = register_kprobe(&g_touch_v2_input_event_kp);
    if (!event_ret)
        g_touch_v2_input_event_registered = true;
    else
        dfm_warn("register input_event kprobe failed: %d\n", event_ret);

    memset(&g_touch_v2_input_inject_event_kp, 0,
           sizeof(g_touch_v2_input_inject_event_kp));
    g_touch_v2_input_inject_event_kp.symbol_name = "input_inject_event";
    g_touch_v2_input_inject_event_kp.pre_handler =
        touch_v2_input_inject_event_pre;
    inject_ret = register_kprobe(&g_touch_v2_input_inject_event_kp);
    if (!inject_ret)
        g_touch_v2_input_inject_event_registered = true;
    else
        dfm_warn("register input_inject_event kprobe failed: %d\n",
                inject_ret);

    if (!g_touch_v2_input_event_registered) {
        if (g_touch_v2_input_inject_event_registered) {
            unregister_kprobe(&g_touch_v2_input_inject_event_kp);
            g_touch_v2_input_inject_event_registered = false;
        }
        return event_ret ? event_ret : -ENOENT;
    }

    dfm_info("event-pool hooks ready input_event=%d input_inject_event=%d\n",
            g_touch_v2_input_event_registered ? 1 : 0,
            g_touch_v2_input_inject_event_registered ? 1 : 0);
    g_touch_v2_initialized = true;
    return 0;
}

long touch_v2_init(void)
{
    unsigned long flags;
    int ret;

    mutex_lock(&g_touch_v2_init_lock);
    if (!g_touch_v2_pace_timer_initialized) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
        hrtimer_setup(&g_touch_v2_pace_timer, touch_v2_pace_fn,
                      CLOCK_MONOTONIC, HRTIMER_MODE_ABS);
#else
        hrtimer_init(&g_touch_v2_pace_timer, CLOCK_MONOTONIC,
                     HRTIMER_MODE_ABS);
        g_touch_v2_pace_timer.function = touch_v2_pace_fn;
#endif
        g_touch_v2_pace_armed = false;
        g_touch_v2_pace_down = false;
        g_touch_v2_frame_seen = false;
        g_touch_v2_frame_period_ns = 8ULL * NSEC_PER_MSEC;
        g_touch_v2_pace_timer_initialized = true;
    }
    if (!g_touch_v2_work_initialized) {
        INIT_WORK(&g_touch_v2_put_work, touch_v2_put_workfn);
        g_touch_v2_work_initialized = true;
    }
    if (!g_touch_v2_state_initialized) {
        spin_lock_irqsave(&g_touch_v2_pool_lock, flags);
        touch_v2_reset_slots_locked();
        memset(&g_touch_v2_stat_pressure, 0, sizeof(g_touch_v2_stat_pressure));
        memset(&g_touch_v2_stat_major, 0, sizeof(g_touch_v2_stat_major));
        memset(&g_touch_v2_stat_minor, 0, sizeof(g_touch_v2_stat_minor));
        memset(&g_touch_v2_ax_pressure, 0, sizeof(g_touch_v2_ax_pressure));
        memset(&g_touch_v2_ax_major, 0, sizeof(g_touch_v2_ax_major));
        memset(&g_touch_v2_ax_minor, 0, sizeof(g_touch_v2_ax_minor));
        touch_v2_reset_axis_rings_locked();
        g_touch_v2_panel_max_slots = TOUCH_V2_MAX_SLOTS;
        g_touch_v2_report_tool_type = false;
        g_touch_v2_btn_supported = false;
        g_touch_v2_rng_state = get_random_u32();
        if (!g_touch_v2_rng_state)
            g_touch_v2_rng_state = 0x6d2b79f5U;
        g_touch_v2_next_tid = 1 + (int)(touch_v2_rng_locked() %
                                        (TOUCH_V2_TRACKING_SPAN - 1U));
        g_touch_v2_state_initialized = true;
        spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);
    }
    ret = touch_v2_register_hooks_locked();
    mutex_unlock(&g_touch_v2_init_lock);
    return ret;
}

long touch_v2_event(void __user *arg)
{
    struct touch_event_req req;
    unsigned long flags;
    long ret = 0;

    if (!arg)
        return -EINVAL;
    if (copy_from_user(&req, arg, sizeof(req)))
        return -EFAULT;
    if (req.slot < 0 || req.slot >= TOUCH_V2_MAX_SLOTS)
        return -EINVAL;

    ret = touch_v2_init();
    if (ret < 0)
        return ret;

    spin_lock_irqsave(&g_touch_v2_pool_lock, flags);
    if (req.down)
        touch_v2_queue_down_locked(req.slot, req.x, req.y);
    else
        touch_v2_queue_up_locked(req.slot);
    spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);
    return ret;
}

void touch_v2_release_all(void)
{
    unsigned long flags;
    int i;

    spin_lock_irqsave(&g_touch_v2_pool_lock, flags);
    g_touch_v2_pace_down = false;
    for (i = 0; i < TOUCH_V2_MAX_SLOTS; ++i)
        touch_v2_queue_up_locked(i);
    spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);

    if (g_touch_v2_pace_timer_initialized)
        hrtimer_cancel(&g_touch_v2_pace_timer);
    spin_lock_irqsave(&g_touch_v2_pool_lock, flags);
    g_touch_v2_pace_armed = false;
    spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);

    /* Deliver the ups now: with no real touch frame there is no SYN_REPORT
     * coming, so the synthetic fingers would stay pressed on the panel and
     * touch_v2_has_pending_events() would keep module unload blocked. */
    touch_v2_kick();

    /* No deliverable device / backend not initialised: those ups never
     * reached any panel, drop them so the pending check cannot stay true. */
    spin_lock_irqsave(&g_touch_v2_pool_lock, flags);
    if (g_touch_v2_event_count &&
        !atomic_read(&g_touch_v2_draining) &&
        (!READ_ONCE(g_touch_v2_initialized) || !g_touch_v2_panel_dev)) {
        touch_v2_reset_slots_locked();
    }
    spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);
}

bool touch_v2_has_pending_events(void)
{
    unsigned long flags;
    bool pending;

    spin_lock_irqsave(&g_touch_v2_pool_lock, flags);
    pending = g_touch_v2_event_count != 0 ||
              atomic_read(&g_touch_v2_draining) != 0;
    spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);
    return pending;
}

/* aim.c injects a virtual touch from process context without going through
 * userspace memory copies.  Uninitialised pool returns -EAGAIN.
 *
 * Down: update the latest desired finger state and arm the paced mailbox;
 * the hrtimer emits one frame per learned panel period with the newest x/y.
 * Up: cancel the mailbox, queue the real tracking-id release immediately and
 * deliver it now (there may be no later real frame to flush it). */
long touch_v2_inject(int slot, int x, int y, int down)
{
    unsigned long flags;

    if (!READ_ONCE(g_touch_v2_initialized) ||
        !READ_ONCE(g_touch_v2_pace_timer_initialized))
        return -EAGAIN;
    if (slot < 0 || slot >= TOUCH_V2_MAX_SLOTS)
        return -EINVAL;

    spin_lock_irqsave(&g_touch_v2_pool_lock, flags);
    if (down) {
        g_touch_v2_pace_down = true;
        g_touch_v2_pace_slot = slot;
        g_touch_v2_pace_x = x;
        g_touch_v2_pace_y = y;
        if (!g_touch_v2_pace_armed && g_touch_v2_panel_dev) {
            g_touch_v2_pace_armed = true;
            hrtimer_start(&g_touch_v2_pace_timer,
                          touch_v2_next_pace_expiry_locked(),
                          HRTIMER_MODE_ABS);
        }
    } else {
        g_touch_v2_pace_down = false;
        touch_v2_queue_up_locked(slot);
        if (g_touch_v2_pace_armed &&
            hrtimer_try_to_cancel(&g_touch_v2_pace_timer) >= 0)
            g_touch_v2_pace_armed = false;
    }
    spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);
    if (!down)
        touch_v2_kick();
    return 0;
}

/* Deliver the pool without waiting for a real touch frame.  Mirrors the
 * inline SYN_REPORT flush but targets the cached panel device and closes the
 * frame itself since no real driver frame follows. */
void touch_v2_kick(void)
{
    struct input_dev *dev;
    unsigned long flags;

    if (!READ_ONCE(g_touch_v2_initialized))
        return;

    spin_lock_irqsave(&g_touch_v2_pool_lock, flags);
    dev = READ_ONCE(g_touch_v2_panel_dev);
    if (!dev || !g_touch_v2_event_count) {
        spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);
        return;
    }

    /* input_event() below is tagged synthetic for the kinput probe.  If
     * another CPU already owns emission, its unlocked replay loop re-checks
     * the pool after the current snapshot, so the events queued above are
     * still drained instead of being stranded. */
    if (atomic_cmpxchg_acquire(&g_touch_v2_draining, 0, 1) != 0) {
        spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);
        return;
    }
    WRITE_ONCE(g_touch_v2_emit_cpu, raw_smp_processor_id());
    spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);

    touch_v2_emit_claimed(dev, true);
}

/* Raw panel range cached at first touchscreen recognition; false when
 * unknown or uninitialised.  aim.c skips the tick and reports -EAGAIN. */
bool touch_v2_panel_range(int *xmin, int *xmax, int *ymin, int *ymax)
{
    unsigned long flags;
    int ax_min, ax_max, ay_min, ay_max;

    if (!xmin || !xmax || !ymin || !ymax)
        return false;

    /* Coordinate axes and ready are published together by cache_panel()
     * from atomic kprobe context; take the same lock for a coherent snapshot
     * while another input device is being recognized. */
    spin_lock_irqsave(&g_touch_v2_pool_lock, flags);
    if (!READ_ONCE(g_touch_v2_initialized) ||
        !READ_ONCE(g_touch_v2_panel_ready)) {
        spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);
        return false;
    }
    ax_min = g_touch_v2_panel_x_min;
    ax_max = g_touch_v2_panel_x_max;
    ay_min = g_touch_v2_panel_y_min;
    ay_max = g_touch_v2_panel_y_max;
    spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);

    if (ax_max <= ax_min || ay_max <= ay_min)
        return false;

    *xmin = ax_min;
    *xmax = ax_max;
    *ymin = ay_min;
    *ymax = ay_max;
    return true;
}

void touch_v2_exit(void)
{
    struct input_dev *panel_dev;
    struct input_dev *retired[TOUCH_V2_RETIRED_MAX];
    int retired_count;
    int i;
    unsigned long flags;

    WRITE_ONCE(g_touch_v2_initialized, false);
    if (g_touch_v2_pace_timer_initialized)
        hrtimer_cancel(&g_touch_v2_pace_timer);

    mutex_lock(&g_touch_v2_init_lock);
    if (g_touch_v2_input_inject_event_registered) {
        unregister_kprobe(&g_touch_v2_input_inject_event_kp);
        g_touch_v2_input_inject_event_registered = false;
    }
    if (g_touch_v2_input_event_registered) {
        unregister_kprobe(&g_touch_v2_input_event_kp);
        g_touch_v2_input_event_registered = false;
    }
    mutex_unlock(&g_touch_v2_init_lock);

    if (g_touch_v2_work_initialized)
        cancel_work_sync(&g_touch_v2_put_work);

    /* An in-flight kick/timer emitter may still be replaying a snapshot and
     * using g_touch_v2_panel_dev; the pool lock no longer serializes it, so
     * wait before tearing down the device references. */
    while (atomic_read(&g_touch_v2_draining) != 0)
        cond_resched();

    spin_lock_irqsave(&g_touch_v2_pool_lock, flags);
    g_touch_v2_pace_down = false;
    g_touch_v2_pace_armed = false;
    touch_v2_reset_slots_locked();
    memset(&g_touch_v2_stat_pressure, 0, sizeof(g_touch_v2_stat_pressure));
    memset(&g_touch_v2_stat_major, 0, sizeof(g_touch_v2_stat_major));
    memset(&g_touch_v2_stat_minor, 0, sizeof(g_touch_v2_stat_minor));
    memset(&g_touch_v2_ax_pressure, 0, sizeof(g_touch_v2_ax_pressure));
    memset(&g_touch_v2_ax_major, 0, sizeof(g_touch_v2_ax_major));
    memset(&g_touch_v2_ax_minor, 0, sizeof(g_touch_v2_ax_minor));
    touch_v2_reset_axis_rings_locked();
    g_touch_v2_panel_max_slots = TOUCH_V2_MAX_SLOTS;
    g_touch_v2_report_tool_type = false;
    g_touch_v2_btn_supported = false;
    panel_dev = g_touch_v2_panel_dev;
    g_touch_v2_panel_dev = NULL;
    retired_count = g_touch_v2_retired_count;
    for (i = 0; i < retired_count; ++i) {
        retired[i] = g_touch_v2_retired[i];
        g_touch_v2_retired[i] = NULL;
    }
    g_touch_v2_retired_count = 0;
    WRITE_ONCE(g_touch_v2_panel_ready, false);
    g_touch_v2_state_initialized = false;
    spin_unlock_irqrestore(&g_touch_v2_pool_lock, flags);
    atomic_set(&g_touch_v2_draining, 0);
    WRITE_ONCE(g_touch_v2_emit_cpu, -1);

    if (panel_dev)
        put_device(&panel_dev->dev);
    for (i = 0; i < retired_count; ++i)
        put_device(&retired[i]->dev);
}
