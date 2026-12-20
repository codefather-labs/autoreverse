#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef enum {
    ST_INIT = 0,
    ST_HANDSHAKE = 1,
    ST_AUTH_WAIT = 2,
    ST_ACTIVE = 3,
    ST_LOCKED = 4
} FsmState;

typedef enum {
    EV_HELLO = 1,
    EV_CHALLENGE = 2,
    EV_AUTH_TOKEN = 3,
    EV_EXEC_CMD = 4,
    EV_RESET = 5
} EventKind;

typedef struct {
    EventKind kind;
    uint32_t param_a;
    uint32_t param_b;
    uint8_t privilege;
} FrameEvent;

#define RING_CAP 16

typedef struct {
    uint32_t items[RING_CAP];
    uint32_t head;
    uint32_t count;
} RingBuffer;

typedef struct {
    FsmState state;
    uint32_t session_key;
    uint32_t nonce;
    uint32_t auth_ok;
    uint32_t fail_count;
    uint32_t last_feistel;
    int32_t last_expr;
    uint32_t flags;
    RingBuffer log_ring;
} EngineCtx;

typedef struct {
    const char *src;
    size_t pos;
    int32_t depth;
    int32_t error;
} ExprParser;

static const char *state_name(FsmState s) {
    switch (s) {
        case ST_INIT: return "INIT";
        case ST_HANDSHAKE: return "HANDSHAKE";
        case ST_AUTH_WAIT: return "AUTH_WAIT";
        case ST_ACTIVE: return "ACTIVE";
        case ST_LOCKED: return "LOCKED";
        default: return "UNKNOWN";
    }
}

static uint32_t rotl32(uint32_t x, uint32_t r) {
    r &= 31u;
    if (r == 0u) return x;
    return (x << r) | (x >> (32u - r));
}

/* Level 7: Non-linear Feistel round function */
static uint32_t feistel_round_fn(uint32_t half, uint32_t round_key, uint32_t round_idx) {
    uint32_t v = half ^ round_key;
    v = (v * 0x85EBCA6Bu) ^ (v >> 13);
    v = rotl32(v + (round_idx * 0x9E3779B9u), (round_idx * 5u + 3u) & 31u);
    if ((round_idx & 1u) != 0u) {
        v ^= 0xC2B2AE35u;
    } else {
        v += 0x27D4EB2Du;
    }
    return v ^ (v >> 16);
}

/* Level 6: 8-round Feistel block cipher mixer */
static uint32_t feistel_encrypt_block(uint32_t plain, uint32_t key) {
    uint32_t left = (plain >> 16) & 0xFFFFu;
    uint32_t right = plain & 0xFFFFu;
    uint32_t rk = key ^ 0xA5A55A5Au;
    uint32_t r;

    for (r = 0u; r < 8u; ++r) {
        uint32_t f_out = feistel_round_fn(right | (left << 16), rk, r) & 0xFFFFu;
        uint32_t next_left = right;
        uint32_t next_right = (left ^ f_out) & 0xFFFFu;
        left = next_left;
        right = next_right;
        rk = rotl32(rk + 0x9E3779B9u, 7u);
    }
    return (left << 16) | right;
}

/* Level 5: Auth token verifier with multi-branch guards */
static uint32_t verify_auth_token(EngineCtx *ctx, uint32_t supplied_token, uint8_t privilege) {
    uint32_t expected = feistel_encrypt_block(ctx->nonce ^ ctx->session_key, 0x517CC1B7u ^ (uint32_t)privilege);
    ctx->last_feistel = expected;

    if (privilege == 0u || privilege > 4u) {
        ctx->flags |= 0x01u;
        return 0u;
    }
    if ((supplied_token & 0xFFFFu) == (expected & 0xFFFFu)) {
        if (privilege >= 2u && ((supplied_token >> 16) == (expected >> 16))) {
            ctx->flags |= 0x10u;
            return 2u;
        }
        ctx->flags |= 0x08u;
        return 1u;
    }
    if ((supplied_token ^ expected) == 0x00FF00FFu) {
        ctx->flags |= 0x04u;
        return 1u;
    }
    return 0u;
}

/* Ring buffer + CRC32 (IEEE 802.3 polynomial 0xEDB88320) */
static void ring_push(RingBuffer *rb, uint32_t val) {
    rb->items[rb->head] = val;
    rb->head = (rb->head + 1u) % RING_CAP;
    if (rb->count < RING_CAP) {
        rb->count++;
    }
}

static uint32_t crc32_update_byte(uint32_t crc, uint8_t b) {
    uint32_t c = crc ^ (uint32_t)b;
    int bit;
    for (bit = 0; bit < 8; ++bit) {
        if ((c & 1u) != 0u) {
            c = (c >> 1) ^ 0xEDB88320u;
        } else {
            c >>= 1;
        }
    }
    return c;
}

static uint32_t ring_crc32(const RingBuffer *rb) {
    uint32_t crc = 0xFFFFFFFFu;
    uint32_t i;
    uint32_t start = (rb->count < RING_CAP) ? 0u : rb->head;
    for (i = 0u; i < rb->count; ++i) {
        uint32_t word = rb->items[(start + i) % RING_CAP];
        crc = crc32_update_byte(crc, (uint8_t)(word & 0xFFu));
        crc = crc32_update_byte(crc, (uint8_t)((word >> 8) & 0xFFu));
        crc = crc32_update_byte(crc, (uint8_t)((word >> 16) & 0xFFu));
        crc = crc32_update_byte(crc, (uint8_t)((word >> 24) & 0xFFu));
    }
    return crc ^ 0xFFFFFFFFu;
}

/* Mutual recursion: eval_expr_add <-> eval_expr_mul <-> eval_expr_atom */
static int32_t eval_expr_add(ExprParser *p);

static void parser_skip_ws(ExprParser *p) {
    while (p->src[p->pos] == ' ' || p->src[p->pos] == '\t') {
        p->pos++;
    }
}

static int32_t eval_expr_atom(ExprParser *p) {
    int32_t sign = 1;
    int32_t val = 0;
    parser_skip_ws(p);

    if (p->depth > 16) {
        p->error = 1;
        return 0;
    }
    if (p->src[p->pos] == '-') {
        sign = -1;
        p->pos++;
        parser_skip_ws(p);
    }
    if (p->src[p->pos] == '(') {
        p->pos++;
        p->depth++;
        val = eval_expr_add(p);
        p->depth--;
        parser_skip_ws(p);
        if (p->src[p->pos] == ')') {
            p->pos++;
        } else {
            p->error = 2;
        }
        return sign * val;
    }
    if (p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
        while (p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            val = val * 10 + (int32_t)(p->src[p->pos] - '0');
            p->pos++;
        }
        return sign * val;
    }
    p->error = 3;
    return 0;
}

static int32_t eval_expr_mul(ExprParser *p) {
    int32_t lhs = eval_expr_atom(p);
    for (;;) {
        char op;
        int32_t rhs;
        parser_skip_ws(p);
        op = p->src[p->pos];
        if (op != '*' && op != '/' && op != '%') {
            break;
        }
        p->pos++;
        rhs = eval_expr_atom(p);
        if (op == '*') {
            lhs = lhs * rhs;
        } else if (op == '/') {
            lhs = (rhs != 0) ? (lhs / rhs) : 0;
        } else {
            lhs = (rhs != 0) ? (lhs % rhs) : 0;
        }
    }
    return lhs;
}

static int32_t eval_expr_add(ExprParser *p) {
    int32_t lhs = eval_expr_mul(p);
    for (;;) {
        char op;
        int32_t rhs;
        parser_skip_ws(p);
        op = p->src[p->pos];
        if (op != '+' && op != '-') {
            break;
        }
        p->pos++;
        rhs = eval_expr_mul(p);
        if (op == '+') {
            lhs = lhs + rhs;
        } else {
            lhs = lhs - rhs;
        }
    }
    return lhs;
}

static int32_t evaluate_policy_expr(const char *expr, uint32_t mix_salt) {
    ExprParser p;
    int32_t result;
    p.src = expr;
    p.pos = 0u;
    p.depth = 0;
    p.error = 0;
    result = eval_expr_add(&p);
    if (p.error != 0) {
        return -1000 - p.error;
    }
    return result + (int32_t)(mix_salt & 0x3Fu);
}

/* Level 4: 5-state FSM with nested switch & compound guards */
static void fsm_step(EngineCtx *ctx, const FrameEvent *ev) {
    ring_push(&ctx->log_ring, ((uint32_t)ctx->state << 24) | ((uint32_t)ev->kind << 16) | (ev->param_a & 0xFFFFu));

    if (ev->kind == EV_RESET) {
        if (ctx->state != ST_LOCKED || ev->privilege >= 4u) {
            ctx->state = ST_INIT;
            ctx->auth_ok = 0u;
            ctx->fail_count = 0u;
            ctx->flags |= 0x80u;
            return;
        }
    }

    switch (ctx->state) {
        case ST_INIT:
            if (ev->kind == EV_HELLO && ev->param_a != 0u) {
                ctx->session_key = feistel_encrypt_block(ev->param_a, ev->param_b ^ 0x13572468u);
                ctx->state = ST_HANDSHAKE;
            } else {
                ctx->fail_count++;
            }
            break;

        case ST_HANDSHAKE:
            switch (ev->kind) {
                case EV_CHALLENGE:
                    if ((ev->param_a ^ ev->param_b) != 0u) {
                        ctx->nonce = rotl32(ev->param_a + ctx->session_key, 11u) ^ ev->param_b;
                        ctx->state = ST_AUTH_WAIT;
                    } else {
                        ctx->fail_count++;
                    }
                    break;
                case EV_HELLO:
                    ctx->session_key ^= ev->param_a;
                    break;
                default:
                    ctx->fail_count++;
                    if (ctx->fail_count >= 3u) {
                        ctx->state = ST_LOCKED;
                    }
                    break;
            }
            break;

        case ST_AUTH_WAIT:
            if (ev->kind == EV_AUTH_TOKEN) {
                uint32_t level = verify_auth_token(ctx, ev->param_a, ev->privilege);
                if (level >= 1u) {
                    ctx->auth_ok = 1u;
                    ctx->state = ST_ACTIVE;
                    ctx->flags |= (level << 12);
                } else {
                    ctx->fail_count++;
                    if (ctx->fail_count >= 2u) {
                        ctx->state = ST_LOCKED;
                    }
                }
            } else {
                ctx->fail_count++;
            }
            break;

        case ST_ACTIVE:
            switch (ev->kind) {
                case EV_EXEC_CMD: {
                    uint32_t mixed = feistel_encrypt_block(ev->param_a ^ ctx->last_feistel, ev->param_b + (uint32_t)ev->privilege);
                    ctx->last_feistel = mixed;
                    ring_push(&ctx->log_ring, mixed);
                    if ((ev->param_b & 0x0Fu) == 0x0Fu && ev->privilege < 3u) {
                        ctx->state = ST_LOCKED;
                        ctx->auth_ok = 0u;
                    }
                    break;
                }
                case EV_CHALLENGE:
                    ctx->nonce = feistel_encrypt_block(ctx->nonce, ev->param_a);
                    break;
                default:
                    ctx->flags |= 0x20u;
                    break;
            }
            break;

        case ST_LOCKED:
            ctx->flags |= 0x40u;
            ring_push(&ctx->log_ring, 0xDEAD0000u | (ctx->fail_count & 0xFFFFu));
            break;

        default:
            ctx->state = ST_LOCKED;
            break;
    }
}

/* Level 3: Batch processor combining FSM + mutual-recursion expression policy */
static uint32_t process_frame_batch(
    EngineCtx *ctx,
    const FrameEvent *events,
    size_t event_count,
    const char *policy_expr
) {
    size_t i;
    for (i = 0u; i < event_count; ++i) {
        fsm_step(ctx, &events[i]);
    }
    ctx->last_expr = evaluate_policy_expr(policy_expr, ctx->last_feistel ^ ctx->flags);
    ring_push(&ctx->log_ring, (uint32_t)ctx->last_expr ^ ctx->session_key);
    return ring_crc32(&ctx->log_ring);
}

/* Level 2: Deterministic scenario runner */
static void run_scenario(
    int id,
    uint32_t seed_a,
    uint32_t seed_b,
    uint8_t priv,
    int tamper_token,
    int send_reset,
    const char *expr
) {
    EngineCtx ctx;
    FrameEvent evs[6];
    size_t n = 0u;
    uint32_t expected_tok;
    uint32_t crc;

    memset(&ctx, 0, sizeof(ctx));
    ctx.state = ST_INIT;

    evs[n].kind = EV_HELLO;
    evs[n].param_a = seed_a;
    evs[n].param_b = seed_b;
    evs[n].privilege = priv;
    n++;

    evs[n].kind = EV_CHALLENGE;
    evs[n].param_a = seed_a ^ 0x0F1E2D3Cu;
    evs[n].param_b = seed_b + 0x10203040u;
    evs[n].privilege = priv;
    n++;

    /* Precompute valid or tampered token using the same deterministic handshake math */
    {
        uint32_t sk = feistel_encrypt_block(seed_a, seed_b ^ 0x13572468u);
        uint32_t nc = rotl32((seed_a ^ 0x0F1E2D3Cu) + sk, 11u) ^ (seed_b + 0x10203040u);
        expected_tok = feistel_encrypt_block(nc ^ sk, 0x517CC1B7u ^ (uint32_t)priv);
        if (tamper_token == 1) {
            expected_tok ^= 0x00FF00FFu; /* soft-bypass branch */
        } else if (tamper_token == 2) {
            expected_tok ^= 0x12345678u; /* invalid token */
        }
    }

    evs[n].kind = EV_AUTH_TOKEN;
    evs[n].param_a = expected_tok;
    evs[n].param_b = 0u;
    evs[n].privilege = priv;
    n++;

    if (tamper_token == 2) {
        evs[n].kind = EV_AUTH_TOKEN;
        evs[n].param_a = expected_tok ^ 0x55AA55AAu;
        evs[n].param_b = 0u;
        evs[n].privilege = priv;
        n++;
    }

    evs[n].kind = EV_EXEC_CMD;
    evs[n].param_a = seed_a + 0x777u;
    evs[n].param_b = (uint32_t)(id * 17 + (tamper_token == 3 ? 0x0F : 0x04));
    evs[n].privilege = priv;
    n++;

    if (send_reset) {
        evs[n].kind = EV_RESET;
        evs[n].param_a = 0u;
        evs[n].param_b = 0u;
        evs[n].privilege = priv;
        n++;
    }

    crc = process_frame_batch(&ctx, evs, n, expr);
    printf(
        "SCENARIO=%d STATE=%s AUTH=%u FEISTEL=0x%08X EXPR=%d CRC=0x%08X\n",
        id,
        state_name(ctx.state),
        ctx.auth_ok,
        ctx.last_feistel,
        ctx.last_expr,
        crc
    );
}

/* Level 1: Entry point */
int main(void) {
    run_scenario(1, 0x10293847u, 0x55667788u, 3u, 0, 0, "(12 + 8 * 3) * (7 - 2) + 19");
    run_scenario(2, 0xCAFEBABEu, 0x11223344u, 1u, 1, 0, "100 / (3 + 2) + (9 * 4 - 6) % 7");
    run_scenario(3, 0x00ABCDEFu, 0x99887766u, 2u, 2, 0, "((5 + 3) * (2 + 4) - 10) / 2");
    run_scenario(4, 0x7F6E5D4Cu, 0x3B2A1908u, 2u, 3, 0, "-15 + (42 - (8 + 4) * 2) * 3");
    run_scenario(5, 0xDEADBEEFu, 0x01020304u, 4u, 2, 1, "(18 % 5 + 7) * (6 + (3 * 2))");
    run_scenario(6, 0x31415926u, 0x27182818u, 4u, 0, 0, "((10 + 20) * 3 - (7 * 5)) / 5 + 11");
    return 0;
}
