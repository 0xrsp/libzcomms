#include "zc/pty_proto.h"
#include <string.h>

u32 proto_get_u32(const u8* p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static void put_u32(u8* p, u32 v) {
    p[0] = (u8)v;
    p[1] = (u8)(v >> 8);
    p[2] = (u8)(v >> 16);
    p[3] = (u8)(v >> 24);
}

void proto_put_header(u8* out, u32 session, u8 type, u32 len) {
    put_u32(out, session);
    out[4] = type;
    put_u32(out + 5, len);
}

static bool type_known(u8 type, ProtoDir dir) {
    if (dir == PROTO_TO_BROKER) return type >= PROTO_SPAWN && type <= PROTO_CLOSE;
    return type >= PROTO_SPAWNED && type <= PROTO_EXITED;
}

// One length-prefixed string at *pos; advances *pos. Strings never contain NUL (they become C strings later).
static bool take_string(const u8* p, u32 len, u32* pos, u32 max, const char** s, u32* n) {
    if (len - *pos < 4) return false;
    const u32 sl = proto_get_u32(p + *pos);
    *pos += 4;
    if (sl > max || sl > len - *pos) return false;
    if (memchr(p + *pos, 0, sl)) return false;
    *s = (const char*)(p + *pos);
    *n = sl;
    *pos += sl;
    return true;
}

bool proto_parse_spawn(const u8* payload, u32 len, ProtoSpawnMsg* m) {
    *m = {};
    if (len < 8 || len > PROTO_MAX_PAYLOAD) return false;
    m->cols = proto_get_u32(payload);
    m->rows = proto_get_u32(payload + 4);
    u32 pos = 8;
    if (!take_string(payload, len, &pos, PROTO_MAX_CMDLINE, &m->cmdline, &m->cmdline_len)) return false;
    if (!take_string(payload, len, &pos, PROTO_MAX_CWD, &m->cwd, &m->cwd_len)) return false;
    if (!take_string(payload, len, &pos, PROTO_MAX_ENV, &m->env, &m->env_len)) return false;
    return pos == len && m->cmdline_len > 0;
}

bool proto_frame_valid(const ProtoFrame* f, ProtoDir dir) {
    if (!type_known(f->type, dir) || f->len > PROTO_MAX_PAYLOAD || f->session == 0) return false;
    switch (f->type) {
        case PROTO_SPAWN: {
            ProtoSpawnMsg m;
            return proto_parse_spawn(f->payload, f->len, &m);
        }
        case PROTO_RESIZE: return f->len == 8;
        case PROTO_CLOSE: return f->len == 0;
        case PROTO_SPAWNED:
        case PROTO_EXITED: return f->len == 4;
        case PROTO_SPAWN_FAILED: return f->len <= PROTO_MAX_MESSAGE;
        default: return true;   // INPUT / OUTPUT: any bytes
    }
}

bool proto_reader_feed(ProtoReader* r, const u8* data, u32 len) {
    if (r->pos) {   // drop parsed bytes first (payload pointers of earlier frames become invalid here)
        const u32 rest = r->buf.count - r->pos;
        memmove(r->buf.data, r->buf.data + r->pos, rest);
        r->buf.count = rest;
        r->pos = 0;
    }
    return vec_append(&r->buf, data, len);
}

ProtoResult proto_reader_next(ProtoReader* r, ProtoFrame* f) {
    if (r->bad) return PROTO_MALFORMED;
    const u32 avail = r->buf.count - r->pos;
    if (avail < PROTO_HEADER_SIZE) return PROTO_NEED_MORE;
    const u8* h = r->buf.data + r->pos;
    f->session = proto_get_u32(h);
    f->type = h[4];
    f->len = proto_get_u32(h + 5);
    f->payload = nullptr;
    // Reject a bad header before waiting for its payload, so an oversized length can't make us buffer forever.
    if (!type_known(f->type, r->dir) || f->len > PROTO_MAX_PAYLOAD || f->session == 0) {
        r->bad = true;
        return PROTO_MALFORMED;
    }
    if (avail - PROTO_HEADER_SIZE < f->len) return PROTO_NEED_MORE;
    f->payload = h + PROTO_HEADER_SIZE;
    if (!proto_frame_valid(f, r->dir)) {
        r->bad = true;
        return PROTO_MALFORMED;
    }
    r->pos += PROTO_HEADER_SIZE + f->len;
    return PROTO_FRAME;
}

void proto_reader_free(ProtoReader* r) {
    vec_free(&r->buf);
    r->pos = 0;
    r->bad = false;
}

bool proto_write(Vec<u8>* out, u32 session, u8 type, const void* payload, u32 len) {
    if (len > PROTO_MAX_PAYLOAD) return false;
    const u32 at = out->count;
    if (!vec_reserve(out, at + PROTO_HEADER_SIZE + len)) return false;
    proto_put_header(out->data + at, session, type, len);
    if (len) memcpy(out->data + at + PROTO_HEADER_SIZE, payload, len);
    out->count = at + PROTO_HEADER_SIZE + len;
    return true;
}

bool proto_write_u32(Vec<u8>* out, u32 session, u8 type, u32 value) {
    u8 b[4];
    put_u32(b, value);
    return proto_write(out, session, type, b, 4);
}

bool proto_write_size(Vec<u8>* out, u32 session, u8 type, u32 cols, u32 rows) {
    u8 b[8];
    put_u32(b, cols);
    put_u32(b + 4, rows);
    return proto_write(out, session, type, b, 8);
}

bool proto_write_spawn(Vec<u8>* out, u32 session, const ProtoSpawnMsg* m) {
    if (m->cmdline_len == 0 || m->cmdline_len > PROTO_MAX_CMDLINE || m->cwd_len > PROTO_MAX_CWD || m->env_len > PROTO_MAX_ENV)
        return false;
    const u32 len = 8 + 12 + m->cmdline_len + m->cwd_len + m->env_len;
    const u32 at = out->count;
    if (!vec_reserve(out, at + PROTO_HEADER_SIZE + len)) return false;
    u8* p = out->data + at;
    proto_put_header(p, session, PROTO_SPAWN, len);
    p += PROTO_HEADER_SIZE;
    put_u32(p, m->cols);
    put_u32(p + 4, m->rows);
    p += 8;
    const char* strs[3] = { m->cmdline, m->cwd, m->env };
    const u32 lens[3] = { m->cmdline_len, m->cwd_len, m->env_len };
    for (u32 i = 0; i < 3; ++i) {
        put_u32(p, lens[i]);
        if (lens[i]) memcpy(p + 4, strs[i], lens[i]);
        p += 4 + lens[i];
    }
    out->count = at + PROTO_HEADER_SIZE + len;
    return true;
}
