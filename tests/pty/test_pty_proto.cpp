// Broker protocol parser (malformed / truncated / oversized input) and the environment block builder.
#include "zc/pty_proto.h"
#include "../../src/pty/pty_internal.h"
#include "zc/test.h"
#include <string.h>

static ProtoResult feed_one(ProtoReader* r, const Vec<u8>& bytes, ProtoFrame* f) {
    proto_reader_feed(r, bytes.data, bytes.count);
    return proto_reader_next(r, f);
}

TEST(test_proto_round_trip, "pty: protocol round trip") {
    Vec<u8> out = {};
    const ProtoSpawnMsg m = { 120, 30, "cmd.exe /k", 10, "C:\\x", 4, "A=1\nB=2", 7 };
    CHECK(proto_write_spawn(&out, 7, &m));
    CHECK(proto_write(&out, 7, PROTO_INPUT, "dir\r", 4));
    CHECK(proto_write_size(&out, 7, PROTO_RESIZE, 100, 40));
    CHECK(proto_write(&out, 7, PROTO_CLOSE, nullptr, 0));

    // Byte by byte: frames only appear once complete.
    ProtoReader r = {};
    r.dir = PROTO_TO_BROKER;
    ProtoFrame f;
    u32 frames = 0;
    for (u32 i = 0; i < out.count; ++i) {
        CHECK(proto_reader_feed(&r, out.data + i, 1));
        ProtoResult res;
        while ((res = proto_reader_next(&r, &f)) == PROTO_FRAME) {
            CHECK(f.session == 7);
            if (frames == 0) {
                ProtoSpawnMsg p;
                CHECK(f.type == PROTO_SPAWN && proto_parse_spawn(f.payload, f.len, &p));
                CHECK(p.cols == 120 && p.rows == 30 && p.cmdline_len == 10 && !memcmp(p.cmdline, "cmd.exe /k", 10));
                CHECK(p.cwd_len == 4 && !memcmp(p.cwd, "C:\\x", 4) && p.env_len == 7);
            } else if (frames == 1) {
                CHECK(f.type == PROTO_INPUT && f.len == 4 && !memcmp(f.payload, "dir\r", 4));
            } else if (frames == 2) {
                CHECK(f.type == PROTO_RESIZE && proto_get_u32(f.payload) == 100 && proto_get_u32(f.payload + 4) == 40);
            } else {
                CHECK(f.type == PROTO_CLOSE && f.len == 0);
            }
            ++frames;
        }
        CHECK(res == PROTO_NEED_MORE);
    }
    CHECK(frames == 4);
    proto_reader_free(&r);
    vec_free(&out);
}

TEST(test_proto_malformed, "pty: protocol rejects malformed frames") {
    ProtoFrame f;
    Vec<u8> b = {};
    auto reject = [&](ProtoDir dir) {
        ProtoReader r = {};
        r.dir = dir;
        const ProtoResult res = feed_one(&r, b, &f);
        // Sticky: once malformed, always malformed, even after more (valid) bytes.
        const u8 more[PROTO_HEADER_SIZE] = { 1, 0, 0, 0, PROTO_CLOSE, 0, 0, 0, 0 };
        proto_reader_feed(&r, more, sizeof(more));
        const bool sticky = proto_reader_next(&r, &f) == PROTO_MALFORMED;
        proto_reader_free(&r);
        b.count = 0;
        return res == PROTO_MALFORMED && sticky;
    };
    u8 h[PROTO_HEADER_SIZE];

    proto_put_header(h, 1, 0x55, 0);                    // unknown type
    vec_append(&b, h, sizeof(h));
    CHECK(reject(PROTO_TO_BROKER));
    proto_put_header(h, 1, PROTO_OUTPUT, 0);            // valid type, wrong direction
    vec_append(&b, h, sizeof(h));
    CHECK(reject(PROTO_TO_BROKER));
    proto_put_header(h, 1, PROTO_INPUT, 0);
    vec_append(&b, h, sizeof(h));
    CHECK(reject(PROTO_TO_GUI));
    proto_put_header(h, 0, PROTO_INPUT, 0);             // session 0
    vec_append(&b, h, sizeof(h));
    CHECK(reject(PROTO_TO_BROKER));
    proto_put_header(h, 1, PROTO_INPUT, PROTO_MAX_PAYLOAD + 1);     // oversized: rejected from the header alone
    vec_append(&b, h, sizeof(h));
    CHECK(reject(PROTO_TO_BROKER));
    proto_put_header(h, 1, PROTO_OUTPUT, 0xFFFFFFFF);
    vec_append(&b, h, sizeof(h));
    CHECK(reject(PROTO_TO_GUI));
    proto_write_size(&b, 1, PROTO_RESIZE, 1, 1);        // RESIZE with 7 bytes of payload
    b.data[5] = 7;
    b.count -= 1;
    CHECK(reject(PROTO_TO_BROKER));
    proto_write(&b, 1, PROTO_CLOSE, "x", 1);            // CLOSE with payload
    CHECK(reject(PROTO_TO_BROKER));
    proto_write(&b, 1, PROTO_EXITED, "abc", 3);
    CHECK(reject(PROTO_TO_GUI));
    proto_write(&b, 1, PROTO_SPAWNED, "abcde", 5);
    CHECK(reject(PROTO_TO_GUI));
    {
        static char big[PROTO_MAX_MESSAGE + 1];
        memset(big, 'x', sizeof(big));
        proto_write(&b, 1, PROTO_SPAWN_FAILED, big, sizeof(big));
        CHECK(reject(PROTO_TO_GUI));
    }

    // SPAWN payloads: string lengths past the end, missing strings, trailing bytes, embedded NUL, empty cmdline.
    const ProtoSpawnMsg m = { 80, 25, "cmd", 3, "", 0, "", 0 };
    proto_write_spawn(&b, 1, &m);
    const u32 good_len = b.count;
    ProtoReader ok = {};
    ok.dir = PROTO_TO_BROKER;
    CHECK(feed_one(&ok, b, &f) == PROTO_FRAME);
    proto_reader_free(&ok);
    b.data[PROTO_HEADER_SIZE + 8] = 200;                // cmdline length 200 > payload
    CHECK(reject(PROTO_TO_BROKER));
    proto_write_spawn(&b, 1, &m);
    b.data[PROTO_HEADER_SIZE + 8 + 4 + 1] = 0;          // "c\0d"
    CHECK(reject(PROTO_TO_BROKER));
    proto_write_spawn(&b, 1, &m);                       // trailing garbage inside the payload
    vec_push(&b, (u8)'z');
    b.data[5] = (u8)(good_len - PROTO_HEADER_SIZE + 1);
    CHECK(reject(PROTO_TO_BROKER));
    proto_write_spawn(&b, 1, &m);                       // truncated payload (header says shorter)
    b.data[5] = 10;
    b.count = PROTO_HEADER_SIZE + 10;
    CHECK(reject(PROTO_TO_BROKER));
    {
        const u8 empty_cmd[] = { 80, 0, 0, 0, 25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        proto_write(&b, 1, PROTO_SPAWN, empty_cmd, sizeof(empty_cmd));
        CHECK(reject(PROTO_TO_BROKER));
    }
    {
        u8 huge_str[] = { 80, 0, 0, 0, 25, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF };
        proto_write(&b, 1, PROTO_SPAWN, huge_str, sizeof(huge_str));
        CHECK(reject(PROTO_TO_BROKER));
    }

    // Truncated frames just wait for more bytes.
    ProtoReader r = {};
    r.dir = PROTO_TO_GUI;
    proto_write(&b, 3, PROTO_OUTPUT, "hello", 5);
    CHECK(proto_reader_feed(&r, b.data, 4) && proto_reader_next(&r, &f) == PROTO_NEED_MORE);
    CHECK(proto_reader_feed(&r, b.data + 4, 8) && proto_reader_next(&r, &f) == PROTO_NEED_MORE);
    CHECK(proto_reader_feed(&r, b.data + 12, b.count - 12) && proto_reader_next(&r, &f) == PROTO_FRAME);
    CHECK(f.len == 5 && !memcmp(f.payload, "hello", 5));
    proto_reader_free(&r);
    vec_free(&b);

    // Deterministic garbage never crashes and never yields an out-of-bounds frame.
    u32 seed = 12345;
    for (u32 round = 0; round < 2000; ++round) {
        u8 junk[64];
        for (u8& c : junk) {
            seed = seed * 1103515245u + 12345u;
            c = (u8)(seed >> 16);
        }
        if (round & 1) junk[4] = (u8)(PROTO_SPAWN + (round >> 1) % 4);
        ProtoReader g = {};
        g.dir = (round & 2) ? PROTO_TO_GUI : PROTO_TO_BROKER;
        proto_reader_feed(&g, junk, sizeof(junk));
        while (proto_reader_next(&g, &f) == PROTO_FRAME) CHECK(f.payload + f.len <= g.buf.data + g.buf.count);
        proto_reader_free(&g);
    }
}

static bool block_equals(const Vec<wchar_t>& v, const wchar_t* expect, u32 expect_len) {
    return v.count == expect_len && !memcmp(v.data, expect, expect_len * sizeof(wchar_t));
}

TEST(test_env_block, "pty: environment block merge + sort") {
    Vec<wchar_t> out = {};
    static const wchar_t base[] = L"=C:=C:\\x\0Path=C:\\w\0b=2\0A=1\0";
    CHECK(pty_env_block(base, "a=x\nC=3\r\n\nnoequals\n=bad\nPATH=C:\\new", false, &out));
    static const wchar_t expect[] = L"=C:=C:\\x\0a=x\0b=2\0C=3\0PATH=C:\\new\0";
    CHECK(block_equals(out, expect, ARRAY_COUNT(expect)));

    CHECK(pty_env_block(base, nullptr, false, &out));
    static const wchar_t expect2[] = L"=C:=C:\\x\0A=1\0b=2\0Path=C:\\w\0";
    CHECK(block_equals(out, expect2, ARRAY_COUNT(expect2)));

    static const wchar_t empty[] = L"\0";
    CHECK(pty_env_block(empty, "", false, &out));
    CHECK(out.count == 2 && out.data[0] == 0 && out.data[1] == 0);
    CHECK(pty_env_block(empty, "X=\xC3\xA9", false, &out));
    static const wchar_t expect3[] = L"X=\u00e9\0";
    CHECK(block_equals(out, expect3, ARRAY_COUNT(expect3)));
    vec_free(&out);
}
