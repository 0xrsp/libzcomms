#pragma once
// Broker wire protocol of zc/pty: frames `u32 session, u8 type, u32 length, payload`, little endian, in both
// directions over the broker pipe. Public for the tests; apps don't need it. Pure (no Win32): the parser is
// unit-tested with malformed input. Everything read is validated here (known type for the direction, bounded length,
// exact per-type payload layout); a malformed frame makes the reader fail for good and the connection is dropped.
#include "zc/types.h"
#include "zc/vec.h"

enum ProtoType : u8 {
    // GUI -> broker
    PROTO_SPAWN = 1,            // u32 cols, u32 rows, str cmdline, str cwd, str env (str = u32 length + UTF-8)
    PROTO_INPUT = 2,            // bytes for the child
    PROTO_RESIZE = 3,           // u32 cols, u32 rows
    PROTO_CLOSE = 4,            // (empty)
    // broker -> GUI
    PROTO_SPAWNED = 0x81,       // u32 pid
    PROTO_SPAWN_FAILED = 0x82,  // UTF-8 message
    PROTO_OUTPUT = 0x83,        // bytes from the child
    PROTO_EXITED = 0x84,        // u32 exit code
};

enum ProtoDir : u8 { PROTO_TO_BROKER, PROTO_TO_GUI };

constexpr u32 PROTO_HEADER_SIZE = 9;
constexpr u32 PROTO_MAX_PAYLOAD = 1u << 20;
constexpr u32 PROTO_MAX_CMDLINE = 32767;    // CreateProcessW limit (bytes of UTF-8 here; checked again when widened)
constexpr u32 PROTO_MAX_CWD = 32767;
constexpr u32 PROTO_MAX_ENV = 65536;
constexpr u32 PROTO_MAX_MESSAGE = 4096;

struct ProtoFrame {
    u32 session;
    u8 type;
    u32 len;
    const u8* payload;      // points into the reader's buffer: valid until the next proto_reader_feed
};

// Incremental frame reader: feed whatever ReadFile returned, then take frames until PROTO_NEED_MORE.
struct ProtoReader {
    Vec<u8> buf;
    u32 pos;                // start of the unparsed bytes in buf
    ProtoDir dir;           // frames accepted: PROTO_TO_BROKER on the broker side, PROTO_TO_GUI on the GUI side
    bool bad;               // sticky: a malformed frame was seen
};

enum ProtoResult { PROTO_NEED_MORE, PROTO_FRAME, PROTO_MALFORMED };

bool proto_reader_feed(ProtoReader* r, const u8* data, u32 len);   // false: out of memory
ProtoResult proto_reader_next(ProtoReader* r, ProtoFrame* f);
void proto_reader_free(ProtoReader* r);

// Per-type payload check (also done by proto_reader_next).
bool proto_frame_valid(const ProtoFrame* f, ProtoDir dir);

struct ProtoSpawnMsg {
    u32 cols, rows;
    const char* cmdline; u32 cmdline_len;   // not NUL-terminated when parsed
    const char* cwd; u32 cwd_len;
    const char* env; u32 env_len;
};

bool proto_parse_spawn(const u8* payload, u32 len, ProtoSpawnMsg* m);

// Encoding: each appends one complete frame to `out`. False when out of memory or the payload is too long.
bool proto_write(Vec<u8>* out, u32 session, u8 type, const void* payload, u32 len);
bool proto_write_u32(Vec<u8>* out, u32 session, u8 type, u32 value);
bool proto_write_size(Vec<u8>* out, u32 session, u8 type, u32 cols, u32 rows);
bool proto_write_spawn(Vec<u8>* out, u32 session, const ProtoSpawnMsg* m);

void proto_put_header(u8* out, u32 session, u8 type, u32 len);     // out: PROTO_HEADER_SIZE bytes
u32 proto_get_u32(const u8* p);
