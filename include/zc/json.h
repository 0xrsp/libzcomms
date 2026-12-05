#pragma once
// Small JSON reader and writer (RFC 8259): --json output, MCP / JSON-RPC, settings and project files.
// Reader: parses into a flat node table (ids, no pointers); strings are unescaped into one buffer.
// Writer: appends to a growable char buffer; always produces valid UTF-8 (bad input bytes become U+FFFD).
#include "zc/vec.h"

constexpr u32 JSON_NONE = 0xFFFFFFFFu;

enum JsonKind : u8 { JSON_NULL, JSON_FALSE, JSON_TRUE, JSON_NUMBER, JSON_STRING, JSON_ARRAY, JSON_OBJECT };

struct JsonNode {
    u8 kind;            // JsonKind
    u32 key;            // member of an object: offset of its key in JsonDoc.strs, else JSON_NONE
    u32 next;           // next sibling, JSON_NONE at the end
    u32 first;          // array / object: first child, JSON_NONE when empty
    u32 count;          // array / object: number of children
    u32 str, len;       // string: unescaped text in strs; number: its source text in strs
    u32 klen;           // member of an object: byte length of its key (a key may contain \u0000)
    f64 num;
};

struct JsonDoc {
    Vec<JsonNode> nodes;    // nodes.data[0] is the root
    Vec<char> strs;
    char err[128];
};

constexpr u32 JSON_MAX_DEPTH = 64;     // reader: containers nested deeper fail the parse
// Reader: documents with more values fail the parse. Bounds the node table at JSON_MAX_NODES * sizeof(JsonNode)
// however dense the input ("[0,0,..." is a node per 2 bytes); real documents are much sparser (a browser
// accessibility tree, a node per ~15 bytes: 4M nodes is a ~60 MB document).
constexpr u32 JSON_MAX_NODES = 1u << 22;

// Parses `len` bytes. False on malformed input (message in doc->err), nesting deeper than JSON_MAX_DEPTH or more
// than JSON_MAX_NODES values.
bool json_parse(JsonDoc* d, const char* text, u32 len);
void json_free(JsonDoc* d);

// Member of an object, or JSON_NONE. The whole key must match: "a\u0000b" is not found as "a".
u32 json_get(const JsonDoc* d, u32 obj, const char* key);
inline const JsonNode* json_node(const JsonDoc* d, u32 n) { return n < d->nodes.count ? &d->nodes.data[n] : nullptr; }
inline u8 json_kind(const JsonDoc* d, u32 n) { return n < d->nodes.count ? d->nodes.data[n].kind : (u8)JSON_NULL; }
const char* json_str(const JsonDoc* d, u32 n);              // string value (or a number's text); "" otherwise
inline const char* json_key(const JsonDoc* d, u32 n) { return n >= d->nodes.count || d->nodes.data[n].key == JSON_NONE ? "" : d->strs.data + d->nodes.data[n].key; }
// Non-negative integer number (or a numeric string: decimal digits, or "0x" + hex digits). False on anything else,
// including signs, blanks and values above 2^64 - 1.
bool json_u64(const JsonDoc* d, u32 n, u64* out);
bool json_bool(const JsonDoc* d, u32 n, bool* out);

// ---- writer ----

struct JsonWriter {
    Vec<char>* out;
    u32 depth;
    bool need_comma[JSON_MAX_DEPTH + 1];    // every document the reader accepts can be written back
    bool after_key;
};

void jw_init(JsonWriter* w, Vec<char>* out);
void jw_obj_begin(JsonWriter* w);
void jw_obj_end(JsonWriter* w);
void jw_arr_begin(JsonWriter* w);
void jw_arr_end(JsonWriter* w);
void jw_key(JsonWriter* w, const char* key);
void jw_str(JsonWriter* w, const char* s);
void jw_str_n(JsonWriter* w, const char* s, u32 len);
void jw_u64(JsonWriter* w, u64 v);
void jw_i64(JsonWriter* w, i64 v);
void jw_f64(JsonWriter* w, f64 v);
void jw_bool(JsonWriter* w, bool v);
void jw_null(JsonWriter* w);
void jw_hex(JsonWriter* w, u64 v);          // "0x1400010A0" (addresses as strings: JSON numbers lose precision > 2^53)
void jw_raw(JsonWriter* w, const char* json, u32 len);      // already-encoded JSON value
// Escaped string contents (no quotes) appended to `out`.
void json_escape(Vec<char>* out, const char* s, u32 len);

// Appends bytes to a char buffer (shared by the JSON writer and any other text output).
void buf_append(Vec<char>* b, const char* s, u32 len);
void buf_printf(Vec<char>* b, const char* fmt, ...) PRINTF_FMT(2, 3);
