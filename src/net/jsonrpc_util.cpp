// JSON-RPC helpers: ids, JSON re-serialization (see jsonrpc.h).
#include "zc/jsonrpc.h"
#include <string.h>

void jrpc_write_id(JsonWriter* w, const JrpcId* id) {
    if (!id || !id->valid) jw_null(w);
    else if (id->is_string) jw_str(w, id->text);
    else jw_raw(w, id->text, (u32)strlen(id->text));
}

bool jrpc_id_from(const JsonDoc* d, u32 node, JrpcId* out) {
    *out = {};
    const JsonNode* n = json_node(d, node);
    if (!n || (n->kind != JSON_NUMBER && n->kind != JSON_STRING)) return false;
    if (n->len >= sizeof(out->text)) return false;
    memcpy(out->text, d->strs.data + n->str, n->len);
    out->text[n->len] = 0;
    if (n->kind == JSON_STRING && memchr(out->text, 0, n->len)) return false;    // embedded NUL
    out->is_string = n->kind == JSON_STRING;
    out->valid = true;
    return true;
}

// The writer tracks commas for 63 nesting levels: anything deeper is written as null.
void jrpc_write_value(JsonWriter* w, const JsonDoc* d, u32 node) {
    const JsonNode* n = json_node(d, node);
    if (!n || ((n->kind == JSON_ARRAY || n->kind == JSON_OBJECT) && w->depth + 1 >= ARRAY_COUNT(w->need_comma))) {
        jw_null(w);
        return;
    }
    switch (n->kind) {
        case JSON_NULL: jw_null(w); break;
        case JSON_FALSE: jw_bool(w, false); break;
        case JSON_TRUE: jw_bool(w, true); break;
        case JSON_NUMBER: jw_raw(w, d->strs.data + n->str, n->len); break;
        case JSON_STRING: jw_str_n(w, d->strs.data + n->str, n->len); break;
        case JSON_ARRAY:
            jw_arr_begin(w);
            for (u32 c = n->first; c != JSON_NONE; c = d->nodes.data[c].next) jrpc_write_value(w, d, c);
            jw_arr_end(w);
            break;
        case JSON_OBJECT:
            jw_obj_begin(w);
            for (u32 c = n->first; c != JSON_NONE; c = d->nodes.data[c].next) {
                // The key by its length (it may contain \u0000, which json_key's C string would cut): written as a
                // string, then the ':' that jw_key writes.
                const JsonNode* k = &d->nodes.data[c];
                if (k->key == JSON_NONE) jw_str_n(w, "", 0);
                else jw_str_n(w, d->strs.data + k->key, k->klen);
                buf_append(w->out, ":", 1);
                w->after_key = true;
                jrpc_write_value(w, d, c);
            }
            jw_obj_end(w);
            break;
        default: jw_null(w); break;
    }
}

bool jrpc_write_json(JsonWriter* w, const char* json, u32 len, u8 want_kind) {
    JsonDoc d = {};
    const bool ok = json && json_parse(&d, json, len) && (want_kind == 0xFF || json_kind(&d, 0) == want_kind);
    if (ok) jrpc_write_value(w, &d, 0);
    json_free(&d);
    return ok;
}
