// Tool results <-> MCP CallToolResult content (see zc/mcp_result.h).
#include "zc/mcp_result.h"
#include "zc/jsonrpc.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

void mcp_result_free(McpToolResult* r) {
    vec_free(&r->text);
    vec_free(&r->structured);
    for (u32 i = 0; i < r->image_count; ++i) vec_free(&r->images[i].b64);
    *r = {};
}

void mcp_result_text(McpToolResult* r, const char* s, u32 len) {
    const u32 max = r->text_max ? r->text_max : MCP_RESULT_TEXT_MAX;
    if (r->text.count > max || (r->text.count == max && !len)) return;
    const u32 room = max - r->text.count;      // 0 when the text filled the limit exactly: the note follows now
    if (len <= room) {
        buf_append(&r->text, s, len);
        return;
    }
    u32 cut = room;
    while (cut && ((u8)s[cut] & 0xC0) == 0x80) --cut;     // not inside a UTF-8 sequence
    buf_append(&r->text, s, cut);
    buf_printf(&r->text, "\n... [output truncated at %u bytes]", max);
}

void mcp_result_printf(McpToolResult* r, const char* fmt, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) mcp_result_text(r, buf, (u32)n < sizeof(buf) ? (u32)n : (u32)sizeof(buf) - 1);
}

void mcp_result_error(McpToolResult* r, const char* fmt, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    r->text.count = 0;
    if (n > 0) mcp_result_text(r, buf, (u32)n < sizeof(buf) ? (u32)n : (u32)sizeof(buf) - 1);
    else buf_append(&r->text, "", 0);
    r->is_error = true;
}

bool mcp_result_image(McpToolResult* r, const char* b64, u32 len, const char* mime) {
    if (r->image_count >= MCP_RESULT_IMAGES || len > MCP_RESULT_IMAGE_MAX || !len) {
        mcp_result_printf(r, "[image %s, %u base64 bytes: not shown]", mime && *mime ? mime : "?", len);
        return false;
    }
    McpImage* im = &r->images[r->image_count];
    *im = {};
    buf_append(&im->b64, b64, len);
    if (im->b64.count != len) {
        vec_free(&im->b64);
        return false;
    }
    strncpy_s(im->mime, mime && *mime ? mime : "image/png", _TRUNCATE);
    ++r->image_count;
    return true;
}

static void sep(McpToolResult* r) {
    if (r->text.count && r->text.data[r->text.count - 1] != '\n') mcp_result_text(r, "\n", 1);
}

static const char* str_or(const JsonDoc* d, u32 obj, const char* key, const char* def) {
    const u32 n = json_get(d, obj, key);
    return json_kind(d, n) == JSON_STRING ? json_str(d, n) : def;
}

static void add_block(McpToolResult* r, const JsonDoc* d, u32 b) {
    const char* type = str_or(d, b, "type", "");
    if (!strcmp(type, "text")) {
        const u32 t = json_get(d, b, "text");
        if (json_kind(d, t) == JSON_STRING) {
            sep(r);
            mcp_result_text(r, json_str(d, t), d->nodes.data[t].len);
        }
    } else if (!strcmp(type, "image")) {
        const u32 data = json_get(d, b, "data");
        if (json_kind(d, data) == JSON_STRING)
            mcp_result_image(r, json_str(d, data), d->nodes.data[data].len, str_or(d, b, "mimeType", "image/png"));
    } else if (!strcmp(type, "audio")) {
        const u32 data = json_get(d, b, "data");
        sep(r);
        mcp_result_printf(r, "[audio %s, %u base64 bytes]", str_or(d, b, "mimeType", "?"),
                          json_kind(d, data) == JSON_STRING ? d->nodes.data[data].len : 0);
    } else if (!strcmp(type, "resource_link")) {
        sep(r);
        mcp_result_printf(r, "[resource link: %.200s <%.800s>%s%.300s]", str_or(d, b, "name", ""), str_or(d, b, "uri", ""),
                          json_get(d, b, "description") != JSON_NONE ? " " : "", str_or(d, b, "description", ""));
    } else if (!strcmp(type, "resource")) {
        const u32 res = json_get(d, b, "resource");
        const u32 text = json_get(d, res, "text");
        const u32 blob = json_get(d, res, "blob");
        sep(r);
        if (json_kind(d, text) == JSON_STRING) {
            mcp_result_printf(r, "[resource %.800s]\n", str_or(d, res, "uri", ""));
            mcp_result_text(r, json_str(d, text), d->nodes.data[text].len);
        } else {
            mcp_result_printf(r, "[resource %.800s: %s, %u base64 bytes]", str_or(d, res, "uri", ""),
                              str_or(d, res, "mimeType", "binary"), json_kind(d, blob) == JSON_STRING ? d->nodes.data[blob].len : 0);
        }
    } else {
        sep(r);
        mcp_result_printf(r, "[unsupported content block: %.60s]", type);
    }
}

void mcp_result_from_json(const JsonDoc* d, u32 result, McpToolResult* out) {
    bool err = false;
    json_bool(d, json_get(d, result, "isError"), &err);
    out->is_error = err;
    const u32 content = json_get(d, result, "content");
    bool any_text = false;
    if (json_kind(d, content) == JSON_ARRAY) {
        for (u32 b = d->nodes.data[content].first; b != JSON_NONE; b = d->nodes.data[b].next) {
            if (json_kind(d, b) != JSON_OBJECT) continue;
            add_block(out, d, b);
            any_text = any_text || !strcmp(str_or(d, b, "type", ""), "text");
        }
    }
    const u32 sc = json_get(d, result, "structuredContent");
    if (!any_text && sc != JSON_NONE) {
        Vec<char> j = {};
        JsonWriter w;
        jw_init(&w, &j);
        jrpc_write_value(&w, d, sc);
        sep(out);
        if (j.count) mcp_result_text(out, j.data, j.count);
        vec_free(&j);
    }
    if (!out->text.data) buf_append(&out->text, "", 0);
}

void mcp_result_to_json(const McpToolResult* r, JsonWriter* w) {
    jw_obj_begin(w);
    jw_key(w, "content");
    jw_arr_begin(w);
    if (r->text.count || !r->image_count) {
        jw_obj_begin(w);
        jw_key(w, "type");
        jw_str(w, "text");
        jw_key(w, "text");
        jw_str_n(w, r->text.data ? r->text.data : "", r->text.count);
        jw_obj_end(w);
    }
    for (u32 i = 0; i < r->image_count; ++i) {
        jw_obj_begin(w);
        jw_key(w, "type");
        jw_str(w, "image");
        jw_key(w, "data");
        jw_str_n(w, r->images[i].b64.data ? r->images[i].b64.data : "", r->images[i].b64.count);
        jw_key(w, "mimeType");
        jw_str(w, r->images[i].mime);
        jw_obj_end(w);
    }
    jw_arr_end(w);
    if (r->structured.count) {
        jw_key(w, "structuredContent");
        jw_raw(w, r->structured.data, r->structured.count);
    }
    jw_key(w, "isError");
    jw_bool(w, r->is_error);
    jw_obj_end(w);
}
