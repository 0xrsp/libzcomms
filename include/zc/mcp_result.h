#pragma once
// MCP tool result: text, images, optional structured content, error flag. Produced from an MCP CallToolResult (client
// side) or filled directly by a tool function (server side, zc/mcp_server.h). From multi-acc-ade's src/mcp/result.h.
#include "zc/json.h"

constexpr u32 MCP_RESULT_TEXT_MAX = 1024 * 1024;           // text beyond this is cut with a note (default)
constexpr u32 MCP_RESULT_TEXT_UNLIMITED = 0xFFFFFFFFu;     // McpToolResult.text_max: no cut
constexpr u32 MCP_RESULT_IMAGE_MAX = 16u * 1024 * 1024;    // base64 bytes per image; bigger ones are summarized
constexpr u32 MCP_RESULT_IMAGES = 8;

struct McpImage {
    Vec<char> b64;          // base64 (NUL-terminated)
    char mime[64];          // "image/png"
};

struct McpToolResult {
    Vec<char> text;         // NUL-terminated
    McpImage images[MCP_RESULT_IMAGES];
    u32 image_count;
    bool is_error;
    Vec<char> structured;   // server side: a JSON object sent as structuredContent (raw, must be valid; empty = none)
    u32 text_max;           // text limit (0 = MCP_RESULT_TEXT_MAX; MCP_RESULT_TEXT_UNLIMITED); set by the server core
};

void mcp_result_free(McpToolResult* r);
void mcp_result_text(McpToolResult* r, const char* s, u32 len);     // appends (bounded)
void mcp_result_printf(McpToolResult* r, const char* fmt, ...) PRINTF_FMT(2, 3);
void mcp_result_error(McpToolResult* r, const char* fmt, ...) PRINTF_FMT(2, 3);      // replaces the text, sets is_error
// Adds an image (base64 copied); false (summary text added instead) when full or too big.
bool mcp_result_image(McpToolResult* r, const char* b64, u32 len, const char* mime);

// CallToolResult object → result: text content joined, images kept, audio / resources / resource links summarized,
// structuredContent used as text when there is no text content, isError copied.
void mcp_result_from_json(const JsonDoc* d, u32 result, McpToolResult* out);
// Result → CallToolResult JSON object (server side): content, structuredContent (when set), isError.
void mcp_result_to_json(const McpToolResult* r, JsonWriter* w);
