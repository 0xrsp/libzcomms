#pragma once
// Terminal emulator model: VT parser + screen + scrollback (area term). Pure: no Win32, no threads — the caller
// serializes access (e.g. one SRWLOCK per tab). Behaviour knobs: TermOptions / term_set_options (defaults = the
// hardened behaviour); keyboard / paste / mouse encoding: zc/term_input.h.
#include "zc/types.h"
#include "zc/vec.h"

// ---- cells ---------------------------------------------------------------------------------------------

// Colors are tagged so a scheme change recolors existing output: resolve with the active scheme when drawing.
constexpr u32 COLOR_DEFAULT = 0;                      // the scheme's default fg / bg
constexpr u32 COLOR_TAG_INDEX = 1u << 24;             // low 8 bits: palette index 0..255
constexpr u32 COLOR_TAG_RGB = 2u << 24;               // low 24 bits: 0xRRGGBB
inline u32 color_index(u32 i) { return COLOR_TAG_INDEX | (i & 0xFF); }
inline u32 color_rgb(u32 r, u32 g, u32 b) { return COLOR_TAG_RGB | ((r & 0xFF) << 16) | ((g & 0xFF) << 8) | (b & 0xFF); }
inline u32 color_tag(u32 c) { return c & 0xFF000000u; }

enum CellAttr : u32 {
    ATTR_BOLD = 1 << 0,
    ATTR_DIM = 1 << 1,
    ATTR_ITALIC = 1 << 2,
    ATTR_UNDERLINE = 1 << 3,
    ATTR_DUNDERLINE = 1 << 4,     // double underline (SGR 21 / 4:2)
    ATTR_BLINK = 1 << 5,
    ATTR_INVERSE = 1 << 6,
    ATTR_HIDDEN = 1 << 7,
    ATTR_STRIKE = 1 << 8,
    ATTR_OVERLINE = 1 << 9,
    ATTR_WIDE = 1 << 10,          // left half of a two-cell character (the next cell is CELL_WIDE_TAIL)
};

constexpr u32 CELL_WIDE_TAIL = 0x1FFFFF;    // `ch` of the right half of a wide character (never drawn)

struct Cell {
    u32 ch : 21;        // Unicode scalar; 0 = empty (drawn as a space)
    u32 attr : 11;      // CellAttr bits
    u32 fg;             // tagged color
    u32 bg;             // tagged color
};
static_assert(sizeof(Cell) == 12, "Cell must stay 12 bytes");

enum LineFlags : u8 {
    LINE_WRAPPED = 1,   // the line continues on the next one (auto-wrap happened at its end)
};

// ---- modes / state -------------------------------------------------------------------------------------

enum TermMode : u32 {
    MODE_AUTOWRAP = 1 << 0,         // DECAWM (default on)
    MODE_ORIGIN = 1 << 1,           // DECOM
    MODE_INSERT = 1 << 2,           // IRM
    MODE_CURSOR_VISIBLE = 1 << 3,   // DECTCEM (default on)
    MODE_CURSOR_BLINK = 1 << 4,     // ?12
    MODE_APP_CURSOR = 1 << 5,       // DECCKM: arrows send ESC O x
    MODE_APP_KEYPAD = 1 << 6,       // DECKPAM / DECKPNM
    MODE_BRACKETED_PASTE = 1 << 7,  // ?2004
    MODE_FOCUS_EVENTS = 1 << 8,     // ?1004
    MODE_MOUSE_X10 = 1 << 9,        // ?1000 (press / release)
    MODE_MOUSE_DRAG = 1 << 10,      // ?1002 (button motion)
    MODE_MOUSE_MOTION = 1 << 11,    // ?1003 (any motion)
    MODE_MOUSE_SGR = 1 << 12,       // ?1006 encoding
    MODE_NEWLINE = 1 << 13,         // LNM: LF also does CR
    MODE_ALT_SCREEN = 1 << 14,      // the alternate screen is shown
};
constexpr u32 MODE_MOUSE_ANY = MODE_MOUSE_X10 | MODE_MOUSE_DRAG | MODE_MOUSE_MOTION;

enum CursorShape : u8 { CURSOR_BLOCK, CURSOR_UNDERLINE, CURSOR_BAR };

struct TermPen {            // current SGR state
    u32 fg, bg;
    u32 attr;
};

struct TermCursor {
    u32 x, y;               // screen coordinates, 0-based (y in [0, rows))
    bool pending_wrap;      // the last column was written: the next printable wraps first
    TermPen pen;
    bool origin;            // DECOM saved with DECSC
    u8 charset_g0;          // 0 = ASCII, 1 = DEC special graphics
};

// Parser state (vt_parse.cpp). Fields are private to the parser.
constexpr u32 VT_MAX_PARAMS = 32;
constexpr u32 VT_MAX_OSC = 4096;
struct VtParser {
    u8 state;
    u8 intermediates[4];
    u8 n_intermediates;
    u8 private_marker;          // '?', '>', '<', '=' or 0
    u32 params[VT_MAX_PARAMS];
    u8 param_sub[VT_MAX_PARAMS];    // 1 = this param followed a ':' (sub-parameter)
    u32 n_params;
    bool param_overflow;
    char osc[VT_MAX_OSC];
    u32 osc_len;
    bool osc_esc;               // ESC seen inside an OSC string (looking for ST)
    bool osc_overflow;          // the OSC string didn't fit in osc[]: it is truncated (no cwd taken from it)
    u32 utf8_cp;                // UTF-8 decoder: partial code point
    u8 utf8_need;               // continuation bytes still expected
    u8 utf8_lo, utf8_hi;        // allowed range of the next continuation byte (rejects overlongs / surrogates)
    u32 last_printed;           // for REP
};

constexpr u32 TERM_TITLE_MAX = 256;
constexpr u32 TERM_CWD_MAX = 1024;
constexpr u32 TERM_HOST_MAX = 64;
constexpr u32 TERM_MOUSE_X10_MAX = 93;          // default TermOptions::mouse_x10_max (bytes stay below 0x7F)
constexpr u32 TERM_MOUSE_X10_LIMIT = 222;       // largest X10 coordinate that fits one byte (32 + 1 + 222 = 255)

// Per-terminal behaviour options (term_set_options). A value-initialized TermOptions{} is the default: the hardened
// behaviour. Each `legacy`-style flag restores an older, more permissive behaviour some app still depends on.
struct TermOptions {
    // OSC 7 / 9;9 current directory. false (default): only local absolute paths ("X:\..." or POSIX "/..."), OSC 7
    // host must be empty / "localhost" / Term.host, C1 rejected, drive paths normalized ("C:/a/" -> "C:\a").
    // true: any path without C0 / DEL is stored (UNC and relative included), any OSC 7 host, OSC 9;9 kept verbatim.
    bool cwd_permissive = false;
    // Selection text (term_text) of concealed (SGR 8) cells. false (default): copied as spaces (and trimmed like
    // blanks); true: their characters are copied.
    bool copy_concealed = false;
    // input_paste filter. false (default): one filter for both modes: TAB / CR / LF kept, other C0, ESC, DEL, C1 and
    // malformed UTF-8 dropped. true: bracketed mode keeps every byte except an ESC run forming ESC[201~; unbracketed
    // drops C0 (except TAB) / DEL / C1 but passes malformed UTF-8.
    bool paste_legacy = false;
    // input_mouse without SGR (1006): largest 0-based column / row reported (clamped to TERM_MOUSE_X10_LIMIT).
    u32 mouse_x10_max = TERM_MOUSE_X10_MAX;
    // This machine's name for OSC 7 host checks: null = %COMPUTERNAME% (what term_init uses), "" = none (only no
    // host / "localhost" pass). Copied into Term.host; not kept in Term.opts.
    const char* host = nullptr;
};

struct Term {
    u32 cols, rows;

    // Main screen + scrollback: one ring of `ring_cap` lines × `cols` cells. Logical line i (0 = oldest kept) is
    // ring slot (ring_head + i) % ring_cap. Lines [0, sb_count) are scrollback; [sb_count, sb_count + rows) the
    // screen. `dropped` counts lines evicted from the ring since start (absolute line = dropped + logical index).
    Cell* ring;
    u8* ring_flags;
    u32 ring_cap;
    u32 ring_head;
    u32 sb_count;
    u32 scrollback_max;         // requested scrollback lines
    u64 dropped;

    // Alternate screen (no scrollback): rows × cols.
    Cell* alt;
    u8* alt_flags;

    TermCursor cursor;
    TermCursor saved_main, saved_alt;   // DECSC / DECRC per screen
    u32 scroll_top, scroll_bottom;      // DECSTBM, inclusive, screen rows
    u32 modes;                          // TermMode bits
    u8 cursor_shape;                    // CursorShape (DECSCUSR)
    u8* tabstops;                       // cols bytes, 1 = tab stop

    char title[TERM_TITLE_MAX];         // OSC 0 / 2; empty = none. Untrusted raw bytes (no C0, but DEL, C1 and
                                        // malformed UTF-8 can occur): clean before display, never echo to the pty
    // OSC 7 / 9;9 (UTF-8): a local "X:\..." path, or a POSIX "/..." path (WSL; never "//"); empty = unknown.
    // Untrusted: any output can set it. UNC / device / relative forms are never stored (vt_osc.cpp).
    char cwd[TERM_CWD_MAX];
    char host[TERM_HOST_MAX];           // this machine's name (term_init: %COMPUTERNAME%): OSC 7 URLs must name it,
                                        // "localhost" or no host; empty = only the last two
    TermOptions opts;                   // term_set_options (opts.host is always null: see `host`)
    bool title_changed;                 // set by the parser; the UI clears it
    bool cwd_changed;
    bool bell;                          // BEL received; the UI clears it
    u64 seq;                            // incremented on every visible change (redraw / cache key)

    Vec<u8> reply;                      // bytes to send back to the pty (DSR / DA answers); caller drains

    VtParser vt;
};

// ---- API -----------------------------------------------------------------------------------------------

// cols / rows are clamped to [1, 1000]; scrollback to [0, 100000]. Returns false when out of memory.
// Options start at their defaults (TermOptions{}, host from %COMPUTERNAME%).
bool term_init(Term* t, u32 cols, u32 rows, u32 scrollback);
void term_free(Term* t);
// Replaces the options (call after term_init; kept across term_reset / term_resize). Null = defaults.
void term_set_options(Term* t, const TermOptions* o);

// Parses output of the child process (any chunking: sequences may be split across calls).
void term_feed(Term* t, const u8* data, u64 len);

// Changes the screen size (no reflow). Keeps the bottom of the screen; the cursor is clamped.
void term_resize(Term* t, u32 cols, u32 rows);

// Clears scrollback (and the screen when `screen`), like ED 3 / ED 2.
void term_clear(Term* t, bool screen);
// RIS (ESC c): full reset, keeps the size and scrollback capacity.
void term_reset(Term* t);

// Lines addressable for drawing / selection: the active screen's scrollback + its rows. On the alternate screen
// there is no scrollback (term_line_count == rows, term_first_abs == 0 relative to alt lines).
u32 term_line_count(const Term* t);
// Absolute number of logical line 0 (t->dropped on the main screen; 0 on the alternate screen).
u64 term_first_abs(const Term* t);
// Logical line `i` in [0, term_line_count) of the active screen; `flags` (optional) gets its LineFlags.
// Returns cols cells. Line term_line_count - rows + y is screen row y.
const Cell* term_line(const Term* t, u32 i, u8* flags);

// Takes (and clears) the pending reply bytes. Returns the count copied (at most cap); remaining bytes stay queued.
u32 term_take_reply(Term* t, u8* out, u32 cap);

// ---- selection / text (select.cpp) ---------------------------------------------------------------------

struct TermPos {
    u64 line;               // absolute line (term_first_abs + logical index)
    u32 col;
};

// Text of the range [a, b] (inclusive, any order) as UTF-8 with "\r\n" between lines; wrapped lines are joined,
// trailing blanks of each line dropped, wide tails skipped, concealed (SGR 8) cells as spaces (unless
// opts.copy_concealed). `block` = rectangular selection. Lines that are no longer stored are skipped. Writes at
// most cap - 1 bytes + NUL; returns the full length needed (like snprintf).
u32 term_text(const Term* t, TermPos a, TermPos b, bool block, char* out, u32 cap);
// Word around `p` (letters, digits and the characters in `extra`, e.g. "_-./\\:~"), for double-click.
void term_word_at(const Term* t, TermPos p, const char* extra, TermPos* a, TermPos* b);
// Whole logical line (following LINE_WRAPPED continuations both ways), for triple-click.
void term_line_at(const Term* t, TermPos p, TermPos* a, TermPos* b);

// ---- character widths (charwidth.cpp) -------------------------------------------------------------------

// 0 (combining / zero-width / control), 1, or 2 (East Asian wide / fullwidth, emoji presentation).
u32 char_width(u32 cp);
