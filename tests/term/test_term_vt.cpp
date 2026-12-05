// Parser: SGR, modes, UTF-8, replies, OSC, ConPTY transcripts fed in any chunking.
#include "test_term_util.h"

namespace {

const char conpty_startup[] =
    "\x1b[?9001h\x1b[?1004h\x1b[?25l\x1b[2J\x1b[m\x1b[H"
    "Microsoft Windows [Version 10.0.26300]\r\n(c) Microsoft Corporation. All rights reserved.\r\n\r\nC:\\Users\\x>"
    "\x1b]0;C:\\WINDOWS\\system32\\cmd.exe\x07\x1b[?25h";

// A longer session: cmd startup, a dir listing (scrolls), PSReadLine-style colors, UTF-8 (incl. wide), OSC cwd
// reports, a vim-like alternate-screen round trip, cursor addressing and erases.
void build_transcript(Vec<u8>* out) {
    auto add = [out](const char* s) { vec_append(out, (const u8*)s, (u32)strlen(s)); };
    add(conpty_startup);
    add("dir\r\n Volume in drive C has no label.\r\n Volume Serial Number is 1234-ABCD\r\n\r\n");
    for (u32 i = 0; i < 60; ++i) {
        char line[160];
        snprintf(line, sizeof(line), "2026-12-%02u  10:%02u    <DIR>          folder_%03u_\xE6\x97\xA5\xE6\x9C\xAC_caf\xC3\xA9\r\n",
                 i % 28 + 1, i % 60, i);
        add(line);
    }
    add("\x1b]9;9;\"C:\\Users\\x\\source\"\x1b\\");
    add("\x1b[93mGet-ChildItem\x1b[0m \x1b[90m-Path\x1b[0m \x1b[36m'C:\\'\x1b[0m\x1b[38;2;255;128;0m truecolor \x1b[48:5:22m bg \x1b[m\r\n");
    add("\xF0\x9F\x98\x80 emoji \xE2\x94\x8C\xE2\x94\x80\xE2\x94\x90 box \xE4\xB8\xAD\xE6\x96\x87 wide\r\n");
    add("\x1b[?1049h\x1b[1;24r\x1b[H\x1b[2J~\r\n~\r\n~\x1b[24;1H\"file.txt\" 3L, 42B\x1b[2;1H\x1b[1mhello\x1b[m\x1b[r\x1b[?1049l");
    add("\x1b[5;1H\x1b[K\x1b[7;10H\x1b[1J\x1b[10;1H\x1b[2@\x1b[3P\x1b[2L\x1b[1M");
    add("\x1b]7;file://localhost/C:/Program%20Files/\x07\x1b]2;title \xC3\xA9t\xC3\xA9\x1b\\");
    add("\x1b[25;1HC:\\Users\\x>\x1b[?25l\x1b[25;12H\x1b[?25h");
    for (u32 i = 0; i < 40; ++i) add("\x1b[32mok\x1b[m \xE2\x9C\x94 \xE4\xB8\xAD\xE6\x96\x87\xE4\xB8\xAD\xE6\x96\x87\xE4\xB8\xAD\xE6\x96\x87\xE4\xB8\xAD\xE6\x96\x87 line wrapping over the edge of the screen 0123456789\r\n");
    add("\xE2\x82");    // truncated at the very end: stays pending
}

bool same_term(const Term* a, const Term* b) {
    if (term_line_count(a) != term_line_count(b) || term_first_abs(a) != term_first_abs(b)) return false;
    for (u32 i = 0; i < term_line_count(a); ++i) {
        u8 fa, fb;
        const Cell* la = term_line(a, i, &fa);
        const Cell* lb = term_line(b, i, &fb);
        if (fa != fb || memcmp(la, lb, (size_t)a->cols * sizeof(Cell)) != 0) return false;
    }
    return a->cursor.x == b->cursor.x && a->cursor.y == b->cursor.y && a->cursor.pending_wrap == b->cursor.pending_wrap &&
           !memcmp(&a->cursor.pen, &b->cursor.pen, sizeof(TermPen)) && a->modes == b->modes &&
           !strcmp(a->title, b->title) && !strcmp(a->cwd, b->cwd) && a->vt.state == b->vt.state &&
           a->vt.utf8_need == b->vt.utf8_need;
}

} // namespace

TEST(test_term_conpty_startup, "term: ConPTY cmd startup transcript") {
    Term t;
    CHECK(term_init(&t, 80, 25, 1000));
    feed(&t, conpty_startup);
    CHECK_ROW(&t, 0, "Microsoft Windows [Version 10.0.26300]");
    CHECK_ROW(&t, 1, "(c) Microsoft Corporation. All rights reserved.");
    CHECK_ROW(&t, 2, "");
    CHECK_ROW(&t, 3, "C:\\Users\\x>");
    CHECK_CURSOR(&t, 11, 3);
    CHECK(!strcmp(t.title, "C:\\WINDOWS\\system32\\cmd.exe") && t.title_changed);
    CHECK(t.modes & MODE_CURSOR_VISIBLE);
    CHECK(t.modes & MODE_FOCUS_EVENTS);
    CHECK(t.modes == (MODE_AUTOWRAP | MODE_CURSOR_VISIBLE | MODE_FOCUS_EVENTS));    // ?9001 stays off
    CHECK(t.sb_count == 0 && t.reply.count == 0);
    term_free(&t);
}

TEST(test_term_split_feed, "term: any chunking gives the same result") {
    Vec<u8> s = {};
    build_transcript(&s);
    Term whole;
    CHECK(term_init(&whole, 80, 25, 50));
    term_feed(&whole, s.data, s.count);
    CHECK(!strcmp(whole.cwd, "C:\\Program Files"));
    CHECK(!strcmp(whole.title, "title \xC3\xA9t\xC3\xA9"));
    CHECK(whole.sb_count == 50 && whole.dropped > 0);
    CHECK(whole.vt.utf8_need == 1);
    const u32 chunks[] = { 1, 2, 3, 5, 7, 13, 64, 4093 };
    for (u32 c = 0; c < ARRAY_COUNT(chunks); ++c) {
        Term t;
        CHECK(term_init(&t, 80, 25, 50));
        for (u32 i = 0; i < s.count; i += chunks[c]) {
            const u32 n = s.count - i < chunks[c] ? s.count - i : chunks[c];
            term_feed(&t, s.data + i, n);
        }
        CHECKF(same_term(&whole, &t), "chunk size %u differs", chunks[c]);
        term_free(&t);
    }
    term_free(&whole);
    vec_free(&s);
}

TEST(test_term_sgr, "term: SGR attributes and colors") {
    Term t;
    CHECK(term_init(&t, 40, 2, 0));
    const TermPen* pen = &t.cursor.pen;
    feed(&t, "\x1b[1mA");
    CHECK(row_cells(&t, 0)[0].attr == ATTR_BOLD);
    feed(&t, "\x1b[38;5;196m");
    CHECK(pen->fg == color_index(196));
    feed(&t, "\x1b[38;2;1;2;3m");
    CHECK(pen->fg == color_rgb(1, 2, 3));
    feed(&t, "\x1b[48:2::10:20:30m");
    CHECK(pen->bg == color_rgb(10, 20, 30));
    feed(&t, "\x1b[38:2:4:5:6m");
    CHECK(pen->fg == color_rgb(4, 5, 6));
    feed(&t, "\x1b[48:5:100m");
    CHECK(pen->bg == color_index(100));
    feed(&t, "\x1b[0m");
    CHECK(pen->fg == COLOR_DEFAULT && pen->bg == COLOR_DEFAULT && pen->attr == 0);
    feed(&t, "\x1b[7;3;9;53m");
    CHECK(pen->attr == (ATTR_INVERSE | ATTR_ITALIC | ATTR_STRIKE | ATTR_OVERLINE));
    feed(&t, "\x1b[27;23;29;55m");
    CHECK(pen->attr == 0);
    feed(&t, "\x1b[4:3m");
    CHECK(pen->attr == ATTR_UNDERLINE);
    feed(&t, "\x1b[4:2m");
    CHECK(pen->attr == ATTR_DUNDERLINE);
    feed(&t, "\x1b[4:0m");
    CHECK(pen->attr == 0);
    feed(&t, "\x1b[21m");
    CHECK(pen->attr == ATTR_DUNDERLINE);
    feed(&t, "\x1b[24;4m");
    CHECK(pen->attr == ATTR_UNDERLINE);
    feed(&t, "\x1b[m\x1b[31;42m");
    CHECK(pen->fg == color_index(1) && pen->bg == color_index(2));
    feed(&t, "\x1b[91;102m");
    CHECK(pen->fg == color_index(9) && pen->bg == color_index(10));
    feed(&t, "\x1b[39;49m");
    CHECK(pen->fg == COLOR_DEFAULT && pen->bg == COLOR_DEFAULT);
    feed(&t, "\x1b[1;2m\x1b[22m");
    CHECK(pen->attr == 0);
    feed(&t, "\x1b[38;5;1;1m");
    CHECK(pen->fg == color_index(1) && pen->attr == ATTR_BOLD);
    feed(&t, "\x1b[m\x1b[58:2::1:2:3;4m");      // underline color: ignored, the rest still applies
    CHECK(pen->attr == ATTR_UNDERLINE && pen->fg == COLOR_DEFAULT);
    feed(&t, "\x1b[m\x1b[38;2;300;2m\x1b[5;6;8m");    // incomplete truecolor: no change, no overrun
    CHECK(pen->fg == COLOR_DEFAULT);
    CHECK(pen->attr == (ATTR_BLINK | ATTR_HIDDEN));
    feed(&t, "\x1b[25;28m\x1b[38;2;999;0;0m");
    CHECK(pen->attr == 0 && pen->fg == color_rgb(999 & 0xFF, 0, 0));
    feed(&t, "\x1b[m\x1b[2J\x1b[H\x1b[44;33mX\x1b[m");
    const Cell c = row_cells(&t, 0)[0];
    CHECK(c.ch == 'X' && c.fg == color_index(3) && c.bg == color_index(4));
    term_free(&t);
}

TEST(test_term_modes, "term: DECSET / DECRST, IRM, DECSCUSR, DECSTR, RIS") {
    Term t;
    CHECK(term_init(&t, 20, 3, 10));
    feed(&t, "\x1b[?1h\x1b[?2004h\x1b[?1000h\x1b[?1006h\x1b[?12h\x1b=");
    CHECK(t.modes & MODE_APP_CURSOR);
    CHECK(t.modes & MODE_BRACKETED_PASTE);
    CHECK((t.modes & MODE_MOUSE_ANY) == MODE_MOUSE_X10 && (t.modes & MODE_MOUSE_SGR));
    CHECK(t.modes & MODE_CURSOR_BLINK);
    CHECK(t.modes & MODE_APP_KEYPAD);
    feed(&t, "\x1b[?1003h");
    CHECK((t.modes & MODE_MOUSE_ANY) == MODE_MOUSE_MOTION);
    feed(&t, "\x1b[?1003;1006;2004;1l\x1b>\x1b[?25l");
    CHECK(!(t.modes & (MODE_MOUSE_ANY | MODE_MOUSE_SGR | MODE_BRACKETED_PASTE | MODE_APP_CURSOR | MODE_APP_KEYPAD)));
    CHECK(!(t.modes & MODE_CURSOR_VISIBLE));
    feed(&t, "\x1b[?9001h");
    CHECK(!(t.modes & MODE_ALT_SCREEN));
    feed(&t, "\x1b[4habc\x1b[1;1HX\x1b[4l");
    CHECK_ROW(&t, 0, "Xabc");
    feed(&t, "\x1b[5 q");
    CHECK(t.cursor_shape == CURSOR_BAR && (t.modes & MODE_CURSOR_BLINK));
    feed(&t, "\x1b[4 q");
    CHECK(t.cursor_shape == CURSOR_UNDERLINE && !(t.modes & MODE_CURSOR_BLINK));
    feed(&t, "\x1b[2 q");
    CHECK(t.cursor_shape == CURSOR_BLOCK);
    feed(&t, "\x1b[2;3r\x1b[?6h\x1b[1m\x1b[!p");
    CHECK(t.scroll_top == 0 && t.scroll_bottom == 2 && !(t.modes & MODE_ORIGIN) && t.cursor.pen.attr == 0);
    CHECK(t.modes & MODE_CURSOR_VISIBLE);
    CHECK_ROW(&t, 0, "Xabc");      // DECSTR keeps the screen
    feed(&t, "\x1b[3;1H\r\n\r\nmore\x1b[?1049h\x1b" "c");
    CHECK(!(t.modes & MODE_ALT_SCREEN) && t.sb_count == 0);
    CHECK_ROW(&t, 0, "");
    CHECK_CURSOR(&t, 0, 0);
    CHECK(t.modes == (MODE_AUTOWRAP | MODE_CURSOR_VISIBLE));
    // REP and DECALN.
    feed(&t, "ab\x1b[3b");
    CHECK_ROW(&t, 0, "abbbb");
    feed(&t, "\x1b#8");
    CHECK_ROW(&t, 2, "EEEEEEEEEEEEEEEEEEEE");
    term_free(&t);
}

TEST(test_term_utf8, "term: UTF-8 decoding, invalid input") {
    Term t;
    CHECK(term_init(&t, 20, 2, 0));
    feed(&t, "caf\xC3\xA9 \xE2\x82\xAC \xF0\x9F\x8E\x89");
    CHECK_ROW(&t, 0, "caf\xC3\xA9 \xE2\x82\xAC \xF0\x9F\x8E\x89");
    const u32 fffd = 0xFFFD;
    struct Case {
        const char* in;
        u32 expect[6];
    };
    const Case cases[] = {
        { "\xFF", { fffd } },
        { "\xC3(", { fffd, '(' } },
        { "\xE0\x80\x80", { fffd, fffd, fffd } },          // overlong
        { "\xED\xA0\x80", { fffd, fffd, fffd } },          // surrogate
        { "\xF4\x90\x80\x80", { fffd, fffd, fffd, fffd } }, // > U+10FFFF
        { "\xC0\xAF", { fffd, fffd } },
        { "\x80x", { fffd, 'x' } },
        { "\xE4\xB8\x1b[mx", { fffd, 'x' } },              // cut by an escape sequence
        { "\xE4\xB8\r", { fffd } },                         // cut by a control
        { "\xF0\x9F\x98\x80", { 0x1F600, CELL_WIDE_TAIL } },
    };
    for (u32 i = 0; i < ARRAY_COUNT(cases); ++i) {
        feed(&t, "\x1b[2J\x1b[H");
        feed(&t, cases[i].in);
        const Cell* r = row_cells(&t, 0);
        for (u32 k = 0; k < 6; ++k) CHECKF(r[k].ch == cases[i].expect[k], "case %u cell %u: got U+%04X", i, k, r[k].ch);
    }
    // Split byte by byte across feeds.
    feed(&t, "\x1b[2J\x1b[H");
    const char* s = "\xE4\xB8\xAD\xF0\x9F\x98\x80\xC3\xA9";
    for (const char* p = s; *p; ++p) term_feed(&t, (const u8*)p, 1);
    const Cell* r = row_cells(&t, 0);
    CHECK(r[0].ch == 0x4E2D && r[2].ch == 0x1F600 && r[4].ch == 0xE9);
    // C1 code points (from UTF-8) are zero width and dropped.
    feed(&t, "\x1b[2J\x1b[Ha\xC2\x9B" "b");
    CHECK_ROW(&t, 0, "ab");
    term_free(&t);
}

TEST(test_term_replies, "term: DSR / DA replies") {
    Term t;
    CHECK(term_init(&t, 20, 5, 0));
    feed(&t, "\x1b[5n");
    CHECK(!strcmp(reply_str(&t), "\x1b[0n"));
    feed(&t, "\x1b[3;4H\x1b[6n");
    CHECK(!strcmp(reply_str(&t), "\x1b[3;4R"));
    feed(&t, "\x1b[2;4r\x1b[?6h\x1b[2;3H\x1b[6n");
    CHECK(!strcmp(reply_str(&t), "\x1b[2;3R"));
    feed(&t, "\x1b[?6l\x1b[r\x1b[c");
    CHECK(!strcmp(reply_str(&t), "\x1b[?1;2c"));
    feed(&t, "\x1b[0c\x1b[>c");
    CHECK(!strcmp(reply_str(&t), "\x1b[?1;2c\x1b[>0;10;1c"));
    // DECRQM.
    feed(&t, "\x1b[?2004h\x1b[?2004$p\x1b[?1049$p\x1b[?9001$p\x1b[4$p");
    CHECK(!strcmp(reply_str(&t), "\x1b[?2004;1$y\x1b[?1049;2$y\x1b[?9001;0$y\x1b[4;2$y"));
    // Pending-wrap position reports the last column.
    feed(&t, "\x1b[1;1H01234567890123456789\x1b[6n");
    CHECK(!strcmp(reply_str(&t), "\x1b[1;20R"));
    // Partial takes keep the rest queued.
    feed(&t, "\x1b[5n");
    u8 buf[8];
    CHECK(term_take_reply(&t, buf, 2) == 2 && buf[0] == 0x1b && buf[1] == '[');
    CHECK(!strcmp(reply_str(&t), "0n"));
    CHECK(term_take_reply(&t, buf, 8) == 0);
    // A child that never reads its replies can't grow the queue without bound.
    for (u32 i = 0; i < 100000; ++i) feed(&t, "\x1b[6n");
    CHECK(t.reply.count <= 64 * 1024);
    term_free(&t);
}

TEST(test_term_osc, "term: OSC title, cwd (7, 9;9), ignored and oversized strings") {
    Term t;
    CHECK(term_init(&t, 20, 3, 0));
    feed(&t, "\x1b]0;hello\x07");
    CHECK(!strcmp(t.title, "hello") && t.title_changed);
    t.title_changed = false;
    feed(&t, "\x1b]2;world\x1b\\x");
    CHECK(!strcmp(t.title, "world") && t.title_changed);
    CHECK_ROW(&t, 0, "x");
    feed(&t, "\x1b]1;icon\x07\x1b]8;;http://example.com\x07link\x1b]8;;\x07\x1b]52;c;aGk=\x07\x1b]4;1;rgb:ff/00/00\x07");
    CHECK(!strcmp(t.title, "world"));
    CHECK_ROW(&t, 0, "xlink");
    str_copy(t.host, TERM_HOST_MAX, "mypc");
    feed(&t, "\x1b]7;file://MyPC/C:/Users/x%20y\x07");
    CHECK(!strcmp(t.cwd, "C:\\Users\\x y") && t.cwd_changed);
    feed(&t, "\x1b]7;file:///D:/\x07");
    CHECK(!strcmp(t.cwd, "D:\\"));
    feed(&t, "\x1b]7;file:///e:\x07");
    CHECK(!strcmp(t.cwd, "e:\\"));
    feed(&t, "\x1b]7;file://localhost/home/me/src\x1b\\");
    CHECK(!strcmp(t.cwd, "/home/me/src"));
    feed(&t, "\x1b]7;file://host/C:/bad%0Apath\x07\x1b]7;http://x/y\x07");
    CHECK(!strcmp(t.cwd, "/home/me/src"));
    feed(&t, "\x1b]9;9;\"C:\\tmp dir\"\x07");
    CHECK(!strcmp(t.cwd, "C:\\tmp dir"));
    feed(&t, "\x1b]9;9;C:\\other\x1b\\");
    CHECK(!strcmp(t.cwd, "C:\\other"));
    feed(&t, "\x1b]9;4;1;50\x07");
    CHECK(!strcmp(t.cwd, "C:\\other"));
    // Oversized: truncated, never overflowing; the text after it is still parsed.
    Vec<u8> big = {};
    vec_append(&big, (const u8*)"\x1b]0;", 4);
    for (u32 i = 0; i < 20000; ++i) vec_push(&big, (u8)('a' + i % 26));
    vec_append(&big, (const u8*)"\x07" "after", 6);
    term_feed(&t, big.data, big.count);
    CHECK(strlen(t.title) == TERM_TITLE_MAX - 1 && t.title[0] == 'a');
    CHECK(strstr(row_str(&t, 0), "after") != nullptr);
    vec_free(&big);
    // CAN aborts an OSC without applying it; C0 inside an OSC is dropped.
    feed(&t, "\x1b]0;nope\x18\x1b]0;a\x01" "b\x07");
    CHECK(!strcmp(t.title, "ab"));
    // DCS / APC / PM / SOS strings are skipped entirely.
    feed(&t, "\x1b[2J\x1b[H\x1bP1$r0m\x1b\\\x1b_apc\x07still\x1b\\\x1b^pm\x1b\\\x1bXsos\x1b\\ok");
    CHECK_ROW(&t, 0, "ok");
    term_free(&t);
}

TEST(test_term_osc_cwd_untrusted, "term: OSC cwd keeps only local absolute paths (no UNC / device / foreign host)") {
    Term t;
    CHECK(term_init(&t, 20, 3, 0));
    str_copy(t.host, TERM_HOST_MAX, "mypc");
    const char* rejected[] = {
        "\x1b]9;9;\"\\\\attacker.example\\share\"\x07",     // UNC
        "\x1b]9;9;\\\\attacker@80\\dav\x07",                // WebDAV
        "\x1b]9;9;\\\\attacker@SSL@443\\dav\x07",
        "\x1b]9;9;//attacker/share\x07",
        "\x1b]9;9;/\\attacker\\share\x07",
        "\x1b]9;9;\\/attacker/share\x07",
        "\x1b]9;9;\\\\?\\C:\\x\x07",                        // device / NT paths
        "\x1b]9;9;\\\\.\\pipe\\x\x07",
        "\x1b]9;9;\\??\\C:\\x\x07",
        "\x1b]9;9;\\Windows\x07",                           // rooted
        "\x1b]9;9;C:foo\x07",                               // drive-relative
        "\x1b]9;9;relative\\dir\x07",
        "\x1b]9;9;\"\"\x07",
        "\x1b]9;9;/home/x\\y\x07",                          // backslash in a POSIX path
        ("\x1b]9;9;C:\\a\xC2\x9B" "b\x07"),                 // C1
        "\x1b]7;file://attacker.example/C:/x\x07",          // foreign host
        "\x1b]7;file://mypc.attacker.example/C:/x\x07",
        "\x1b]7;file://localhost.attacker/home/x\x07",
        "\x1b]7;file://mypc//attacker/share\x07",           // UNC path behind a local host
        "\x1b]7;file:////attacker/share\x07",
        "\x1b]7;file:///%5C%5Cattacker%5Cshare\x07",
        "\x1b]7;file:///%2F%2Fattacker/share\x07",
        "\x1b]7;file:///C:x\\y\x07",
        "\x1b]7;file://\x07",
    };
    for (u32 i = 0; i < ARRAY_COUNT(rejected); ++i) {
        feed(&t, "\x1b]9;9;C:\\good\x07");
        t.cwd_changed = false;
        feed(&t, rejected[i]);
        CHECKF(!strcmp(t.cwd, "C:\\good") && !t.cwd_changed, "case %u: cwd became \"%s\"", i, t.cwd);
    }
    struct Ok {
        const char* in;
        const char* cwd;
    };
    const Ok accepted[] = {
        { "\x1b]7;file://localhost/C:/x\x07", "C:\\x" },
        { "\x1b]7;file://LOCALHOST/home/x\x07", "/home/x" },
        { "\x1b]7;file://MYPC/mnt/c/Users\x07", "/mnt/c/Users" },
        { "\x1b]7;file:///\x07", "/" },
        { "\x1b]9;9;C:/Users/x/\x07", "C:\\Users\\x" },
        { "\x1b]9;9;\"D:\"\x07", "D:\\" },
        { "\x1b]9;9;/usr/src\x07", "/usr/src" },
    };
    for (u32 i = 0; i < ARRAY_COUNT(accepted); ++i) {
        feed(&t, accepted[i].in);
        CHECKF(!strcmp(t.cwd, accepted[i].cwd), "ok case %u: cwd \"%s\", want \"%s\"", i, t.cwd, accepted[i].cwd);
    }
    // Without a known host name only no host / localhost pass.
    t.host[0] = 0;
    feed(&t, "\x1b]9;9;C:\\good\x07\x1b]7;file://mypc/C:/y\x07");
    CHECK(!strcmp(t.cwd, "C:\\good"));
    term_free(&t);
}

TEST(test_term_osc_cwd_too_long, "term: OSC 7 / 9;9 paths that don't fit are ignored, never stored truncated") {
    Term t;
    CHECK(term_init(&t, 20, 3, 0));
    char long_path[TERM_CWD_MAX + 100];
    memcpy(long_path, "C:\\", 3);
    memset(long_path + 3, 'a', sizeof(long_path) - 4);
    long_path[sizeof(long_path) - 1] = 0;
    Vec<u8> s = {};
    const char* prefixes[] = { "\x1b]9;9;", "\x1b]9;9;\"", "\x1b]7;file:///" };
    for (u32 i = 0; i < ARRAY_COUNT(prefixes); ++i) {
        feed(&t, "\x1b]9;9;C:\\good\x07");
        t.cwd_changed = false;
        s.count = 0;
        vec_append(&s, (const u8*)prefixes[i], (u32)strlen(prefixes[i]));
        vec_append(&s, (const u8*)long_path, (u32)strlen(long_path));
        vec_append(&s, (const u8*)"\"\x07", 2);
        if (i == 2) s.data[s.count - 2] = '/';
        term_feed(&t, s.data, s.count);
        CHECKF(!strcmp(t.cwd, "C:\\good") && !t.cwd_changed, "case %u: cwd became \"%.40s...\"", i, t.cwd);
    }
    // Percent-encoding that decodes to a path that fits is still accepted (only the decoded length counts).
    s.count = 0;
    vec_append(&s, (const u8*)"\x1b]7;file:///C:/", 15);
    for (u32 i = 0; i < 400; ++i) vec_append(&s, (const u8*)"%41", 3);
    vec_push(&s, (u8)0x07);
    term_feed(&t, s.data, s.count);
    CHECK(strlen(t.cwd) == 403 && !strncmp(t.cwd, "C:\\AAA", 6));
    // Exactly TERM_CWD_MAX - 1 bytes still fits.
    long_path[TERM_CWD_MAX - 1] = 0;
    s.count = 0;
    vec_append(&s, (const u8*)"\x1b]9;9;", 6);
    vec_append(&s, (const u8*)long_path, TERM_CWD_MAX - 1);
    vec_push(&s, (u8)0x07);
    term_feed(&t, s.data, s.count);
    CHECK(strlen(t.cwd) == TERM_CWD_MAX - 1);
    vec_free(&s);
    term_free(&t);
}

TEST(test_term_bell_seq, "term: BEL flag, seq counter") {
    Term t;
    CHECK(term_init(&t, 10, 2, 0));
    const u64 s0 = t.seq;
    feed(&t, "a\x07");
    CHECK(t.bell);
    CHECK(t.seq > s0);
    const u64 s1 = t.seq;
    term_resize(&t, 12, 2);
    CHECK(t.seq > s1);
    term_free(&t);
}
