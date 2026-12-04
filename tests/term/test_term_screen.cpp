// Screen model: printing, wrapping, cursor, erase / insert / delete, scroll regions, scrollback, alt screen, resize.
#include "test_term_util.h"

TEST(test_term_text_wrap, "term: plain text, wrap, pending wrap") {
    Term t;
    CHECK(term_init(&t, 10, 3, 100));
    feed(&t, "hello");
    CHECK_ROW(&t, 0, "hello");
    CHECK_CURSOR(&t, 5, 0);
    feed(&t, "\r\n0123456789");
    CHECK_ROW(&t, 1, "0123456789");
    CHECK_CURSOR(&t, 9, 1);
    CHECK(t.cursor.pending_wrap);
    CHECK(!(row_flags(&t, 1) & LINE_WRAPPED));
    feed(&t, "A");
    CHECK_ROW(&t, 2, "A");
    CHECK_CURSOR(&t, 1, 2);
    CHECK(row_flags(&t, 1) & LINE_WRAPPED);
    // CR cancels the pending wrap.
    feed(&t, "\x1b[2J\x1b[H0123456789\rX");
    CHECK_ROW(&t, 0, "X123456789");
    CHECK_ROW(&t, 1, "");
    // Wrapping on the last row scrolls.
    feed(&t, "\x1b[3;1H0123456789Z");
    CHECK_ROW(&t, 1, "0123456789");
    CHECK_ROW(&t, 2, "Z");
    // DECAWM off: the last column is overwritten.
    feed(&t, "\x1b[2J\x1b[H\x1b[?7l0123456789AB");
    CHECK_ROW(&t, 0, "012345678B");
    CHECK_CURSOR(&t, 9, 0);
    CHECK(!t.cursor.pending_wrap);
    term_free(&t);
}

TEST(test_term_c0, "term: CR LF BS HT, LNM, tab stops") {
    Term t;
    CHECK(term_init(&t, 40, 4, 0));
    feed(&t, "ab\bc");
    CHECK_ROW(&t, 0, "ac");
    feed(&t, "\x1b[H\x1b[2Ka\tb\tc");
    CHECK_ROW(&t, 0, "a       b       c");
    feed(&t, "\x1b[H\x1b[2Kab\ncd");
    CHECK_ROW(&t, 0, "ab");
    CHECK_ROW(&t, 1, "  cd");
    feed(&t, "\x1b[20h\r\nxy\x1b[20l");
    CHECK_ROW(&t, 2, "xy");
    // HTS / TBC / CHT / CBT.
    feed(&t, "\x1b[3g\x1b[1;5H\x1bH\x1b[1;30H\x1bH\r\tX");
    CHECK_CURSOR(&t, 5, 0);
    feed(&t, "\r\x1b[2IY");
    CHECK_CURSOR(&t, 30, 0);
    feed(&t, "\x1b[1;40H\x1b[Z");
    CHECK_CURSOR(&t, 29, 0);
    feed(&t, "\x1b[3g\r\t");
    CHECK_CURSOR(&t, 39, 0);
    // BS at column 0 stays; VT / FF act like LF.
    feed(&t, "\x1b[4;1H\b\x1b[1;1H\x0b\x0c");
    CHECK_CURSOR(&t, 0, 2);
    term_free(&t);
}

TEST(test_term_cursor, "term: cursor movement and clamping") {
    Term t;
    CHECK(term_init(&t, 10, 5, 0));
    feed(&t, "\x1b[3;4H");
    CHECK_CURSOR(&t, 3, 2);
    feed(&t, "\x1b[99;99H");
    CHECK_CURSOR(&t, 9, 4);
    feed(&t, "\x1b[A");
    CHECK_CURSOR(&t, 9, 3);
    feed(&t, "\x1b[99A\x1b[99D");
    CHECK_CURSOR(&t, 0, 0);
    feed(&t, "\x1b[5C\x1b[2B");
    CHECK_CURSOR(&t, 5, 2);
    feed(&t, "\x1b[2G");
    CHECK_CURSOR(&t, 1, 2);
    feed(&t, "\x1b[4d");
    CHECK_CURSOR(&t, 1, 3);
    feed(&t, "\x1b[F");
    CHECK_CURSOR(&t, 0, 2);
    feed(&t, "\x1b[3C\x1b[E");
    CHECK_CURSOR(&t, 0, 3);
    feed(&t, "\x1b[2;7f");
    CHECK_CURSOR(&t, 6, 1);
    feed(&t, "\x1b[0;0H");
    CHECK_CURSOR(&t, 0, 0);
    feed(&t, "\x1b[99999999999999999999C\x1b[4294967296B");
    CHECK_CURSOR(&t, 9, 4);
    feed(&t, "\x1b[;5H");
    CHECK_CURSOR(&t, 4, 0);
    feed(&t, "\x1b[3`");
    CHECK_CURSOR(&t, 2, 0);
    // Save / restore (ESC 7 / 8 and CSI s / u) incl. the pen.
    feed(&t, "\x1b[2;3H\x1b[1m\x1b" "7\x1b[m\x1b[5;5H\x1b" "8");
    CHECK_CURSOR(&t, 2, 1);
    CHECK(t.cursor.pen.attr & ATTR_BOLD);
    feed(&t, "\x1b[4;4H\x1b[s\x1b[H\x1b[u");
    CHECK_CURSOR(&t, 3, 3);
    // Cursor movement inside a region stops at the margins.
    feed(&t, "\x1b[2;4r\x1b[3;1H\x1b[9A");
    CHECK_CURSOR(&t, 0, 1);
    feed(&t, "\x1b[9B");
    CHECK_CURSOR(&t, 0, 3);
    term_free(&t);
}

TEST(test_term_erase, "term: ED EL ECH ICH DCH IL DL") {
    Term t;
    CHECK(term_init(&t, 10, 3, 0));
    feed(&t, "abcdefghij\r\nklmnopqrst\r\nuvwxyz");
    feed(&t, "\x1b[1;3H\x1b[K");
    CHECK_ROW(&t, 0, "ab");
    feed(&t, "\x1b[2;3H\x1b[1K");
    CHECK_ROW(&t, 1, "   nopqrst");
    feed(&t, "\x1b[2;5H\x1b[0J");
    CHECK_ROW(&t, 1, "   n");
    CHECK_ROW(&t, 2, "");
    CHECK_ROW(&t, 0, "ab");
    feed(&t, "\x1b[3;1Hxyz\x1b[2;2H\x1b[1J");
    CHECK_ROW(&t, 0, "");
    CHECK_ROW(&t, 1, "   n");
    CHECK_ROW(&t, 2, "xyz");
    feed(&t, "\x1b[2J");
    for (u32 y = 0; y < 3; ++y) CHECK_ROW(&t, y, "");

    feed(&t, "\x1b[Habcdef\x1b[1;2H\x1b[2X");
    CHECK_ROW(&t, 0, "a  def");
    feed(&t, "\x1b[2K\x1b[1;1Habcdef\x1b[1;2H\x1b[2@");
    CHECK_ROW(&t, 0, "a  bcdef");
    feed(&t, "\x1b[2K\x1b[1;1Habcdef\x1b[1;2H\x1b[2P");
    CHECK_ROW(&t, 0, "adef");
    feed(&t, "\x1b[1;1H0123456789\x1b[1;3H\x1b[99@");
    CHECK_ROW(&t, 0, "01");
    feed(&t, "\x1b[1;1H0123456789\x1b[1;3H\x1b[3P");
    CHECK_ROW(&t, 0, "0156789");

    feed(&t, "\x1b[2J\x1b[H1\r\n2\r\n3\x1b[2;5H\x1b[L");
    CHECK_ROW(&t, 0, "1");
    CHECK_ROW(&t, 1, "");
    CHECK_ROW(&t, 2, "2");
    CHECK_CURSOR(&t, 0, 1);
    feed(&t, "\x1b[1;1H\x1b[M");
    CHECK_ROW(&t, 0, "");
    CHECK_ROW(&t, 1, "2");
    CHECK_ROW(&t, 2, "");
    CHECK(t.sb_count == 0);
    term_free(&t);
}

TEST(test_term_bce, "term: erase uses the current background") {
    Term t;
    CHECK(term_init(&t, 10, 2, 0));
    feed(&t, "\x1b[44m\x1b[2J\x1b[1mx\x1b[K");
    const Cell* r = row_cells(&t, 0);
    CHECK(r[0].ch == 'x' && r[0].bg == color_index(4));
    CHECK(r[5].ch == 0 && r[5].bg == color_index(4) && r[5].attr == 0 && r[5].fg == COLOR_DEFAULT);
    CHECK(row_cells(&t, 1)[9].bg == color_index(4));
    term_free(&t);
}

TEST(test_term_scroll_region, "term: scroll regions, SU / SD, IND / RI") {
    Term t;
    CHECK(term_init(&t, 10, 5, 100));
    feed(&t, "1\r\n2\r\n3\r\n4\r\n5");
    feed(&t, "\x1b[2;4r");
    CHECK_CURSOR(&t, 0, 0);
    feed(&t, "\x1b[4;1H\n");
    CHECK_ROW(&t, 0, "1");
    CHECK_ROW(&t, 1, "3");
    CHECK_ROW(&t, 2, "4");
    CHECK_ROW(&t, 3, "");
    CHECK_ROW(&t, 4, "5");
    CHECK(t.sb_count == 0);
    feed(&t, "\x1b[2;1H\x1bM");
    CHECK_ROW(&t, 1, "");
    CHECK_ROW(&t, 2, "3");
    CHECK_ROW(&t, 3, "4");
    feed(&t, "\x1b[2S");
    CHECK_ROW(&t, 1, "4");
    CHECK_ROW(&t, 2, "");
    CHECK_ROW(&t, 4, "5");
    feed(&t, "\x1b[T");
    CHECK_ROW(&t, 1, "");
    CHECK_ROW(&t, 2, "4");
    CHECK(t.sb_count == 0);
    // A region starting at the top (but not full height) never feeds the scrollback.
    feed(&t, "\x1b[1;3r\x1b[3;1H\n\n");
    CHECK(t.sb_count == 0);
    // Below the region on the last row, LF does nothing.
    feed(&t, "\x1b[r\x1b[2;3r\x1b[5;1H\n");
    CHECK_CURSOR(&t, 0, 4);
    CHECK(t.sb_count == 0);
    // Full-screen SU on the main screen pushes into scrollback.
    feed(&t, "\x1b[r\x1b[2J\x1b[Htop\x1b[S");
    CHECK(t.sb_count == 1);
    CHECK(!strcmp(line_str(&t, 0), "top"));
    // Origin mode: CUP is relative to the region and clamped to it.
    feed(&t, "\x1b[2;4r\x1b[?6h\x1b[1;1H");
    CHECK_CURSOR(&t, 0, 1);
    feed(&t, "\x1b[9;1H");
    CHECK_CURSOR(&t, 0, 3);
    feed(&t, "\x1b[?6l");
    CHECK_CURSOR(&t, 0, 0);
    term_free(&t);
}

TEST(test_term_scrollback, "term: scrollback push, eviction, dropped, line indexing") {
    Term t;
    CHECK(term_init(&t, 5, 3, 4));
    for (u32 i = 0; i < 10; ++i) {
        char s[16];
        snprintf(s, sizeof(s), i ? "\r\nL%u" : "L%u", i);
        feed(&t, s);
    }
    CHECK_ROW(&t, 0, "L7");
    CHECK_ROW(&t, 2, "L9");
    CHECK(t.sb_count == 4);
    CHECK(t.dropped == 3);
    CHECK(term_line_count(&t) == 7);
    CHECK(term_first_abs(&t) == 3);
    CHECK(!strcmp(line_str(&t, 0), "L3"));
    CHECK(!strcmp(line_str(&t, 3), "L6"));
    // ED 3 drops the scrollback; absolute numbers of screen lines stay.
    feed(&t, "\x1b[3J");
    CHECK(t.sb_count == 0 && t.dropped == 7);
    CHECK(term_first_abs(&t) == 7);
    CHECK_ROW(&t, 0, "L7");
    // No scrollback at all: lines are evicted right away but still counted.
    Term z;
    CHECK(term_init(&z, 5, 2, 0));
    feed(&z, "a\r\nb\r\nc\r\nd");
    CHECK(z.sb_count == 0 && z.dropped == 2);
    CHECK_ROW(&z, 0, "c");
    CHECK_ROW(&z, 1, "d");
    term_clear(&t, true);
    CHECK_ROW(&t, 0, "");
    term_free(&z);
    term_free(&t);
}

TEST(test_term_alt_screen, "term: alternate screen 1049 / 1047 / 47") {
    Term t;
    CHECK(term_init(&t, 10, 3, 10));
    feed(&t, "main\r\nline2\x1b[1;5H");
    feed(&t, "\x1b[?1049h");
    CHECK(t.modes & MODE_ALT_SCREEN);
    CHECK(term_line_count(&t) == 3 && term_first_abs(&t) == 0);
    CHECK_ROW(&t, 0, "");
    feed(&t, "\x1b[Halt\r\n\r\n\r\n\r\n\r\nend");
    CHECK(t.sb_count == 0);
    CHECK_ROW(&t, 2, "end");
    feed(&t, "\x1b[?1049l");
    CHECK(!(t.modes & MODE_ALT_SCREEN));
    CHECK_ROW(&t, 0, "main");
    CHECK_ROW(&t, 1, "line2");
    CHECK_CURSOR(&t, 4, 0);
    // 1049 again: the alternate screen starts clear.
    feed(&t, "\x1b[?1049h");
    CHECK_ROW(&t, 2, "");
    feed(&t, "\x1b[?1049l\x1b[?47hkeep\x1b[?47l\x1b[?47h");
    CHECK(strstr(row_str(&t, 0), "keep") != nullptr);
    feed(&t, "\x1b[?47l\x1b[?1047h");
    CHECK_ROW(&t, 0, "");
    feed(&t, "\x1b[?1047l");
    CHECK_ROW(&t, 0, "main");
    term_free(&t);
}

TEST(test_term_wide, "term: wide characters") {
    Term t;
    CHECK(term_init(&t, 10, 3, 0));
    feed(&t, "a\xE4\xB8\xAD" "b");      // a 中 b
    const Cell* r = row_cells(&t, 0);
    CHECK(r[0].ch == 'a');
    CHECK(r[1].ch == 0x4E2D && (r[1].attr & ATTR_WIDE));
    CHECK(r[2].ch == CELL_WIDE_TAIL);
    CHECK(r[3].ch == 'b');
    CHECK_CURSOR(&t, 4, 0);
    // Doesn't fit in the last column: wraps first.
    feed(&t, "\x1b[1;10H\xE4\xB8\xAD");
    CHECK(r[9].ch == 0);
    CHECK(row_flags(&t, 0) & LINE_WRAPPED);
    CHECK(row_cells(&t, 1)[0].ch == 0x4E2D && row_cells(&t, 1)[1].ch == CELL_WIDE_TAIL);
    CHECK_CURSOR(&t, 2, 1);
    // Overwriting the tail blanks the head, overwriting the head blanks the tail.
    feed(&t, "\x1b[3;1H\xE4\xB8\xAD\xE4\xB8\xAD\x1b[3;2Hx\x1b[3;3Hy");
    const Cell* r3 = row_cells(&t, 2);
    CHECK(r3[0].ch == 0 && !(r3[0].attr & ATTR_WIDE));
    CHECK(r3[1].ch == 'x');
    CHECK(r3[2].ch == 'y');
    CHECK(r3[3].ch == 0);
    // Emoji presentation is wide; combining marks and VS16 are dropped.
    feed(&t, "\x1b[2J\x1b[H\xF0\x9F\x98\x80" "e\xCC\x81\xEF\xB8\x8F|");
    CHECK(r[0].ch == 0x1F600 && r[1].ch == CELL_WIDE_TAIL && r[2].ch == 'e' && r[3].ch == '|');
    CHECK_CURSOR(&t, 4, 0);
    // ICH / DCH keep pairs consistent.
    feed(&t, "\x1b[2J\x1b[H\xE4\xB8\xAD\x1b[1;2H\x1b[P");
    CHECK(r[0].ch == 0 && r[1].ch == 0);
    feed(&t, "\x1b[1;1H12345678\xE4\xB8\xAD\x1b[1;1H\x1b[@");
    CHECK(r[9].ch == 0 && !(r[9].attr & ATTR_WIDE));
    term_free(&t);
}

TEST(test_term_dec_graphics, "term: DEC special graphics") {
    Term t;
    CHECK(term_init(&t, 10, 2, 0));
    feed(&t, "\x1b(0lqkx\x1b(Bq");
    const Cell* r = row_cells(&t, 0);
    CHECK(r[0].ch == 0x250C && r[1].ch == 0x2500 && r[2].ch == 0x2510 && r[3].ch == 0x2502 && r[4].ch == 'q');
    term_free(&t);
}

TEST(test_term_resize, "term: resize keeps the cursor row, cuts / pads columns") {
    Term t;
    CHECK(term_init(&t, 10, 5, 100));
    feed(&t, "1\r\n2\r\n3\r\n4\r\n5");
    term_resize(&t, 10, 3);
    CHECK(t.rows == 3 && t.sb_count == 2);
    CHECK_ROW(&t, 0, "3");
    CHECK_ROW(&t, 2, "5");
    CHECK_CURSOR(&t, 1, 2);
    CHECK(!strcmp(line_str(&t, 0), "1"));
    term_resize(&t, 10, 6);
    CHECK(t.rows == 6 && t.sb_count == 2);
    CHECK_ROW(&t, 0, "3");
    CHECK_ROW(&t, 2, "5");
    CHECK_ROW(&t, 5, "");
    CHECK_CURSOR(&t, 1, 2);
    CHECK(t.scroll_bottom == 5);
    feed(&t, "\r\n6\r\n7\r\n8\r\n9");
    CHECK_ROW(&t, 0, "4");
    CHECK_ROW(&t, 5, "9");
    // Cursor near the top: rows below it are cut instead, the cursor row stays.
    feed(&t, "\x1b[2J\x1b[Htop");
    term_resize(&t, 10, 2);
    CHECK_ROW(&t, 0, "top");
    CHECK_CURSOR(&t, 3, 0);
    // Columns: cut (a wide char split at the edge is blanked) and pad; cursor clamped; tab stops extended.
    feed(&t, "\x1b[2J\x1b[Habcd\xE4\xB8\xAD" "ef");
    term_resize(&t, 5, 2);
    CHECK_ROW(&t, 0, "abcd");
    CHECK(row_cells(&t, 0)[4].ch == 0 && !(row_cells(&t, 0)[4].attr & ATTR_WIDE));
    CHECK_CURSOR(&t, 4, 0);
    term_resize(&t, 30, 2);
    CHECK_ROW(&t, 0, "abcd");
    feed(&t, "\r\t\t");
    CHECK_CURSOR(&t, 16, 0);
    // Alternate screen resized too; leaving it restores the (clamped) main cursor.
    feed(&t, "\x1b[2;20H\x1b[?1049h\x1b[Hx");
    term_resize(&t, 8, 2);
    CHECK_ROW(&t, 0, "x");
    feed(&t, "\x1b[?1049l");
    CHECK_CURSOR(&t, 7, 1);
    // Scrollback beyond capacity after a shrink is dropped and counted.
    Term s;
    CHECK(term_init(&s, 4, 4, 1));
    feed(&s, "a\r\nb\r\nc\r\nd");
    term_resize(&s, 4, 2);
    CHECK(s.sb_count == 1 && s.dropped == 1);
    CHECK(!strcmp(line_str(&s, 0), "b"));
    CHECK_ROW(&s, 0, "c");
    term_free(&s);
    term_free(&t);
}
