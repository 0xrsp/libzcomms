// Regression tests for the text security review: ini writer line injection, base64_encode failure.
#include "zc/test.h"
#include "zc/base64.h"
#include "zc/ini.h"
#include <string.h>

TEST(test_ini_writer_names, "text: ini writer keys / section names can't inject lines") {
    Vec<char> out = {};
    CHECK(ini_put_section(&out, "a]\r\n[evil"));
    CHECK(ini_put(&out, "k\r\nadmin", "v"));
    CHECK(ini_put_verbatim(&out, "x\nroot", "1"));
    CHECK(ini_put_u64(&out, "n\rcount", 5));
    IniDoc d = {};
    CHECK(ini_parse(&d, out.data, out.count));
    CHECK(d.sections.count == 1 && d.entries.count == 3);
    CHECK(ini_section(&d, "evil") == INI_NONE);
    CHECK(!ini_has(&d, 0, "admin") && !ini_has(&d, 0, "root") && !ini_has(&d, 0, "count"));
    CHECK(!strcmp(ini_get(&d, 0, "k  admin"), "v"));
    ini_free(&d);
    vec_free(&out);
}

TEST(test_b64_encode_fail_clears, "text: base64_encode leaves an empty string when it fails") {
    Vec<char> out = {};
    const u8 data[3] = { 1, 2, 3 };
    base64_encode(data, 3, &out);
    CHECK(out.count == 4 && !strcmp(out.data, "AQID"));
    base64_encode(data, 0xFFFFFFFFu, &out);       // too large: fails before reading `data`
    CHECK(out.count == 0 && out.data[0] == 0);
    vec_free(&out);
}
