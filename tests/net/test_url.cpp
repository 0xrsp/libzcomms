#include "zc/url.h"
#include "zc/test.h"
#include <string.h>

TEST(test_url_encode, "net: url encode") {
    char b[128];
    CHECK(url_encode(b, sizeof(b), "a b&c=d/\xC3\xA9~-._+%") && !strcmp(b, "a%20b%26c%3Dd%2F%C3%A9~-._%2B%25"));
    CHECK(url_encode(b, sizeof(b), "") && b[0] == 0);
    CHECK(url_encode(b, 4, "abc") && !strcmp(b, "abc"));
    CHECK(!url_encode(b, 3, "abc") && !strcmp(b, "ab"));
    CHECK(!url_encode(b, 5, "ab c") && !strcmp(b, "ab"));      // never half an escape
    CHECK(!url_encode(b, 0, "x"));
    Vec<char> v = {};
    CHECK(url_encode_append(&v, "x y\0z", 5));
    CHECK(v.count == 9 && !memcmp(v.data, "x%20y%00z", 9));
    vec_free(&v);
}

TEST(test_url_decode, "net: url decode") {
    char b[64];
    CHECK(url_decode(b, sizeof(b), "%41%62c%2f%C3%A9", 16, false) && !strcmp(b, "Abc/\xC3\xA9"));
    CHECK(url_decode(b, sizeof(b), "a+b%20c", 7, true) && !strcmp(b, "a b c"));
    CHECK(url_decode(b, sizeof(b), "a+b", 3, false) && !strcmp(b, "a+b"));
    CHECK(url_decode(b, sizeof(b), "%zz%4", 5, false) && !strcmp(b, "%zz%4"));     // malformed: literal
    CHECK(url_decode(b, sizeof(b), "%", 1, false) && !strcmp(b, "%"));
    CHECK(url_decode(b, sizeof(b), "%41", 2, false) && !strcmp(b, "%4"));          // length bounds the escape
    CHECK(!url_decode(b, sizeof(b), "a%00b", 5, false) && b[0] == 0);
    CHECK(url_decode(b, 4, "abc", 3, false) && !url_decode(b, 3, "abc", 3, false));
    CHECK(url_decode(b, sizeof(b), "", 0, true) && b[0] == 0);
}

TEST(test_url_query, "net: url query parsing") {
    char b[64];
    const char* q = "?code=abc%2B1&state=x+y&empty=&flag&a%20b=1&dup=1&dup=2#code=frag";
    CHECK(url_query_get(q, "code", b, sizeof(b)) && !strcmp(b, "abc+1"));
    CHECK(url_query_get(q, "state", b, sizeof(b)) && !strcmp(b, "x y"));
    CHECK(url_query_get(q, "empty", b, sizeof(b)) && b[0] == 0);
    CHECK(url_query_get(q, "flag", b, sizeof(b)) && b[0] == 0);
    CHECK(url_query_get(q, "a b", b, sizeof(b)) && !strcmp(b, "1"));
    CHECK(url_query_get(q, "dup", b, sizeof(b)) && !strcmp(b, "1"));
    CHECK(!url_query_get(q, "frag", b, sizeof(b)));
    CHECK(!url_query_get(q, "cod", b, sizeof(b)) && b[0] == 0);
    CHECK(!url_query_get(q, "code", b, 3));                     // doesn't fit
    CHECK(url_query_get("x=1", "x", b, sizeof(b)) && !strcmp(b, "1"));
    CHECK(!url_query_get("", "x", b, sizeof(b)) && !url_query_get(nullptr, "x", b, sizeof(b)));
    CHECK(!url_query_get("&&=&", "x", b, sizeof(b)));
    CHECK(!url_query_get("x=%00", "x", b, sizeof(b)));
}

TEST(test_url_form, "net: url form building") {
    Vec<char> f = {};
    CHECK(url_form_add(&f, "grant_type", "authorization_code"));
    CHECK(url_form_add(&f, "redirect_uri", "http://127.0.0.1:1455/cb"));
    CHECK(url_form_add(&f, "x y", ""));
    const char* want = "grant_type=authorization_code&redirect_uri=http%3A%2F%2F127.0.0.1%3A1455%2Fcb&x%20y=";
    CHECK(f.count == strlen(want) && !memcmp(f.data, want, f.count));
    vec_free(&f);
}
