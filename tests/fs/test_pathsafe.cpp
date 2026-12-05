// Path / URL safety (zc/pathsafe.h): lw-github-gui's security tests and sane-win-term's pathcheck tests.
#include "zc/test.h"
#include "zc/pathsafe.h"
#include "zc/str.h"
#include <windows.h>
#include <string.h>

TEST(test_sec_rel_paths, "fs: pathsafe repository-relative path rules") {
    const char* good[] = { "a.txt", "dir/a.txt", "dir/sub/", "x y/z.md", "\xC3\xA4.txt", "[x].txt", "-rf", "a..b",
                           ".gitignore", ".github/workflows/ci.yml", "console/x", "com10", "nul_file", "lpt" };
    for (const char* p : good) CHECKF(path_rel_safe(p), "should accept %s", p);
    const char* bad[] = { "", "/abs", "..", "../x", "a/../../x", "a/./b", ".", "a//b", "C:/x", "C:x", "a:stream",
                          "file.txt:evil.exe", "a\\b", "..\\x", "con", "CON.txt", "nul", "Nul .txt", "dir/aux.c", "COM1",
                          "lpt9.log", "com\xC2\xB9", "conin$", "CONOUT$", "con.d/x", "a.", "a ", "dir./x", "dir /x", ("a\x01" "b"),
                          "a\tb", "a<b", "a>b", "a\"b", "a|b", "a?b", "a*b", ".git", ".git/config", "sub/.GIT/hooks/x",
                          "GIT~1/config", "x/git~12" };
    for (const char* p : bad) CHECKF(!path_rel_safe(p), "should refuse %s", p);
    CHECK(!path_rel_safe(nullptr));
}

TEST(test_sec_abs_paths, "fs: pathsafe absolute path rules for Explorer / editor") {
    const char* good[] = { "C:\\repo\\a.txt", "c:/repo/dir/", "C:\\", "\\\\server\\share\\repo\\x.txt", "D:\\a b\\c",
                           "C:\\repo\\\\a.txt", "C:\\repo\\.git" };
    for (const char* p : good) CHECKF(path_abs_safe(p), "should accept %s", p);
    const char* bad[] = { "", "a.txt", "repo\\a.txt", "\\repo", "C:repo", "C:\\repo\\..\\..\\Windows\\notepad.exe",
                          "C:\\repo\\.\\x", "C:\\repo\\a:evil.exe", "C:\\repo\\file.txt::$DATA", "\\\\?\\C:\\x",
                          "\\\\.\\PhysicalDrive0", "\\\\.\\pipe\\x", "\\\\\\x", "C:\\repo\\con", "C:\\repo\\nul.txt",
                          "C:\\repo\\a.exe.", "C:\\repo\\a.exe ", ("C:\\repo\\a\x01" "b"), "-r", "C:\\repo\\a|b" };
    for (const char* p : bad) CHECKF(!path_abs_safe(p), "should refuse %s", p);
    CHECK(!path_abs_safe(nullptr));
}

TEST(test_sec_open_types, "fs: pathsafe default-program types that would run") {
    const char* runs[] = { "C:\\r\\a.exe", "C:\\r\\a.EXE", "C:\\r\\a.bat", "C:\\r\\a.cmd", "C:\\r\\a.js", "C:\\r\\a.vbs",
                           "C:\\r\\a.ps1", "C:\\r\\a.lnk", "C:\\r\\a.url", "C:\\r\\a.hta", "C:\\r\\a.msi", "C:\\r\\a.scr",
                           "C:\\r\\a.jar", "C:\\r\\a.py", "C:\\r\\a.reg", "C:\\r\\a.cpl", "C:\\r\\a.library-ms",
                           "C:\\r\\a.settingcontent-ms", "C:\\r\\a.docm", "C:\\r\\a.iso", "C:\\r\\Makefile",
                           "C:\\r\\noext", "C:\\r\\a.txt.", "C:\\r\\a.txt ", "C:\\r\\dir\\", "", "C:\\r\\a.png:x.exe" };
    for (const char* p : runs) CHECKF(path_opens_as_program(p), "should refuse %s", p);
    CHECK(path_opens_as_program(nullptr));
    const char* opens[] = { "C:\\r\\a.txt", "C:\\r\\a.png", "C:\\r\\a.pdf", "C:\\r\\README.md", "C:\\r\\a.tar.gz",
                            "C:\\r\\photo.JPG" };
    for (const char* p : opens) CHECKF(!path_opens_as_program(p), "should open %s", p);
}

TEST(test_sec_urls, "fs: pathsafe URLs handed to the browser") {
    const char* good[] = { "https://github.com/o/r", "http://example.com", "https://github.com/o/r/compare/main...o:a%22b?expand=1",
                           "https://ghe.corp:8443/o/r/pull/1#x", "HTTPS://GitHub.com/o" };
    for (const char* u : good) CHECKF(url_web_safe(u), "should accept %s", u);
    const char* bad[] = { "", "file:///C:/Windows/System32/calc.exe", "javascript:alert(1)", "ms-settings:", "C:\\x.exe",
                          "\\\\server\\share\\x.exe", "https://", "https:///x", "https://a.com/\" --flag", "https://a b.com",
                          "https://a.com/\tx", "https://a.com/\nx", "https://a.com/<x>", "https://a.com/x|y", "https://a.com/`x`",
                          "https://a.com/^x", "https://a.com/{x}", "https://a.com/\\..\\x", "https://a.com/\xC3\xA4",
                          "ftp://a.com/x", "http:/a.com", "https://-flag", "search-ms:query=x", "https://@evil" };
    for (const char* u : bad) CHECKF(!url_web_safe(u), "should refuse %s", u);
    CHECK(!url_web_safe(nullptr));
}

TEST(test_sec_open_types_more, "fs: pathsafe default-program types with code-running handlers") {
    const char* runs[] = { "C:\\r\\setup.sh", "C:\\r\\a.SH", "C:\\r\\a.bash", "C:\\r\\a.zsh", "C:\\r\\a.csh",
                           "C:\\r\\a.pyzw", "C:\\r\\a.pyo", "C:\\r\\a.ahk", "C:\\r\\a.au3", "C:\\r\\a.wsb",
                           "C:\\r\\a.diagpkg", "C:\\r\\a.diagcfg", "C:\\r\\a.vsto", "C:\\r\\a.vsix", "C:\\r\\a.msix",
                           "C:\\r\\a.doc", "C:\\r\\a.DOT", "C:\\r\\a.xls", "C:\\r\\a.xlsb", "C:\\r\\a.ppt",
                           "C:\\r\\a.pps", "C:\\r\\a.slk", "C:\\r\\a.iqy", "C:\\r\\a.one", "C:\\r\\a.onepkg",
                           "C:\\r\\a.{20D04FE0-3AEA-1069-A2D8-08002B30309D}", "C:\\r\\a.{x",
                           "C:\\r\\a.deskthemepack", "C:\\r\\a.php", "C:\\r\\a.lua", "C:\\r\\a.tcl",
                           "C:\\r\\a.wsc", "C:\\r\\a.psc1", "C:\\r\\a.hlp", "C:\\r\\a.mda", "C:\\r\\a.ax",
                           "C:\\r\\notes.txt:s.exe" };
    for (const char* p : runs) CHECKF(path_opens_as_program(p), "should refuse %s", p);
    const char* opens[] = { "C:\\r\\a.docx", "C:\\r\\a.xlsx", "C:\\r\\a.txt", "C:\\r\\a.png" };
    for (const char* p : opens) CHECKF(!path_opens_as_program(p), "should open %s", p);
}

TEST(test_sec_plain_document, "fs: pathsafe plain document allowlist") {
    const char* plain[] = { "C:\\r\\a.txt", "C:\\r\\README.md", "C:\\r\\a.JSON", "C:\\r\\a.yml", "C:\\r\\a.png",
                            "C:\\r\\photo.JPG", "C:\\r\\a.pdf", "\\\\srv\\share\\a.log" };
    for (const char* p : plain) CHECKF(path_plain_document(p), "should be plain %s", p);
    const char* other[] = { "C:\\r\\setup.sh", "C:\\r\\a.py", "C:\\r\\a.js", "C:\\r\\a.ps1", "C:\\r\\a.exe",
                            "C:\\r\\a.html", "C:\\r\\a.svg", "C:\\r\\a.xml", "C:\\r\\a.csv", "C:\\r\\a.docx",
                            "C:\\r\\a.doc", "C:\\r\\Makefile", "C:\\r\\a.txt.", "C:\\r\\a.{20D04FE0-3AEA-1069-A2D8-08002B30309D}",
                            "C:\\r\\a.md\\", "", "C:\\r\\a.txt:x.exe" };
    for (const char* p : other) CHECKF(!path_plain_document(p), "should not be plain %s", p);
}

TEST(test_sec_template_program, "fs: pathsafe paths for programs that re-parse their command line") {
    const char* reparse[] = { "cmd", "CMD.EXE", "C:\\Windows\\System32\\cmd.exe", "powershell", "pwsh.exe",
                              "wsl", "bash", "sh.exe", "wt", "WT.exe", "C:/x/WindowsTerminal.exe", "git-bash.exe",
                              "conhost", "cmd.exe." };
    const char* bad[] = { "C:\\r\\tool;payload", "C:\\r\\a&calc", "C:\\r\\a|b", "C:\\r\\a%PATH%", "C:\\r\\a!x!",
                          "C:\\r\\a$(calc)", "C:\\r\\a`b", "C:\\r\\a'b", "C:\\r\\a(b)", "C:\\r\\a{b}", "C:\\r\\a,b",
                          "C:\\r\\a@b", "C:\\r\\a#b", "C:\\r\\a^b", "C:\\r\\a\nb", "C:\\r\\a\xE2\x80\x99" "b",
                          "C:\\r\\a\xE2\x80\x9D" "b" };
    for (const char* prog : reparse) {
        CHECKF(path_ok_for_program(prog, "C:\\Users\\J\xC3\xBCrgen\\my repo-1.2_x"), "plain path for %s", prog);
        for (const char* p : bad) CHECKF(!path_ok_for_program(prog, p), "%s should refuse %s", prog, p);
    }
    const char* direct[] = { "code", "C:\\Program Files\\Microsoft VS Code\\Code.exe", "notepad.exe", "cmdx",
                             "xcmd.exe", "vim" };
    for (const char* prog : direct)
        for (const char* p : bad) CHECKF(path_ok_for_program(prog, p), "%s should accept %s", prog, p);
    CHECK(!path_ok_for_program(nullptr, "C:\\r"));
    CHECK(!path_ok_for_program("code", nullptr));
}

TEST(test_path_device_names, "fs: pathsafe DOS device names") {
    const char* dev[] = { "con", "CON", "con.txt", "nul .txt", "Prn", "aux.c", "COM1", "com0", "lpt9.log", "com\xC2\xB9",
                          "LPT\xC2\xB3.x", "conin$", "CONOUT$", "nul " };
    for (const char* s : dev) CHECKF(path_is_device_name(s, (u32)strlen(s)), "device %s", s);
    const char* not_dev[] = { "", "co", "console", "com10", "nul_x", "lpt", "comx", "com\xC2\xB4", "conin", "xnul" };
    for (const char* s : not_dev) CHECKF(!path_is_device_name(s, (u32)strlen(s)), "not a device %s", s);
}

static bool local_ok(const char* in, const char* want) {
    char out[256];
    return path_check_local(in, out, sizeof(out)) && !strcmp(out, want);
}

static bool local_bad(const char* in) {
    char out[256] = "x";
    return !path_check_local(in, out, sizeof(out)) && out[0] == 0;
}

static bool posix_ok(const char* in, const char* want) {
    char out[256];
    return path_check_posix(in, out, sizeof(out)) && !strcmp(out, want);
}

TEST(test_path_check_local_accepts, "fs: pathcheck local drive paths are normalized") {
    CHECK(local_ok("C:\\", "C:\\"));
    CHECK(local_ok("c:/", "C:\\"));
    CHECK(local_ok("C:\\Users\\me", "C:\\Users\\me"));
    CHECK(local_ok("k:/source//sane-win-term/", "K:\\source\\sane-win-term"));
    CHECK(local_ok("C:\\a\\.\\b\\..\\c", "C:\\a\\c"));
    CHECK(local_ok("C:\\a\\..", "C:\\"));
    CHECK(local_ok("C:\\Program Files (x86)\\x", "C:\\Program Files (x86)\\x"));
    CHECK(local_ok("C:\\caf\xC3\xA9", "C:\\caf\xC3\xA9"));
    CHECK(local_ok("C:\\PROGRA~1", "C:\\PROGRA~1"));
    CHECK(local_ok("C:\\console\\nul_x\\com10", "C:\\console\\nul_x\\com10"));
}

TEST(test_path_check_local_rejects, "fs: pathcheck network, device, relative and odd paths are rejected") {
    // UNC / device / NT forms.
    CHECK(local_bad("\\\\evil.invalid\\share"));
    CHECK(local_bad("//evil.invalid/share"));
    CHECK(local_bad("\\/evil.invalid/share"));
    CHECK(local_bad("\\\\?\\C:\\x"));
    CHECK(local_bad("\\\\?\\UNC\\evil.invalid\\s"));
    CHECK(local_bad("\\\\.\\pipe\\x"));
    CHECK(local_bad("\\??\\UNC\\evil.invalid\\s"));
    CHECK(local_bad("\\\\evil.invalid@SSL@443\\DavWWWRoot\\x"));
    // Not drive-absolute.
    CHECK(local_bad("C:foo"));
    CHECK(local_bad("C:"));
    CHECK(local_bad("\\Windows"));
    CHECK(local_bad("/Windows"));
    CHECK(local_bad("Windows"));
    CHECK(local_bad(""));
    CHECK(local_bad("1:\\x"));
    // Escaping the root, forbidden characters, controls, %VARS%, ADS.
    CHECK(local_bad("C:\\.."));
    CHECK(local_bad("C:\\a\\..\\..\\b"));
    CHECK(local_bad("C:\\a\x1b]0;x"));
    CHECK(local_bad("C:\\a\x7f"));
    CHECK(local_bad("C:\\a\xC2\x9B" "b"));              // C1 CSI
    CHECK(local_bad("C:\\\xE2\x80\xAE" "exe.dmc"));      // RLO
    CHECK(local_bad("C:\\a\xE2\x81\xA6" "b"));          // LRI
    CHECK(local_bad("C:\\a\xFF" "b"));                  // invalid UTF-8
    CHECK(local_bad("C:\\%USERPROFILE%"));
    CHECK(local_bad("C:\\a\"b"));
    CHECK(local_bad("C:\\a*"));
    CHECK(local_bad("C:\\a?"));
    CHECK(local_bad("C:\\a|b"));
    CHECK(local_bad("C:\\a<b>"));
    CHECK(local_bad("C:\\a:stream"));
    // Trailing dots / spaces, device names, WebDAV markers in a segment.
    CHECK(local_bad("C:\\a."));
    CHECK(local_bad("C:\\a \\b"));
    CHECK(local_bad("C:\\..."));
    CHECK(local_bad("C:\\x\\NUL"));
    CHECK(local_bad("C:\\x\\con.txt"));
    CHECK(local_bad("C:\\x\\COM1"));
    CHECK(local_bad("C:\\x\\lpt9.log"));
    CHECK(local_bad("C:\\x\\COM\xC2\xB9"));
    CHECK(local_bad("C:\\x\\CONOUT$"));
    CHECK(local_bad("C:\\x\\DavWWWRoot"));
    CHECK(local_bad("C:\\x@ssl\\y"));
    // Doesn't fit.
    char small[6];
    CHECK(!path_check_local("C:\\abcdef", small, sizeof(small)) && small[0] == 0);
    CHECK(!path_check_local("C:\\", small, 0));
}

TEST(test_path_check_posix, "fs: pathcheck WSL paths") {
    CHECK(posix_ok("/", "/"));
    CHECK(posix_ok("/home/me", "/home/me"));
    CHECK(posix_ok("/home//me/./x/../", "/home/me"));
    CHECK(posix_ok("/..", "/"));
    CHECK(posix_ok("/mnt/c/Users", "/mnt/c/Users"));
    char out[64];
    CHECK(!path_check_posix("//evil.invalid/share", out, sizeof(out)));
    CHECK(!path_check_posix("/\\\\evil.invalid\\s", out, sizeof(out)));
    CHECK(!path_check_posix("home/me", out, sizeof(out)));
    CHECK(!path_check_posix("C:\\x", out, sizeof(out)));
    CHECK(!path_check_posix("/tmp\" -e calc \"", out, sizeof(out)));
    CHECK(!path_check_posix("/a\x07", out, sizeof(out)));
    CHECK(!path_check_posix("/%HOME%", out, sizeof(out)));
    CHECK(!path_check_posix("/a\xE2\x80\xAE", out, sizeof(out)));
}

TEST(test_path_network_form, "fs: pathcheck network forms are never probed") {
    CHECK(path_is_network_form("\\\\host\\s"));
    CHECK(path_is_network_form("//host/s"));
    CHECK(path_is_network_form("/\\host\\s"));
    CHECK(path_is_network_form("\\\\?\\UNC\\host\\s"));
    CHECK(path_is_network_form("\\??\\UNC\\host\\s"));
    CHECK(!path_is_network_form("C:\\x"));
    CHECK(!path_is_network_form("/home"));
    CHECK(!path_is_network_form(""));
    // The non-blocking check assumes network forms exist without probing them (.invalid never resolves anyway).
    CHECK(path_may_be_remote("\\\\zc-test.invalid\\s"));
    CHECK(path_may_be_remote("//zc-test.invalid/s"));
    CHECK(path_dir_ok_nonblocking("\\\\zc-test.invalid\\s"));
    CHECK(!path_dir_ok_nonblocking(""));
    CHECK(!path_may_be_remote(""));
    // The Windows folder is on a local drive and gets probed.
    wchar_t win[MAX_PATH];
    char win8[MAX_PATH * 3], checked[MAX_PATH * 3];
    CHECK(GetWindowsDirectoryW(win, MAX_PATH) > 0 && utf8_from_wide(win8, sizeof(win8), win) > 0);
    CHECK(path_check_local(win8, checked, sizeof(checked)));
    CHECK(path_drive_is_local(checked));
    CHECK(!path_may_be_remote(checked));
    CHECK(path_dir_ok_nonblocking(checked));
    str_append(checked, sizeof(checked), "\\zc-test-no-such-dir");
    CHECK(!path_dir_ok_nonblocking(checked));
    CHECK(!path_drive_is_local("relative"));
}

TEST(test_pathsafe_nt_prefix, "fs: pathsafe rejects \\??\\ NT-namespace paths, device streams and {CLSID} types") {
    // "\??\" goes straight to the NT object namespace (UNC, drives, devices): never probed, never "safe".
    const char* nt[] = { "\\??\\C:\\x", "\\??\\UNC\\zc-test.invalid\\s", "/?" "?/C:/x", "\\?" "?/UNC/zc-test.invalid/s", // split: "??/" is a trigraph
                         "/??\\C:\\x" };
    for (const char* p : nt) {
        CHECKF(path_is_network_form(p), "network form %s", p);
        CHECKF(path_may_be_remote(p), "remote %s", p);
        CHECKF(path_dir_ok_nonblocking(p), "not probed %s", p);
        CHECKF(!path_abs_safe(p), "abs refuses %s", p);
        CHECKF(!path_rel_safe(p), "rel refuses %s", p);
        CHECKF(local_bad(p), "local refuses %s", p);
    }
    CHECK(!path_is_network_form("\\?x\\y") && !path_is_network_form("??\\x"));
    // Device names with a stream / colon suffix are still devices.
    const char* dev[] = { "con:", "CON:x", "nul:stream", "com1:", "aux :x" };
    for (const char* s : dev) CHECKF(path_is_device_name(s, (u32)strlen(s)), "device %s", s);
    CHECK(!path_is_device_name("console:x", 9));
    // "x.{CLSID}" runs through that COM class (e.g. the HTML application host).
    CHECK(path_opens_as_program("C:\\r\\readme.txt.{3050F4D8-98B5-11CF-BB82-00AA00BDCE0B}"));
    CHECK(path_opens_as_program("C:\\r\\a.{x}"));
}
