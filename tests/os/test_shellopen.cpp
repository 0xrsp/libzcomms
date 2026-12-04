// Shell helpers (zc/shellopen.h) that don't open windows: command templates, console detection, error paths.
#include "zc/shellopen.h"
#include "zc/str.h"
#include "zc/test.h"
#include <string.h>

TEST(test_os_ext_split_command, "os/shellopen: command template split and {path} substitution") {
    char buf[1024];
    const char* argv[16];
    u32 n = ext_split_command("\"C:\\Program Files\\Ed\\ed.exe\" --goto \"{path}:1\"", "C:\\a b\\f.txt", true, buf, sizeof(buf),
                              argv, 16);
    CHECK(n == 3);
    if (n == 3) {
        CHECK(!strcmp(argv[0], "C:\\Program Files\\Ed\\ed.exe"));
        CHECK(!strcmp(argv[1], "--goto"));
        CHECK(!strcmp(argv[2], "C:\\a b\\f.txt:1"));      // one argument, never re-split
    }
    // No {path}: appended when asked.
    n = ext_split_command("vim -p", "C:\\x.txt", true, buf, sizeof(buf), argv, 16);
    CHECK(n == 3 && !strcmp(argv[2], "C:\\x.txt"));
    n = ext_split_command("wt -d .", "C:\\x", false, buf, sizeof(buf), argv, 16);
    CHECK(n == 3 && !strcmp(argv[2], "."));
    // A path with quotes / ampersands stays one argument.
    n = ext_split_command("ed {path}", "C:\\a\" & calc", true, buf, sizeof(buf), argv, 16);
    CHECK(n == 2 && !strcmp(argv[1], "C:\\a\" & calc"));
    // Empty / too long.
    CHECK(ext_split_command("", "x", true, buf, sizeof(buf), argv, 16) == 0);
    CHECK(ext_split_command(nullptr, "x", true, buf, sizeof(buf), argv, 16) == 0);
    CHECK(ext_split_command("ed {path}", "C:\\long-path-here", true, buf, 12, argv, 16) == 0);
}

TEST(test_os_shell_misc, "os/shellopen: console detection and error paths") {
    char cmd[PATH_CAP], notepad[PATH_CAP];
    CHECK(str_expand_env(cmd, sizeof(cmd), "%SystemRoot%\\System32\\cmd.exe"));
    CHECK(shell_exe_is_console(cmd));
    CHECK(str_expand_env(notepad, sizeof(notepad), "%SystemRoot%\\System32\\notepad.exe"));
    if (path_is_file(notepad)) CHECK(!shell_exe_is_console(notepad));
    CHECK(!shell_exe_is_console("C:\\definitely\\not\\here.exe"));
    CHECK(!shell_exe_is_console(nullptr));

    char err[256];
    CHECK(!shell_select_in_folder("C:\\definitely\\not\\here.txt", err, sizeof(err)) && strstr(err, "does not exist"));
    CHECK(!shell_select_in_folder(nullptr, err, sizeof(err)) && err[0]);
    CHECK(!shell_open_ex("", 0, err, sizeof(err)) && err[0]);
    CHECK(!shell_open_ex(nullptr, SHELL_OPEN_WIPE, err, sizeof(err)) && err[0]);
}
