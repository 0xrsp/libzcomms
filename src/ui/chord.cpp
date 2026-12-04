// Key chord names (zc/chord.h).
#include "zc/chord.h"
#include "imgui.h"
#include <stdio.h>
#include <string.h>

// Friendlier names than ImGui's for the keys apps bind (union of peregrine-decomp's and lw-github-gui's tables).
const char* key_name(int k) {
    switch ((ImGuiKey)k) {
        case ImGuiKey_LeftArrow: return "Left";
        case ImGuiKey_RightArrow: return "Right";
        case ImGuiKey_UpArrow: return "Up";
        case ImGuiKey_DownArrow: return "Down";
        case ImGuiKey_Escape: return "Esc";
        case ImGuiKey_Equal: return "=";
        case ImGuiKey_Minus: return "-";
        case ImGuiKey_Comma: return ",";
        case ImGuiKey_Semicolon: return ";";
        case ImGuiKey_Slash: return "/";
        case ImGuiKey_GraveAccent: return "`";
        case ImGuiKey_KeypadAdd: return "Num+";
        case ImGuiKey_KeypadSubtract: return "Num-";
        case ImGuiKey_KeypadMultiply: return "Num*";
        case ImGuiKey_Keypad0: return "Num0";
        case ImGuiKey_KeypadEnter: return "NumEnter";
        case ImGuiKey_PageUp: return "PageUp";
        case ImGuiKey_PageDown: return "PageDown";
        default: break;
    }
    if (k == ImGuiKey_None || k < ImGuiKey_NamedKey_BEGIN || k >= ImGuiKey_NamedKey_END) return "";
    return ImGui::GetKeyName((ImGuiKey)k);
}

const char* chord_name(int chord, char* buf, u32 cap) {
    if (!cap) return buf;
    snprintf(buf, cap, "%s%s%s%s", (chord & ImGuiMod_Ctrl) ? "Ctrl+" : "", (chord & ImGuiMod_Shift) ? "Shift+" : "",
             (chord & ImGuiMod_Alt) ? "Alt+" : "", key_name(chord & ~ImGuiMod_Mask_));
    return buf;
}

int chord_parse(const char* text) {
    if (!text) return 0;
    int mods = 0;
    for (;;) {
        if (!_strnicmp(text, "Ctrl+", 5)) { mods |= ImGuiMod_Ctrl; text += 5; }
        else if (!_strnicmp(text, "Shift+", 6)) { mods |= ImGuiMod_Shift; text += 6; }
        else if (!_strnicmp(text, "Alt+", 4)) { mods |= ImGuiMod_Alt; text += 4; }
        else break;
    }
    if (!text[0]) return 0;
    for (int k = ImGuiKey_NamedKey_BEGIN; k < ImGuiKey_NamedKey_END; ++k)
        if (!_stricmp(key_name(k), text)) return mods | k;
    for (int k = ImGuiKey_NamedKey_BEGIN; k < ImGuiKey_NamedKey_END; ++k) {
        const char* name = ImGui::GetKeyName((ImGuiKey)k);
        if (name && !_stricmp(name, text)) return mods | k;
    }
    return 0;
}
