#pragma once
// Key chord names for ImGuiKeyChord values (ImGuiMod_Ctrl / Shift / Alt | ImGuiKey_*): menus, help, dev scripts.
// No ImGui context needed.
#include "zc/types.h"

// Friendly key name: "Left", "Esc", "=", "-", ",", ";", "/", "`", "Num+", "Num-", "Num*", "Num0", "NumEnter",
// "PageUp", "PageDown", else ImGui::GetKeyName ("A", "F1", "Enter", ...). `key` is an ImGuiKey.
const char* key_name(int key);
// "Ctrl+Shift+C", "Alt+Left", "F1" (modifiers in the order Ctrl, Shift, Alt; ImGuiMod_Super is not shown). Returns buf.
const char* chord_name(int chord, char* buf, u32 cap);
// Inverse of chord_name, case-insensitive (ImGui's own key names are accepted too: "Slash", "KeypadAdd"); 0 when
// the text is not a chord.
int chord_parse(const char* text);
