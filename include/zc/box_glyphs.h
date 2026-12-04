#pragma once
// Box drawing (U+2500..U+257F), block elements (U+2580..U+259F) and the Powerline separators (U+E0B0..U+E0B3)
// drawn as shapes so they tile seamlessly across terminal cells, whatever the font's metrics.
#include "zc/types.h"
#include "imgui.h"

// Draws `cp` into the cell box (x, y, w, h) (whole pixels) with `col`. Returns false when `cp` is not one of
// these characters (the caller then draws the font glyph).
bool box_glyph_draw(ImDrawList* dl, u32 cp, f32 x, f32 y, f32 w, f32 h, ImU32 col);
