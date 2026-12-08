#pragma once

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

namespace Config {
    inline int IncreaseFovKey = VK_ADD;
    inline int DecreaseFovKey = VK_SUBTRACT;
    inline int ResetFovKey = VK_MULTIPLY;
    inline int ToggleLetterBoxKey = VK_DIVIDE;
}

void LoadConfig();
void SaveConfig();
bool HasConfigChanged();
