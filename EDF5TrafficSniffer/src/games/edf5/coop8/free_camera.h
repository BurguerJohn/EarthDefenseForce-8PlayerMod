#pragma once

#include <cstdint>
#include <string>

// Free camera for missions: a hotkey detaches the view from the soldier and
// flies it with the keyboard and mouse (WASD, mouse look, Space/E up,
// Ctrl/Q down, Shift faster, mouse wheel changes the speed). It drives the
// game's own debug FreeViewCamera, created with no input bindings and made
// the active camera of scene view 0; the camera that was active before comes
// back when the hotkey is pressed again. While it is on, the game's keyboard,
// mouse and gamepad input are withheld so the soldier stands still.
namespace free_camera {

// Verifies the game functions and installs the input hooks (keyboard state
// import, mouse/wheel consumer, XInput pointer). Optional: a mismatch keeps
// the free camera unavailable without affecting the rest of the mod.
bool Install();

// True when Install succeeded; the scene update hook calls OnSceneUpdate
// only then.
bool Installed();

// Game thread, once per frame from the scene update hook (0x611BB0), before
// the scene updates its cameras: switches cameras and moves the free one.
void OnSceneUpdate(uintptr_t scene_manager);

// Hotkey thread: turns the free camera on or off (missions only).
void Toggle();

// Hotkey thread, every poll: mission state, the input watchdog and the
// late XInput hook.
void Poll(bool in_mission);

bool Active();

// Pure checks of the pose math and the import lookup; no game image is
// touched.
bool SelfTest(std::string& report);

}  // namespace free_camera
