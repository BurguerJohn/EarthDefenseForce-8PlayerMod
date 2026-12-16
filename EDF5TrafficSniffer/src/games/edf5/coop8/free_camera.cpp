#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "free_camera.h"

#include "hook_manager.h"
#include "logger.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

// How EDF5 picks the picture's camera: the scene manager (global 0x125AB68)
// keeps four views at +0x230 (stride 0x188). Each view holds the active
// camera as a weak_ptr at +0x08 and every camera of the view in a
// std::list<shared_ptr<SceneCamera>> whose head node is at +0x18 (node:
// next, prev, shared_ptr). A SceneCamera keeps its vertical FOV at +0x24 and
// its world matrix (row vectors: left, up, look direction, position) at
// +0x1A0.
//
// The game's debug console still has `free_camera` (0x5B690), which builds a
// FreeViewCamera through 0xA9320(matrix, view, pad, match_pad), flushes the
// scene's pending lists (0x6141C0, 0x613FF0, 0x613D90(manager, true): the
// last one attaches new cameras to their view and makes them active), and
// `next_camera` switches cameras with 0x615110(view, shared_ptr).
// FreeViewCamera keeps its pose as position +0x440, pitch +0x450, yaw +0x454
// and roll +0x458 and rebuilds the world matrix every update as
// RotZ(roll) * RotX(pitch) * RotY(yaw) (D3D row-vector rotations), so the
// view looks along +row 2 and screen right is -row 0; pitch grows looking
// down and yaw falls turning right. Its message 0x8000001E (vtable slot 8,
// also used by `camera_pos_set`) takes a matrix: position from row 3, pitch
// and yaw from row 2, roll 0, and moves the camera's collision proxy along.
// It is a photo camera: it starts with the scene paused, which the mod
// undoes (the mission must keep running, especially online). 0x615110
// takes its camera as a weak_ptr by value and releases that argument.
//
// The mod creates that camera for pad 3 (0xA9320 accepts pads 0..3 only;
// keyboard and mouse feed pad 0) and sends it a pose every frame from the
// scene update hook, before the scene updates its cameras. While it is on,
// the game's input is withheld at three points so the soldier stands still:
// EDF5's GetKeyboardState import fails (the input consumer then skips
// keyboard and mouse), the input consumer (0x60DF50, called through a
// pointer list) hands the mouse movement and wheel to the free camera
// instead, and the XInputGetState pointer (0x1256270) returns a neutral pad.

namespace free_camera {
namespace {

// --- scene ----------------------------------------------------------------
constexpr uintptr_t kViewBlockOffset = 0x230;  // scene manager -> view 0
constexpr size_t kViewActiveCameraOffset = 0x08;
constexpr size_t kViewCameraListOffset = 0x18;
constexpr size_t kListNodeValueOffset = 0x10;
constexpr unsigned kMaxCameraNodes = 64;
constexpr size_t kCameraFovOffset = 0x24;
constexpr size_t kCameraWorldOffset = 0x1a0;
constexpr size_t kFreeViewCameraPadOffset = 0x460;
constexpr uint32_t kFreeCameraView = 0;
constexpr uint32_t kFreeCameraPad = 3;

constexpr uintptr_t kFreeViewCameraVtableRva = 0xe93768;
constexpr char kFreeViewCameraType[] = ".?AVFreeViewCamera@@";
constexpr size_t kCameraMessageSlot = 8;
constexpr uint32_t kCameraMessageSetMatrix = 0x8000001e;
constexpr uintptr_t kFreeViewCameraMessageRva = 0xa91b0;
constexpr uint8_t kFreeViewCameraMessageSignature[] = {
    0x40, 0x56, 0x48, 0x81, 0xec, 0x90, 0x00, 0x00, 0x00,  // push rsi; sub
    0x48, 0x8b, 0xf1,                                      // mov rsi, rcx
    0x81, 0xfa, 0x1e, 0x00, 0x00, 0x80,                    // cmp edx, msg
};
// camera_pos_set (0x5DAC0) sends the same message through slot 8.
constexpr uintptr_t kCameraMessageCallRva = 0x5dbd6;
constexpr uint8_t kCameraMessageCallSignature[] = {
    0x48, 0x8b, 0x01,                          // mov rax, [rcx]
    0x4c, 0x8d, 0x45, 0x07,                    // lea r8, [rbp+7]
    0xba, 0x1e, 0x00, 0x00, 0x80,              // mov edx, 0x8000001e
    0xff, 0x50, 0x40,                          // call [rax+0x40]
};
constexpr uintptr_t kCreateFreeViewCameraRva = 0xa9320;
constexpr uint8_t kCreateFreeViewCameraSignature[] = {
    0x41, 0x83, 0xf8, 0x04,                    // cmp r8d, 4 (pad)
    0x0f, 0x83, 0x5b, 0x01, 0x00, 0x00,        // jae return
    0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x56, 0x41, 0x57,
};
constexpr uintptr_t kSceneFlushPendingRva = 0x6141c0;
constexpr uint8_t kSceneFlushPendingSignature[] = {
    0x48, 0x8b, 0xc4, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41,
    0x56, 0x41, 0x57, 0x48, 0x83, 0xec, 0x60, 0x48, 0xc7, 0x40, 0x88,
};
constexpr uintptr_t kSceneFlushRemovedRva = 0x613ff0;
constexpr uint8_t kSceneFlushRemovedSignature[] = {
    0x40, 0x53, 0x56, 0x57, 0x48, 0x83, 0xec, 0x30,
    0x48, 0x8d, 0xb1, 0xc0, 0x00, 0x00, 0x00,
};
constexpr uintptr_t kSceneFlushAddedRva = 0x613d90;
constexpr uint8_t kSceneFlushAddedSignature[] = {
    0x48, 0x8b, 0xc4, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55,
    0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xec, 0x40, 0x48, 0xc7,
};
constexpr uintptr_t kViewSetActiveCameraRva = 0x615110;
constexpr uint8_t kViewSetActiveCameraSignature[] = {
    0x48, 0x89, 0x54, 0x24, 0x10, 0x53, 0x55, 0x56, 0x57, 0x41,
    0x56, 0x48, 0x83, 0xec, 0x60, 0x48, 0xc7, 0x44, 0x24, 0x20,
};
// Its camera argument is a weak_ptr passed by value: before returning it
// releases the caller's temporary (mov rcx, [rsi+8]; test; je; lock xadd
// [rcx+0Ch], edi), so every call needs a copy holding its own weak
// reference (next_camera builds one with 0x3DAA50).
constexpr uintptr_t kViewSetActiveCameraReleaseRva = 0x61528e;
constexpr uint8_t kViewSetActiveCameraReleaseSignature[] = {
    0x48, 0x8b, 0x4e, 0x08, 0x48, 0x85, 0xc9, 0x74, 0x10,
    0xf0, 0x0f, 0xc1, 0x79, 0x0c,
};
constexpr size_t kControlBlockWeakCountOffset = 0x0c;  // MSVC _Ref_count_base
// FreeViewCamera is a debug photo camera that pauses the scene: its update
// mirrors the pause flag +0x466 (toggled when +0x465 asks) into the scene's
// pause bits (manager +0x9B0, bit 0) and the constructor sets both through
// 0x614C90(manager, bits, set). The free camera keeps the game running.
constexpr size_t kFreeViewCameraPauseRequestOffset = 0x465;
constexpr size_t kFreeViewCameraPausedOffset = 0x466;
constexpr uint32_t kSceneFreeCameraPauseBit = 1;
constexpr uintptr_t kFreeViewCameraPauseInitRva = 0xa7714;
constexpr uint8_t kFreeViewCameraPauseInitSignature[] = {
    0x66, 0xc7, 0x86, 0x66, 0x04, 0x00, 0x00, 0x01, 0x00,
};
constexpr uintptr_t kFreeViewCameraPauseRequestRva = 0xa8b45;
constexpr uint8_t kFreeViewCameraPauseRequestSignature[] = {
    0x80, 0xbf, 0x65, 0x04, 0x00, 0x00, 0x00,
};
constexpr uintptr_t kFreeViewCameraPauseUpdateRva = 0xa8b83;
constexpr uint8_t kFreeViewCameraPauseUpdateSignature[] = {
    0x80, 0xbf, 0x66, 0x04, 0x00, 0x00, 0x00, 0x74, 0x05,
    0x83, 0xc8, 0x01, 0xeb, 0x03, 0x83, 0xe0, 0xfe,
};
constexpr uintptr_t kScenePauseBitsRva = 0x614c90;
constexpr uint8_t kScenePauseBitsSignature[] = {
    0x44, 0x8b, 0x89, 0xb4, 0x09, 0x00, 0x00,
    0x8b, 0x81, 0xb0, 0x09, 0x00, 0x00, 0x41, 0x85, 0xc1,
};
// next_camera's switch (0x6155E0) reads the view's camera list head.
constexpr uintptr_t kViewCameraListReadRva = 0x615606;
constexpr uint8_t kViewCameraListReadSignature[] = {
    0x48, 0x8b, 0x43, 0x18,                    // mov rax, [rbx+18h]
    0x48, 0x89, 0x44, 0x24, 0x70,
    0x48, 0x8b, 0x10,                          // mov rdx, [rax]
};

// --- input ----------------------------------------------------------------
constexpr uintptr_t kInputConsumerRva = 0x60df50;
constexpr uint8_t kInputConsumerSignature[] = {
    0x48, 0x8b, 0xc4, 0x48, 0x89, 0x70, 0x10, 0x48, 0x89, 0x78, 0x18,
    0x55, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
    0x48, 0x8d, 0xa8, 0x88, 0xfe, 0xff, 0xff,
};
// Mouse movement (float x, y in pixels from the window centre) and wheel
// detents, accumulated by the window thread under one critical section and
// taken by the consumer.
constexpr uintptr_t kMouseLockRva = 0x1255c68;
constexpr uintptr_t kMouseDeltaRva = 0x11929e0;
constexpr uintptr_t kWheelRva = 0x12535e4;
constexpr uintptr_t kXInputGetStateVarRva = 0x1256270;
// Instructions whose RIP-relative operand must reach the globals above.
struct GlobalReference {
    uintptr_t instruction_rva;
    uint8_t prefix[5];
    uint8_t prefix_size;
    uint8_t instruction_size;
    uintptr_t target_rva;
};
constexpr GlobalReference kGlobalReferences[] = {
    // Consumer: lea rcx, [mouse lock]
    {0x60e224, {0x48, 0x8d, 0x0d}, 3, 7, kMouseLockRva},
    // Consumer: movss xmm13, [mouse x]; movss xmm14, [mouse y]
    {0x60e23f, {0xf3, 0x44, 0x0f, 0x10, 0x2d}, 5, 9, kMouseDeltaRva},
    {0x60e248, {0xf3, 0x44, 0x0f, 0x10, 0x35}, 5, 9, kMouseDeltaRva + 4},
    // Consumer: mov ebx, [wheel]
    {0x60e26b, {0x8b, 0x1d}, 2, 6, kWheelRva},
    // Window procedure: add [wheel], ebx
    {0x60b04d, {0x01, 0x1d}, 2, 6, kWheelRva},
    // Loader stores XInputGetState; the consumer calls through it.
    {0x60c2cb, {0x48, 0x89, 0x05}, 3, 7, kXInputGetStateVarRva},
    {0x60e0e7, {0xff, 0x15}, 2, 6, kXInputGetStateVarRva},
};

// --- tuning ---------------------------------------------------------------
constexpr float kPi = 3.14159265358979f;
constexpr float kPitchLimit = 1.53f;  // about 88 degrees
constexpr float kRadiansPerPixel = 0.0025f;
constexpr float kFastMultiplier = 4.0f;
constexpr float kWheelStep = 1.25f;
constexpr float kMinSpeedScale = 0.05f;
constexpr float kMaxSpeedScale = 50.0f;
constexpr float kMinFov = 0.35f;
constexpr float kMaxFov = 1.75f;
constexpr uint64_t kInputWatchdogMs = 1000;

struct Pose {
    float x = 0.0f, y = 0.0f, z = 0.0f;
    float pitch = 0.0f, yaw = 0.0f;
};

struct Vec3 {
    float x, y, z;
};

using CreateFreeViewCameraFn = void(__fastcall*)(const float*, uint32_t,
                                                 uint32_t, bool);
using SceneFlushFn = void(__fastcall*)(uintptr_t);
using SceneFlushAddedFn = void(__fastcall*)(uintptr_t, bool);
using ViewSetActiveCameraFn = void(__fastcall*)(uintptr_t, void*);
using ScenePauseBitsFn = void(__fastcall*)(uintptr_t, uint32_t, bool);
using CameraMessageFn = bool(__fastcall*)(uintptr_t, uint32_t, const float*);
using InputConsumerFn = void(__fastcall*)(void*, void*, void*, void*);
using GetKeyboardStateFn = BOOL(WINAPI*)(PBYTE);
using XInputGetStateFn = DWORD(WINAPI*)(DWORD, void*);

uintptr_t g_base = 0;
size_t g_image_size = 0;
std::atomic<bool> g_installed{false};
// Hotkey thread: the user's toggle (cleared outside missions) and whether a
// mission is running.
std::atomic<bool> g_want{false};
std::atomic<bool> g_mission{false};
// The free camera is the active camera; the input hooks withhold input.
std::atomic<bool> g_active{false};
std::atomic<bool> g_block_input{false};
std::atomic<uint64_t> g_last_frame_tick{0};

InputConsumerFn g_input_consumer = nullptr;
std::atomic<GetKeyboardStateFn> g_get_keyboard_state{nullptr};
void** g_keyboard_state_slot = nullptr;
std::atomic<XInputGetStateFn> g_xinput_get_state{nullptr};
std::atomic<bool> g_xinput_hooked{false};

// Mouse input taken from the game while the free camera is on.
SRWLOCK g_pending_lock = SRWLOCK_INIT;
float g_pending_dx = 0.0f;
float g_pending_dy = 0.0f;
int32_t g_pending_wheel = 0;

// Game thread only.
struct CameraState {
    bool active = false;
    uintptr_t camera = 0;          // the FreeViewCamera
    uintptr_t previous = 0;        // active before it
    uintptr_t previous_vtable = 0;
    Pose pose;
    float speed_scale = 1.0f;
    LARGE_INTEGER last_tick{};
    unsigned frames = 0;
};
CameraState g_state;

// --- image helpers ----------------------------------------------------------

bool Matches(uintptr_t rva, const uint8_t* expected, size_t size) {
    return g_base && rva <= g_image_size && size <= g_image_size - rva &&
           std::memcmp(reinterpret_cast<const void*>(g_base + rva), expected,
                       size) == 0;
}

bool ReferenceMatches(const GlobalReference& reference) {
    if (!Matches(reference.instruction_rva, reference.prefix,
                 reference.prefix_size)) {
        return false;
    }
    int32_t displacement = 0;
    std::memcpy(&displacement,
                reinterpret_cast<const void*>(g_base +
                                              reference.instruction_rva +
                                              reference.prefix_size),
                sizeof(displacement));
    return static_cast<int64_t>(reference.instruction_rva) +
               reference.instruction_size + displacement ==
           static_cast<int64_t>(reference.target_rva);
}

// The RTTI name of the class owning the vtable at vtable_rva, or empty.
std::string VtableTypeName(uintptr_t vtable_rva) {
    if (!g_base || vtable_rva < 8 || vtable_rva + 8 > g_image_size) return {};
    uint64_t locator = 0;
    std::memcpy(&locator, reinterpret_cast<const void*>(g_base + vtable_rva - 8),
                sizeof(locator));
    if (locator < g_base + 0x1000 || locator + 24 > g_base + g_image_size) {
        return {};
    }
    uint32_t descriptor_rva = 0;
    std::memcpy(&descriptor_rva, reinterpret_cast<const void*>(locator + 12),
                sizeof(descriptor_rva));
    if (descriptor_rva + 16 >= g_image_size) return {};
    const auto* name =
        reinterpret_cast<const char*>(g_base + descriptor_rva + 16);
    const size_t limit =
        std::min<size_t>(96, g_image_size - (descriptor_rva + 16));
    size_t length = 0;
    while (length < limit && name[length]) ++length;
    return length < limit ? std::string(name, length) : std::string();
}

uintptr_t VtableRvaOf(uintptr_t object) {
    if (!object) return 0;
    uintptr_t vtable = 0;
    std::memcpy(&vtable, reinterpret_cast<const void*>(object), sizeof(vtable));
    return vtable >= g_base && vtable < g_base + g_image_size ? vtable - g_base
                                                              : 0;
}

// --- imports ----------------------------------------------------------------

// The import address slot of dll!function in module, or nullptr.
void** FindImportSlot(HMODULE module, const char* dll, const char* function) {
    if (!module) return nullptr;
    auto* base = reinterpret_cast<uint8_t*>(module);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
    const auto* nt =
        reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;
    const IMAGE_DATA_DIRECTORY& directory =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!directory.VirtualAddress || !directory.Size) return nullptr;
    for (auto* descriptor = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(
             base + directory.VirtualAddress);
         descriptor->Name; ++descriptor) {
        if (lstrcmpiA(reinterpret_cast<const char*>(base + descriptor->Name),
                      dll) != 0) {
            continue;
        }
        const DWORD names_rva = descriptor->OriginalFirstThunk
                                    ? descriptor->OriginalFirstThunk
                                    : descriptor->FirstThunk;
        auto* names = reinterpret_cast<const IMAGE_THUNK_DATA64*>(base + names_rva);
        auto* slots =
            reinterpret_cast<IMAGE_THUNK_DATA64*>(base + descriptor->FirstThunk);
        for (; names->u1.AddressOfData; ++names, ++slots) {
            if (IMAGE_SNAP_BY_ORDINAL64(names->u1.Ordinal)) continue;
            const auto* by_name = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(
                base + names->u1.AddressOfData);
            if (std::strcmp(reinterpret_cast<const char*>(by_name->Name),
                            function) == 0) {
                return reinterpret_cast<void**>(&slots->u1.Function);
            }
        }
    }
    return nullptr;
}

bool WritePointer(void** slot, void* value) {
    DWORD old_protection = 0;
    if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old_protection)) {
        return false;
    }
    InterlockedExchangePointer(slot, value);
    DWORD ignored = 0;
    VirtualProtect(slot, sizeof(void*), old_protection, &ignored);
    return true;
}

// --- input hooks ------------------------------------------------------------

// EDF5's keyboard poll (window thread). Failing it makes the input consumer
// skip keyboard and mouse for that frame.
BOOL WINAPI KeyboardStateDetour(PBYTE keys) {
    if (g_block_input.load(std::memory_order_acquire)) {
        if (keys) std::memset(keys, 0, 256);
        return FALSE;
    }
    const auto original = g_get_keyboard_state.load(std::memory_order_acquire);
    return original ? original(keys) : FALSE;
}

// XInputGetState through EDF5's pointer: a connected pad reads as neutral.
DWORD WINAPI XInputGetStateDetour(DWORD user_index, void* state) {
    const auto original = g_xinput_get_state.load(std::memory_order_acquire);
    if (!original) return ERROR_DEVICE_NOT_CONNECTED;
    const DWORD result = original(user_index, state);
    if (result == ERROR_SUCCESS && state &&
        g_block_input.load(std::memory_order_acquire)) {
        // XINPUT_STATE: dwPacketNumber, then the 12-byte XINPUT_GAMEPAD.
        std::memset(static_cast<uint8_t*>(state) + 4, 0, 12);
    }
    return result;
}

void TryHookXInput() {
    if (g_xinput_hooked.load(std::memory_order_acquire) || !g_base) return;
    auto** slot = reinterpret_cast<void**>(g_base + kXInputGetStateVarRva);
    void* current = *reinterpret_cast<void* volatile*>(slot);
    if (!current || current == reinterpret_cast<void*>(&XInputGetStateDetour)) {
        return;
    }
    g_xinput_get_state.store(reinterpret_cast<XInputGetStateFn>(current),
                             std::memory_order_release);
    if (!WritePointer(slot, reinterpret_cast<void*>(&XInputGetStateDetour))) {
        return;
    }
    g_xinput_hooked.store(true, std::memory_order_release);
    EDF5_CAPTURE_EVENT("more_players", "free_camera_gamepad_hook",
                       capture::Fields().Bool("installed", true));
}

// The input consumer (game frame): takes the mouse movement and the wheel
// before the game reads them.
void __fastcall InputConsumerDetour(void* a, void* b, void* c, void* d) {
    if (g_block_input.load(std::memory_order_acquire) && g_base) {
        auto* lock = reinterpret_cast<CRITICAL_SECTION*>(g_base + kMouseLockRva);
        auto* delta = reinterpret_cast<float*>(g_base + kMouseDeltaRva);
        auto* wheel = reinterpret_cast<int32_t*>(g_base + kWheelRva);
        EnterCriticalSection(lock);
        const float dx = delta[0];
        const float dy = delta[1];
        const int32_t detents = *wheel;
        delta[0] = 0.0f;
        delta[1] = 0.0f;
        *wheel = 0;
        LeaveCriticalSection(lock);
        if (std::isfinite(dx) && std::isfinite(dy)) {
            AcquireSRWLockExclusive(&g_pending_lock);
            g_pending_dx += dx;
            g_pending_dy += dy;
            g_pending_wheel += detents;
            ReleaseSRWLockExclusive(&g_pending_lock);
        }
    }
    g_input_consumer(a, b, c, d);
}

void TakePendingInput(float& dx, float& dy, int32_t& wheel) {
    AcquireSRWLockExclusive(&g_pending_lock);
    dx = g_pending_dx;
    dy = g_pending_dy;
    wheel = g_pending_wheel;
    g_pending_dx = 0.0f;
    g_pending_dy = 0.0f;
    g_pending_wheel = 0;
    ReleaseSRWLockExclusive(&g_pending_lock);
}

// --- pose math --------------------------------------------------------------

// FreeViewCamera's matrix: RotX(pitch) * RotY(yaw), rows left, up, look
// direction, position.
void MatrixFromPose(const Pose& pose, float* m) {
    const float sp = std::sin(pose.pitch), cp = std::cos(pose.pitch);
    const float sy = std::sin(pose.yaw), cy = std::cos(pose.yaw);
    const float rows[16] = {
        cy,      0.0f, -sy,     0.0f,
        sp * sy, cp,   sp * cy, 0.0f,
        cp * sy, -sp,  cp * cy, 0.0f,
        pose.x,  pose.y, pose.z, 1.0f,
    };
    std::memcpy(m, rows, sizeof(rows));
}

// Position from row 3, pitch and yaw from the look direction (row 2), the
// same way the camera's message handler (0x5BE810) reads them.
bool PoseFromMatrix(const float* m, Pose& pose) {
    const float fx = m[8], fy = m[9], fz = m[10];
    const float horizontal = std::sqrt(fx * fx + fz * fz);
    if (!std::isfinite(horizontal) || horizontal + std::fabs(fy) < 1e-4f) {
        return false;
    }
    for (int index = 12; index < 15; ++index) {
        if (!std::isfinite(m[index]) || std::fabs(m[index]) > 1.0e6f) {
            return false;
        }
    }
    pose.x = m[12];
    pose.y = m[13];
    pose.z = m[14];
    pose.yaw = horizontal > 1e-6f ? std::atan2(fx, fz) : 0.0f;
    pose.pitch = std::clamp(-std::atan2(fy, horizontal), -kPitchLimit,
                            kPitchLimit);
    return true;
}

Vec3 LookDirection(const Pose& pose) {
    const float cp = std::cos(pose.pitch);
    return {cp * std::sin(pose.yaw), -std::sin(pose.pitch),
            cp * std::cos(pose.yaw)};
}

Vec3 RightDirection(const Pose& pose) {
    return {-std::cos(pose.yaw), 0.0f, std::sin(pose.yaw)};
}

void Turn(Pose& pose, float dx, float dy, float radians_per_pixel) {
    pose.yaw -= dx * radians_per_pixel;
    pose.pitch = std::clamp(pose.pitch + dy * radians_per_pixel,
                            -kPitchLimit, kPitchLimit);
    if (pose.yaw > kPi) pose.yaw -= 2.0f * kPi;
    if (pose.yaw < -kPi) pose.yaw += 2.0f * kPi;
}

// --- scene helpers (game thread) --------------------------------------------

uintptr_t View(uintptr_t manager) { return manager + kViewBlockOffset; }

uintptr_t ActiveCamera(uintptr_t view) {
    uintptr_t camera = 0;
    std::memcpy(&camera,
                reinterpret_cast<const void*>(view + kViewActiveCameraOffset),
                sizeof(camera));
    return camera;
}

uintptr_t NodeCamera(uintptr_t node) {
    uintptr_t camera = 0;
    std::memcpy(&camera,
                reinterpret_cast<const void*>(node + kListNodeValueOffset),
                sizeof(camera));
    return camera;
}

// The view's camera list node matching predicate, or 0.
template <typename Predicate>
uintptr_t FindCameraNode(uintptr_t view, Predicate predicate) {
    uintptr_t head = 0;
    std::memcpy(&head,
                reinterpret_cast<const void*>(view + kViewCameraListOffset),
                sizeof(head));
    if (!head) return 0;
    uintptr_t node = 0;
    std::memcpy(&node, reinterpret_cast<const void*>(head), sizeof(node));
    for (unsigned count = 0; node && node != head && count < kMaxCameraNodes;
         ++count) {
        const uintptr_t camera = NodeCamera(node);
        if (camera && predicate(camera)) return node;
        std::memcpy(&node, reinterpret_cast<const void*>(node), sizeof(node));
    }
    return 0;
}

bool IsOurFreeViewCamera(uintptr_t camera) {
    // Other camera classes are smaller than the pad offset: type first.
    if (VtableRvaOf(camera) != kFreeViewCameraVtableRva) return false;
    int32_t pad = -1;
    std::memcpy(&pad,
                reinterpret_cast<const void*>(camera + kFreeViewCameraPadOffset),
                sizeof(pad));
    return pad == static_cast<int32_t>(kFreeCameraPad);
}

// The callee releases its weak_ptr argument: hand it a copy of the list
// entry with one weak reference of its own (as 0x3DAA50 does for
// next_camera). Passing the list's shared_ptr itself dropped one weak
// reference per switch until the camera's control block was freed while in
// use (abort on the third switch, 2026-11-16).
void SetActiveCamera(uintptr_t view, uintptr_t node) {
    struct WeakCamera {
        uintptr_t camera;
        uintptr_t control;
    } weak{};
    std::memcpy(&weak,
                reinterpret_cast<const void*>(node + kListNodeValueOffset),
                sizeof(weak));
    if (weak.control) {
        InterlockedIncrement(reinterpret_cast<volatile LONG*>(
            weak.control + kControlBlockWeakCountOffset));
    }
    reinterpret_cast<ViewSetActiveCameraFn>(g_base + kViewSetActiveCameraRva)(
        view, &weak);
}

// Clears the camera's pause flags before its update mirrors them into the
// scene, and lifts a pause it already applied (its constructor's).
void KeepSceneRunning(uintptr_t manager, uintptr_t camera) {
    const uint8_t running[2] = {0, 0};
    static_assert(kFreeViewCameraPausedOffset ==
                      kFreeViewCameraPauseRequestOffset + 1,
                  "adjacent pause flags");
    std::memcpy(reinterpret_cast<void*>(camera +
                                        kFreeViewCameraPauseRequestOffset),
                running, sizeof(running));
    reinterpret_cast<ScenePauseBitsFn>(g_base + kScenePauseBitsRva)(
        manager, kSceneFreeCameraPauseBit, false);
}

void CreateFreeViewCamera(uintptr_t manager, const float* matrix) {
    reinterpret_cast<CreateFreeViewCameraFn>(g_base + kCreateFreeViewCameraRva)(
        matrix, kFreeCameraView, kFreeCameraPad, true);
    reinterpret_cast<SceneFlushFn>(g_base + kSceneFlushPendingRva)(manager);
    reinterpret_cast<SceneFlushFn>(g_base + kSceneFlushRemovedRva)(manager);
    reinterpret_cast<SceneFlushAddedFn>(g_base + kSceneFlushAddedRva)(manager,
                                                                     true);
}

void SendPose(uintptr_t camera, const Pose& pose) {
    alignas(16) float matrix[16];
    MatrixFromPose(pose, matrix);
    uintptr_t vtable = 0;
    std::memcpy(&vtable, reinterpret_cast<const void*>(camera), sizeof(vtable));
    uintptr_t slot = 0;
    std::memcpy(&slot,
                reinterpret_cast<const void*>(vtable +
                                              kCameraMessageSlot * sizeof(void*)),
                sizeof(slot));
    reinterpret_cast<CameraMessageFn>(slot)(camera, kCameraMessageSetMatrix,
                                            matrix);
}

bool GameFocused() {
    DWORD process_id = 0;
    const HWND foreground = GetForegroundWindow();
    return foreground && GetWindowThreadProcessId(foreground, &process_id) &&
           process_id == GetCurrentProcessId();
}

bool KeyDown(UINT virtual_key) {
    return virtual_key && (GetAsyncKeyState(static_cast<int>(virtual_key)) &
                           0x8000) != 0;
}

// Physical WASD/QE positions, whatever the keyboard layout.
struct MoveKeys {
    UINT forward, left, back, right, down, up;
};

MoveKeys CurrentMoveKeys() {
    auto key = [](UINT scan_code, UINT fallback) {
        const UINT mapped = MapVirtualKeyW(scan_code, MAPVK_VSC_TO_VK);
        return mapped ? mapped : fallback;
    };
    return {key(0x11, 'W'), key(0x1e, 'A'), key(0x1f, 'S'),
            key(0x20, 'D'), key(0x10, 'Q'), key(0x12, 'E')};
}

// Log fields only (compiled out of the Users build).
[[maybe_unused]] int64_t Milli(float value) {
    return static_cast<int64_t>(std::lround(value * 1000.0f));
}

void EndFreeCamera(const char* reason, bool restored) {
    const unsigned frames = g_state.frames;
    g_state.active = false;
    g_state.camera = 0;
    g_state.previous = 0;
    g_state.previous_vtable = 0;
    g_active.store(false, std::memory_order_release);
    g_block_input.store(false, std::memory_order_release);
    float dx = 0.0f, dy = 0.0f;
    int32_t wheel = 0;
    TakePendingInput(dx, dy, wheel);
    EDF5_CAPTURE_EVENT("more_players", "free_camera_off",
                       capture::Fields()
                           .String("reason", reason)
                           .Bool("previous_camera_restored", restored)
                           .UInt("frames", frames));
}

void StartFreeCamera(uintptr_t manager) {
    const uintptr_t view = View(manager);
    const uintptr_t previous = ActiveCamera(view);
    if (!previous) {
        g_want.store(false, std::memory_order_release);
        EDF5_CAPTURE_EVENT(capture::Level::Warning, "more_players",
                           "free_camera_unavailable",
                           capture::Fields().String("reason", "no_active_camera"));
        return;
    }
    alignas(16) float start[16];
    std::memcpy(start, reinterpret_cast<const void*>(previous + kCameraWorldOffset),
                sizeof(start));
    Pose pose;
    if (!PoseFromMatrix(start, pose)) {
        g_want.store(false, std::memory_order_release);
        EDF5_CAPTURE_EVENT(capture::Level::Warning, "more_players",
                           "free_camera_unavailable",
                           capture::Fields().String("reason", "bad_start_matrix"));
        return;
    }
    float fov = 0.0f;
    std::memcpy(&fov, reinterpret_cast<const void*>(previous + kCameraFovOffset),
                sizeof(fov));

    uintptr_t node = FindCameraNode(view, IsOurFreeViewCamera);
    const bool created = node == 0;
    if (created) {
        CreateFreeViewCamera(manager, start);
        node = FindCameraNode(view, IsOurFreeViewCamera);
    }
    const uintptr_t camera = node ? NodeCamera(node) : 0;
    if (camera) {
        KeepSceneRunning(manager, camera);
    } else if (created) {
        // Whatever the constructor paused, the scene keeps running.
        reinterpret_cast<ScenePauseBitsFn>(g_base + kScenePauseBitsRva)(
            manager, kSceneFreeCameraPauseBit, false);
    }
    if (camera && ActiveCamera(view) != camera) SetActiveCamera(view, node);
    if (!camera || ActiveCamera(view) != camera) {
        g_want.store(false, std::memory_order_release);
        EDF5_CAPTURE_EVENT(capture::Level::Warning, "more_players",
                           "free_camera_unavailable",
                           capture::Fields()
                               .String("reason", camera ? "not_activated"
                                                        : "not_created")
                               .Bool("created", created));
        return;
    }
    const bool fov_copied = std::isfinite(fov) && fov >= kMinFov && fov <= kMaxFov;
    if (fov_copied) {
        std::memcpy(reinterpret_cast<void*>(camera + kCameraFovOffset), &fov,
                    sizeof(fov));
    }
    g_state.active = true;
    g_state.camera = camera;
    // Our camera left active by an earlier session is no camera to go back
    // to: turning off then picks any other camera of the view.
    g_state.previous = previous == camera ? 0 : previous;
    g_state.previous_vtable = VtableRvaOf(g_state.previous);
    g_state.pose = pose;
    g_state.frames = 0;
    QueryPerformanceCounter(&g_state.last_tick);
    float dx = 0.0f, dy = 0.0f;
    int32_t wheel = 0;
    TakePendingInput(dx, dy, wheel);
    g_active.store(true, std::memory_order_release);
    g_block_input.store(true, std::memory_order_release);
    SendPose(camera, pose);
    EDF5_CAPTURE_EVENT("more_players", "free_camera_on",
                       capture::Fields()
                           .Bool("created", created)
                           .String("previous_camera",
                                   VtableTypeName(g_state.previous_vtable))
                           .Int("fov_milli", Milli(fov))
                           .Bool("fov_copied", fov_copied)
                           .Int("x_milli", Milli(pose.x))
                           .Int("y_milli", Milli(pose.y))
                           .Int("z_milli", Milli(pose.z))
                           .Int("pitch_milli", Milli(pose.pitch))
                           .Int("yaw_milli", Milli(pose.yaw)));
}

void StopFreeCamera(uintptr_t manager, const char* reason) {
    const uintptr_t view = View(manager);
    bool restored = false;
    if (ActiveCamera(view) == g_state.camera) {
        const uintptr_t previous = g_state.previous;
        const uintptr_t previous_vtable = g_state.previous_vtable;
        uintptr_t node = FindCameraNode(view, [&](uintptr_t camera) {
            return camera == previous && VtableRvaOf(camera) == previous_vtable;
        });
        // The original camera is gone: any other camera of the view.
        if (!node) {
            node = FindCameraNode(view, [](uintptr_t camera) {
                return VtableRvaOf(camera) != kFreeViewCameraVtableRva;
            });
        }
        if (node) {
            SetActiveCamera(view, node);
            restored = ActiveCamera(view) == NodeCamera(node);
        }
    }
    EndFreeCamera(reason, restored);
}

void DriveFreeCamera() {
    LARGE_INTEGER now{}, frequency{};
    QueryPerformanceCounter(&now);
    QueryPerformanceFrequency(&frequency);
    float dt = frequency.QuadPart
        ? static_cast<float>(now.QuadPart - g_state.last_tick.QuadPart) /
              static_cast<float>(frequency.QuadPart)
        : 0.0f;
    g_state.last_tick = now;
    dt = std::clamp(dt, 0.0f, 0.1f);

    float dx = 0.0f, dy = 0.0f;
    int32_t wheel = 0;
    TakePendingInput(dx, dy, wheel);
    Pose& pose = g_state.pose;
    if (GameFocused()) {
        const auto& config = capture::GetConfig();
        const float radians_per_pixel = kRadiansPerPixel *
            static_cast<float>(config.free_camera_mouse_sensitivity) / 100.0f;
        Turn(pose, dx, dy, radians_per_pixel);
        if (wheel) {
            g_state.speed_scale = std::clamp(
                g_state.speed_scale *
                    std::pow(kWheelStep, static_cast<float>(wheel)),
                kMinSpeedScale, kMaxSpeedScale);
        }
        const MoveKeys keys = CurrentMoveKeys();
        const Vec3 look = LookDirection(pose);
        const Vec3 right = RightDirection(pose);
        Vec3 move{0.0f, 0.0f, 0.0f};
        auto add = [&move](const Vec3& direction, float sign) {
            move.x += direction.x * sign;
            move.y += direction.y * sign;
            move.z += direction.z * sign;
        };
        if (KeyDown(keys.forward)) add(look, 1.0f);
        if (KeyDown(keys.back)) add(look, -1.0f);
        if (KeyDown(keys.right)) add(right, 1.0f);
        if (KeyDown(keys.left)) add(right, -1.0f);
        if (KeyDown(VK_SPACE) || KeyDown(keys.up)) move.y += 1.0f;
        if (KeyDown(VK_CONTROL) || KeyDown(keys.down)) move.y -= 1.0f;
        const float length =
            std::sqrt(move.x * move.x + move.y * move.y + move.z * move.z);
        if (length > 1e-4f) {
            const float speed = static_cast<float>(config.free_camera_speed) *
                g_state.speed_scale * (KeyDown(VK_SHIFT) ? kFastMultiplier : 1.0f);
            const float step = speed * dt / std::max(1.0f, length);
            pose.x += move.x * step;
            pose.y += move.y * step;
            pose.z += move.z * step;
        }
    }
    // Its update would otherwise pause the scene again (pad 3 buttons).
    const uint8_t running[2] = {0, 0};
    std::memcpy(reinterpret_cast<void*>(g_state.camera +
                                        kFreeViewCameraPauseRequestOffset),
                running, sizeof(running));
    SendPose(g_state.camera, pose);
    ++g_state.frames;
}

}  // namespace

bool Install() {
    const auto& config = capture::GetConfig();
    if (!config.free_camera) return true;
    HMODULE module = GetModuleHandleW(nullptr);
    g_base = reinterpret_cast<uintptr_t>(module);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        g_base + static_cast<uintptr_t>(dos->e_lfanew));
    g_image_size = nt->OptionalHeader.SizeOfImage;

    const bool camera_type_ok =
        VtableTypeName(kFreeViewCameraVtableRva) == kFreeViewCameraType;
    uintptr_t message_slot = 0;
    if (camera_type_ok) {
        std::memcpy(&message_slot,
                    reinterpret_cast<const void*>(
                        g_base + kFreeViewCameraVtableRva +
                        kCameraMessageSlot * sizeof(void*)),
                    sizeof(message_slot));
    }
    const bool camera_ok = camera_type_ok &&
        message_slot == g_base + kFreeViewCameraMessageRva &&
        Matches(kFreeViewCameraMessageRva, kFreeViewCameraMessageSignature,
                sizeof(kFreeViewCameraMessageSignature)) &&
        Matches(kCameraMessageCallRva, kCameraMessageCallSignature,
                sizeof(kCameraMessageCallSignature));
    const bool scene_ok =
        Matches(kCreateFreeViewCameraRva, kCreateFreeViewCameraSignature,
                sizeof(kCreateFreeViewCameraSignature)) &&
        Matches(kSceneFlushPendingRva, kSceneFlushPendingSignature,
                sizeof(kSceneFlushPendingSignature)) &&
        Matches(kSceneFlushRemovedRva, kSceneFlushRemovedSignature,
                sizeof(kSceneFlushRemovedSignature)) &&
        Matches(kSceneFlushAddedRva, kSceneFlushAddedSignature,
                sizeof(kSceneFlushAddedSignature)) &&
        Matches(kViewSetActiveCameraRva, kViewSetActiveCameraSignature,
                sizeof(kViewSetActiveCameraSignature)) &&
        Matches(kViewSetActiveCameraReleaseRva,
                kViewSetActiveCameraReleaseSignature,
                sizeof(kViewSetActiveCameraReleaseSignature)) &&
        Matches(kViewCameraListReadRva, kViewCameraListReadSignature,
                sizeof(kViewCameraListReadSignature)) &&
        Matches(kFreeViewCameraPauseInitRva, kFreeViewCameraPauseInitSignature,
                sizeof(kFreeViewCameraPauseInitSignature)) &&
        Matches(kFreeViewCameraPauseRequestRva,
                kFreeViewCameraPauseRequestSignature,
                sizeof(kFreeViewCameraPauseRequestSignature)) &&
        Matches(kFreeViewCameraPauseUpdateRva,
                kFreeViewCameraPauseUpdateSignature,
                sizeof(kFreeViewCameraPauseUpdateSignature)) &&
        Matches(kScenePauseBitsRva, kScenePauseBitsSignature,
                sizeof(kScenePauseBitsSignature));
    bool input_ok = Matches(kInputConsumerRva, kInputConsumerSignature,
                            sizeof(kInputConsumerSignature));
    for (const auto& reference : kGlobalReferences) {
        input_ok = input_ok && ReferenceMatches(reference);
    }
    void** keyboard_slot = FindImportSlot(module, "USER32.dll",
                                          "GetKeyboardState");
    input_ok = input_ok && keyboard_slot && *keyboard_slot;

    bool hooked = camera_ok && scene_ok && input_ok;
    hooked = hooked &&
        hooks::Address(reinterpret_cast<void*>(g_base + kInputConsumerRva),
                       reinterpret_cast<void*>(&InputConsumerDetour),
                       reinterpret_cast<void**>(&g_input_consumer),
                       "free camera input consumer", false);
    if (hooked) {
        g_get_keyboard_state.store(
            reinterpret_cast<GetKeyboardStateFn>(*keyboard_slot),
            std::memory_order_release);
        hooked = WritePointer(keyboard_slot,
                              reinterpret_cast<void*>(&KeyboardStateDetour));
        if (hooked) g_keyboard_state_slot = keyboard_slot;
    }
    if (hooked) TryHookXInput();
    g_installed.store(hooked, std::memory_order_release);
    EDF5_CAPTURE_EVENT(hooked ? capture::Level::Info : capture::Level::Warning,
                       "more_players", "free_camera_installed",
                       capture::Fields()
                           .Bool("installed", hooked)
                           .Bool("camera_signature", camera_ok)
                           .Bool("scene_signature", scene_ok)
                           .Bool("input_signature", input_ok)
                           .Bool("gamepad_hooked",
                                 g_xinput_hooked.load(std::memory_order_acquire))
                           .UInt("hotkey_vk", config.free_camera_hotkey_vk));
    return hooked;
}

bool Installed() { return g_installed.load(std::memory_order_acquire); }

void OnSceneUpdate(uintptr_t scene_manager) {
    if (!g_installed.load(std::memory_order_acquire) || !scene_manager) return;
    g_last_frame_tick.store(GetTickCount64(), std::memory_order_release);
    const bool want = g_want.load(std::memory_order_acquire) &&
                      g_mission.load(std::memory_order_acquire);
    if (!g_state.active) {
        if (want) StartFreeCamera(scene_manager);
        return;
    }
    // The game switched cameras itself (cut-scene, mission end) or the
    // scene was rebuilt: give the input back and forget the camera.
    if (ActiveCamera(View(scene_manager)) != g_state.camera) {
        g_want.store(false, std::memory_order_release);
        EndFreeCamera("camera_replaced", false);
        return;
    }
    if (!want) {
        StopFreeCamera(scene_manager, g_mission.load(std::memory_order_acquire)
                                          ? "hotkey"
                                          : "mission_ended");
        return;
    }
    DriveFreeCamera();
}

void Toggle() {
    if (!g_installed.load(std::memory_order_acquire)) return;
    if (!g_mission.load(std::memory_order_acquire)) {
        EDF5_CAPTURE_EVENT("more_players", "free_camera_hotkey_ignored",
                           capture::Fields().String("reason", "not_in_mission"));
        return;
    }
    const bool want = !g_want.load(std::memory_order_acquire);
    g_want.store(want, std::memory_order_release);
    EDF5_CAPTURE_EVENT("more_players", "free_camera_toggled",
                       capture::Fields().Bool("on", want));
}

void Poll(bool in_mission) {
    if (!g_installed.load(std::memory_order_acquire)) return;
    g_mission.store(in_mission, std::memory_order_release);
    if (!in_mission) {
        g_want.store(false, std::memory_order_release);
        // The scene may already be gone; never keep the input withheld.
        g_block_input.store(false, std::memory_order_release);
    }
    // Loading screens and similar pauses stop the scene update: give the
    // input back if the free camera has not been driven for a while.
    const uint64_t last = g_last_frame_tick.load(std::memory_order_acquire);
    if (g_block_input.load(std::memory_order_acquire) &&
        GetTickCount64() - last > kInputWatchdogMs) {
        g_want.store(false, std::memory_order_release);
        g_block_input.store(false, std::memory_order_release);
        EDF5_CAPTURE_EVENT(capture::Level::Warning, "more_players",
                           "free_camera_input_released",
                           capture::Fields().String("reason", "scene_stalled"));
    }
    TryHookXInput();
}

bool Active() { return g_active.load(std::memory_order_acquire); }

bool SelfTest(std::string& report) {
    auto close_to = [](float a, float b) { return std::fabs(a - b) < 1e-4f; };

    // The game's own build: identity, RotX(pitch) then RotY(yaw) applied the
    // way 0x7CC70 and 0x7CBA0 transform the rows.
    auto game_matrix = [](float pitch, float yaw, float* m) {
        float r[12] = {1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0};
        const float sp = std::sin(pitch), cp = std::cos(pitch);
        for (int row = 0; row < 3; ++row) {
            float* v = r + row * 4;
            const float y = v[1], z = v[2];
            v[1] = y * cp - z * sp;
            v[2] = z * cp + y * sp;
        }
        const float sy = std::sin(yaw), cy = std::cos(yaw);
        for (int row = 0; row < 3; ++row) {
            float* v = r + row * 4;
            const float x = v[0], z = v[2];
            v[0] = x * cy + z * sy;
            v[2] = z * cy - x * sy;
        }
        for (int index = 0; index < 12; ++index) m[index] = r[index];
    };
    bool matrix_ok = true;
    bool round_trip_ok = true;
    const float angles[][2] = {{0.0f, 0.0f}, {0.4f, 1.1f}, {-1.2f, -2.5f},
                               {1.5f, 3.0f}, {-0.3f, -0.7f}};
    for (const auto& angle : angles) {
        Pose pose;
        pose.pitch = angle[0];
        pose.yaw = angle[1];
        pose.x = 10.0f;
        pose.y = -2.0f;
        pose.z = 300.5f;
        float ours[16];
        float game[12];
        MatrixFromPose(pose, ours);
        game_matrix(pose.pitch, pose.yaw, game);
        for (int index = 0; index < 12; ++index) {
            matrix_ok = matrix_ok && close_to(ours[index], game[index]);
        }
        Pose back;
        round_trip_ok = round_trip_ok && PoseFromMatrix(ours, back) &&
            close_to(back.pitch, pose.pitch) && close_to(back.yaw, pose.yaw) &&
            close_to(back.x, pose.x) && close_to(back.z, pose.z);
        // Look direction is row 2; right is -row 0 = look x up.
        const Vec3 look = LookDirection(pose);
        const Vec3 right = RightDirection(pose);
        matrix_ok = matrix_ok && close_to(look.x, ours[8]) &&
            close_to(look.y, ours[9]) && close_to(look.z, ours[10]) &&
            close_to(right.x, -ours[0]) && close_to(right.z, -ours[2]);
        const float up[3] = {ours[4], ours[5], ours[6]};
        const float cross[3] = {look.y * up[2] - look.z * up[1],
                                look.z * up[0] - look.x * up[2],
                                look.x * up[1] - look.y * up[0]};
        matrix_ok = matrix_ok && close_to(cross[0], right.x) &&
            close_to(cross[1], right.y) && close_to(cross[2], right.z);
    }
    // Mouse right turns towards screen right; mouse down looks down.
    Pose turn;
    const Vec3 right_before = RightDirection(turn);
    Turn(turn, 10.0f, 0.0f, 0.01f);
    const Vec3 look_after = LookDirection(turn);
    const bool turn_ok =
        look_after.x * right_before.x + look_after.z * right_before.z > 0.05f;
    Pose tilt;
    Turn(tilt, 0.0f, 10.0f, 0.01f);
    const bool tilt_ok = LookDirection(tilt).y < -0.05f;
    Pose clamp;
    Turn(clamp, 0.0f, 100000.0f, 0.01f);
    const bool clamp_ok = close_to(clamp.pitch, kPitchLimit);

    // Import lookup on this module's own import table.
    HMODULE self = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       reinterpret_cast<LPCWSTR>(&FindImportSlot), &self);
    void** slot = FindImportSlot(self, "KERNEL32.dll", "GetTickCount64");
    const auto expected = reinterpret_cast<void*>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetTickCount64"));
    const bool import_ok = slot && *slot == expected &&
        !FindImportSlot(self, "KERNEL32.dll", "NoSuchFunctionHere");

    const bool ok = matrix_ok && round_trip_ok && turn_ok && tilt_ok &&
                    clamp_ok && import_ok;
    report = ok ? "free camera pose, controls and import checks passed"
                : std::string("free camera self-test failed: matrix=") +
                      (matrix_ok ? "1" : "0") + " round_trip=" +
                      (round_trip_ok ? "1" : "0") + " turn=" +
                      (turn_ok && tilt_ok && clamp_ok ? "1" : "0") +
                      " import=" + (import_ok ? "1" : "0");
    return ok;
}

}  // namespace free_camera
