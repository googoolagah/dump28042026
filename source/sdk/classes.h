#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include <cstdint>
#include "math.h"
#include "decryption.h"
#include "..\driver\driver.hpp"

// Standard structure for passing player data between threads
struct PlayerData {
    uintptr_t address;
    uintptr_t visualState;
    uintptr_t boneTransforms[20];
    Vector3 position;
    Vector3 bonePositions[20];
    std::string name;
    bool isSleeping;
    bool isValid;
};

class BaseNetworkable {
public:
    static uintptr_t objects_basenetworkable(uintptr_t gameAssembly) {
        if (!gameAssembly) return 0;

        // VERIFIED FROM DUMP: BaseNetworkable_c = 0xE441BC0
        uintptr_t typeInfo = driver::vulnerable()->get().read_physical_memory<uintptr_t>(gameAssembly + 0xE441BC0);
        if (!typeInfo) return 0;

        uintptr_t static_fields = driver::vulnerable()->get().read_physical_memory<uintptr_t>(typeInfo + 0xB8);
        if (!static_fields) return 0;

        // client_entities: Check 0x28, fallback to 0x20
        uintptr_t client_entities = driver::vulnerable()->get().read_physical_memory<uintptr_t>(static_fields + 0x28);
        if (!client_entities) {
            client_entities = driver::vulnerable()->get().read_physical_memory<uintptr_t>(static_fields + 0x20);
        }
        if (!client_entities) return 0;

        uintptr_t decrypt_list = Decrypt::BaseNetworkableKey(client_entities);
        if (!decrypt_list) return 0;

        uintptr_t entity_list = driver::vulnerable()->get().read_physical_memory<uintptr_t>(decrypt_list + 0x10);
        if (!entity_list) return 0;

        return Decrypt::DecryptList(entity_list);
    }

    static int size_basenetworkable(uintptr_t obj) {
        if (!obj) return 0;
        return driver::vulnerable()->get().read_physical_memory<int>(obj + 0x18);
    }

    static uintptr_t entity_basenetworkable(uintptr_t obj, int i) {
        if (!obj) return 0;
        uintptr_t items = driver::vulnerable()->get().read_physical_memory<uintptr_t>(obj + 0x10);
        if (!items) return 0;
        return driver::vulnerable()->get().read_physical_memory<uintptr_t>(items + 0x20 + (i * 0x8));
    }

    // Renamed from GetClassName to GetEntityClassName to avoid Windows.h conflict
    static std::string GetEntityClassName(uintptr_t entity) {
        if (!entity) return "";
        uintptr_t pKlass = driver::vulnerable()->get().read_physical_memory<uintptr_t>(entity);
        if (!pKlass) return "";
        uintptr_t pName = driver::vulnerable()->get().read_physical_memory<uintptr_t>(pKlass + 0x10);
        if (!pName) return "";
        return driver::ReadChar(pName);
    }
};

class Camera {
public:
    static uintptr_t GetMainCamera(uintptr_t gameAssembly) {
        if (!gameAssembly) return 0;

        // VERIFIED FROM DUMP: MainCamera_c = 0xE46FCB8
        uintptr_t typeInfo = driver::vulnerable()->get().read_physical_memory<uintptr_t>(gameAssembly + 0xE46FCB8);
        if (!typeInfo) return 0;

        uintptr_t static_fields = driver::vulnerable()->get().read_physical_memory<uintptr_t>(typeInfo + 0xB8);
        if (!static_fields) return 0;

        uintptr_t instance = driver::vulnerable()->get().read_physical_memory<uintptr_t>(static_fields + 0x78);
        if (!instance) return 0;

        return driver::vulnerable()->get().read_physical_memory<uintptr_t>(instance + 0x10);
    }

    static Matrix GetViewMatrix(uintptr_t camera) {
        if (!camera) return Matrix();
        return driver::vulnerable()->get().read_physical_memory<Matrix>(camera + 0x30C);
    }
};

class BasePlayer {
public:
    uintptr_t address;
    BasePlayer(uintptr_t addr) : address(addr) {}

    uintptr_t GetVisualState() {
        if (!address) return 0;
        uintptr_t entityObject = driver::vulnerable()->get().read_physical_memory<uintptr_t>(address + 0x10);
        uintptr_t gameObject = driver::vulnerable()->get().read_physical_memory<uintptr_t>(entityObject + 0x30);
        uintptr_t entityClass = driver::vulnerable()->get().read_physical_memory<uintptr_t>(gameObject + 0x30);
        uintptr_t entityTransform = driver::vulnerable()->get().read_physical_memory<uintptr_t>(entityClass + 0x8);
        return driver::vulnerable()->get().read_physical_memory<uintptr_t>(entityTransform + 0x38);
    }

    uintptr_t GetBoneTransforms() {
        if (!address) return 0;
        uintptr_t model = driver::vulnerable()->get().read_physical_memory<uintptr_t>(address + 0xF0);
        if (!model) return 0;
        return driver::vulnerable()->get().read_physical_memory<uintptr_t>(model + 0x50);
    }

    uintptr_t GetBoneTransform(uintptr_t boneTransforms, int id) {
        if (!boneTransforms) return 0;
        uintptr_t transform = driver::vulnerable()->get().read_physical_memory<uintptr_t>(boneTransforms + 0x20 + (id * 8));
        if (!transform) return 0;
        return driver::vulnerable()->get().read_physical_memory<uintptr_t>(transform + 0x38);
    }

    Vector3 GetPosition(uintptr_t visualState) {
        if (!visualState) return { 0,0,0 };
        return driver::vulnerable()->get().read_physical_memory<Vector3>(visualState + 0x90);
    }

    std::string GetName() {
        if (!address) return "";
        uintptr_t namePtr = driver::vulnerable()->get().read_physical_memory<uintptr_t>(address + 0x390);
        if (!namePtr || namePtr < 0x10000) return "";
        return driver::read_wstr(namePtr);
    }

    bool IsSleeping() {
        if (!address) return false;
        uint32_t flags = driver::vulnerable()->get().read_physical_memory<uint32_t>(address + 0x630);
        return (flags & 16);
    }

    bool IsAlive() {
        if (!address) return false;
        uint8_t lifestate = driver::vulnerable()->get().read_physical_memory<uint8_t>(address + 0x270);
        return (lifestate == 0);
    }
};