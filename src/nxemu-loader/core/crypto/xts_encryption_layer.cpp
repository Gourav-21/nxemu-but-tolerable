// SPDX-FileCopyrightText: Copyright 2025 Eden Emulator Project
// SPDX-License-Identifier: GPL-3.0-or-later

// SPDX-FileCopyrightText: Copyright 2018 yuzu Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

#include <algorithm>
#include <array>
#include <cstring>

#include "core/crypto/xts_encryption_layer.h"

namespace Core::Crypto {

constexpr std::size_t XTS_SECTOR_SIZE = 0x4000;

XTSEncryptionLayer::XTSEncryptionLayer(FileSys::VirtualFile base_, Key256 key_)
    : EncryptionLayer(std::move(base_)), cipher(key_, Mode::XTS) {}

std::size_t XTSEncryptionLayer::Read(u8* data, std::size_t length, std::size_t offset) const {
    if (length == 0)
        return 0;

    constexpr std::size_t PrefetchSectors = 4;

    auto* out = data;
    std::size_t remaining = length;
    std::size_t current_offset = offset;
    std::size_t total_read = 0;

    std::array<u8, XTS_SECTOR_SIZE * PrefetchSectors> buffer{};

    while (remaining > 0) {
        const std::size_t sector_index = current_offset / XTS_SECTOR_SIZE;
        const std::size_t sector_offset = current_offset % XTS_SECTOR_SIZE;

        const std::size_t sectors_to_read = std::min<std::size_t>(
            PrefetchSectors,
            (remaining + sector_offset + XTS_SECTOR_SIZE - 1) / XTS_SECTOR_SIZE);

        const std::size_t request_bytes = sectors_to_read * XTS_SECTOR_SIZE;
        const std::size_t read_offset = sector_index * XTS_SECTOR_SIZE;
        const std::size_t got = base->Read(buffer.data(), request_bytes, read_offset);
        if (got == 0)
            return total_read;

        const std::size_t full_sectors = (got + XTS_SECTOR_SIZE - 1) / XTS_SECTOR_SIZE;
        const std::size_t decrypt_bytes = full_sectors * XTS_SECTOR_SIZE;
        if (got < decrypt_bytes)
            std::memset(buffer.data() + got, 0, decrypt_bytes - got);

        {
            std::scoped_lock lk{mutex};
            cipher.XTSTranscode(buffer.data(), decrypt_bytes, buffer.data(), sector_index,
                                XTS_SECTOR_SIZE, Op::Decrypt);
        }

        const std::size_t available = got > sector_offset ? got - sector_offset : 0;
        if (available == 0)
            return total_read;

        const std::size_t to_copy = std::min<std::size_t>(available, remaining);
        std::memcpy(out, buffer.data() + sector_offset, to_copy);

        out += to_copy;
        current_offset += to_copy;
        remaining -= to_copy;
        total_read += to_copy;

        if (got < request_bytes)
            return total_read;
    }

    return total_read;
}

} // namespace Core::Crypto
