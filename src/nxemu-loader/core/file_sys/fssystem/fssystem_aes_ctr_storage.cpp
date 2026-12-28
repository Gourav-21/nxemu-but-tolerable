// SPDX-FileCopyrightText: Copyright 2026 Eden Emulator Project
// SPDX-License-Identifier: GPL-3.0-or-later

// SPDX-FileCopyrightText: Copyright 2023 yuzu Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

#include <algorithm>
#include <array>
#include <cstring>

#include <boost/container/static_vector.hpp>

#include "core/file_sys/fssystem/fssystem_aes_ctr_storage.h"
#include "core/file_sys/fssystem/fssystem_utility.h"
#include "common/alignment.h"
#include "common/swap.h"
#include "common/asserts.h"

namespace FileSys {

void AesCtrStorage::MakeIv(void* dst, size_t dst_size, uint64_t upper, int64_t offset) {
    ASSERT(dst != nullptr);
    ASSERT(dst_size == IvSize);
    ASSERT(offset >= 0);

    const uintptr_t out_addr = reinterpret_cast<uintptr_t>(dst);

    *reinterpret_cast<u64_be*>(out_addr + 0) = upper;
    *reinterpret_cast<s64_be*>(out_addr + sizeof(uint64_t)) = static_cast<int64_t>(offset / BlockSize);
}

AesCtrStorage::AesCtrStorage(VirtualFile base, const void* key, size_t key_size, const void* iv,
                             size_t iv_size)
    : m_base_storage(std::move(base)) {
    ASSERT(m_base_storage != nullptr);
    ASSERT(key != nullptr);
    ASSERT(iv != nullptr);
    ASSERT(key_size == KeySize);
    ASSERT(iv_size == IvSize);

    std::memcpy(m_key.data(), key, KeySize);
    std::memcpy(m_iv.data(), iv, IvSize);

    m_cipher.emplace(m_key, Core::Crypto::Mode::CTR);
}

size_t AesCtrStorage::Read(uint8_t* buffer, size_t size, size_t offset) const {
    if (size == 0) {
        return size;
    }

    ASSERT(buffer != nullptr);
    ASSERT(Common::IsAligned(offset, BlockSize));
    ASSERT(Common::IsAligned(size, BlockSize));

    m_base_storage->Read(buffer, size, offset);

    std::array<uint8_t, IvSize> ctr;
    std::memcpy(ctr.data(), m_iv.data(), IvSize);
    AddCounter(ctr.data(), IvSize, offset / BlockSize);

    std::scoped_lock lk{m_mutex};
    m_cipher->SetIV(ctr);
    m_cipher->Transcode(buffer, size, buffer, Core::Crypto::Op::Decrypt);

    return size;
}

size_t AesCtrStorage::Write(const uint8_t* buffer, size_t size, size_t offset) {
    if (size == 0) {
        return size;
    }

    ASSERT(buffer != nullptr);
    ASSERT(Common::IsAligned(offset, BlockSize));
    ASSERT(Common::IsAligned(size, BlockSize));

    std::array<uint8_t, IvSize> ctr;
    std::memcpy(ctr.data(), m_iv.data(), IvSize);
    AddCounter(ctr.data(), IvSize, offset / BlockSize);

    boost::container::static_vector<uint8_t, BlockSize> pooled_buffer;
    pooled_buffer.resize(BlockSize);

    const uint8_t* cur = buffer;
    size_t remaining = size;
    size_t current_offset = offset;

    while (remaining > 0) {
        const size_t write_size = std::min<std::size_t>(pooled_buffer.size(), remaining);

        {
            std::scoped_lock lk{m_mutex};
            m_cipher->SetIV(ctr);
            m_cipher->Transcode(cur, write_size, pooled_buffer.data(), Core::Crypto::Op::Encrypt);
        }
        m_base_storage->Write(pooled_buffer.data(), write_size, current_offset);

        cur += write_size;
        current_offset += write_size;
        remaining -= write_size;
        if (remaining > 0)
            AddCounter(ctr.data(), IvSize, write_size / BlockSize);
    }
    return size;
}

size_t AesCtrStorage::GetSize() const {
    return m_base_storage->GetSize();
}

} // namespace FileSys
