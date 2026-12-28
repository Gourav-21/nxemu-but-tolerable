// SPDX-FileCopyrightText: Copyright 2026 Eden Emulator Project
// SPDX-License-Identifier: GPL-3.0-or-later

// SPDX-FileCopyrightText: Copyright 2023 yuzu Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

#include <algorithm>
#include <array>
#include <cstring>

#include <boost/container/static_vector.hpp>

#include "core/file_sys/fssystem/fssystem_aes_xts_storage.h"
#include "core/file_sys/fssystem/fssystem_nca_header.h"
#include "core/file_sys/fssystem/fssystem_utility.h"
#include "common/alignment.h"
#include "common/swap.h"
#include "common/asserts.h"

namespace FileSys {

void AesXtsStorage::MakeAesXtsIv(void* dst, size_t dst_size, int64_t offset, size_t block_size) {
    ASSERT(dst != nullptr);
    ASSERT(dst_size == IvSize);
    ASSERT(offset >= 0);

    const uintptr_t out_addr = reinterpret_cast<uintptr_t>(dst);

    *reinterpret_cast<s64_be*>(out_addr + sizeof(int64_t)) = offset / block_size;
}

AesXtsStorage::AesXtsStorage(VirtualFile base, const void* key1, const void* key2, size_t key_size,
                             const void* iv, size_t iv_size, size_t block_size)
    : m_base_storage(std::move(base)), m_block_size(block_size), m_mutex() {
    ASSERT(m_base_storage != nullptr);
    ASSERT(key1 != nullptr);
    ASSERT(key2 != nullptr);
    ASSERT(iv != nullptr);
    ASSERT(key_size == KeySize);
    ASSERT(iv_size == IvSize);
    ASSERT(Common::IsAligned(m_block_size, AesBlockSize));

    std::memcpy(m_key.data() + 0, key1, KeySize / 2);
    std::memcpy(m_key.data() + 0x10, key2, KeySize / 2);
    std::memcpy(m_iv.data(), iv, IvSize);

    m_cipher.emplace(m_key, Core::Crypto::Mode::XTS);
}

size_t AesXtsStorage::Read(uint8_t* buffer, size_t size, size_t offset) const {
    if (size == 0)
        return size;

    ASSERT(buffer != nullptr);
    ASSERT(Common::IsAligned(offset, AesBlockSize) && Common::IsAligned(size, AesBlockSize));
    m_base_storage->Read(buffer, size, offset);

    std::array<uint8_t, IvSize> ctr;
    std::memcpy(ctr.data(), m_iv.data(), IvSize);
    AddCounter(ctr.data(), IvSize, offset / m_block_size);

    std::scoped_lock lk{m_mutex};

    size_t processed_size = 0;
    if ((offset % m_block_size) != 0) {
        boost::container::static_vector<uint8_t, NcaHeader::XtsBlockSize> tmp_buf;
        ASSERT(m_block_size <= tmp_buf.max_size());
        tmp_buf.resize(m_block_size);
        auto const skip_size = size_t(offset - Common::AlignDown(offset, m_block_size));
        auto const data_size = (std::min)(size, m_block_size - skip_size);
        if (skip_size > 0)
            std::fill_n(tmp_buf.begin(), skip_size, uint8_t{0});
        std::memcpy(tmp_buf.data() + skip_size, buffer, data_size);
        m_cipher->SetIV(ctr);
        m_cipher->Transcode(tmp_buf.data(), m_block_size, tmp_buf.data(), Core::Crypto::Op::Decrypt);
        std::memcpy(buffer, tmp_buf.data() + skip_size, data_size);

        AddCounter(ctr.data(), IvSize, 1);
        processed_size += data_size;
        ASSERT(processed_size == (std::min)(size, m_block_size - skip_size));
    }

    auto* cur = buffer + processed_size;
    for (size_t remaining = size - processed_size; remaining > 0;) {
        auto const cur_size = (std::min)(m_block_size, remaining);
        m_cipher->SetIV(ctr);
        m_cipher->Transcode(cur, cur_size, cur, Core::Crypto::Op::Decrypt);
        remaining -= cur_size;
        cur += cur_size;
        AddCounter(ctr.data(), IvSize, 1);
    }
    return size;
}

size_t AesXtsStorage::GetSize() const {
    return m_base_storage->GetSize();
}

} // namespace FileSys
