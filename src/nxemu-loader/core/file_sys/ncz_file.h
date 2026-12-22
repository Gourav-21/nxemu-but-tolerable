// SPDX-FileCopyrightText: Copyright 2026 NXEmu Project
// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once

#include <array>
#include <cstddef>
#include <filesystem>
#include <list>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

#include "core/file_sys/vfs/vfs.h"
#include "yuzu_common/common_types.h"

namespace FileSys {

struct NczSectionHeader {
    u64 offset;
    u64 size;
    u64 crypto_type;
    u64 padding;
    std::array<u8, 16> crypto_key;
    std::array<u8, 16> crypto_counter;
};
static_assert(sizeof(NczSectionHeader) == 0x40, "NczSectionHeader must be 64 bytes");

class NczVfsFile final : public VfsFile {
public:
    static constexpr std::size_t HeaderSize = 0x4000;

    static VirtualFile WrapIfNcz(VirtualFile file);

    ~NczVfsFile() override;

    std::string GetName() const override;
    std::size_t GetSize() const override;
    bool Resize(std::size_t new_size) override;
    VirtualDir GetContainingDirectory() const override;
    bool IsWritable() const override;
    bool IsReadable() const override;
    std::size_t Read(u8* data, std::size_t length, std::size_t offset = 0) const override;
    std::size_t Write(const u8* data, std::size_t length, std::size_t offset = 0) override;
    bool Rename(std::string_view name) override;

private:
    NczVfsFile(VirtualFile base_file, std::array<u8, HeaderSize> header,
               std::vector<NczSectionHeader> sections, std::size_t total_size,
               std::size_t data_start_offset, bool has_block_header, std::size_t block_size,
               u64 decompressed_size, std::vector<u32> block_sizes,
               std::vector<std::size_t> block_offsets);

    bool ReadPlaintext(u8* data, std::size_t length, std::size_t offset) const;
    bool ReadBlock(std::size_t block_index, std::vector<u8>& out_block) const;
    bool EnsureSolidDecompressed() const;

    VirtualFile m_base_file;
    std::array<u8, HeaderSize> m_header{};
    std::vector<NczSectionHeader> m_sections;
    std::size_t m_total_size = 0;
    std::size_t m_data_start_offset = 0;

    bool m_has_block_header = false;
    std::size_t m_block_size = 0;
    u64 m_decompressed_size = 0;
    std::vector<u32> m_block_sizes;
    std::vector<std::size_t> m_block_offsets;

    mutable std::mutex m_mutex;
    mutable std::list<std::pair<std::size_t, std::vector<u8>>> m_block_cache;
    mutable std::unordered_map<std::size_t,
                               std::list<std::pair<std::size_t, std::vector<u8>>>::iterator>
        m_block_cache_map;

    mutable bool m_solid_ready = false;
    mutable bool m_solid_failed = false;
    mutable std::filesystem::path m_solid_temp_path;
};

} // namespace FileSys
