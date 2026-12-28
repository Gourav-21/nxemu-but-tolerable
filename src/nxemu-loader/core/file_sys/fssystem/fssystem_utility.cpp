// SPDX-FileCopyrightText: Copyright 2023 yuzu Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

#include "core/file_sys/fssystem/fssystem_utility.h"

namespace FileSys {

void AddCounter(void* counter_, size_t counter_size, uint64_t value) {
    uint8_t* counter = static_cast<uint8_t*>(counter_);
    uint64_t remaining = value;
    uint8_t carry = 0;

    for (size_t i = 0; i < counter_size; i++) {
        auto sum = counter[counter_size - 1 - i] + (remaining & 0xFF) + carry;
        carry = static_cast<uint8_t>(sum >> (sizeof(uint8_t) * 8));
        auto sum8 = static_cast<uint8_t>(sum & 0xFF);

        counter[counter_size - 1 - i] = sum8;

        remaining >>= (sizeof(uint8_t) * 8);
        if (carry == 0 && remaining == 0) {
            break;
        }
    }
}

} // namespace FileSys
