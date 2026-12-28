// SPDX-FileCopyrightText: Copyright 2023 yuzu Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once

#include <cstdint>

namespace FileSys {

void AddCounter(void* counter, size_t counter_size, uint64_t value);

} // namespace FileSys
