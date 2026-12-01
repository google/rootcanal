/*
 * Copyright 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <type_traits>
#include <utility>
#include <vector>

#include "log.h"

namespace rootcanal {

// Encode a pdlc generated packet builder to bytes.
// Returns std::nullopt and logs a warning if the builder cannot be encoded,
// e.g. because a field copied from a remote packet exceeds its declared
// width. The packet is then dropped by the caller.
template <typename Builder>
std::optional<std::vector<uint8_t>> TryEncodePacket(Builder const& builder) {
  std::vector<uint8_t> bytes;
  bytes.reserve(builder.EncodedSize());
  if (!builder.Encode(bytes)) {
    WARNING("Dropping packet that failed to encode");
    return std::nullopt;
  }
  return bytes;
}

// Encode a pdlc generated packet builder to bytes.
// Only use for packets built from locally controlled values: an encoding
// failure is a programming error.
template <typename Builder>
std::vector<uint8_t> EncodePacket(Builder const& builder) {
  std::vector<uint8_t> bytes;
  bytes.reserve(builder.EncodedSize());
  if (!builder.Encode(bytes)) {
    FATAL("failed to encode packet");
  }
  return bytes;
}

// Wraps a callback receiving encoded packets, and encodes
// pdlc generated packet builders on its behalf.
template <typename... Args>
class PacketSink {
public:
  using Callback = std::function<void(std::shared_ptr<std::vector<uint8_t>>, Args...)>;

  PacketSink() = default;

  template <typename F, typename = std::enable_if_t<!std::is_same_v<std::decay_t<F>, PacketSink> &&
                                                    std::is_constructible_v<Callback, F>>>
  PacketSink(F&& callback) : callback_(std::forward<F>(callback)) {}

  explicit operator bool() const { return static_cast<bool>(callback_); }

  // Forward an already encoded packet.
  void operator()(std::shared_ptr<std::vector<uint8_t>> packet, Args... args) const {
    callback_(std::move(packet), args...);
  }

  // Encode and forward a packet builder.
  // The packet is dropped if it cannot be encoded.
  template <typename Builder>
  void operator()(Builder const& builder, Args... args) const {
    if (auto bytes = TryEncodePacket(builder)) {
      callback_(std::make_shared<std::vector<uint8_t>>(std::move(*bytes)), args...);
    }
  }

private:
  Callback callback_;
};

}  // namespace rootcanal
