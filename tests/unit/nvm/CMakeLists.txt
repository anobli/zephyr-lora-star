# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(lora_star_nvm_test)

target_sources(app PRIVATE
  src/main.c
  ${CMAKE_CURRENT_SOURCE_DIR}/../../common/ls_fake_radio.c
)
target_include_directories(app PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../../common)
target_include_directories(app PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../../../subsys/lora_star)
if(TEST_RTC_UNSET)
  target_compile_definitions(app PRIVATE TEST_RTC_UNSET=1)
endif()
