# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

# The CLI sample, with its own configuration (prj.conf and boards/).
cmake_minimum_required(VERSION 3.20.0)

set(LS_CLI ${CMAKE_CURRENT_LIST_DIR}/../../../samples/cli)
set(APPLICATION_CONFIG_DIR ${LS_CLI})

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(lora_star_cli_test)

target_sources(app PRIVATE ${LS_CLI}/src/main.c)

# The devices reboot in place: keep the coverage collected before.
if(CONFIG_COVERAGE_NATIVE_GCOV)
  target_sources(app PRIVATE ${CMAKE_CURRENT_LIST_DIR}/../../common/ls_gcov_flush.c)
endif()
