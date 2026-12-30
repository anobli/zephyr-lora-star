# Copyright (c) 2026 Alexandre Bailon <abailon@baylibre.com>
# SPDX-License-Identifier: Apache-2.0

# Main sysbuild image: the coordinator sample, configured for native_sim
# with the lora_udp radio. sysbuild.cmake adds the node sample next to it.
cmake_minimum_required(VERSION 3.20.0)

set(LS_SAMPLES ${CMAKE_CURRENT_LIST_DIR}/../../../samples)
set(CONF_FILE ${LS_SAMPLES}/coordinator/prj.conf ${CMAKE_CURRENT_LIST_DIR}/sim.conf)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(lora_star_pairing_coordinator)

target_sources(app PRIVATE ${LS_SAMPLES}/coordinator/src/main.c)
