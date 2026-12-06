cmake_minimum_required(VERSION 3.20)
project(hf16_pq C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
pkg_check_modules(LMDB REQUIRED IMPORTED_TARGET lmdb)
pkg_check_modules(SECP256K1 REQUIRED IMPORTED_TARGET libsecp256k1)

add_library(pq_hf16 OBJECT pq_hf16.cpp)
target_link_libraries(pq_hf16 PRIVATE PkgConfig::SODIUM PkgConfig::SECP256K1)

set(MONERO_SOURCE_DIR "" CACHE PATH "a checkout of monero")
set(MONERO_COMMIT "61ab182d0aa871fe1992e874dba57b9dd0f7d8a0")
if(MONERO_SOURCE_DIR)
  execute_process(
    COMMAND git -C "${MONERO_SOURCE_DIR}" rev-parse HEAD
    OUTPUT_VARIABLE MONERO_SOURCE_COMMIT
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET
  )
  if(NOT MONERO_SOURCE_COMMIT STREQUAL MONERO_COMMIT)
    message(WARNING "MONERO_SOURCE_DIR is at commit '${MONERO_SOURCE_COMMIT}', not ${MONERO_COMMIT}")
  endif()

  find_package(Boost REQUIRED CONFIG)
  find_package(Threads REQUIRED)

  add_library(pq_hf16_monero OBJECT
    pq_hf16_monero.cpp
    ${MONERO_SOURCE_DIR}/src/crypto/crypto-ops.c
    ${MONERO_SOURCE_DIR}/src/crypto/crypto-ops-data.c
    ${MONERO_SOURCE_DIR}/src/crypto/keccak.c
  )
  target_include_directories(pq_hf16_monero PRIVATE
    ${MONERO_SOURCE_DIR}/src/crypto
    ${MONERO_SOURCE_DIR}/contrib/epee/include
  )
  target_link_libraries(pq_hf16_monero PRIVATE PkgConfig::SODIUM PkgConfig::SECP256K1)

  add_executable(wallet_seed
    wallet_seed.cpp
    $<TARGET_OBJECTS:pq_hf16_monero>
    ${MONERO_SOURCE_DIR}/src/mnemonics/electrum-words.cpp
    ${MONERO_SOURCE_DIR}/contrib/epee/src/wipeable_string.cpp
    ${MONERO_SOURCE_DIR}/contrib/epee/src/mlocker.cpp
    ${MONERO_SOURCE_DIR}/contrib/epee/src/memwipe.c
    ${MONERO_SOURCE_DIR}/external/easylogging++/easylogging++.cc
  )
  target_include_directories(wallet_seed PRIVATE
    ${MONERO_SOURCE_DIR}/src
    ${MONERO_SOURCE_DIR}/src/crypto
    ${MONERO_SOURCE_DIR}/contrib/epee/include
    ${MONERO_SOURCE_DIR}/external
    ${MONERO_SOURCE_DIR}/external/easylogging++
  )
  target_compile_definitions(wallet_seed PRIVATE AUTO_INITIALIZE_EASYLOGGINGPP ELPP_THREAD_SAFE)
  target_link_libraries(wallet_seed PRIVATE PkgConfig::SODIUM PkgConfig::SECP256K1 Boost::headers Threads::Threads)
endif()

add_executable(legacy_state legacy_state.cpp)
target_link_libraries(legacy_state PRIVATE PkgConfig::LMDB)
