set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DWOLFSSL_USER_SETTINGS")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -DWOLFSSL_USER_SETTINGS")

idf_component_register(SRCS "src/CryptoAPI.cpp"
                            "src/WolfsslModule.cpp"
                            "src/MbedtlsModule.cpp"
                            "src/MicroeccModule.cpp"
                            "src/LiboqsModule.cpp"
                            "src/CryptoApiCommons.cpp"
                     INCLUDE_DIRS "include"
                     REQUIRES wolfssl mbedtls micro-ecc esp_timer littlefs liboqs)

# RNG da liboqs (reprodutibilidade). PQC_RNG_SEED=<int> troca a semente fixa;
# LIBOQS_HW_RNG=1 volta ao RNG de hardware não-determinístico. Ver LiboqsModule.cpp.
# Guard NOT STREQUAL "": `export VAR` no Makefile exporta a var VAZIA quando não
# definida, e DEFINED ENV{} aceitaria o vazio (gerando -DXXX= e quebrando o build).
if(DEFINED ENV{PQC_RNG_SEED} AND NOT "$ENV{PQC_RNG_SEED}" STREQUAL "")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQC_RNG_SEED=$ENV{PQC_RNG_SEED})
endif()
if(DEFINED ENV{LIBOQS_HW_RNG} AND NOT "$ENV{LIBOQS_HW_RNG}" STREQUAL "")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE LIBOQS_HW_RNG=1)
endif()
