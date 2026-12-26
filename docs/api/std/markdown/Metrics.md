# Metrics

[Home](README.md)

Static metrics are calculated from target-specific preprocessed MiniLang files inside the configured source roots. External imported modules, generated documentation, and excluded paths are not measured.

## Project summary

| Metric | Value |
| --- | ---: |
| Blank lines | 5433 |
| Clone groups | 246 |
| Cognitive complexity | 8391 (maximum per function: 277) |
| Comment lines | 7741 |
| Cyclomatic complexity | 7995 (average: 4.36, maximum: 113) |
| Documentation coverage | 94.46% (3256 of 3447 documentation items) |
| Duplicated lines | 1495 (6.61%) |
| Files | 100 |
| Functions | 1832 |
| Maintainability index | 7.5 / 100 |
| Physical lines | 35781 |
| Source lines | 22616 |
| Statements | 16861 |

## Documentation coverage

Coverage is split by documentation contract so strong API summaries cannot hide undocumented parameters or data members.

| Category | Documented | Total | Coverage |
| --- | ---: | ---: | ---: |
| API declarations | 1247 | 1247 | 100% |
| Constants | 160 | 218 | 73.39% |
| Enum variants | 22 | 66 | 33.33% |
| Fields | 332 | 419 | 79.24% |
| Globals | 2 | 4 | 50% |
| Overall | 3256 | 3447 | 94.46% |
| Parameters | 1493 | 1493 | 100% |

## Halstead metrics

| Distinct operators | Distinct operands | Total operators | Total operands | Vocabulary | Length | Volume | Difficulty | Effort | Estimated defects |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 65 | 6440 | 101073 | 72524 | 6505 | 173597 | 2199011.07 | 366 | 804834635.58 | 733 |

## Files

| File | SLOC | Functions | Cyclomatic total / avg / max | Cognitive total / max | Duplication | Halstead volume | MI |
| --- | ---: | ---: | --- | --- | --- | ---: | ---: |
| [`std/_linux_fs.ml`](File-std-linux-fs-ml-2121665983.md) | 316 | 25 | 129 / 5.16 / 32 | 133 / 46 | 9 (2.85%) | 20606.86 | 0 |
| [`std/_native_memory.ml`](File-std-native-memory-ml-2143220010.md) | 21 | 5 | 6 / 1.2 / 2 | 1 / 1 | 0 (0%) | 1046.43 | 49.21 |
| [`std/array.ml`](File-std-array-ml-1258125823.md) | 300 | 23 | 92 / 4 / 10 | 74 / 9 | 27 (9%) | 9359.66 | 5.78 |
| [`std/assert.ml`](File-std-assert-ml-1772521196.md) | 92 | 8 | 17 / 2.13 / 3 | 9 / 2 | 0 (0%) | 1751.75 | 32.16 |
| [`std/audio.ml`](File-std-audio-ml-1379868758.md) | 250 | 27 | 105 / 3.89 / 15 | 78 / 14 | 22 (8.8%) | 12906.72 | 4.78 |
| [`std/bytes.ml`](File-std-bytes-ml-1351945333.md) | 826 | 64 | 235 / 3.67 / 13 | 176 / 16 | 313 (37.89%) | 33176.57 | 0 |
| [`std/checksum/crc32.ml`](File-std-checksum-crc32-ml-1964480723.md) | 23 | 5 | 12 / 2.4 / 3 | 7 / 2 | 0 (0%) | 974.56 | 47.75 |
| [`std/checksum/crc32c.ml`](File-std-checksum-crc32c-ml-144026660.md) | 23 | 5 | 12 / 2.4 / 3 | 7 / 2 | 0 (0%) | 974.56 | 47.75 |
| [`std/cli.ml`](File-std-cli-ml-603197838.md) | 105 | 5 | 48 / 9.6 / 41 | 89 / 86 | 0 (0%) | 6033.44 | 22.98 |
| [`std/compress.ml`](File-std-compress-ml-2059288806.md) | 104 | 7 | 42 / 6 / 14 | 45 / 20 | 0 (0%) | 5507.31 | 24.16 |
| [`std/compress/deflate.ml`](File-std-compress-deflate-ml-1543531770.md) | 380 | 19 | 145 / 7.63 / 39 | 231 / 106 | 0 (0%) | 25941.68 | 0 |
| [`std/compress/gzip.ml`](File-std-compress-gzip-ml-202511179.md) | 87 | 5 | 40 / 8 / 17 | 50 / 24 | 0 (0%) | 5685.09 | 26.02 |
| [`std/compress/lz4.ml`](File-std-compress-lz4-ml-637795625.md) | 198 | 6 | 63 / 10.5 / 31 | 98 / 59 | 12 (6.06%) | 10554.08 | 13.25 |
| [`std/compress/rle.ml`](File-std-compress-rle-ml-92459872.md) | 109 | 4 | 39 / 9.75 / 18 | 46 / 22 | 0 (0%) | 5130.28 | 24.33 |
| [`std/compress/zip.ml`](File-std-compress-zip-ml-1357930046.md) | 96 | 3 | 53 / 17.67 / 26 | 61 / 32 | 0 (0%) | 7357.32 | 22.56 |
| [`std/compress/zlib.ml`](File-std-compress-zlib-ml-2026944028.md) | 37 | 4 | 15 / 3.75 / 9 | 11 / 8 | 0 (0%) | 2390.64 | 40.12 |
| [`std/concurrent/cancellation.ml`](File-std-concurrent-cancellation-ml-1392694543.md) | 86 | 19 | 31 / 1.63 / 4 | 12 / 3 | 0 (0%) | 2987.09 | 29.3 |
| [`std/concurrent/channel.ml`](File-std-concurrent-channel-ml-2137315633.md) | 179 | 25 | 73 / 2.92 / 12 | 58 / 16 | 0 (0%) | 9353.51 | 13.23 |
| [`std/concurrent/shared_value.ml`](File-std-concurrent-shared-value-ml-2112657235.md) | 133 | 15 | 49 / 3.27 / 9 | 37 / 11 | 15 (11.28%) | 6847.37 | 20.22 |
| [`std/concurrent/task.ml`](File-std-concurrent-task-ml-139288457.md) | 133 | 18 | 57 / 3.17 / 19 | 45 / 22 | 0 (0%) | 6731.66 | 19.2 |
| [`std/concurrent/thread_pool.ml`](File-std-concurrent-thread-pool-ml-72857761.md) | 470 | 49 | 138 / 2.82 / 9 | 109 / 11 | 40 (8.51%) | 21074.56 | 0 |
| [`std/console.ml`](File-std-console-ml-1875579671.md) | 101 | 9 | 44 / 4.89 / 24 | 36 / 24 | 0 (0%) | 7093.64 | 23.4 |
| [`std/core.ml`](File-std-core-ml-750389783.md) | 82 | 16 | 28 / 1.75 / 4 | 12 / 3 | 29 (35.37%) | 1907.85 | 31.52 |
| [`std/cpu.ml`](File-std-cpu-ml-1561418518.md) | 19 | 3 | 3 / 1 / 1 | 0 / 0 | 0 (0%) | 372.23 | 53.7 |
| [`std/crypto.ml`](File-std-crypto-ml-1263151193.md) | 114 | 19 | 67 / 3.53 / 10 | 48 / 9 | 0 (0%) | 7456.93 | 19 |
| [`std/crypto/_cng.ml`](File-std-crypto-cng-ml-1099901917.md) | 464 | 23 | 107 / 4.65 / 13 | 90 / 14 | 50 (10.78%) | 32508.65 | 0 |
| [`std/crypto/_ed25519_soft.ml`](File-std-crypto-ed25519-soft-ml-160008625.md) | 256 | 19 | 63 / 3.32 / 11 | 47 / 10 | 0 (0%) | 23514.22 | 8.38 |
| [`std/crypto/_minux.ml`](File-std-crypto-minux-ml-1620157096.md) | 58 | 13 | 18 / 1.38 / 4 | 5 / 3 | 0 (0%) | 4896.52 | 33.27 |
| [`std/crypto/_openssl.ml`](File-std-crypto-openssl-ml-882852629.md) | 388 | 20 | 127 / 6.35 / 21 | 128 / 32 | 36 (9.28%) | 33393.1 | 0 |
| [`std/crypto/aes_ctr.ml`](File-std-crypto-aes-ctr-ml-141421861.md) | 137 | 12 | 47 / 3.92 / 8 | 41 / 8 | 9 (6.57%) | 8045.41 | 19.72 |
| [`std/crypto/aes_gcm.ml`](File-std-crypto-aes-gcm-ml-264581731.md) | 48 | 6 | 26 / 4.33 / 10 | 20 / 9 | 0 (0%) | 2739.36 | 35.76 |
| [`std/crypto/chacha20poly1305.ml`](File-std-crypto-chacha20poly1305-ml-677389779.md) | 275 | 12 | 39 / 3.25 / 7 | 31 / 7 | 24 (8.73%) | 19481.57 | 11.51 |
| [`std/crypto/ecdsa_p256.ml`](File-std-crypto-ecdsa-p256-ml-1815373426.md) | 66 | 8 | 32 / 4 / 7 | 25 / 6 | 0 (0%) | 3171.34 | 31.49 |
| [`std/crypto/ed25519.ml`](File-std-crypto-ed25519-ml-2142286831.md) | 63 | 8 | 25 / 3.13 / 6 | 17 / 5 | 15 (23.81%) | 2550.58 | 33.53 |
| [`std/crypto/rsa.ml`](File-std-crypto-rsa-ml-163118302.md) | 333 | 28 | 129 / 4.61 / 13 | 134 / 18 | 0 (0%) | 21229.6 | 0 |
| [`std/crypto/x509.ml`](File-std-crypto-x509-ml-1892319682.md) | 229 | 15 | 63 / 4.2 / 13 | 49 / 13 | 0 (0%) | 17296 | 10.37 |
| [`std/ds/concurrent_hashmap.ml`](File-std-ds-concurrent-hashmap-ml-1798836270.md) | 333 | 26 | 98 / 3.77 / 11 | 86 / 17 | 76 (22.82%) | 14541.29 | 2.65 |
| [`std/ds/concurrent_list.ml`](File-std-ds-concurrent-list-ml-291130726.md) | 229 | 25 | 82 / 3.28 / 7 | 57 / 6 | 38 (16.59%) | 9370.4 | 9.68 |
| [`std/ds/hashmap.ml`](File-std-ds-hashmap-ml-1269372918.md) | 250 | 21 | 71 / 3.38 / 12 | 66 / 22 | 29 (11.6%) | 9573.76 | 10.27 |
| [`std/ds/list.ml`](File-std-ds-list-ml-2070188142.md) | 216 | 22 | 61 / 2.77 / 8 | 42 / 8 | 41 (18.98%) | 6999.78 | 13.95 |
| [`std/ds/packed_array.ml`](File-std-ds-packed-array-ml-1828875008.md) | 21 | 4 | 6 / 1.5 / 3 | 2 / 2 | 0 (0%) | 705.43 | 50.41 |
| [`std/ds/queue.ml`](File-std-ds-queue-ml-1555253413.md) | 105 | 12 | 28 / 2.33 / 4 | 19 / 5 | 22 (20.95%) | 3720.09 | 27.14 |
| [`std/ds/set.ml`](File-std-ds-set-ml-1393232564.md) | 32 | 9 | 9 / 1 / 1 | 0 / 0 | 0 (0%) | 786.93 | 45.68 |
| [`std/ds/stack.ml`](File-std-ds-stack-ml-117945432.md) | 209 | 19 | 49 / 2.58 / 11 | 30 / 10 | 28 (13.4%) | 6566.39 | 16.07 |
| [`std/encoding/base64.ml`](File-std-encoding-base64-ml-1044483879.md) | 254 | 7 | 63 / 9 / 34 | 84 / 58 | 12 (4.72%) | 11196.02 | 10.72 |
| [`std/encoding/csv.ml`](File-std-encoding-csv-ml-1998903384.md) | 91 | 3 | 41 / 13.67 / 24 | 78 / 52 | 0 (0%) | 5045.43 | 25.82 |
| [`std/encoding/hex.ml`](File-std-encoding-hex-ml-900742095.md) | 40 | 7 | 11 / 1.57 / 3 | 4 / 2 | 0 (0%) | 965.22 | 42.67 |
| [`std/encoding/toml.ml`](File-std-encoding-toml-ml-2119799594.md) | 409 | 20 | 224 / 11.2 / 33 | 319 / 43 | 0 (0%) | 29297.94 | 0 |
| [`std/encoding/utf8.ml`](File-std-encoding-utf8-ml-79988031.md) | 122 | 10 | 56 / 5.6 / 13 | 54 / 13 | 0 (0%) | 6612.95 | 20.21 |
| [`std/fmt.ml`](File-std-fmt-ml-2123112301.md) | 155 | 6 | 49 / 8.17 / 25 | 63 / 44 | 39 (25.16%) | 5643.77 | 19.36 |
| [`std/fs.ml`](File-std-fs-ml-1285967051.md) | 582 | 27 | 136 / 5.04 / 13 | 132 / 18 | 32 (5.5%) | 28057.92 | 0 |
| [`std/io/buffered.ml`](File-std-io-buffered-ml-1091724606.md) | 99 | 6 | 38 / 6.33 / 20 | 52 / 36 | 0 (0%) | 5086.71 | 25.4 |
| [`std/io/file.ml`](File-std-io-file-ml-2074692665.md) | 386 | 57 | 179 / 3.14 / 15 | 136 / 20 | 9 (2.33%) | 28503.22 | 0 |
| [`std/io/temp.ml`](File-std-io-temp-ml-742334585.md) | 32 | 2 | 15 / 7.5 / 11 | 16 / 13 | 0 (0%) | 1861.24 | 42.25 |
| [`std/json.ml`](File-std-json-ml-1048898616.md) | 1090 | 31 | 330 / 10.65 / 55 | 575 / 121 | 30 (2.75%) | 56321.27 | 0 |
| [`std/log.ml`](File-std-log-ml-975626106.md) | 48 | 9 | 18 / 2 / 5 | 9 / 4 | 0 (0%) | 2473.73 | 37.14 |
| [`std/math.ml`](File-std-math-ml-790065500.md) | 425 | 50 | 120 / 2.4 / 9 | 77 / 10 | 29 (6.82%) | 16831.11 | 0 |
| [`std/math/_bigint_montgomery.ml`](File-std-math-bigint-montgomery-ml-641303389.md) | 151 | 2 | 24 / 12 / 23 | 22 / 22 | 51 (33.77%) | 5584.38 | 23 |
| [`std/math/_linear.ml`](File-std-math-linear-ml-2042170813.md) | 217 | 21 | 71 / 3.38 / 11 | 78 / 17 | 0 (0%) | 10205.5 | 11.41 |
| [`std/math/bigint.ml`](File-std-math-bigint-ml-521902704.md) | 495 | 40 | 157 / 3.93 / 12 | 155 / 27 | 0 (0%) | 31588.56 | 0 |
| [`std/math/ec.ml`](File-std-math-ec-ml-1208508325.md) | 377 | 31 | 115 / 3.71 / 16 | 104 / 28 | 0 (0%) | 35482.78 | 0 |
| [`std/math/ec/_binary.ml`](File-std-math-ec-binary-ml-459129392.md) | 203 | 15 | 54 / 3.6 / 10 | 58 / 11 | 0 (0%) | 9992.83 | 14.4 |
| [`std/math/ec/_parameters.ml`](File-std-math-ec-parameters-ml-524344567.md) | 86 | 1 | 1 / 1 / 1 | 0 / 0 | 0 (0%) | 14778.68 | 28.47 |
| [`std/math/ec/_prime.ml`](File-std-math-ec-prime-ml-405918986.md) | 94 | 2 | 19 / 9.5 / 11 | 17 / 10 | 60 (63.83%) | 3653.05 | 29.46 |
| [`std/math/ec/curves.ml`](File-std-math-ec-curves-ml-349752178.md) | 77 | 5 | 25 / 5 / 11 | 24 / 10 | 0 (0%) | 4079.24 | 30.2 |
| [`std/math/ec/field.ml`](File-std-math-ec-field-ml-268487580.md) | 266 | 20 | 99 / 4.95 / 10 | 102 / 16 | 0 (0%) | 18331.38 | 3.94 |
| [`std/math/matrix.ml`](File-std-math-matrix-ml-1070069554.md) | 431 | 31 | 119 / 3.84 / 14 | 126 / 23 | 12 (2.78%) | 22839.57 | 0 |
| [`std/math/vector.ml`](File-std-math-vector-ml-860049452.md) | 135 | 20 | 44 / 2.2 / 6 | 27 / 7 | 0 (0%) | 7694.81 | 20.4 |
| [`std/memory.ml`](File-std-memory-ml-1319876651.md) | 1028 | 53 | 453 / 8.55 / 113 | 784 / 277 | 146 (14.2%) | 84822.19 | 0 |
| [`std/net.ml`](File-std-net-ml-1989130045.md) | 856 | 97 | 321 / 3.31 / 17 | 241 / 18 | 12 (1.4%) | 57187.13 | 0 |
| [`std/net/_ipv4.ml`](File-std-net-ipv4-ml-1749966118.md) | 53 | 2 | 15 / 7.5 / 11 | 17 / 14 | 0 (0%) | 3182.71 | 35.84 |
| [`std/net/_ipv6.ml`](File-std-net-ipv6-ml-415296604.md) | 253 | 9 | 103 / 11.44 / 36 | 147 / 62 | 0 (0%) | 13995.51 | 4.69 |
| [`std/net/http.ml`](File-std-net-http-ml-1983328690.md) | 288 | 19 | 151 / 7.95 / 30 | 174 / 41 | 0 (0%) | 20920.1 | 0 |
| [`std/net/url.ml`](File-std-net-url-ml-640964499.md) | 139 | 7 | 66 / 9.43 / 29 | 84 / 40 | 0 (0%) | 8351.31 | 16.91 |
| [`std/path.ml`](File-std-path-ml-701536411.md) | 104 | 13 | 70 / 5.38 / 17 | 63 / 22 | 0 (0%) | 6354.59 | 19.96 |
| [`std/platform.ml`](File-std-platform-ml-201801091.md) | 28 | 9 | 9 / 1 / 1 | 0 / 0 | 0 (0%) | 357.23 | 49.35 |
| [`std/process.ml`](File-std-process-ml-507069519.md) | 126 | 14 | 58 / 4.14 / 12 | 51 / 13 | 0 (0%) | 7741.45 | 19.15 |
| [`std/process/_child.ml`](File-std-process-child-ml-418936907.md) | 209 | 17 | 66 / 3.88 / 8 | 61 / 13 | 0 (0%) | 14327.56 | 11.41 |
| [`std/random.ml`](File-std-random-ml-66683891.md) | 96 | 12 | 27 / 2.25 / 4 | 18 / 5 | 0 (0%) | 3585.36 | 28.24 |
| [`std/reflect/_module_image.ml`](File-std-reflect-module-image-ml-1666129083.md) | 202 | 12 | 114 / 9.5 / 26 | 140 / 37 | 0 (0%) | 13410.21 | 5.48 |
| [`std/reflect/_native_image.ml`](File-std-reflect-native-image-ml-864162326.md) | 105 | 14 | 38 / 2.71 / 7 | 25 / 7 | 0 (0%) | 5192.59 | 24.78 |
| [`std/reflect/deployment.ml`](File-std-reflect-deployment-ml-1341101037.md) | 70 | 5 | 18 / 3.6 / 7 | 16 / 7 | 0 (0%) | 3565.33 | 32.46 |
| [`std/reflect/discovery.ml`](File-std-reflect-discovery-ml-1404010636.md) | 302 | 16 | 126 / 7.88 / 41 | 162 / 56 | 0 (0%) | 19152.33 | 0 |
| [`std/reflect/resources.ml`](File-std-reflect-resources-ml-1952886713.md) | 121 | 10 | 57 / 5.7 / 21 | 54 / 24 | 0 (0%) | 7721.87 | 19.68 |
| [`std/reflect/runtime.ml`](File-std-reflect-runtime-ml-2059947850.md) | 82 | 10 | 25 / 2.5 / 7 | 17 / 6 | 0 (0%) | 3939.55 | 29.71 |
| [`std/reflect/shared.ml`](File-std-reflect-shared-ml-169824507.md) | 209 | 20 | 68 / 3.4 / 16 | 64 / 25 | 0 (0%) | 10945.6 | 11.96 |
| [`std/result.ml`](File-std-result-ml-986518417.md) | 88 | 17 | 26 / 1.53 / 2 | 9 / 1 | 0 (0%) | 1976.31 | 31.01 |
| [`std/sort.ml`](File-std-sort-ml-1000391650.md) | 282 | 16 | 81 / 5.06 / 22 | 117 / 47 | 20 (7.09%) | 10957.65 | 7.37 |
| [`std/string.ml`](File-std-string-ml-1276545685.md) | 231 | 25 | 66 / 2.64 / 11 | 49 / 15 | 48 (20.78%) | 7707.61 | 12.35 |
| [`std/string_builder.ml`](File-std-string-builder-ml-412876577.md) | 125 | 11 | 34 / 3.09 / 10 | 23 / 9 | 21 (16.8%) | 3425.41 | 24.93 |
| [`std/test.ml`](File-std-test-ml-828131286.md) | 533 | 45 | 221 / 4.91 / 32 | 352 / 116 | 12 (2.25%) | 36780.95 | 0 |
| [`std/threading.ml`](File-std-threading-ml-508437988.md) | 176 | 41 | 80 / 1.95 / 8 | 39 / 7 | 39 (22.16%) | 7850.03 | 12.98 |
| [`std/time.ml`](File-std-time-ml-975894601.md) | 619 | 53 | 203 / 3.83 / 17 | 159 / 19 | 0 (0%) | 32686.86 | 0 |
| [`std/time/rfc3339.ml`](File-std-time-rfc3339-ml-63079257.md) | 96 | 6 | 54 / 9 / 30 | 59 / 38 | 0 (0%) | 6744.49 | 22.69 |
| [`std/tls.ml`](File-std-tls-ml-2076630303.md) | 165 | 24 | 79 / 3.29 / 14 | 61 / 15 | 0 (0%) | 9145.77 | 13.27 |
| [`std/tls/_minux.ml`](File-std-tls-minux-ml-1800294030.md) | 77 | 9 | 37 / 4.11 / 10 | 28 / 9 | 0 (0%) | 5442.93 | 27.71 |
| [`std/tls/_openssl.ml`](File-std-tls-openssl-ml-961424543.md) | 224 | 16 | 94 / 5.88 / 18 | 85 / 19 | 0 (0%) | 19505.96 | 6.05 |
| [`std/tls/_schannel.ml`](File-std-tls-schannel-ml-805501109.md) | 1163 | 83 | 463 / 5.58 / 24 | 510 / 51 | 66 (5.67%) | 106601.21 | 0 |
| [`std/uuid.ml`](File-std-uuid-ml-1903850359.md) | 38 | 6 | 18 / 3 / 9 | 12 / 8 | 0 (0%) | 2700.98 | 39.09 |
| [`std/video.ml`](File-std-video-ml-900169693.md) | 267 | 28 | 123 / 4.39 / 15 | 96 / 14 | 22 (8.24%) | 17397.14 | 0.83 |

## Functions

| Function | Location | LOC | Statements | Cyclomatic | Cognitive | Max nesting | Halstead volume | MI |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [`std.array.all`](File-std-array-ml-1258125823.md#function-function-std-array-all-function-all-a-pred-std-array-ml-1158565640) | `std/array.ml:335` | 15 | 9 | 5 | 5 | 2 | 325.48 | 56.08 |
| [`std.array.any`](File-std-array-ml-1258125823.md#function-function-std-array-any-function-any-a-pred-std-array-ml-130273110) | `std/array.ml:315` | 15 | 9 | 5 | 5 | 2 | 317.29 | 56.16 |
| [`std.array.append`](File-std-array-ml-1258125823.md#function-function-std-array-append-function-append-a-value-std-array-ml-1844937612) | `std/array.ml:412` | 12 | 8 | 3 | 2 | 1 | 286.73 | 58.85 |
| [`std.array.concat`](File-std-array-ml-1258125823.md#function-function-std-array-concat-function-concat-a-b-std-array-ml-2041570823) | `std/array.ml:429` | 14 | 12 | 5 | 4 | 1 | 417.23 | 55.98 |
| [`std.array.contains`](File-std-array-ml-1258125823.md#function-function-std-array-contains-function-contains-a-value-std-array-ml-1539166352) | `std/array.ml:226` | 6 | 3 | 2 | 1 | 1 | 158.12 | 67.36 |
| [`std.array.copy`](File-std-array-ml-1258125823.md#function-function-std-array-copy-function-copy-a-std-array-ml-1680176529) | `std/array.ml:112` | 12 | 8 | 3 | 2 | 1 | 232.79 | 59.48 |
| [`std.array.filter`](File-std-array-ml-1258125823.md#function-function-std-array-filter-function-filter-a-pred-std-array-ml-27472074) | `std/array.ml:261` | 28 | 19 | 8 | 8 | 2 | 646.24 | 47.68 |
| [`std.array.first`](File-std-array-ml-1258125823.md#function-function-std-array-first-function-first-a-std-array-ml-2054141141) | `std/array.ml:386` | 9 | 5 | 3 | 2 | 1 | 138.97 | 63.78 |
| [`std.array.getOption`](File-std-array-ml-1258125823.md#function-function-std-array-getoption-function-getoption-a-index-std-array-ml-1404034711) | `std/array.ml:71` | 7 | 4 | 2 | 1 | 1 | 222.91 | 64.85 |
| [`std.array.getOr`](File-std-array-ml-1258125823.md#function-function-std-array-getor-function-getor-a-index-fallback-std-array-ml-109661577) | `std/array.ml:59` | 7 | 4 | 2 | 1 | 1 | 165 | 65.77 |
| [`std.array.getOrError`](File-std-array-ml-1258125823.md#function-function-std-array-getorerror-function-getorerror-a-index-std-array-ml-608041017) | `std/array.ml:96` | 13 | 8 | 4 | 3 | 1 | 451.38 | 56.58 |
| [`std.array.indexOf`](File-std-array-ml-1258125823.md#function-function-std-array-indexof-function-indexof-a-value-start-std-array-ml-148871920) | `std/array.ml:175` | 22 | 14 | 7 | 7 | 2 | 440.92 | 51.26 |
| [`std.array.isArray`](File-std-array-ml-1258125823.md#function-function-std-array-isarray-function-isarray-x-std-array-ml-605013932) | `std/array.ml:32` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.array.isEmpty`](File-std-array-ml-1258125823.md#function-function-std-array-isempty-function-isempty-a-std-array-ml-946252559) | `std/array.ml:377` | 6 | 3 | 2 | 1 | 1 | 104 | 68.63 |
| [`std.array.joinStrings`](File-std-array-ml-1258125823.md#function-function-std-array-joinstrings-function-joinstrings-a-sep-std-array-ml-426039153) | `std/array.ml:355` | 9 | 5 | 3 | 2 | 1 | 152 | 63.5 |
| [`std.array.last`](File-std-array-ml-1258125823.md#function-function-std-array-last-function-last-a-std-array-ml-1230645617) | `std/array.ml:398` | 10 | 6 | 3 | 2 | 1 | 171.3 | 62.14 |
| [`std.array.lastIndexOf`](File-std-array-ml-1258125823.md#function-function-std-array-lastindexof-function-lastindexof-a-value-std-array-ml-787503178) | `std/array.ml:203` | 17 | 11 | 5 | 5 | 2 | 318.58 | 54.96 |
| [`std.array.length`](File-std-array-ml-1258125823.md#function-function-std-array-length-function-length-a-std-array-ml-1052681365) | `std/array.ml:368` | 6 | 3 | 2 | 1 | 1 | 85.11 | 69.24 |
| [`std.array.map`](File-std-array-ml-1258125823.md#function-function-std-array-map-function-map-a-fn-std-array-ml-1628791657) | `std/array.ml:238` | 17 | 11 | 5 | 4 | 1 | 378.92 | 54.43 |
| [`std.array.reduce`](File-std-array-ml-1258125823.md#function-function-std-array-reduce-function-reduce-arr-f-init-std-array-ml-1955820997) | `std/array.ml:297` | 13 | 8 | 4 | 3 | 1 | 304.31 | 57.77 |
| [`std.array.setIfPresent`](File-std-array-ml-1258125823.md#function-function-std-array-setifpresent-function-setifpresent-a-index-value-std-array-ml-566540004) | `std/array.ml:84` | 8 | 5 | 2 | 1 | 1 | 183.4 | 64.18 |
| [`std.array.slice`](File-std-array-ml-1258125823.md#function-function-std-array-slice-function-slice-a-offset-length-std-array-ml-1271445914) | `std/array.ml:131` | 34 | 23 | 10 | 9 | 1 | 615.34 | 45.72 |
| [`std.assert.assertApprox`](File-std-assert-ml-1772521196.md#function-function-std-assert-assertapprox-function-assertapprox-actual-expected-eps-label-std-assert-ml-916027518) | `std/assert.ml:130` | 18 | 14 | 3 | 2 | 1 | 293.25 | 54.94 |
| [`std.assert.assertEq`](File-std-assert-ml-1772521196.md#function-function-std-assert-asserteq-function-asserteq-actual-expected-label-std-assert-ml-808850792) | `std/assert.ml:59` | 12 | 9 | 2 | 1 | 1 | 166.91 | 60.63 |
| [`std.assert.assertFalse`](File-std-assert-ml-1772521196.md#function-function-std-assert-assertfalse-function-assertfalse-cond-label-std-assert-ml-1917626464) | `std/assert.ml:44` | 9 | 6 | 2 | 1 | 1 | 123.19 | 64.28 |
| [`std.assert.assertGt`](File-std-assert-ml-1772521196.md#function-function-std-assert-assertgt-function-assertgt-a-b-label-std-assert-ml-51991933) | `std/assert.ml:93` | 12 | 9 | 2 | 1 | 1 | 166.91 | 60.63 |
| [`std.assert.assertLt`](File-std-assert-ml-1772521196.md#function-function-std-assert-assertlt-function-assertlt-a-b-label-std-assert-ml-756131789) | `std/assert.ml:111` | 12 | 9 | 2 | 1 | 1 | 166.91 | 60.63 |
| [`std.assert.assertNe`](File-std-assert-ml-1772521196.md#function-function-std-assert-assertne-function-assertne-actual-expected-label-std-assert-ml-221639904) | `std/assert.ml:77` | 10 | 7 | 2 | 1 | 1 | 146.95 | 62.74 |
| [`std.assert.assertNotVoid`](File-std-assert-ml-1772521196.md#function-function-std-assert-assertnotvoid-function-assertnotvoid-x-label-std-assert-ml-1841061316) | `std/assert.ml:154` | 9 | 6 | 2 | 1 | 1 | 144.95 | 63.78 |
| [`std.assert.assertTrue`](File-std-assert-ml-1772521196.md#function-function-std-assert-asserttrue-function-asserttrue-cond-label-std-assert-ml-1187416750) | `std/assert.ml:30` | 9 | 6 | 2 | 1 | 1 | 116.76 | 64.44 |
| [`std.audio.backend`](File-std-audio-ml-1379868758.md#function-function-std-audio-backend-function-backend-std-audio-ml-1381422234) | `std/audio.ml:363` | 3 | 1 | 1 | 0 | 0 | 36 | 78.56 |
| [`std.audio.formatFromSource`](File-std-audio-ml-1379868758.md#function-function-std-audio-formatfromsource-function-formatfromsource-source-std-audio-ml-1827824367) | `std/audio.ml:146` | 15 | 20 | 12 | 11 | 1 | 884.43 | 52.1 |
| [`std.audio.formatName`](File-std-audio-ml-1379868758.md#function-function-std-audio-formatname-function-formatname-value-std-audio-ml-941796055) | `std/audio.ml:164` | 6 | 7 | 4 | 3 | 1 | 178.41 | 66.72 |
| [`std.audio.isAvailable`](File-std-audio-ml-1379868758.md#function-function-std-audio-isavailable-function-isavailable-std-audio-ml-629756284) | `std/audio.ml:368` | 3 | 1 | 1 | 0 | 0 | 36 | 78.56 |
| [`std.audio.isSupportedFormat`](File-std-audio-ml-1379868758.md#function-function-std-audio-issupportedformat-function-issupportedformat-value-std-audio-ml-2003268917) | `std/audio.ml:173` | 3 | 1 | 1 | 0 | 0 | 95.18 | 75.6 |
| [`std.audio.Player.backend`](Type-std-audio-player-1417198005.md#method-method-std-audio-player-backend-function-backend-std-audio-ml-1800188746) | `std/audio.ml:225` | 4 | 3 | 2 | 1 | 1 | 85.11 | 73.08 |
| [`std.audio.Player.close`](Type-std-audio-player-1417198005.md#method-method-std-audio-player-close-function-close-std-audio-ml-1700319502) | `std/audio.ml:353` | 7 | 7 | 3 | 2 | 1 | 224.01 | 64.7 |
| [`std.audio.Player.duration`](Type-std-audio-player-1417198005.md#method-method-std-audio-player-duration-function-duration-std-audio-ml-452982834) | `std/audio.ml:279` | 4 | 3 | 2 | 1 | 1 | 91.38 | 72.87 |
| [`std.audio.Player.format`](Type-std-audio-player-1417198005.md#method-method-std-audio-player-format-function-format-std-audio-ml-554587574) | `std/audio.ml:231` | 3 | 1 | 1 | 0 | 0 | 31.7 | 78.95 |
| [`std.audio.Player.hasAudio`](Type-std-audio-player-1417198005.md#method-method-std-audio-player-hasaudio-function-hasaudio-std-audio-ml-1580341818) | `std/audio.ml:291` | 4 | 3 | 2 | 1 | 1 | 85.11 | 73.08 |
| [`std.audio.Player.open`](Type-std-audio-player-1417198005.md#static_method-static-method-std-audio-player-open-static-function-open-source-options-void-std-audio-ml-11174309) | `std/audio.ml:195` | 25 | 16 | 7 | 6 | 1 | 1038.47 | 47.44 |
| [`std.audio.Player.pause`](Type-std-audio-player-1417198005.md#method-method-std-audio-player-pause-function-pause-std-audio-ml-217486234) | `std/audio.ml:244` | 6 | 6 | 3 | 2 | 1 | 218.51 | 66.24 |
| [`std.audio.Player.play`](Type-std-audio-player-1417198005.md#method-method-std-audio-player-play-function-play-std-audio-ml-1904415466) | `std/audio.ml:236` | 6 | 6 | 3 | 2 | 1 | 218.51 | 66.24 |
| [`std.audio.Player.pollEvent`](Type-std-audio-player-1417198005.md#method-method-std-audio-player-pollevent-function-pollevent-std-audio-ml-1721749456) | `std/audio.ml:340` | 10 | 6 | 3 | 2 | 1 | 282.03 | 60.63 |
| [`std.audio.Player.position`](Type-std-audio-player-1417198005.md#method-method-std-audio-player-position-function-position-std-audio-ml-90934830) | `std/audio.ml:273` | 4 | 3 | 2 | 1 | 1 | 85.11 | 73.08 |
| [`std.audio.Player.seek`](Type-std-audio-player-1417198005.md#method-method-std-audio-player-seek-function-seek-milliseconds-std-audio-ml-148056452) | `std/audio.ml:262` | 9 | 8 | 6 | 5 | 1 | 366.61 | 60.42 |
| [`std.audio.Player.setLoop`](Type-std-audio-player-1417198005.md#method-method-std-audio-player-setloop-function-setloop-enabled-std-audio-ml-294019719) | `std/audio.ml:331` | 7 | 7 | 3 | 2 | 1 | 269.34 | 64.14 |
| [`std.audio.Player.setMuted`](Type-std-audio-player-1417198005.md#method-method-std-audio-player-setmuted-function-setmuted-muted-std-audio-ml-798585953) | `std/audio.ml:310` | 7 | 7 | 3 | 2 | 1 | 265.93 | 64.18 |
| [`std.audio.Player.setPlaybackRate`](Type-std-audio-player-1417198005.md#method-method-std-audio-player-setplaybackrate-function-setplaybackrate-rate-std-audio-ml-692689886) | `std/audio.ml:321` | 7 | 7 | 3 | 2 | 1 | 269.34 | 64.14 |
| [`std.audio.Player.setVolume`](Type-std-audio-player-1417198005.md#method-method-std-audio-player-setvolume-function-setvolume-volume-std-audio-ml-637762712) | `std/audio.ml:300` | 7 | 7 | 3 | 2 | 1 | 265.93 | 64.18 |
| [`std.audio.Player.state`](Type-std-audio-player-1417198005.md#method-method-std-audio-player-state-function-state-std-audio-ml-287810628) | `std/audio.ml:285` | 4 | 3 | 2 | 1 | 1 | 109.39 | 72.32 |
| [`std.audio.Player.stop`](Type-std-audio-player-1417198005.md#method-method-std-audio-player-stop-function-stop-std-audio-ml-1105092494) | `std/audio.ml:252` | 6 | 6 | 3 | 2 | 1 | 218.51 | 66.24 |
| [`std.audio.PlayerOptions.defaults`](Type-std-audio-playeroptions-1251061429.md#static_method-static-method-std-audio-playeroptions-defaults-static-function-defaults-std-audio-ml-294074605) | `std/audio.ml:70` | 3 | 1 | 1 | 0 | 0 | 91.38 | 75.73 |
| [`std.bytes.alloc`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-alloc-function-alloc-size-std-bytes-ml-1457681591) | `std/bytes.ml:38` | 9 | 5 | 3 | 2 | 1 | 121.11 | 64.19 |
| [`std.bytes.allocFill`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-allocfill-function-allocfill-size-fill-std-bytes-ml-871437864) | `std/bytes.ml:51` | 12 | 7 | 4 | 3 | 1 | 188.02 | 60 |
| [`std.bytes.compare`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-compare-function-compare-a-b-std-bytes-ml-1567382625) | `std/bytes.ml:340` | 9 | 5 | 3 | 2 | 1 | 148.46 | 63.58 |
| [`std.bytes.concat`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-concat-function-concat-a-b-std-bytes-ml-1927135267) | `std/bytes.ml:133` | 9 | 5 | 3 | 2 | 1 | 136.74 | 63.83 |
| [`std.bytes.copy`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-copy-function-copy-b-std-bytes-ml-1693844616) | `std/bytes.ml:66` | 6 | 3 | 2 | 1 | 1 | 120 | 68.2 |
| [`std.bytes.ctEquals`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-ctequals-function-ctequals-a-b-std-bytes-ml-959200415) | `std/bytes.ml:159` | 39 | 13 | 8 | 7 | 1 | 1218.46 | 42.61 |
| [`std.bytes.decodeUtf16Z`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-decodeutf16z-function-decodeutf16z-b-std-bytes-ml-1507867896) | `std/bytes.ml:405` | 3 | 1 | 1 | 0 | 0 | 36 | 78.56 |
| [`std.bytes.decodeUtf8`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-decodeutf8-function-decodeutf8-b-std-bytes-ml-1587911928) | `std/bytes.ml:378` | 3 | 1 | 1 | 0 | 0 | 36 | 78.56 |
| [`std.bytes.decodeUtf8OrError`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-decodeutf8orerror-function-decodeutf8orerror-b-std-bytes-ml-396718180) | `std/bytes.ml:384` | 10 | 6 | 3 | 2 | 1 | 194.49 | 61.76 |
| [`std.bytes.decodeUtf8Z`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-decodeutf8z-function-decodeutf8z-b-std-bytes-ml-913051038) | `std/bytes.ml:398` | 3 | 1 | 1 | 0 | 0 | 36 | 78.56 |
| [`std.bytes.endsWith`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-endswith-function-endswith-b-suffix-std-bytes-ml-1215280649) | `std/bytes.ml:245` | 9 | 5 | 3 | 2 | 1 | 160 | 63.35 |
| [`std.bytes.equals`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-equals-function-equals-a-b-std-bytes-ml-1472927903) | `std/bytes.ml:146` | 9 | 5 | 3 | 2 | 1 | 148 | 63.58 |
| [`std.bytes.fill`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-fill-function-fill-b-value-std-bytes-ml-1020966655) | `std/bytes.ml:213` | 13 | 8 | 4 | 3 | 1 | 241.58 | 58.48 |
| [`std.bytes.fromHex`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-fromhex-function-fromhex-s-std-bytes-ml-510091409) | `std/bytes.ml:358` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.bytes.fromHexOrError`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-fromhexorerror-function-fromhexorerror-s-std-bytes-ml-2035014311) | `std/bytes.ml:364` | 10 | 6 | 3 | 2 | 1 | 209.59 | 61.53 |
| [`std.bytes.indexOf`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-indexof-function-indexof-hay-needle-start-std-bytes-ml-154105993) | `std/bytes.ml:311` | 12 | 7 | 4 | 3 | 1 | 216.64 | 59.57 |
| [`std.bytes.lastIndexOf`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-lastindexof-function-lastindexof-hay-needle-std-bytes-ml-26887577) | `std/bytes.ml:327` | 9 | 5 | 3 | 2 | 1 | 148.46 | 63.58 |
| [`std.bytes.readF32BE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-readf32be-function-readf32be-b-off-std-bytes-ml-152115359) | `std/bytes.ml:970` | 15 | 10 | 4 | 3 | 1 | 384.59 | 55.71 |
| [`std.bytes.readF32LE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-readf32le-function-readf32le-b-off-std-bytes-ml-330561459) | `std/bytes.ml:952` | 14 | 9 | 4 | 3 | 1 | 342.35 | 56.71 |
| [`std.bytes.readF64BE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-readf64be-function-readf64be-b-off-std-bytes-ml-4550293) | `std/bytes.ml:1008` | 15 | 10 | 4 | 3 | 1 | 384.59 | 55.71 |
| [`std.bytes.readF64LE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-readf64le-function-readf64le-b-off-std-bytes-ml-413677381) | `std/bytes.ml:990` | 14 | 9 | 4 | 3 | 1 | 342.35 | 56.71 |
| [`std.bytes.readI64BE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-readi64be-function-readi64be-b-off-std-bytes-ml-1392030531) | `std/bytes.ml:825` | 3 | 1 | 1 | 0 | 0 | 65.73 | 76.73 |
| [`std.bytes.readI64LE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-readi64le-function-readi64le-b-off-std-bytes-ml-648651995) | `std/bytes.ml:818` | 3 | 1 | 1 | 0 | 0 | 65.73 | 76.73 |
| [`std.bytes.readU16BE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-readu16be-function-readu16be-b-off-std-bytes-ml-388570013) | `std/bytes.ml:560` | 15 | 10 | 4 | 3 | 1 | 368.02 | 55.84 |
| [`std.bytes.readU16LE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-readu16le-function-readu16le-b-off-std-bytes-ml-827175377) | `std/bytes.ml:541` | 15 | 10 | 4 | 3 | 1 | 368.02 | 55.84 |
| [`std.bytes.readU32BE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-readu32be-function-readu32be-b-off-std-bytes-ml-157086745) | `std/bytes.ml:656` | 17 | 12 | 4 | 3 | 1 | 553.18 | 53.42 |
| [`std.bytes.readU32LE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-readu32le-function-readu32le-b-off-std-bytes-ml-1814407613) | `std/bytes.ml:635` | 17 | 12 | 4 | 3 | 1 | 553.18 | 53.42 |
| [`std.bytes.readU64BE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-readu64be-function-readu64be-b-off-std-bytes-ml-2076270939) | `std/bytes.ml:734` | 3 | 1 | 1 | 0 | 0 | 65.73 | 76.73 |
| [`std.bytes.readU64LE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-readu64le-function-readu64le-b-off-std-bytes-ml-1593793643) | `std/bytes.ml:727` | 3 | 1 | 1 | 0 | 0 | 65.73 | 76.73 |
| [`std.bytes.readU64Parts`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-readu64parts-function-readu64parts-b-off-std-bytes-ml-677021859) | `std/bytes.ml:678` | 11 | 7 | 3 | 2 | 1 | 245.27 | 60.15 |
| [`std.bytes.readU64PartsBE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-readu64partsbe-function-readu64partsbe-b-off-std-bytes-ml-1112980435) | `std/bytes.ml:694` | 11 | 7 | 3 | 2 | 1 | 245.27 | 60.15 |
| [`std.bytes.readU8`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-readu8-function-readu8-b-off-std-bytes-ml-1101136119) | `std/bytes.ml:472` | 13 | 8 | 4 | 3 | 1 | 253.32 | 58.33 |
| [`std.bytes.startsWith`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-startswith-function-startswith-b-prefix-std-bytes-ml-913248740) | `std/bytes.ml:232` | 9 | 5 | 3 | 2 | 1 | 160 | 63.35 |
| [`std.bytes.sub`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-sub-function-sub-b-offset-length-std-bytes-ml-46179299) | `std/bytes.ml:77` | 12 | 7 | 4 | 3 | 1 | 216.64 | 59.57 |
| [`std.bytes.subOrError`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-suborerror-function-suborerror-b-offset-length-std-bytes-ml-710702291) | `std/bytes.ml:95` | 30 | 20 | 10 | 9 | 1 | 754.81 | 46.28 |
| [`std.bytes.toHex`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-tohex-function-tohex-b-std-bytes-ml-835666772) | `std/bytes.ml:352` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.bytes.writeF32BE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-writef32be-function-writef32be-b-off-value-std-bytes-ml-1357732686) | `std/bytes.ml:1052` | 19 | 13 | 5 | 4 | 1 | 515.24 | 52.44 |
| [`std.bytes.writeF32LE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-writef32le-function-writef32le-b-off-value-std-bytes-ml-648840358) | `std/bytes.ml:1029` | 18 | 12 | 5 | 4 | 1 | 446.53 | 53.39 |
| [`std.bytes.writeF64BE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-writef64be-function-writef64be-b-off-value-std-bytes-ml-1374522374) | `std/bytes.ml:1100` | 19 | 13 | 5 | 4 | 1 | 515.24 | 52.44 |
| [`std.bytes.writeF64LE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-writef64le-function-writef64le-b-off-value-std-bytes-ml-435777982) | `std/bytes.ml:1077` | 18 | 12 | 5 | 4 | 1 | 446.53 | 53.39 |
| [`std.bytes.writeI64BE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-writei64be-function-writei64be-b-off-value-std-bytes-ml-1655328366) | `std/bytes.ml:873` | 3 | 1 | 1 | 0 | 0 | 69.19 | 76.57 |
| [`std.bytes.writeI64LE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-writei64le-function-writei64le-b-off-value-std-bytes-ml-978544050) | `std/bytes.ml:865` | 3 | 1 | 1 | 0 | 0 | 69.19 | 76.57 |
| [`std.bytes.writeU16BE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-writeu16be-function-writeu16be-b-off-value-std-bytes-ml-1415343010) | `std/bytes.ml:516` | 21 | 14 | 7 | 6 | 1 | 523.19 | 51.18 |
| [`std.bytes.writeU16LE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-writeu16le-function-writeu16le-b-off-value-std-bytes-ml-623641502) | `std/bytes.ml:490` | 21 | 14 | 7 | 6 | 1 | 523.19 | 51.18 |
| [`std.bytes.writeU32BE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-writeu32be-function-writeu32be-b-off-value-std-bytes-ml-560161774) | `std/bytes.ml:608` | 23 | 16 | 7 | 6 | 1 | 687.1 | 49.49 |
| [`std.bytes.writeU32LE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-writeu32le-function-writeu32le-b-off-value-std-bytes-ml-720189578) | `std/bytes.ml:580` | 23 | 16 | 7 | 6 | 1 | 687.1 | 49.49 |
| [`std.bytes.writeU64BE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-writeu64be-function-writeu64be-b-off-value-std-bytes-ml-268467430) | `std/bytes.ml:806` | 7 | 4 | 2 | 1 | 1 | 203.56 | 65.13 |
| [`std.bytes.writeU64LE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-writeu64le-function-writeu64le-b-off-value-std-bytes-ml-63629626) | `std/bytes.ml:794` | 7 | 4 | 2 | 1 | 1 | 203.56 | 65.13 |
| [`std.bytes.writeU64Parts`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-writeu64parts-function-writeu64parts-b-off-low-high-std-bytes-ml-160663561) | `std/bytes.ml:765` | 9 | 5 | 3 | 2 | 1 | 199.65 | 62.67 |
| [`std.bytes.writeU64PartsBE`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-writeu64partsbe-function-writeu64partsbe-b-off-low-high-std-bytes-ml-1459551155) | `std/bytes.ml:780` | 9 | 5 | 3 | 2 | 1 | 199.65 | 62.67 |
| [`std.bytes.writeU8`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-writeu8-function-writeu8-b-off-value-std-bytes-ml-1748622230) | `std/bytes.ml:448` | 20 | 13 | 7 | 6 | 1 | 435.97 | 52.2 |
| [`std.bytes.xor`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-xor-function-xor-a-b-std-bytes-ml-2027129921) | `std/bytes.ml:1123` | 32 | 15 | 6 | 5 | 1 | 1065.39 | 45.16 |
| [`std.bytes.xorInPlace`](File-std-bytes-ml-1351945333.md#function-function-std-bytes-xorinplace-function-xorinplace-a-b-std-bytes-ml-1831427983) | `std/bytes.ml:1162` | 31 | 14 | 6 | 5 | 1 | 1002.39 | 45.65 |
| [`std.checksum.crc32.compute`](File-std-checksum-crc32-ml-1964480723.md#function-function-std-checksum-crc32-compute-function-compute-buffer-std-checksum-crc32-ml-1928954823) | `std/checksum/crc32.ml:28` | 4 | 3 | 2 | 1 | 1 | 128 | 71.84 |
| [`std.checksum.crc32.computeRange`](File-std-checksum-crc32-ml-1964480723.md#function-function-std-checksum-crc32-computerange-function-computerange-buffer-offset-length-std-checksum-crc32-ml-443299340) | `std/checksum/crc32.ml:37` | 4 | 3 | 2 | 1 | 1 | 134.89 | 71.68 |
| [`std.checksum.crc32.update`](File-std-checksum-crc32-ml-1964480723.md#function-function-std-checksum-crc32-update-function-update-previous-buffer-offset-length-std-checksum-crc32-ml-1170152687) | `std/checksum/crc32.ml:47` | 4 | 3 | 2 | 1 | 1 | 143.06 | 71.5 |
| [`std.checksum.crc32.verify`](File-std-checksum-crc32-ml-1964480723.md#function-function-std-checksum-crc32-verify-function-verify-buffer-expected-std-checksum-crc32-ml-1834539753) | `std/checksum/crc32.ml:55` | 5 | 4 | 3 | 2 | 1 | 164.23 | 68.84 |
| [`std.checksum.crc32.verifyRange`](File-std-checksum-crc32-ml-1964480723.md#function-function-std-checksum-crc32-verifyrange-function-verifyrange-buffer-offset-length-expected-std-checksum-crc32-ml-384566048) | `std/checksum/crc32.ml:66` | 5 | 4 | 3 | 2 | 1 | 205.13 | 68.16 |
| [`std.checksum.crc32c.compute`](File-std-checksum-crc32c-ml-144026660.md#function-function-std-checksum-crc32c-compute-function-compute-buffer-std-checksum-crc32c-ml-2124890769) | `std/checksum/crc32c.ml:28` | 4 | 3 | 2 | 1 | 1 | 128 | 71.84 |
| [`std.checksum.crc32c.computeRange`](File-std-checksum-crc32c-ml-144026660.md#function-function-std-checksum-crc32c-computerange-function-computerange-buffer-offset-length-std-checksum-crc32c-ml-1768014220) | `std/checksum/crc32c.ml:37` | 4 | 3 | 2 | 1 | 1 | 134.89 | 71.68 |
| [`std.checksum.crc32c.update`](File-std-checksum-crc32c-ml-144026660.md#function-function-std-checksum-crc32c-update-function-update-previous-buffer-offset-length-std-checksum-crc32c-ml-1039557397) | `std/checksum/crc32c.ml:47` | 4 | 3 | 2 | 1 | 1 | 143.06 | 71.5 |
| [`std.checksum.crc32c.verify`](File-std-checksum-crc32c-ml-144026660.md#function-function-std-checksum-crc32c-verify-function-verify-buffer-expected-std-checksum-crc32c-ml-766353659) | `std/checksum/crc32c.ml:55` | 5 | 4 | 3 | 2 | 1 | 164.23 | 68.84 |
| [`std.checksum.crc32c.verifyRange`](File-std-checksum-crc32c-ml-144026660.md#function-function-std-checksum-crc32c-verifyrange-function-verifyrange-buffer-offset-length-expected-std-checksum-crc32c-ml-434060604) | `std/checksum/crc32c.ml:66` | 5 | 4 | 3 | 2 | 1 | 205.13 | 68.16 |
| [`std.cli.Arguments.all`](Type-std-cli-arguments-1319334028.md#method-method-std-cli-arguments-all-function-all-name-std-cli-ml-388971580) | `std/cli.ml:43` | 5 | 4 | 2 | 1 | 1 | 168.56 | 68.89 |
| [`std.cli.Arguments.get`](Type-std-cli-arguments-1319334028.md#method-method-std-cli-arguments-get-function-get-name-std-cli-ml-584844502) | `std/cli.ml:35` | 5 | 4 | 2 | 1 | 1 | 186.91 | 68.58 |
| [`std.cli.Arguments.has`](Type-std-cli-arguments-1319334028.md#method-method-std-cli-arguments-has-function-has-name-std-cli-ml-1283001670) | `std/cli.ml:31` | 1 | 1 | 1 | 0 | 0 | 53.15 | 87.78 |
| [`std.cli.parse`](File-std-cli-ml-603197838.md#function-function-std-cli-parse-function-parse-argv-options-std-cli-ml-71244048) | `std/cli.ml:61` | 75 | 69 | 41 | 86 | 6 | 4583.13 | 27.95 |
| [`std.compress.compact`](File-std-compress-ml-2059288806.md#function-function-std-compress-compact-function-compact-input-std-compress-ml-2062070970) | `std/compress.ml:96` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.compress.compress`](File-std-compress-ml-2059288806.md#function-function-std-compress-compress-function-compress-input-mode-std-compress-ml-2059640593) | `std/compress.ml:48` | 37 | 36 | 14 | 20 | 3 | 1728.46 | 41.24 |
| [`std.compress.decodedSize`](File-std-compress-ml-2059288806.md#function-function-std-compress-decodedsize-function-decodedsize-container-std-compress-ml-1171283667) | `std/compress.ml:103` | 17 | 12 | 14 | 13 | 1 | 865.67 | 50.71 |
| [`std.compress.decompress`](File-std-compress-ml-2059288806.md#function-function-std-compress-decompress-function-decompress-container-maxoutputbytes-std-compress-ml-2025164771) | `std/compress.ml:125` | 26 | 22 | 10 | 12 | 2 | 1049.4 | 46.64 |
| [`std.compress.deflate.decode`](File-std-compress-deflate-ml-1543531770.md#function-function-std-compress-deflate-decode-function-decode-data-maximumbytes-std-compress-deflate-ml-412733632) | `std/compress/deflate.ml:368` | 6 | 6 | 3 | 2 | 1 | 280.54 | 65.48 |
| [`std.compress.deflate.encode`](File-std-compress-deflate-ml-1543531770.md#function-function-std-compress-deflate-encode-function-encode-data-std-compress-deflate-ml-1755776379) | `std/compress/deflate.ml:457` | 41 | 39 | 20 | 26 | 3 | 2379.95 | 38.49 |
| [`std.compress.deflate.encodeStored`](File-std-compress-deflate-ml-1543531770.md#function-function-std-compress-deflate-encodestored-function-encodestored-data-std-compress-deflate-ml-80192891) | `std/compress/deflate.ml:377` | 21 | 24 | 9 | 11 | 2 | 1055.57 | 48.78 |
| [`std.compress.fast`](File-std-compress-ml-2059288806.md#function-function-std-compress-fast-function-fast-input-std-compress-ml-1661306628) | `std/compress.ml:90` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.compress.gzip.decode`](File-std-compress-gzip-ml-202511179.md#function-function-std-compress-gzip-decode-function-decode-data-maximumbytes-std-compress-gzip-ml-1080561566) | `std/compress/gzip.ml:45` | 31 | 34 | 17 | 23 | 2 | 2028.03 | 42.02 |
| [`std.compress.gzip.encode`](File-std-compress-gzip-ml-202511179.md#function-function-std-compress-gzip-encode-function-encode-data-std-compress-gzip-ml-1886968119) | `std/compress/gzip.ml:87` | 5 | 4 | 2 | 1 | 1 | 157.17 | 69.1 |
| [`std.compress.gzip.encodeStored`](File-std-compress-gzip-ml-202511179.md#function-function-std-compress-gzip-encodestored-function-encodestored-data-std-compress-gzip-ml-635791223) | `std/compress/gzip.ml:79` | 5 | 4 | 2 | 1 | 1 | 157.17 | 69.1 |
| [`std.compress.lz4.decode`](File-std-compress-lz4-ml-637795625.md#function-function-std-compress-lz4-decode-function-decode-block-expectedsize-std-compress-lz4-ml-2051485663) | `std/compress/lz4.ml:166` | 4 | 3 | 2 | 1 | 1 | 172.88 | 70.93 |
| [`std.compress.lz4.encode`](File-std-compress-lz4-ml-637795625.md#function-function-std-compress-lz4-encode-function-encode-input-std-compress-lz4-ml-1350653011) | `std/compress/lz4.ml:78` | 77 | 63 | 22 | 33 | 3 | 4041.59 | 30.64 |
| [`std.compress.rle.decode`](File-std-compress-rle-ml-92459872.md#function-function-std-compress-rle-decode-function-decode-block-expectedsize-std-compress-rle-ml-706272421) | `std/compress/rle.ml:91` | 4 | 3 | 2 | 1 | 1 | 172.88 | 70.93 |
| [`std.compress.rle.encode`](File-std-compress-rle-ml-92459872.md#function-function-std-compress-rle-encode-function-encode-input-std-compress-rle-ml-834631269) | `std/compress/rle.ml:56` | 31 | 28 | 9 | 14 | 4 | 1281.97 | 44.5 |
| [`std.compress.zip.Archive.read`](Type-std-compress-zip-archive-537399781.md#method-method-std-compress-zip-archive-read-function-read-index-maximumbytes-std-compress-zip-ml-736060409) | `std/compress/zip.ml:40` | 28 | 33 | 22 | 24 | 2 | 2445.02 | 41.75 |
| [`std.compress.zip.open`](File-std-compress-zip-ml-1357930046.md#function-function-std-compress-zip-open-function-open-data-std-compress-zip-ml-909615567) | `std/compress/zip.ml:85` | 39 | 45 | 26 | 32 | 2 | 3323.83 | 37.14 |
| [`std.compress.zlib.decode`](File-std-compress-zlib-ml-2026944028.md#function-function-std-compress-zlib-decode-function-decode-data-maximumbytes-std-compress-zlib-ml-1159122592) | `std/compress/zlib.ml:11` | 15 | 17 | 9 | 8 | 1 | 1172.41 | 51.64 |
| [`std.compress.zlib.encode`](File-std-compress-zlib-ml-2026944028.md#function-function-std-compress-zlib-encode-function-encode-data-std-compress-zlib-ml-1331406717) | `std/compress/zlib.ml:37` | 5 | 4 | 2 | 1 | 1 | 157.17 | 69.1 |
| [`std.compress.zlib.encodeStored`](File-std-compress-zlib-ml-2026944028.md#function-function-std-compress-zlib-encodestored-function-encodestored-data-std-compress-zlib-ml-1194346797) | `std/compress/zlib.ml:29` | 5 | 4 | 2 | 1 | 1 | 157.17 | 69.1 |
| [`std.concurrent.cancellation.CancellationToken.check`](Type-std-concurrent-cancellation-cancellationtoken-2126484772.md#method-method-std-concurrent-cancellation-cancellationtoken-check-function-check-std-concurrent-cancellation-ml-163271096) | `std/concurrent/cancellation.ml:40` | 6 | 3 | 2 | 1 | 1 | 96 | 68.88 |
| [`std.concurrent.cancellation.CancellationToken.Check`](Type-std-concurrent-cancellation-cancellationtoken-2126484772.md#method-method-std-concurrent-cancellation-cancellationtoken-check-function-check-std-concurrent-cancellation-ml-459292792) | `std/concurrent/cancellation.ml:55` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.cancellation.CancellationToken.isCancellationRequested`](Type-std-concurrent-cancellation-cancellationtoken-2126484772.md#method-method-std-concurrent-cancellation-cancellationtoken-iscancellationrequested-function-iscancellationrequested-std-concurrent-cancellation-ml-1369244462) | `std/concurrent/cancellation.ml:21` | 4 | 3 | 2 | 1 | 1 | 109.39 | 72.32 |
| [`std.concurrent.cancellation.CancellationToken.IsCancellationRequested`](Type-std-concurrent-cancellation-cancellationtoken-2126484772.md#method-method-std-concurrent-cancellation-cancellationtoken-iscancellationrequested-function-iscancellationrequested-std-concurrent-cancellation-ml-427321518) | `std/concurrent/cancellation.ml:48` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.cancellation.CancellationToken.wait`](Type-std-concurrent-cancellation-cancellationtoken-2126484772.md#method-method-std-concurrent-cancellation-cancellationtoken-wait-function-wait-std-concurrent-cancellation-ml-173979236) | `std/concurrent/cancellation.ml:27` | 4 | 3 | 2 | 1 | 1 | 109.39 | 72.32 |
| [`std.concurrent.cancellation.CancellationToken.Wait`](Type-std-concurrent-cancellation-cancellationtoken-2126484772.md#method-method-std-concurrent-cancellation-cancellationtoken-wait-function-wait-std-concurrent-cancellation-ml-1185604580) | `std/concurrent/cancellation.ml:50` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.cancellation.CancellationToken.waitFor`](Type-std-concurrent-cancellation-cancellationtoken-2126484772.md#method-method-std-concurrent-cancellation-cancellationtoken-waitfor-function-waitfor-milliseconds-std-concurrent-cancellation-ml-192213066) | `std/concurrent/cancellation.ml:34` | 4 | 3 | 2 | 1 | 1 | 120 | 72.04 |
| [`std.concurrent.cancellation.CancellationToken.WaitFor`](Type-std-concurrent-cancellation-cancellationtoken-2126484772.md#method-method-std-concurrent-cancellation-cancellationtoken-waitfor-function-waitfor-milliseconds-std-concurrent-cancellation-ml-944284170) | `std/concurrent/cancellation.ml:53` | 1 | 1 | 1 | 0 | 0 | 46.51 | 88.19 |
| [`std.concurrent.cancellation.CancellationTokenSource.Cancel`](Type-std-concurrent-cancellation-cancellationtokensource-1458442689.md#method-method-std-concurrent-cancellation-cancellationtokensource-cancel-function-cancel-std-concurrent-cancellation-ml-462585941) | `std/concurrent/cancellation.ml:137` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.cancellation.CancellationTokenSource.cancel`](Type-std-concurrent-cancellation-cancellationtokensource-1458442689.md#method-method-std-concurrent-cancellation-cancellationtokensource-cancel-function-cancel-std-concurrent-cancellation-ml-1744828821) | `std/concurrent/cancellation.ml:85` | 11 | 9 | 4 | 3 | 1 | 284.98 | 59.56 |
| [`std.concurrent.cancellation.CancellationTokenSource.close`](Type-std-concurrent-cancellation-cancellationtokensource-1458442689.md#method-method-std-concurrent-cancellation-cancellationtokensource-close-function-close-std-concurrent-cancellation-ml-2069306449) | `std/concurrent/cancellation.ml:121` | 12 | 10 | 3 | 2 | 1 | 312.16 | 58.59 |
| [`std.concurrent.cancellation.CancellationTokenSource.Dispose`](Type-std-concurrent-cancellation-cancellationtokensource-1458442689.md#method-method-std-concurrent-cancellation-cancellationtokensource-dispose-function-dispose-std-concurrent-cancellation-ml-1933081907) | `std/concurrent/cancellation.ml:141` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.cancellation.CancellationTokenSource.isCancellationRequested`](Type-std-concurrent-cancellation-cancellationtokensource-1458442689.md#method-method-std-concurrent-cancellation-cancellationtokensource-iscancellationrequested-function-iscancellationrequested-std-concurrent-cancellation-ml-1684155959) | `std/concurrent/cancellation.ml:100` | 6 | 5 | 2 | 1 | 1 | 141.78 | 67.69 |
| [`std.concurrent.cancellation.CancellationTokenSource.IsCancellationRequested`](Type-std-concurrent-cancellation-cancellationtokensource-1458442689.md#method-method-std-concurrent-cancellation-cancellationtokensource-iscancellationrequested-function-iscancellationrequested-std-concurrent-cancellation-ml-1851143927) | `std/concurrent/cancellation.ml:139` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.cancellation.CancellationTokenSource.new`](Type-std-concurrent-cancellation-cancellationtokensource-1458442689.md#static_method-static-method-std-concurrent-cancellation-cancellationtokensource-new-static-function-new-std-concurrent-cancellation-ml-177292884) | `std/concurrent/cancellation.ml:70` | 8 | 1 | 1 | 0 | 0 | 128.93 | 65.39 |
| [`std.concurrent.cancellation.CancellationTokenSource.Token`](Type-std-concurrent-cancellation-cancellationtokensource-1458442689.md#method-method-std-concurrent-cancellation-cancellationtokensource-token-function-token-std-concurrent-cancellation-ml-1903566395) | `std/concurrent/cancellation.ml:135` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.cancellation.CancellationTokenSource.token`](Type-std-concurrent-cancellation-cancellationtokensource-1458442689.md#method-method-std-concurrent-cancellation-cancellationtokensource-token-function-token-std-concurrent-cancellation-ml-198279739) | `std/concurrent/cancellation.ml:80` | 3 | 1 | 1 | 0 | 0 | 33 | 78.82 |
| [`std.concurrent.cancellation.CancellationTokenSource.wait`](Type-std-concurrent-cancellation-cancellationtokensource-1458442689.md#method-method-std-concurrent-cancellation-cancellationtokensource-wait-function-wait-std-concurrent-cancellation-ml-1133919633) | `std/concurrent/cancellation.ml:108` | 4 | 3 | 2 | 1 | 1 | 85.11 | 73.08 |
| [`std.concurrent.cancellation.CancellationTokenSource.waitFor`](Type-std-concurrent-cancellation-cancellationtokensource-1458442689.md#method-method-std-concurrent-cancellation-cancellationtokensource-waitfor-function-waitfor-milliseconds-std-concurrent-cancellation-ml-427995255) | `std/concurrent/cancellation.ml:115` | 4 | 3 | 2 | 1 | 1 | 95.18 | 72.74 |
| [`std.concurrent.channel.BoundedQueue.countValue`](Type-std-concurrent-channel-boundedqueue-1937801506.md#method-method-std-concurrent-channel-boundedqueue-countvalue-function-countvalue-std-concurrent-channel-ml-503180078) | `std/concurrent/channel.ml:121` | 6 | 5 | 2 | 1 | 1 | 141.78 | 67.69 |
| [`std.concurrent.channel.BoundedQueue.dispose`](Type-std-concurrent-channel-boundedqueue-1937801506.md#method-method-std-concurrent-channel-boundedqueue-dispose-function-dispose-std-concurrent-channel-ml-1470048932) | `std/concurrent/channel.ml:145` | 11 | 10 | 4 | 3 | 1 | 513.83 | 57.76 |
| [`std.concurrent.channel.BoundedQueue.isSealed`](Type-std-concurrent-channel-boundedqueue-1937801506.md#method-method-std-concurrent-channel-boundedqueue-issealed-function-issealed-std-concurrent-channel-ml-1579367774) | `std/concurrent/channel.ml:129` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.concurrent.channel.BoundedQueue.new`](Type-std-concurrent-channel-boundedqueue-1937801506.md#static_method-static-method-std-concurrent-channel-boundedqueue-new-static-function-new-capacity-std-concurrent-channel-ml-1067955915) | `std/concurrent/channel.ml:55` | 17 | 1 | 1 | 0 | 0 | 416.3 | 54.68 |
| [`std.concurrent.channel.BoundedQueue.seal`](Type-std-concurrent-channel-boundedqueue-1937801506.md#method-method-std-concurrent-channel-boundedqueue-seal-function-seal-std-concurrent-channel-ml-1060330214) | `std/concurrent/channel.ml:134` | 9 | 10 | 4 | 3 | 1 | 357.58 | 60.77 |
| [`std.concurrent.channel.BoundedQueue.tryPut`](Type-std-concurrent-channel-boundedqueue-1937801506.md#method-method-std-concurrent-channel-boundedqueue-tryput-function-tryput-value-std-concurrent-channel-ml-1780235547) | `std/concurrent/channel.ml:75` | 24 | 24 | 8 | 7 | 1 | 1124.64 | 47.45 |
| [`std.concurrent.channel.BoundedQueue.tryTake`](Type-std-concurrent-channel-boundedqueue-1937801506.md#method-method-std-concurrent-channel-boundedqueue-trytake-function-trytake-std-concurrent-channel-ml-1966288618) | `std/concurrent/channel.ml:101` | 17 | 21 | 7 | 6 | 1 | 1048.94 | 51.07 |
| [`std.concurrent.channel.Channel.close`](Type-std-concurrent-channel-channel-21011237.md#method-method-std-concurrent-channel-channel-close-function-close-std-concurrent-channel-ml-113930469) | `std/concurrent/channel.ml:231` | 4 | 3 | 2 | 1 | 1 | 87.57 | 73 |
| [`std.concurrent.channel.Channel.Count`](Type-std-concurrent-channel-channel-21011237.md#method-method-std-concurrent-channel-channel-count-function-count-std-concurrent-channel-ml-1978801295) | `std/concurrent/channel.ml:262` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.channel.Channel.countValue`](Type-std-concurrent-channel-channel-21011237.md#method-method-std-concurrent-channel-channel-countvalue-function-countvalue-std-concurrent-channel-ml-423376045) | `std/concurrent/channel.ml:226` | 4 | 3 | 2 | 1 | 1 | 85.11 | 73.08 |
| [`std.concurrent.channel.Channel.dispose`](Type-std-concurrent-channel-channel-21011237.md#method-method-std-concurrent-channel-channel-dispose-function-dispose-std-concurrent-channel-ml-738798171) | `std/concurrent/channel.ml:237` | 6 | 6 | 3 | 2 | 1 | 144 | 67.51 |
| [`std.concurrent.channel.Channel.Dispose`](Type-std-concurrent-channel-channel-21011237.md#method-method-std-concurrent-channel-channel-dispose-function-dispose-std-concurrent-channel-ml-894779547) | `std/concurrent/channel.ml:264` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.channel.Channel.new`](Type-std-concurrent-channel-channel-21011237.md#static_method-static-method-std-concurrent-channel-channel-new-static-function-new-capacity-std-concurrent-channel-ml-477572384) | `std/concurrent/channel.ml:167` | 6 | 3 | 3 | 2 | 1 | 187.98 | 66.7 |
| [`std.concurrent.channel.Channel.receive`](Type-std-concurrent-channel-channel-21011237.md#method-method-std-concurrent-channel-channel-receive-function-receive-std-concurrent-channel-ml-1619698643) | `std/concurrent/channel.ml:222` | 1 | 1 | 1 | 0 | 0 | 48.43 | 88.07 |
| [`std.concurrent.channel.Channel.Receive`](Type-std-concurrent-channel-channel-21011237.md#method-method-std-concurrent-channel-channel-receive-function-receive-std-concurrent-channel-ml-234908883) | `std/concurrent/channel.ml:255` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.channel.Channel.receiveFor`](Type-std-concurrent-channel-channel-21011237.md#method-method-std-concurrent-channel-channel-receivefor-function-receivefor-milliseconds-std-concurrent-channel-ml-983386375) | `std/concurrent/channel.ml:203` | 17 | 18 | 12 | 16 | 3 | 840.75 | 51.07 |
| [`std.concurrent.channel.Channel.ReceiveFor`](Type-std-concurrent-channel-channel-21011237.md#method-method-std-concurrent-channel-channel-receivefor-function-receivefor-milliseconds-std-concurrent-channel-ml-141724103) | `std/concurrent/channel.ml:258` | 1 | 1 | 1 | 0 | 0 | 46.51 | 88.19 |
| [`std.concurrent.channel.Channel.send`](Type-std-concurrent-channel-channel-21011237.md#method-method-std-concurrent-channel-channel-send-function-send-value-std-concurrent-channel-ml-1435514270) | `std/concurrent/channel.ml:196` | 1 | 1 | 1 | 0 | 0 | 62.91 | 87.27 |
| [`std.concurrent.channel.Channel.Send`](Type-std-concurrent-channel-channel-21011237.md#method-method-std-concurrent-channel-channel-send-function-send-value-std-concurrent-channel-ml-867878686) | `std/concurrent/channel.ml:246` | 1 | 1 | 1 | 0 | 0 | 46.51 | 88.19 |
| [`std.concurrent.channel.Channel.sendFor`](Type-std-concurrent-channel-channel-21011237.md#method-method-std-concurrent-channel-channel-sendfor-function-sendfor-value-milliseconds-std-concurrent-channel-ml-388594722) | `std/concurrent/channel.ml:177` | 16 | 17 | 12 | 16 | 3 | 760.77 | 51.94 |
| [`std.concurrent.channel.Channel.SendFor`](Type-std-concurrent-channel-channel-21011237.md#method-method-std-concurrent-channel-channel-sendfor-function-sendfor-value-milliseconds-std-concurrent-channel-ml-564623202) | `std/concurrent/channel.ml:250` | 1 | 1 | 1 | 0 | 0 | 64.53 | 87.19 |
| [`std.concurrent.channel.Channel.tryReceive`](Type-std-concurrent-channel-channel-21011237.md#method-method-std-concurrent-channel-channel-tryreceive-function-tryreceive-std-concurrent-channel-ml-2005260969) | `std/concurrent/channel.ml:224` | 1 | 1 | 1 | 0 | 0 | 43.19 | 88.41 |
| [`std.concurrent.channel.Channel.TryReceive`](Type-std-concurrent-channel-channel-21011237.md#method-method-std-concurrent-channel-channel-tryreceive-function-tryreceive-std-concurrent-channel-ml-1599168617) | `std/concurrent/channel.ml:260` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.channel.Channel.trySend`](Type-std-concurrent-channel-channel-21011237.md#method-method-std-concurrent-channel-channel-trysend-function-trysend-value-std-concurrent-channel-ml-416491496) | `std/concurrent/channel.ml:199` | 1 | 1 | 1 | 0 | 0 | 57.36 | 87.55 |
| [`std.concurrent.channel.Channel.TrySend`](Type-std-concurrent-channel-channel-21011237.md#method-method-std-concurrent-channel-channel-trysend-function-trysend-value-std-concurrent-channel-ml-121058408) | `std/concurrent/channel.ml:253` | 1 | 1 | 1 | 0 | 0 | 46.51 | 88.19 |
| [`std.concurrent.shared_value.allocate`](File-std-concurrent-shared-value-ml-2112657235.md#function-function-std-concurrent-shared-value-allocate-function-allocate-size-std-concurrent-shared-value-ml-634200546) | `std/concurrent/shared_value.ml:73` | 4 | 3 | 3 | 2 | 1 | 146.95 | 71.29 |
| [`std.concurrent.shared_value.clearRecordAt`](File-std-concurrent-shared-value-ml-2112657235.md#function-function-std-concurrent-shared-value-clearrecordat-function-clearrecordat-address-std-concurrent-shared-value-ml-353588477) | `std/concurrent/shared_value.ml:211` | 4 | 2 | 1 | 0 | 0 | 85.11 | 73.22 |
| [`std.concurrent.shared_value.destroyAt`](File-std-concurrent-shared-value-ml-2112657235.md#function-function-std-concurrent-shared-value-destroyat-function-destroyat-address-std-concurrent-shared-value-ml-875610501) | `std/concurrent/shared_value.ml:244` | 8 | 5 | 4 | 3 | 1 | 229.25 | 63.24 |
| [`std.concurrent.shared_value.encode`](File-std-concurrent-shared-value-ml-2112657235.md#function-function-std-concurrent-shared-value-encode-function-encode-value-std-concurrent-shared-value-ml-914447698) | `std/concurrent/shared_value.ml:155` | 25 | 24 | 9 | 11 | 2 | 942.93 | 47.47 |
| [`std.concurrent.shared_value.free`](File-std-concurrent-shared-value-ml-2112657235.md#function-function-std-concurrent-shared-value-free-function-free-address-std-concurrent-shared-value-ml-384067739) | `std/concurrent/shared_value.ml:84` | 4 | 3 | 3 | 2 | 1 | 135.93 | 71.53 |
| [`std.concurrent.shared_value.isShareable`](File-std-concurrent-shared-value-ml-2112657235.md#function-function-std-concurrent-shared-value-isshareable-function-isshareable-value-std-concurrent-shared-value-ml-1922324316) | `std/concurrent/shared_value.ml:148` | 4 | 2 | 1 | 0 | 0 | 134.89 | 71.82 |
| [`std.concurrent.shared_value.move`](File-std-concurrent-shared-value-ml-2112657235.md#function-function-std-concurrent-shared-value-move-function-move-destination-source-count-std-concurrent-shared-value-ml-334062803) | `std/concurrent/shared_value.ml:98` | 5 | 4 | 2 | 1 | 1 | 120 | 69.93 |
| [`std.concurrent.shared_value.readAt`](File-std-concurrent-shared-value-ml-2112657235.md#function-function-std-concurrent-shared-value-readat-function-readat-address-std-concurrent-shared-value-ml-1679073383) | `std/concurrent/shared_value.ml:226` | 14 | 18 | 8 | 7 | 1 | 569.35 | 54.63 |
| [`std.concurrent.shared_value.readI64At`](File-std-concurrent-shared-value-ml-2112657235.md#function-function-std-concurrent-shared-value-readi64at-function-readi64at-address-std-concurrent-shared-value-ml-591429923) | `std/concurrent/shared_value.ml:140` | 5 | 3 | 1 | 0 | 0 | 132 | 69.77 |
| [`std.concurrent.shared_value.releaseEncoded`](File-std-concurrent-shared-value-ml-2112657235.md#function-function-std-concurrent-shared-value-releaseencoded-function-releaseencoded-encoded-std-concurrent-shared-value-ml-645091353) | `std/concurrent/shared_value.ml:185` | 8 | 6 | 6 | 5 | 1 | 304.23 | 62.11 |
| [`std.concurrent.shared_value.writeEncodedAt`](File-std-concurrent-shared-value-ml-2112657235.md#function-function-std-concurrent-shared-value-writeencodedat-function-writeencodedat-address-encoded-std-concurrent-shared-value-ml-1480224945) | `std/concurrent/shared_value.ml:197` | 11 | 8 | 4 | 3 | 1 | 435.99 | 58.26 |
| [`std.concurrent.shared_value.writeI64At`](File-std-concurrent-shared-value-ml-2112657235.md#function-function-std-concurrent-shared-value-writei64at-function-writei64at-address-value-std-concurrent-shared-value-ml-1649928982) | `std/concurrent/shared_value.ml:132` | 5 | 3 | 1 | 0 | 0 | 128.93 | 69.84 |
| [`std.concurrent.task.Future.Cancel`](Type-std-concurrent-task-future-1621495977.md#method-method-std-concurrent-task-future-cancel-function-cancel-std-concurrent-task-ml-1703225909) | `std/concurrent/task.ml:109` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.task.Future.cancel`](Type-std-concurrent-task-future-1621495977.md#method-method-std-concurrent-task-future-cancel-function-cancel-std-concurrent-task-ml-175448501) | `std/concurrent/task.ml:79` | 9 | 8 | 4 | 3 | 1 | 241.58 | 61.96 |
| [`std.concurrent.task.Future.close`](Type-std-concurrent-task-future-1621495977.md#method-method-std-concurrent-task-future-close-function-close-std-concurrent-task-ml-615943313) | `std/concurrent/task.ml:90` | 10 | 9 | 6 | 5 | 1 | 343.13 | 59.63 |
| [`std.concurrent.task.Future.Dispose`](Type-std-concurrent-task-future-1621495977.md#method-method-std-concurrent-task-future-dispose-function-dispose-std-concurrent-task-ml-667536055) | `std/concurrent/task.ml:111` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.task.Future.IsDone`](Type-std-concurrent-task-future-1621495977.md#method-method-std-concurrent-task-future-isdone-function-isdone-std-concurrent-task-ml-1810562205) | `std/concurrent/task.ml:107` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.task.Future.isDone`](Type-std-concurrent-task-future-1621495977.md#method-method-std-concurrent-task-future-isdone-function-isdone-std-concurrent-task-ml-1624872349) | `std/concurrent/task.ml:66` | 4 | 3 | 2 | 1 | 1 | 87.57 | 73 |
| [`std.concurrent.task.Future.result`](Type-std-concurrent-task-future-1621495977.md#method-method-std-concurrent-task-future-result-function-result-std-concurrent-task-ml-716603753) | `std/concurrent/task.ml:72` | 5 | 5 | 3 | 2 | 1 | 203.13 | 68.19 |
| [`std.concurrent.task.Future.status`](Type-std-concurrent-task-future-1621495977.md#method-method-std-concurrent-task-future-status-function-status-std-concurrent-task-ml-1165235189) | `std/concurrent/task.ml:60` | 4 | 3 | 2 | 1 | 1 | 87.57 | 73 |
| [`std.concurrent.task.Future.Wait`](Type-std-concurrent-task-future-1621495977.md#method-method-std-concurrent-task-future-wait-function-wait-std-concurrent-task-ml-850498977) | `std/concurrent/task.ml:102` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.task.Future.wait`](Type-std-concurrent-task-future-1621495977.md#method-method-std-concurrent-task-future-wait-function-wait-std-concurrent-task-ml-1188844321) | `std/concurrent/task.ml:47` | 4 | 3 | 2 | 1 | 1 | 87.57 | 73 |
| [`std.concurrent.task.Future.WaitFor`](Type-std-concurrent-task-future-1621495977.md#method-method-std-concurrent-task-future-waitfor-function-waitfor-milliseconds-std-concurrent-task-ml-1086060791) | `std/concurrent/task.ml:105` | 1 | 1 | 1 | 0 | 0 | 46.51 | 88.19 |
| [`std.concurrent.task.Future.waitFor`](Type-std-concurrent-task-future-1621495977.md#method-method-std-concurrent-task-future-waitfor-function-waitfor-milliseconds-std-concurrent-task-ml-1176137015) | `std/concurrent/task.ml:54` | 4 | 3 | 2 | 1 | 1 | 97.67 | 72.67 |
| [`std.concurrent.task.run`](File-std-concurrent-task-ml-139288457.md#function-function-std-concurrent-task-run-function-run-pool-callback-data-std-concurrent-task-ml-576679120) | `std/concurrent/task.ml:118` | 5 | 4 | 2 | 1 | 1 | 218.26 | 68.11 |
| [`std.concurrent.task.runCancellable`](File-std-concurrent-task-ml-139288457.md#function-function-std-concurrent-task-runcancellable-function-runcancellable-pool-callback-data-std-concurrent-task-ml-86407698) | `std/concurrent/task.ml:128` | 10 | 7 | 2 | 1 | 1 | 378.33 | 59.87 |
| [`std.concurrent.task.whenAll`](File-std-concurrent-task-ml-139288457.md#function-function-std-concurrent-task-whenall-function-whenall-futures-std-concurrent-task-ml-504238549) | `std/concurrent/task.ml:141` | 13 | 13 | 5 | 6 | 2 | 520.95 | 56 |
| [`std.concurrent.task.whenAny`](File-std-concurrent-task-ml-139288457.md#function-function-std-concurrent-task-whenany-function-whenany-futures-std-concurrent-task-ml-1373291439) | `std/concurrent/task.ml:197` | 3 | 1 | 1 | 0 | 0 | 51.89 | 77.45 |
| [`std.concurrent.task.whenAnyFor`](File-std-concurrent-task-ml-139288457.md#function-function-std-concurrent-task-whenanyfor-function-whenanyfor-futures-milliseconds-std-concurrent-task-ml-1029684509) | `std/concurrent/task.ml:158` | 35 | 36 | 19 | 22 | 2 | 1861.67 | 40.87 |
| [`std.concurrent.thread_pool.ThreadPool.AwaitTermination`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#method-method-std-concurrent-thread-pool-threadpool-awaittermination-function-awaittermination-std-concurrent-thread-pool-ml-6637564) | `std/concurrent/thread_pool.ml:629` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.thread_pool.ThreadPool.AwaitTerminationFor`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#method-method-std-concurrent-thread-pool-threadpool-awaitterminationfor-function-awaitterminationfor-milliseconds-std-concurrent-thread-pool-ml-1960742116) | `std/concurrent/thread_pool.ml:632` | 1 | 1 | 1 | 0 | 0 | 46.51 | 88.19 |
| [`std.concurrent.thread_pool.ThreadPool.close`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#method-method-std-concurrent-thread-pool-threadpool-close-function-close-std-concurrent-thread-pool-ml-1182797580) | `std/concurrent/thread_pool.ml:597` | 16 | 17 | 6 | 6 | 2 | 600.13 | 53.47 |
| [`std.concurrent.thread_pool.ThreadPool.Dispose`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#method-method-std-concurrent-thread-pool-threadpool-dispose-function-dispose-std-concurrent-thread-pool-ml-1118298946) | `std/concurrent/thread_pool.ml:634` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.thread_pool.ThreadPool.isShutdown`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#method-method-std-concurrent-thread-pool-threadpool-isshutdown-function-isshutdown-std-concurrent-thread-pool-ml-811388460) | `std/concurrent/thread_pool.ml:519` | 6 | 5 | 2 | 1 | 1 | 145.95 | 67.6 |
| [`std.concurrent.thread_pool.ThreadPool.IsShutdown`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#method-method-std-concurrent-thread-pool-threadpool-isshutdown-function-isshutdown-std-concurrent-thread-pool-ml-1713408876) | `std/concurrent/thread_pool.ml:623` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.thread_pool.ThreadPool.join`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#method-method-std-concurrent-thread-pool-threadpool-join-function-join-std-concurrent-thread-pool-ml-1493137732) | `std/concurrent/thread_pool.ml:567` | 12 | 12 | 5 | 5 | 2 | 402.37 | 57.55 |
| [`std.concurrent.thread_pool.ThreadPool.joinFor`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#method-method-std-concurrent-thread-pool-threadpool-joinfor-function-joinfor-milliseconds-std-concurrent-thread-pool-ml-663703616) | `std/concurrent/thread_pool.ml:582` | 13 | 14 | 8 | 8 | 2 | 541.78 | 55.48 |
| [`std.concurrent.thread_pool.ThreadPool.new`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#static_method-static-method-std-concurrent-thread-pool-threadpool-new-static-function-new-workercount-std-concurrent-thread-pool-ml-1759983018) | `std/concurrent/thread_pool.ml:417` | 3 | 1 | 1 | 0 | 0 | 62.91 | 76.86 |
| [`std.concurrent.thread_pool.ThreadPool.pendingCount`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#method-method-std-concurrent-thread-pool-threadpool-pendingcount-function-pendingcount-std-concurrent-thread-pool-ml-78633876) | `std/concurrent/thread_pool.ml:506` | 6 | 5 | 2 | 1 | 1 | 141.78 | 67.69 |
| [`std.concurrent.thread_pool.ThreadPool.PendingCount`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#method-method-std-concurrent-thread-pool-threadpool-pendingcount-function-pendingcount-std-concurrent-thread-pool-ml-1884661524) | `std/concurrent/thread_pool.ml:619` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.thread_pool.ThreadPool.shutdown`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#method-method-std-concurrent-thread-pool-threadpool-shutdown-function-shutdown-std-concurrent-thread-pool-ml-586367372) | `std/concurrent/thread_pool.ml:527` | 12 | 10 | 4 | 3 | 1 | 347.83 | 58.13 |
| [`std.concurrent.thread_pool.ThreadPool.Shutdown`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#method-method-std-concurrent-thread-pool-threadpool-shutdown-function-shutdown-std-concurrent-thread-pool-ml-648357004) | `std/concurrent/thread_pool.ml:625` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.thread_pool.ThreadPool.ShutdownNow`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#method-method-std-concurrent-thread-pool-threadpool-shutdownnow-function-shutdownnow-std-concurrent-thread-pool-ml-1083023640) | `std/concurrent/thread_pool.ml:627` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.thread_pool.ThreadPool.stop`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#method-method-std-concurrent-thread-pool-threadpool-stop-function-stop-std-concurrent-thread-pool-ml-1402724008) | `std/concurrent/thread_pool.ml:541` | 24 | 22 | 6 | 6 | 2 | 856.15 | 48.55 |
| [`std.concurrent.thread_pool.ThreadPool.submit`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#method-method-std-concurrent-thread-pool-threadpool-submit-function-submit-callback-data-std-concurrent-thread-pool-ml-704351741) | `std/concurrent/thread_pool.ml:473` | 31 | 26 | 8 | 7 | 1 | 1013.76 | 45.34 |
| [`std.concurrent.thread_pool.ThreadPool.Submit`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#method-method-std-concurrent-thread-pool-threadpool-submit-function-submit-callback-data-std-concurrent-thread-pool-ml-1887013117) | `std/concurrent/thread_pool.ml:617` | 1 | 1 | 1 | 0 | 0 | 64.53 | 87.19 |
| [`std.concurrent.thread_pool.ThreadPool.withQueueCapacity`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#static_method-static-method-std-concurrent-thread-pool-threadpool-withqueuecapacity-static-function-withqueuecapacity-workercount-queuecapacity-std-concurrent-thread-pool-ml-10704545) | `std/concurrent/thread_pool.ml:424` | 43 | 23 | 9 | 11 | 3 | 1381.86 | 41.17 |
| [`std.concurrent.thread_pool.ThreadPool.workerCount`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#method-method-std-concurrent-thread-pool-threadpool-workercount-function-workercount-std-concurrent-thread-pool-ml-724788614) | `std/concurrent/thread_pool.ml:514` | 3 | 1 | 1 | 0 | 0 | 43.19 | 78.01 |
| [`std.concurrent.thread_pool.ThreadPool.WorkerCount`](Type-std-concurrent-thread-pool-threadpool-1892282200.md#method-method-std-concurrent-thread-pool-threadpool-workercount-function-workercount-std-concurrent-thread-pool-ml-609593798) | `std/concurrent/thread_pool.ml:621` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.thread_pool.ThreadPoolJob.cancel`](Type-std-concurrent-thread-pool-threadpooljob-859238811.md#method-method-std-concurrent-thread-pool-threadpooljob-cancel-function-cancel-std-concurrent-thread-pool-ml-1078125767) | `std/concurrent/thread_pool.ml:226` | 13 | 11 | 4 | 3 | 1 | 337.6 | 57.46 |
| [`std.concurrent.thread_pool.ThreadPoolJob.Cancel`](Type-std-concurrent-thread-pool-threadpooljob-859238811.md#method-method-std-concurrent-thread-pool-threadpooljob-cancel-function-cancel-std-concurrent-thread-pool-ml-1381498503) | `std/concurrent/thread_pool.ml:301` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.thread_pool.ThreadPoolJob.close`](Type-std-concurrent-thread-pool-threadpooljob-859238811.md#method-method-std-concurrent-thread-pool-threadpooljob-close-function-close-std-concurrent-thread-pool-ml-957207643) | `std/concurrent/thread_pool.ml:281` | 18 | 15 | 4 | 3 | 1 | 595 | 52.65 |
| [`std.concurrent.thread_pool.ThreadPoolJob.Dispose`](Type-std-concurrent-thread-pool-threadpooljob-859238811.md#method-method-std-concurrent-thread-pool-threadpooljob-dispose-function-dispose-std-concurrent-thread-pool-ml-689250869) | `std/concurrent/thread_pool.ml:316` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.thread_pool.ThreadPoolJob.getResult`](Type-std-concurrent-thread-pool-threadpooljob-859238811.md#method-method-std-concurrent-thread-pool-threadpooljob-getresult-function-getresult-std-concurrent-thread-pool-ml-1087002137) | `std/concurrent/thread_pool.ml:262` | 6 | 5 | 2 | 1 | 1 | 134.89 | 67.84 |
| [`std.concurrent.thread_pool.ThreadPoolJob.GetResult`](Type-std-concurrent-thread-pool-threadpooljob-859238811.md#method-method-std-concurrent-thread-pool-threadpooljob-getresult-function-getresult-std-concurrent-thread-pool-ml-1209365721) | `std/concurrent/thread_pool.ml:310` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.thread_pool.ThreadPoolJob.getStatus`](Type-std-concurrent-thread-pool-threadpooljob-859238811.md#method-method-std-concurrent-thread-pool-threadpooljob-getstatus-function-getstatus-std-concurrent-thread-pool-ml-223169015) | `std/concurrent/thread_pool.ml:254` | 6 | 5 | 2 | 1 | 1 | 141.78 | 67.69 |
| [`std.concurrent.thread_pool.ThreadPoolJob.GetStatus`](Type-std-concurrent-thread-pool-threadpooljob-859238811.md#method-method-std-concurrent-thread-pool-threadpooljob-getstatus-function-getstatus-std-concurrent-thread-pool-ml-1285725111) | `std/concurrent/thread_pool.ml:308` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.thread_pool.ThreadPoolJob.isCancelled`](Type-std-concurrent-thread-pool-threadpooljob-859238811.md#method-method-std-concurrent-thread-pool-threadpooljob-iscancelled-function-iscancelled-std-concurrent-thread-pool-ml-502201925) | `std/concurrent/thread_pool.ml:276` | 3 | 1 | 1 | 0 | 0 | 48.43 | 77.66 |
| [`std.concurrent.thread_pool.ThreadPoolJob.IsCancelled`](Type-std-concurrent-thread-pool-threadpooljob-859238811.md#method-method-std-concurrent-thread-pool-threadpooljob-iscancelled-function-iscancelled-std-concurrent-thread-pool-ml-1595104197) | `std/concurrent/thread_pool.ml:314` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.thread_pool.ThreadPoolJob.isDone`](Type-std-concurrent-thread-pool-threadpooljob-859238811.md#method-method-std-concurrent-thread-pool-threadpooljob-isdone-function-isdone-std-concurrent-thread-pool-ml-1101974527) | `std/concurrent/thread_pool.ml:270` | 4 | 2 | 1 | 0 | 0 | 100 | 72.73 |
| [`std.concurrent.thread_pool.ThreadPoolJob.IsDone`](Type-std-concurrent-thread-pool-threadpooljob-859238811.md#method-method-std-concurrent-thread-pool-threadpooljob-isdone-function-isdone-std-concurrent-thread-pool-ml-666330559) | `std/concurrent/thread_pool.ml:312` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.thread_pool.ThreadPoolJob.new`](Type-std-concurrent-thread-pool-threadpooljob-859238811.md#static_method-static-method-std-concurrent-thread-pool-threadpooljob-new-static-function-new-callback-data-std-concurrent-thread-pool-ml-1751013359) | `std/concurrent/thread_pool.ml:88` | 14 | 3 | 1 | 0 | 0 | 222.97 | 58.42 |
| [`std.concurrent.thread_pool.ThreadPoolJob.wait`](Type-std-concurrent-thread-pool-threadpooljob-859238811.md#method-method-std-concurrent-thread-pool-threadpooljob-wait-function-wait-std-concurrent-thread-pool-ml-60910587) | `std/concurrent/thread_pool.ml:241` | 4 | 3 | 2 | 1 | 1 | 85.11 | 73.08 |
| [`std.concurrent.thread_pool.ThreadPoolJob.Wait`](Type-std-concurrent-thread-pool-threadpooljob-859238811.md#method-method-std-concurrent-thread-pool-threadpooljob-wait-function-wait-std-concurrent-thread-pool-ml-1518778939) | `std/concurrent/thread_pool.ml:303` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.concurrent.thread_pool.ThreadPoolJob.waitFor`](Type-std-concurrent-thread-pool-threadpooljob-859238811.md#method-method-std-concurrent-thread-pool-threadpooljob-waitfor-function-waitfor-milliseconds-std-concurrent-thread-pool-ml-378084097) | `std/concurrent/thread_pool.ml:248` | 4 | 3 | 2 | 1 | 1 | 95.18 | 72.74 |
| [`std.concurrent.thread_pool.ThreadPoolJob.WaitFor`](Type-std-concurrent-thread-pool-threadpooljob-859238811.md#method-method-std-concurrent-thread-pool-threadpooljob-waitfor-function-waitfor-milliseconds-std-concurrent-thread-pool-ml-1383667777) | `std/concurrent/thread_pool.ml:306` | 1 | 1 | 1 | 0 | 0 | 46.51 | 88.19 |
| [`std.console.disableQuickEdit`](File-std-console-ml-1875579671.md#function-function-std-console-disablequickedit-function-disablequickedit-std-console-ml-1305818672) | `std/console.ml:129` | 10 | 11 | 6 | 5 | 1 | 442.8 | 58.85 |
| [`std.console.isInteractive`](File-std-console-ml-1875579671.md#function-function-std-console-isinteractive-function-isinteractive-std-console-ml-470243024) | `std/console.ml:117` | 6 | 5 | 3 | 2 | 1 | 185.47 | 66.74 |
| [`std.console.readPassword`](File-std-console-ml-1875579671.md#function-function-std-console-readpassword-function-readpassword-prompt-std-console-ml-1668045086) | `std/console.ml:211` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.console.readSecret`](File-std-console-ml-1875579671.md#function-function-std-console-readsecret-function-readsecret-prompt-maximumbytes-std-console-ml-989090479) | `std/console.ml:145` | 42 | 50 | 24 | 24 | 2 | 2884.23 | 37.14 |
| [`std.console.readSecretConfirmed`](File-std-console-ml-1875579671.md#function-function-std-console-readsecretconfirmed-function-readsecretconfirmed-prompt-confirmationprompt-maximumbytes-std-console-ml-500058034) | `std/console.ml:219` | 10 | 13 | 4 | 3 | 1 | 404.24 | 59.4 |
| [`std.console.wipe`](File-std-console-ml-1875579671.md#function-function-std-console-wipe-function-wipe-buffer-std-console-ml-1632003642) | `std/console.ml:53` | 5 | 5 | 3 | 2 | 1 | 186.91 | 68.44 |
| [`std.core.abs`](File-std-core-ml-750389783.md#function-function-std-core-abs-function-abs-x-std-core-ml-390262774) | `std/core.ml:125` | 6 | 3 | 2 | 1 | 1 | 68.11 | 69.92 |
| [`std.core.clamp`](File-std-core-ml-750389783.md#function-function-std-core-clamp-function-clamp-x-lo-hi-std-core-ml-150268134) | `std/core.ml:113` | 9 | 5 | 3 | 2 | 1 | 118.03 | 64.27 |
| [`std.core.coalesce`](File-std-core-ml-750389783.md#function-function-std-core-coalesce-function-coalesce-x-fallback-std-core-ml-1995835884) | `std/core.ml:82` | 6 | 3 | 2 | 1 | 1 | 87.57 | 69.16 |
| [`std.core.isArray`](File-std-core-ml-750389783.md#function-function-std-core-isarray-function-isarray-x-std-core-ml-378530128) | `std/core.ml:69` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.core.isBool`](File-std-core-ml-750389783.md#function-function-std-core-isbool-function-isbool-x-std-core-ml-877919882) | `std/core.ml:57` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.core.isFloat`](File-std-core-ml-750389783.md#function-function-std-core-isfloat-function-isfloat-x-std-core-ml-313162674) | `std/core.ml:44` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.core.isFunction`](File-std-core-ml-750389783.md#function-function-std-core-isfunction-function-isfunction-x-std-core-ml-1168317218) | `std/core.ml:75` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.core.isInt`](File-std-core-ml-750389783.md#function-function-std-core-isint-function-isint-x-std-core-ml-935704364) | `std/core.ml:38` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.core.isNumber`](File-std-core-ml-750389783.md#function-function-std-core-isnumber-function-isnumber-x-std-core-ml-1560296318) | `std/core.ml:50` | 4 | 2 | 1 | 0 | 0 | 79.95 | 73.41 |
| [`std.core.isString`](File-std-core-ml-750389783.md#function-function-std-core-isstring-function-isstring-x-std-core-ml-2010892826) | `std/core.ml:63` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.core.isVoid`](File-std-core-ml-750389783.md#function-function-std-core-isvoid-function-isvoid-x-std-core-ml-1825949782) | `std/core.ml:32` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.core.max`](File-std-core-ml-750389783.md#function-function-std-core-max-function-max-a-b-std-core-ml-735947893) | `std/core.ml:102` | 6 | 3 | 2 | 1 | 1 | 71.7 | 69.76 |
| [`std.core.min`](File-std-core-ml-750389783.md#function-function-std-core-min-function-min-a-b-std-core-ml-1618154621) | `std/core.ml:92` | 6 | 3 | 2 | 1 | 1 | 71.7 | 69.76 |
| [`std.core.safeLen`](File-std-core-ml-750389783.md#function-function-std-core-safelen-function-safelen-x-fallback-std-core-ml-2007178136) | `std/core.ml:147` | 7 | 4 | 4 | 3 | 1 | 159.91 | 65.6 |
| [`std.core.safeToNumber`](File-std-core-ml-750389783.md#function-function-std-core-safetonumber-function-safetonumber-x-fallback-std-core-ml-527887072) | `std/core.ml:158` | 7 | 4 | 2 | 1 | 1 | 118.54 | 66.77 |
| [`std.core.sign`](File-std-core-ml-750389783.md#function-function-std-core-sign-function-sign-x-std-core-ml-1151146318) | `std/core.ml:134` | 9 | 5 | 3 | 2 | 1 | 106.61 | 64.58 |
| [`std.cpu.activeFeatures`](File-std-cpu-ml-1561418518.md#function-function-std-cpu-activefeatures-function-activefeatures-std-cpu-ml-774821314) | `std/cpu.ml:46` | 3 | 1 | 1 | 0 | 0 | 28.07 | 79.32 |
| [`std.cpu.features`](File-std-cpu-ml-1561418518.md#function-function-std-cpu-features-function-features-std-cpu-ml-440708594) | `std/cpu.ml:41` | 3 | 1 | 1 | 0 | 0 | 28.07 | 79.32 |
| [`std.cpu.setDispatchMaskForTesting`](File-std-cpu-ml-1561418518.md#function-function-std-cpu-setdispatchmaskfortesting-function-setdispatchmaskfortesting-mask-std-cpu-ml-816780596) | `std/cpu.ml:52` | 3 | 1 | 1 | 0 | 0 | 36 | 78.56 |
| [`std.crypto.aes_ctr.open`](File-std-crypto-aes-ctr-ml-141421861.md#function-function-std-crypto-aes-ctr-open-function-open-key-counter-ciphertext-std-crypto-aes-ctr-ml-163321008) | `std/crypto/aes_ctr.ml:305` | 12 | 11 | 6 | 6 | 2 | 480.74 | 56.87 |
| [`std.crypto.aes_ctr.seal`](File-std-crypto-aes-ctr-ml-141421861.md#function-function-std-crypto-aes-ctr-seal-function-seal-key-counter-plaintext-std-crypto-aes-ctr-ml-466513663) | `std/crypto/aes_ctr.ml:288` | 12 | 11 | 6 | 6 | 2 | 480.74 | 56.87 |
| [`std.crypto.aes_gcm.decrypt`](File-std-crypto-aes-gcm-ml-264581731.md#function-function-std-crypto-aes-gcm-decrypt-function-decrypt-key-nonce-ciphertext-tag-aad-std-crypto-aes-gcm-ml-485061609) | `std/crypto/aes_gcm.ml:111` | 4 | 3 | 3 | 2 | 1 | 248.8 | 69.69 |
| [`std.crypto.aes_gcm.encrypt`](File-std-crypto-aes-gcm-ml-264581731.md#function-function-std-crypto-aes-gcm-encrypt-function-encrypt-key-nonce-plaintext-aad-taglength-std-crypto-aes-gcm-ml-125820132) | `std/crypto/aes_gcm.ml:98` | 6 | 5 | 2 | 1 | 1 | 329.03 | 65.13 |
| [`std.crypto.aes_gcm.open`](File-std-crypto-aes-gcm-ml-264581731.md#function-function-std-crypto-aes-gcm-open-function-open-key-nonce-sealed-aad-taglength-std-crypto-aes-gcm-ml-1220352403) | `std/crypto/aes_gcm.ml:81` | 10 | 6 | 5 | 4 | 1 | 468.05 | 58.82 |
| [`std.crypto.aes_gcm.seal`](File-std-crypto-aes-gcm-ml-264581731.md#function-function-std-crypto-aes-gcm-seal-function-seal-key-nonce-plaintext-aad-taglength-std-crypto-aes-gcm-ml-1614549846) | `std/crypto/aes_gcm.ml:63` | 11 | 8 | 5 | 4 | 1 | 531.36 | 57.53 |
| [`std.crypto.chacha20poly1305.open`](File-std-crypto-chacha20poly1305-ml-677389779.md#function-function-std-crypto-chacha20poly1305-open-function-open-key-nonce-aad-ciphertext-std-crypto-chacha20poly1305-ml-1505326203) | `std/crypto/chacha20poly1305.ml:346` | 21 | 22 | 7 | 6 | 1 | 1286.97 | 48.44 |
| [`std.crypto.chacha20poly1305.seal`](File-std-crypto-chacha20poly1305-ml-677389779.md#function-function-std-crypto-chacha20poly1305-seal-function-seal-key-nonce-aad-plaintext-std-crypto-chacha20poly1305-ml-714669808) | `std/crypto/chacha20poly1305.ml:325` | 13 | 14 | 4 | 3 | 1 | 813.94 | 54.78 |
| [`std.crypto.constantTimeEquals`](File-std-crypto-ml-1263151193.md#function-function-std-crypto-constanttimeequals-function-constanttimeequals-a-b-std-crypto-ml-1925949949) | `std/crypto.ml:194` | 4 | 3 | 3 | 2 | 1 | 143.06 | 71.37 |
| [`std.crypto.ecdsa_p256.generateKeyPair`](File-std-crypto-ecdsa-p256-ml-1815373426.md#function-function-std-crypto-ecdsa-p256-generatekeypair-function-generatekeypair-std-crypto-ecdsa-p256-ml-1537756245) | `std/crypto/ecdsa_p256.ml:71` | 10 | 7 | 2 | 1 | 1 | 273.99 | 60.85 |
| [`std.crypto.ecdsa_p256.sign`](File-std-crypto-ecdsa-p256-ml-1815373426.md#function-function-std-crypto-ecdsa-p256-sign-function-sign-privatekey-publickey-message-std-crypto-ecdsa-p256-ml-978232432) | `std/crypto/ecdsa_p256.ml:112` | 8 | 8 | 3 | 2 | 1 | 304.31 | 62.51 |
| [`std.crypto.ecdsa_p256.signDigest`](File-std-crypto-ecdsa-p256-ml-1815373426.md#function-function-std-crypto-ecdsa-p256-signdigest-function-signdigest-privatekey-publickey-digest-std-crypto-ecdsa-p256-ml-844750761) | `std/crypto/ecdsa_p256.ml:92` | 11 | 11 | 6 | 5 | 1 | 528.32 | 57.41 |
| [`std.crypto.ecdsa_p256.supportedSigning`](File-std-crypto-ecdsa-p256-ml-1815373426.md#function-function-std-crypto-ecdsa-p256-supportedsigning-function-supportedsigning-std-crypto-ecdsa-p256-ml-1412518925) | `std/crypto/ecdsa_p256.ml:62` | 3 | 1 | 1 | 0 | 0 | 22.46 | 80 |
| [`std.crypto.ecdsa_p256.verify`](File-std-crypto-ecdsa-p256-ml-1815373426.md#function-function-std-crypto-ecdsa-p256-verify-function-verify-publickey-message-signature-std-crypto-ecdsa-p256-ml-1397114268) | `std/crypto/ecdsa_p256.ml:138` | 10 | 12 | 7 | 6 | 1 | 495.6 | 58.37 |
| [`std.crypto.ecdsa_p256.verifyDigest`](File-std-crypto-ecdsa-p256-ml-1815373426.md#function-function-std-crypto-ecdsa-p256-verifydigest-function-verifydigest-publickey-digest-signature-std-crypto-ecdsa-p256-ml-2141623655) | `std/crypto/ecdsa_p256.ml:125` | 6 | 7 | 7 | 6 | 1 | 357.36 | 64.21 |
| [`std.crypto.ed25519.keyPair`](File-std-crypto-ed25519-ml-2142286831.md#function-function-std-crypto-ed25519-keypair-function-keypair-std-crypto-ed25519-ml-701694129) | `std/crypto/ed25519.ml:142` | 10 | 8 | 3 | 2 | 1 | 254.19 | 60.94 |
| [`std.crypto.ed25519.publicKeyFromSeed`](File-std-crypto-ed25519-ml-2142286831.md#function-function-std-crypto-ed25519-publickeyfromseed-function-publickeyfromseed-seed-std-crypto-ed25519-ml-1802960778) | `std/crypto/ed25519.ml:159` | 6 | 6 | 4 | 3 | 1 | 244.27 | 65.77 |
| [`std.crypto.ed25519.sign`](File-std-crypto-ed25519-ml-2142286831.md#function-function-std-crypto-ed25519-sign-function-sign-privatekey-message-std-crypto-ed25519-ml-1932174512) | `std/crypto/ed25519.ml:192` | 11 | 11 | 6 | 5 | 1 | 456.65 | 57.85 |
| [`std.crypto.ed25519.supported`](File-std-crypto-ed25519-ml-2142286831.md#function-function-std-crypto-ed25519-supported-function-supported-std-crypto-ed25519-ml-835023263) | `std/crypto/ed25519.ml:114` | 3 | 1 | 1 | 0 | 0 | 22.46 | 80 |
| [`std.crypto.ed25519.verify`](File-std-crypto-ed25519-ml-2142286831.md#function-function-std-crypto-ed25519-verify-function-verify-publickey-message-signature-std-crypto-ed25519-ml-465689330) | `std/crypto/ed25519.ml:128` | 6 | 7 | 6 | 5 | 1 | 325.7 | 64.62 |
| [`std.crypto.hkdfSha256`](File-std-crypto-ml-1263151193.md#function-function-std-crypto-hkdfsha256-function-hkdfsha256-inputkeymaterial-salt-info-length-std-crypto-ml-1740727018) | `std/crypto.ml:131` | 3 | 1 | 1 | 0 | 0 | 106.61 | 75.26 |
| [`std.crypto.hkdfSha384`](File-std-crypto-ml-1263151193.md#function-function-std-crypto-hkdfsha384-function-hkdfsha384-inputkeymaterial-salt-info-length-std-crypto-ml-1751700406) | `std/crypto.ml:140` | 3 | 1 | 1 | 0 | 0 | 106.61 | 75.26 |
| [`std.crypto.hkdfSha512`](File-std-crypto-ml-1263151193.md#function-function-std-crypto-hkdfsha512-function-hkdfsha512-inputkeymaterial-salt-info-length-std-crypto-ml-19725810) | `std/crypto.ml:149` | 3 | 1 | 1 | 0 | 0 | 106.61 | 75.26 |
| [`std.crypto.hmacSha256`](File-std-crypto-ml-1263151193.md#function-function-std-crypto-hmacsha256-function-hmacsha256-key-input-std-crypto-ml-689688099) | `std/crypto.ml:83` | 6 | 6 | 4 | 3 | 1 | 302.86 | 65.11 |
| [`std.crypto.hmacSha384`](File-std-crypto-ml-1263151193.md#function-function-std-crypto-hmacsha384-function-hmacsha384-key-input-std-crypto-ml-1206696471) | `std/crypto.ml:93` | 6 | 6 | 4 | 3 | 1 | 302.86 | 65.11 |
| [`std.crypto.hmacSha512`](File-std-crypto-ml-1263151193.md#function-function-std-crypto-hmacsha512-function-hmacsha512-key-input-std-crypto-ml-857924283) | `std/crypto.ml:103` | 6 | 6 | 4 | 3 | 1 | 302.86 | 65.11 |
| [`std.crypto.pbkdf2Sha256`](File-std-crypto-ml-1263151193.md#function-function-std-crypto-pbkdf2sha256-function-pbkdf2sha256-password-salt-iterations-length-std-crypto-ml-1283186663) | `std/crypto.ml:169` | 3 | 1 | 1 | 0 | 0 | 96.21 | 75.57 |
| [`std.crypto.pbkdf2Sha384`](File-std-crypto-ml-1263151193.md#function-function-std-crypto-pbkdf2sha384-function-pbkdf2sha384-password-salt-iterations-length-std-crypto-ml-2002863367) | `std/crypto.ml:178` | 3 | 1 | 1 | 0 | 0 | 96.21 | 75.57 |
| [`std.crypto.rsa.generateKeyPair`](File-std-crypto-rsa-ml-163118302.md#function-function-std-crypto-rsa-generatekeypair-function-generatekeypair-bits-2048-std-crypto-rsa-ml-1075229944) | `std/crypto/rsa.ml:330` | 35 | 28 | 11 | 18 | 4 | 1673.64 | 42.27 |
| [`std.crypto.rsa.signPkcs1`](File-std-crypto-rsa-ml-163118302.md#function-function-std-crypto-rsa-signpkcs1-function-signpkcs1-modulus-exponent-d-message-hashname-sha256-std-crypto-rsa-ml-1996604155) | `std/crypto/rsa.ml:477` | 9 | 10 | 4 | 3 | 1 | 448.95 | 60.08 |
| [`std.crypto.rsa.signPkcs1Digest`](File-std-crypto-rsa-ml-163118302.md#function-function-std-crypto-rsa-signpkcs1digest-function-signpkcs1digest-modulus-exponent-d-digest-hashname-sha256-std-crypto-rsa-ml-830621546) | `std/crypto/rsa.ml:406` | 21 | 19 | 8 | 7 | 1 | 1254.39 | 48.39 |
| [`std.crypto.rsa.signPss`](File-std-crypto-rsa-ml-163118302.md#function-function-std-crypto-rsa-signpss-function-signpss-modulus-exponent-d-message-hashname-sha256-saltlength-32-std-crypto-rsa-ml-1376244413) | `std/crypto/rsa.ml:494` | 9 | 10 | 4 | 3 | 1 | 487.28 | 59.83 |
| [`std.crypto.rsa.signPssDigest`](File-std-crypto-rsa-ml-163118302.md#function-function-std-crypto-rsa-signpssdigest-function-signpssdigest-modulus-exponent-d-digest-hashname-sha256-saltlength-32-std-crypto-rsa-ml-1592453306) | `std/crypto/rsa.ml:435` | 35 | 35 | 13 | 12 | 1 | 2371.37 | 40.94 |
| [`std.crypto.rsa.supported`](File-std-crypto-rsa-ml-163118302.md#function-function-std-crypto-rsa-supported-function-supported-std-crypto-rsa-ml-1345644307) | `std/crypto/rsa.ml:64` | 3 | 1 | 1 | 0 | 0 | 22.46 | 80 |
| [`std.crypto.rsa.verifyPkcs1`](File-std-crypto-rsa-ml-163118302.md#function-function-std-crypto-rsa-verifypkcs1-function-verifypkcs1-modulus-exponent-message-signature-hashname-sha256-std-crypto-rsa-ml-1784801003) | `std/crypto/rsa.ml:126` | 9 | 10 | 4 | 3 | 1 | 448.95 | 60.08 |
| [`std.crypto.rsa.verifyPkcs1Digest`](File-std-crypto-rsa-ml-163118302.md#function-function-std-crypto-rsa-verifypkcs1digest-function-verifypkcs1digest-modulus-exponent-digest-signature-hashname-sha256-std-crypto-rsa-ml-1089600604) | `std/crypto/rsa.ml:115` | 4 | 3 | 2 | 1 | 1 | 227.43 | 70.1 |
| [`std.crypto.rsa.verifyPss`](File-std-crypto-rsa-ml-163118302.md#function-function-std-crypto-rsa-verifypss-function-verifypss-modulus-exponent-message-signature-hashname-sha256-saltlength-32-std-crypto-rsa-ml-2141169861) | `std/crypto/rsa.ml:160` | 9 | 10 | 4 | 3 | 1 | 487.28 | 59.83 |
| [`std.crypto.rsa.verifyPssDigest`](File-std-crypto-rsa-ml-163118302.md#function-function-std-crypto-rsa-verifypssdigest-function-verifypssdigest-modulus-exponent-digest-signature-hashname-sha256-saltlength-32-std-crypto-rsa-ml-1521329644) | `std/crypto/rsa.ml:143` | 5 | 5 | 4 | 3 | 1 | 358.2 | 66.33 |
| [`std.crypto.secureRandom`](File-std-crypto-ml-1263151193.md#function-function-std-crypto-securerandom-function-securerandom-length-std-crypto-ml-287450256) | `std/crypto.ml:184` | 6 | 6 | 5 | 4 | 1 | 269.21 | 65.34 |
| [`std.crypto.secureZero`](File-std-crypto-ml-1263151193.md#function-function-std-crypto-securezero-function-securezero-buffer-std-crypto-ml-1706379390) | `std/crypto.ml:201` | 5 | 5 | 3 | 2 | 1 | 185.84 | 68.46 |
| [`std.crypto.sha256`](File-std-crypto-ml-1263151193.md#function-function-std-crypto-sha256-function-sha256-input-std-crypto-ml-2117608982) | `std/crypto.ml:55` | 6 | 6 | 3 | 2 | 1 | 256.76 | 65.75 |
| [`std.crypto.sha384`](File-std-crypto-ml-1263151193.md#function-function-std-crypto-sha384-function-sha384-input-std-crypto-ml-534054486) | `std/crypto.ml:64` | 6 | 6 | 3 | 2 | 1 | 256.76 | 65.75 |
| [`std.crypto.sha512`](File-std-crypto-ml-1263151193.md#function-function-std-crypto-sha512-function-sha512-input-std-crypto-ml-2039205918) | `std/crypto.ml:73` | 6 | 6 | 3 | 2 | 1 | 256.76 | 65.75 |
| [`std.crypto.x25519`](File-std-crypto-ml-1263151193.md#function-function-std-crypto-x25519-function-x25519-privatekey-peerpublickey-std-crypto-ml-1569573420) | `std/crypto.ml:219` | 14 | 14 | 7 | 6 | 1 | 590.19 | 54.65 |
| [`std.crypto.x25519PublicKey`](File-std-crypto-ml-1263151193.md#function-function-std-crypto-x25519publickey-function-x25519publickey-privatekey-std-crypto-ml-664480438) | `std/crypto.ml:209` | 6 | 6 | 4 | 3 | 1 | 271.03 | 65.45 |
| [`std.crypto.x509.inspect`](File-std-crypto-x509-ml-1892319682.md#function-function-std-crypto-x509-inspect-function-inspect-der-std-crypto-x509-ml-269079556) | `std/crypto/x509.ml:258` | 8 | 7 | 2 | 1 | 1 | 276.9 | 62.93 |
| [`std.crypto.x509.RsaIdentity.certificateDer`](Type-std-crypto-x509-rsaidentity-1441921667.md#method-method-std-crypto-x509-rsaidentity-certificateder-synchronized-function-certificateder-std-crypto-x509-ml-1988677520) | `std/crypto/x509.ml:400` | 4 | 3 | 2 | 1 | 1 | 127.44 | 71.86 |
| [`std.crypto.x509.RsaIdentity.close`](Type-std-crypto-x509-rsaidentity-1441921667.md#method-method-std-crypto-x509-rsaidentity-close-synchronized-function-close-std-crypto-x509-ml-1703397008) | `std/crypto/x509.ml:430` | 9 | 10 | 5 | 4 | 1 | 352.84 | 60.67 |
| [`std.crypto.x509.RsaIdentity.importPkcs12`](Type-std-crypto-x509-rsaidentity-1441921667.md#static_method-static-method-std-crypto-x509-rsaidentity-importpkcs12-static-function-importpkcs12-pfx-password-std-crypto-x509-ml-1134253396) | `std/crypto/x509.ml:357` | 35 | 32 | 13 | 13 | 2 | 1851.04 | 41.69 |
| [`std.crypto.x509.RsaIdentity.signPkcs1Sha256`](Type-std-crypto-x509-rsaidentity-1441921667.md#method-method-std-crypto-x509-rsaidentity-signpkcs1sha256-synchronized-function-signpkcs1sha256-message-std-crypto-x509-ml-2143735503) | `std/crypto/x509.ml:409` | 15 | 13 | 6 | 5 | 1 | 889.73 | 52.89 |
| [`std.crypto.x509.TrustAnchor.close`](Type-std-crypto-x509-trustanchor-692838480.md#method-method-std-crypto-x509-trustanchor-close-synchronized-function-close-std-crypto-x509-ml-1781983857) | `std/crypto/x509.ml:336` | 6 | 6 | 3 | 2 | 1 | 204.33 | 66.44 |
| [`std.crypto.x509.TrustAnchor.open`](Type-std-crypto-x509-trustanchor-692838480.md#static_method-static-method-std-crypto-x509-trustanchor-open-static-function-open-rootder-std-crypto-x509-ml-503937757) | `std/crypto/x509.ml:279` | 24 | 22 | 5 | 4 | 1 | 1004.61 | 48.2 |
| [`std.crypto.x509.TrustAnchor.verifies`](Type-std-crypto-x509-trustanchor-692838480.md#method-method-std-crypto-x509-trustanchor-verifies-synchronized-function-verifies-der-std-crypto-x509-ml-1863303266) | `std/crypto/x509.ml:313` | 16 | 15 | 4 | 3 | 1 | 623.68 | 53.62 |
| [`std.crypto.x509.verifyPkcs1Sha256`](File-std-crypto-x509-ml-1892319682.md#function-function-std-crypto-x509-verifypkcs1sha256-function-verifypkcs1sha256-der-message-signature-std-crypto-x509-ml-345163311) | `std/crypto/x509.ml:448` | 17 | 19 | 7 | 6 | 1 | 930.28 | 51.43 |
| [`std.ds.concurrent_hashmap.ThreadSafeHashMap.clear`](Type-std-ds-concurrent-hashmap-threadsafehashmap-551487914.md#method-method-std-ds-concurrent-hashmap-threadsafehashmap-clear-function-clear-std-ds-concurrent-hashmap-ml-1301294917) | `std/ds/concurrent_hashmap.ml:337` | 14 | 12 | 3 | 2 | 1 | 399.54 | 56.38 |
| [`std.ds.concurrent_hashmap.ThreadSafeHashMap.close`](Type-std-ds-concurrent-hashmap-threadsafehashmap-551487914.md#method-method-std-ds-concurrent-hashmap-threadsafehashmap-close-function-close-std-ds-concurrent-hashmap-ml-869858615) | `std/ds/concurrent_hashmap.ml:416` | 13 | 12 | 3 | 2 | 1 | 374.97 | 57.27 |
| [`std.ds.concurrent_hashmap.ThreadSafeHashMap.count`](Type-std-ds-concurrent-hashmap-threadsafehashmap-551487914.md#method-method-std-ds-concurrent-hashmap-threadsafehashmap-count-function-count-std-ds-concurrent-hashmap-ml-2095071105) | `std/ds/concurrent_hashmap.ml:165` | 7 | 7 | 3 | 2 | 1 | 191.16 | 65.19 |
| [`std.ds.concurrent_hashmap.ThreadSafeHashMap.delete`](Type-std-ds-concurrent-hashmap-threadsafehashmap-551487914.md#method-method-std-ds-concurrent-hashmap-threadsafehashmap-delete-function-delete-key-std-ds-concurrent-hashmap-ml-886823762) | `std/ds/concurrent_hashmap.ml:332` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.ds.concurrent_hashmap.ThreadSafeHashMap.entriesArray`](Type-std-ds-concurrent-hashmap-threadsafehashmap-551487914.md#method-method-std-ds-concurrent-hashmap-threadsafehashmap-entriesarray-function-entriesarray-std-ds-concurrent-hashmap-ml-1527597983) | `std/ds/concurrent_hashmap.ml:395` | 19 | 15 | 5 | 5 | 2 | 574.48 | 52.11 |
| [`std.ds.concurrent_hashmap.ThreadSafeHashMap.get`](Type-std-ds-concurrent-hashmap-threadsafehashmap-551487914.md#method-method-std-ds-concurrent-hashmap-threadsafehashmap-get-function-get-key-std-ds-concurrent-hashmap-ml-113965598) | `std/ds/concurrent_hashmap.ml:237` | 15 | 12 | 5 | 4 | 1 | 465 | 54.99 |
| [`std.ds.concurrent_hashmap.ThreadSafeHashMap.getOr`](Type-std-ds-concurrent-hashmap-threadsafehashmap-551487914.md#method-method-std-ds-concurrent-hashmap-threadsafehashmap-getor-function-getor-key-fallback-std-ds-concurrent-hashmap-ml-1939592210) | `std/ds/concurrent_hashmap.ml:256` | 15 | 12 | 5 | 4 | 1 | 494.35 | 54.81 |
| [`std.ds.concurrent_hashmap.ThreadSafeHashMap.has`](Type-std-ds-concurrent-hashmap-threadsafehashmap-551487914.md#method-method-std-ds-concurrent-hashmap-threadsafehashmap-has-function-has-key-std-ds-concurrent-hashmap-ml-169138350) | `std/ds/concurrent_hashmap.ml:225` | 9 | 7 | 4 | 3 | 1 | 331.71 | 61 |
| [`std.ds.concurrent_hashmap.ThreadSafeHashMap.increment`](Type-std-ds-concurrent-hashmap-threadsafehashmap-551487914.md#method-method-std-ds-concurrent-hashmap-threadsafehashmap-increment-function-increment-key-delta-std-ds-concurrent-hashmap-ml-1786891598) | `std/ds/concurrent_hashmap.ml:275` | 32 | 29 | 10 | 11 | 2 | 1241.16 | 44.16 |
| [`std.ds.concurrent_hashmap.ThreadSafeHashMap.isClosed`](Type-std-ds-concurrent-hashmap-threadsafehashmap-551487914.md#method-method-std-ds-concurrent-hashmap-threadsafehashmap-isclosed-function-isclosed-std-ds-concurrent-hashmap-ml-1082109163) | `std/ds/concurrent_hashmap.ml:184` | 3 | 1 | 1 | 0 | 0 | 31.7 | 78.95 |
| [`std.ds.concurrent_hashmap.ThreadSafeHashMap.isEmpty`](Type-std-ds-concurrent-hashmap-threadsafehashmap-551487914.md#method-method-std-ds-concurrent-hashmap-threadsafehashmap-isempty-function-isempty-std-ds-concurrent-hashmap-ml-1917850989) | `std/ds/concurrent_hashmap.ml:179` | 3 | 1 | 1 | 0 | 0 | 48.43 | 77.66 |
| [`std.ds.concurrent_hashmap.ThreadSafeHashMap.keysArray`](Type-std-ds-concurrent-hashmap-threadsafehashmap-551487914.md#method-method-std-ds-concurrent-hashmap-threadsafehashmap-keysarray-function-keysarray-std-ds-concurrent-hashmap-ml-664401893) | `std/ds/concurrent_hashmap.ml:353` | 19 | 15 | 5 | 5 | 2 | 510 | 52.47 |
| [`std.ds.concurrent_hashmap.ThreadSafeHashMap.len`](Type-std-ds-concurrent-hashmap-threadsafehashmap-551487914.md#method-method-std-ds-concurrent-hashmap-threadsafehashmap-len-function-len-std-ds-concurrent-hashmap-ml-1950357417) | `std/ds/concurrent_hashmap.ml:174` | 3 | 1 | 1 | 0 | 0 | 38.04 | 78.39 |
| [`std.ds.concurrent_hashmap.ThreadSafeHashMap.new`](Type-std-ds-concurrent-hashmap-threadsafehashmap-551487914.md#static_method-static-method-std-ds-concurrent-hashmap-threadsafehashmap-new-static-function-new-std-ds-concurrent-hashmap-ml-2047700696) | `std/ds/concurrent_hashmap.ml:110` | 3 | 1 | 1 | 0 | 0 | 48.43 | 77.66 |
| [`std.ds.concurrent_hashmap.ThreadSafeHashMap.remove`](Type-std-ds-concurrent-hashmap-threadsafehashmap-551487914.md#method-method-std-ds-concurrent-hashmap-threadsafehashmap-remove-function-remove-key-std-ds-concurrent-hashmap-ml-1236541502) | `std/ds/concurrent_hashmap.ml:310` | 19 | 16 | 5 | 4 | 1 | 682.23 | 51.59 |
| [`std.ds.concurrent_hashmap.ThreadSafeHashMap.set`](Type-std-ds-concurrent-hashmap-threadsafehashmap-551487914.md#method-method-std-ds-concurrent-hashmap-threadsafehashmap-set-function-set-key-value-std-ds-concurrent-hashmap-ml-2134634419) | `std/ds/concurrent_hashmap.ml:191` | 31 | 26 | 9 | 9 | 2 | 1137.78 | 44.86 |
| [`std.ds.concurrent_hashmap.ThreadSafeHashMap.valuesArray`](Type-std-ds-concurrent-hashmap-threadsafehashmap-551487914.md#method-method-std-ds-concurrent-hashmap-threadsafehashmap-valuesarray-function-valuesarray-std-ds-concurrent-hashmap-ml-1895275761) | `std/ds/concurrent_hashmap.ml:374` | 19 | 15 | 5 | 5 | 2 | 510 | 52.47 |
| [`std.ds.concurrent_hashmap.ThreadSafeHashMap.withCapacity`](Type-std-ds-concurrent-hashmap-threadsafehashmap-551487914.md#static_method-static-method-std-ds-concurrent-hashmap-threadsafehashmap-withcapacity-static-function-withcapacity-minimumbuckets-std-ds-concurrent-hashmap-ml-1092752747) | `std/ds/concurrent_hashmap.ml:116` | 8 | 5 | 3 | 2 | 1 | 356.7 | 62.03 |
| [`std.ds.concurrent_list.ThreadSafeList.add`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-add-function-add-value-std-ds-concurrent-list-ml-1193809212) | `std/ds/concurrent_list.ml:123` | 12 | 10 | 3 | 2 | 1 | 352.53 | 58.22 |
| [`std.ds.concurrent_list.ThreadSafeList.addAll`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-addall-function-addall-values-std-ds-concurrent-list-ml-1924274557) | `std/ds/concurrent_list.ml:144` | 14 | 14 | 5 | 4 | 1 | 545 | 55.17 |
| [`std.ds.concurrent_list.ThreadSafeList.clear`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-clear-function-clear-std-ds-concurrent-list-ml-2030947113) | `std/ds/concurrent_list.ml:272` | 15 | 12 | 4 | 3 | 1 | 355.74 | 55.94 |
| [`std.ds.concurrent_list.ThreadSafeList.close`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-close-function-close-std-ds-concurrent-list-ml-1917022135) | `std/ds/concurrent_list.ml:302` | 10 | 9 | 3 | 2 | 1 | 283.28 | 60.61 |
| [`std.ds.concurrent_list.ThreadSafeList.count`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-count-function-count-std-ds-concurrent-list-ml-174601541) | `std/ds/concurrent_list.ml:96` | 3 | 1 | 1 | 0 | 0 | 38.04 | 78.39 |
| [`std.ds.concurrent_list.ThreadSafeList.first`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-first-function-first-std-ds-concurrent-list-ml-1203419835) | `std/ds/concurrent_list.ml:189` | 3 | 1 | 1 | 0 | 0 | 43.19 | 78.01 |
| [`std.ds.concurrent_list.ThreadSafeList.fromArray`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#static_method-static-method-std-ds-concurrent-list-threadsafelist-fromarray-static-function-fromarray-values-std-ds-concurrent-list-ml-1166086536) | `std/ds/concurrent_list.ml:63` | 10 | 8 | 3 | 2 | 1 | 340.06 | 60.06 |
| [`std.ds.concurrent_list.ThreadSafeList.get`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-get-function-get-index-std-ds-concurrent-list-ml-1342810797) | `std/ds/concurrent_list.ml:161` | 11 | 10 | 6 | 5 | 1 | 354.63 | 58.62 |
| [`std.ds.concurrent_list.ThreadSafeList.insert`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-insert-function-insert-index-value-std-ds-concurrent-list-ml-1673287280) | `std/ds/concurrent_list.ml:208` | 18 | 16 | 7 | 6 | 1 | 671.73 | 51.88 |
| [`std.ds.concurrent_list.ThreadSafeList.isClosed`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-isclosed-function-isclosed-std-ds-concurrent-list-ml-1449244539) | `std/ds/concurrent_list.ml:106` | 3 | 1 | 1 | 0 | 0 | 31.7 | 78.95 |
| [`std.ds.concurrent_list.ThreadSafeList.isEmpty`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-isempty-function-isempty-std-ds-concurrent-list-ml-964418993) | `std/ds/concurrent_list.ml:101` | 3 | 1 | 1 | 0 | 0 | 48.43 | 77.66 |
| [`std.ds.concurrent_list.ThreadSafeList.last`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-last-function-last-std-ds-concurrent-list-ml-1508902143) | `std/ds/concurrent_list.ml:194` | 10 | 8 | 4 | 3 | 1 | 286.73 | 60.44 |
| [`std.ds.concurrent_list.ThreadSafeList.len`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-len-function-len-std-ds-concurrent-list-ml-2066822621) | `std/ds/concurrent_list.ml:87` | 7 | 7 | 3 | 2 | 1 | 191.16 | 65.19 |
| [`std.ds.concurrent_list.ThreadSafeList.new`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#static_method-static-method-std-ds-concurrent-list-threadsafelist-new-static-function-new-std-ds-concurrent-list-ml-1011596306) | `std/ds/concurrent_list.ml:46` | 3 | 1 | 1 | 0 | 0 | 48.43 | 77.66 |
| [`std.ds.concurrent_list.ThreadSafeList.pop`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-pop-function-pop-std-ds-concurrent-list-ml-632107569) | `std/ds/concurrent_list.ml:249` | 13 | 11 | 4 | 3 | 1 | 366.13 | 57.21 |
| [`std.ds.concurrent_list.ThreadSafeList.popOr`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-popor-function-popor-fallback-std-ds-concurrent-list-ml-960393249) | `std/ds/concurrent_list.ml:265` | 5 | 4 | 2 | 1 | 1 | 114.45 | 70.07 |
| [`std.ds.concurrent_list.ThreadSafeList.push`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-push-function-push-value-std-ds-concurrent-list-ml-57487206) | `std/ds/concurrent_list.ml:138` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.ds.concurrent_list.ThreadSafeList.removeAt`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-removeat-function-removeat-index-std-ds-concurrent-list-ml-149304045) | `std/ds/concurrent_list.ml:229` | 18 | 16 | 7 | 6 | 1 | 635.93 | 52.05 |
| [`std.ds.concurrent_list.ThreadSafeList.reserve`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-reserve-function-reserve-minimumcapacity-std-ds-concurrent-list-ml-1098250973) | `std/ds/concurrent_list.ml:112` | 8 | 9 | 5 | 4 | 1 | 305.53 | 62.23 |
| [`std.ds.concurrent_list.ThreadSafeList.set`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-set-function-set-index-value-std-ds-concurrent-list-ml-564599672) | `std/ds/concurrent_list.ml:176` | 11 | 10 | 6 | 5 | 1 | 390 | 58.33 |
| [`std.ds.concurrent_list.ThreadSafeList.toArray`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#method-method-std-ds-concurrent-list-threadsafelist-toarray-function-toarray-std-ds-concurrent-list-ml-1032101379) | `std/ds/concurrent_list.ml:289` | 11 | 10 | 4 | 3 | 1 | 376.04 | 58.71 |
| [`std.ds.concurrent_list.ThreadSafeList.withCapacity`](Type-std-ds-concurrent-list-threadsafelist-78742376.md#static_method-static-method-std-ds-concurrent-list-threadsafelist-withcapacity-static-function-withcapacity-minimumcapacity-std-ds-concurrent-list-ml-2053089166) | `std/ds/concurrent_list.ml:52` | 8 | 5 | 3 | 2 | 1 | 297.25 | 62.58 |
| [`std.ds.hashmap.HashMap.clear`](Type-std-ds-hashmap-hashmap-1326830721.md#method-method-std-ds-hashmap-hashmap-clear-function-clear-std-ds-hashmap-ml-1700032960) | `std/ds/hashmap.ml:190` | 7 | 5 | 1 | 0 | 0 | 212.55 | 65.13 |
| [`std.ds.hashmap.HashMap.count`](Type-std-ds-hashmap-hashmap-1326830721.md#method-method-std-ds-hashmap-hashmap-count-function-count-std-ds-hashmap-ml-806853896) | `std/ds/hashmap.ml:180` | 3 | 1 | 1 | 0 | 0 | 31.7 | 78.95 |
| [`std.ds.hashmap.HashMap.delete`](Type-std-ds-hashmap-hashmap-1326830721.md#method-method-std-ds-hashmap-hashmap-delete-function-delete-key-std-ds-hashmap-ml-1951284107) | `std/ds/hashmap.ml:330` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.ds.hashmap.HashMap.entriesArray`](Type-std-ds-hashmap-hashmap-1326830721.md#method-method-std-ds-hashmap-hashmap-entriesarray-function-entriesarray-std-ds-hashmap-ml-1475560178) | `std/ds/hashmap.ml:361` | 11 | 7 | 3 | 3 | 2 | 351.75 | 59.05 |
| [`std.ds.hashmap.HashMap.get`](Type-std-ds-hashmap-hashmap-1326830721.md#method-method-std-ds-hashmap-hashmap-get-function-get-key-std-ds-hashmap-ml-1962985435) | `std/ds/hashmap.ml:285` | 11 | 7 | 5 | 4 | 1 | 317.07 | 59.1 |
| [`std.ds.hashmap.HashMap.getOr`](Type-std-ds-hashmap-hashmap-1326830721.md#method-method-std-ds-hashmap-hashmap-getor-function-getor-key-fallback-std-ds-hashmap-ml-923925195) | `std/ds/hashmap.ml:300` | 7 | 4 | 2 | 1 | 1 | 131.69 | 66.45 |
| [`std.ds.hashmap.HashMap.has`](Type-std-ds-hashmap-hashmap-1326830721.md#method-method-std-ds-hashmap-hashmap-has-function-has-key-std-ds-hashmap-ml-1870741851) | `std/ds/hashmap.ml:274` | 8 | 5 | 4 | 3 | 1 | 259.6 | 62.86 |
| [`std.ds.hashmap.HashMap.isEmpty`](Type-std-ds-hashmap-hashmap-1326830721.md#method-method-std-ds-hashmap-hashmap-isempty-function-isempty-std-ds-hashmap-ml-364699036) | `std/ds/hashmap.ml:185` | 3 | 1 | 1 | 0 | 0 | 41.51 | 78.13 |
| [`std.ds.hashmap.HashMap.keysArray`](Type-std-ds-hashmap-hashmap-1326830721.md#method-method-std-ds-hashmap-hashmap-keysarray-function-keysarray-std-ds-hashmap-ml-1663031904) | `std/ds/hashmap.ml:335` | 11 | 7 | 3 | 3 | 2 | 293.25 | 59.6 |
| [`std.ds.hashmap.HashMap.new`](Type-std-ds-hashmap-hashmap-1326830721.md#static_method-static-method-std-ds-hashmap-hashmap-new-static-function-new-std-ds-hashmap-ml-111281271) | `std/ds/hashmap.ml:165` | 3 | 1 | 1 | 0 | 0 | 48.43 | 77.66 |
| [`std.ds.hashmap.HashMap.remove`](Type-std-ds-hashmap-hashmap-1326830721.md#method-method-std-ds-hashmap-hashmap-remove-function-remove-key-std-ds-hashmap-ml-1942441951) | `std/ds/hashmap.ml:310` | 16 | 12 | 5 | 4 | 1 | 540.54 | 53.93 |
| [`std.ds.hashmap.HashMap.set`](Type-std-ds-hashmap-hashmap-1326830721.md#method-method-std-ds-hashmap-hashmap-set-function-set-key-value-std-ds-hashmap-ml-1174901958) | `std/ds/hashmap.ml:235` | 31 | 25 | 12 | 12 | 2 | 1478.69 | 43.66 |
| [`std.ds.hashmap.HashMap.valuesArray`](Type-std-ds-hashmap-hashmap-1326830721.md#method-method-std-ds-hashmap-hashmap-valuesarray-function-valuesarray-std-ds-hashmap-ml-1708150460) | `std/ds/hashmap.ml:348` | 11 | 7 | 3 | 3 | 2 | 293.25 | 59.6 |
| [`std.ds.hashmap.HashMap.withCapacity`](Type-std-ds-hashmap-hashmap-1326830721.md#static_method-static-method-std-ds-hashmap-hashmap-withcapacity-static-function-withcapacity-mincap-std-ds-hashmap-ml-1784250823) | `std/ds/hashmap.ml:171` | 7 | 5 | 1 | 0 | 0 | 221.01 | 65.01 |
| [`std.ds.list.List.add`](Type-std-ds-list-list-472810057.md#method-method-std-ds-list-list-add-function-add-value-std-ds-list-ml-436826465) | `std/ds/list.ml:141` | 7 | 4 | 2 | 1 | 1 | 206.44 | 65.09 |
| [`std.ds.list.List.addAll`](Type-std-ds-list-list-472810057.md#method-method-std-ds-list-list-addall-function-addall-values-std-ds-list-ml-274680188) | `std/ds/list.ml:157` | 16 | 11 | 4 | 3 | 1 | 378.92 | 55.14 |
| [`std.ds.list.List.clear`](Type-std-ds-list-list-472810057.md#method-method-std-ds-list-list-clear-function-clear-std-ds-list-ml-956239204) | `std/ds/list.ml:106` | 8 | 4 | 3 | 3 | 2 | 184.48 | 64.03 |
| [`std.ds.list.List.first`](Type-std-ds-list-list-472810057.md#method-method-std-ds-list-list-first-function-first-std-ds-list-ml-2140847354) | `std/ds/list.ml:201` | 6 | 3 | 2 | 1 | 1 | 92 | 69.01 |
| [`std.ds.list.List.fromArray`](Type-std-ds-list-list-472810057.md#static_method-static-method-std-ds-list-list-fromarray-static-function-fromarray-values-std-ds-list-ml-902518015) | `std/ds/list.ml:82` | 12 | 8 | 3 | 2 | 1 | 313.82 | 58.57 |
| [`std.ds.list.List.get`](Type-std-ds-list-list-472810057.md#method-method-std-ds-list-list-get-function-get-index-std-ds-list-ml-1268966370) | `std/ds/list.ml:176` | 9 | 5 | 4 | 3 | 1 | 173.92 | 62.96 |
| [`std.ds.list.List.insert`](Type-std-ds-list-list-472810057.md#method-method-std-ds-list-list-insert-function-insert-index-value-std-ds-list-ml-1400622307) | `std/ds/list.ml:241` | 30 | 21 | 8 | 8 | 2 | 955.4 | 45.83 |
| [`std.ds.list.List.isEmpty`](Type-std-ds-list-list-472810057.md#method-method-std-ds-list-list-isempty-function-isempty-std-ds-list-ml-958491744) | `std/ds/list.ml:101` | 3 | 1 | 1 | 0 | 0 | 41.51 | 78.13 |
| [`std.ds.list.List.last`](Type-std-ds-list-list-472810057.md#method-method-std-ds-list-list-last-function-last-std-ds-list-ml-614101394) | `std/ds/list.ml:209` | 6 | 3 | 2 | 1 | 1 | 112.59 | 68.39 |
| [`std.ds.list.List.len`](Type-std-ds-list-list-472810057.md#method-method-std-ds-list-list-len-function-len-std-ds-list-ml-1370223244) | `std/ds/list.ml:96` | 3 | 1 | 1 | 0 | 0 | 31.7 | 78.95 |
| [`std.ds.list.List.new`](Type-std-ds-list-list-472810057.md#static_method-static-method-std-ds-list-list-new-static-function-new-std-ds-list-ml-1698003813) | `std/ds/list.ml:68` | 3 | 1 | 1 | 0 | 0 | 48.43 | 77.66 |
| [`std.ds.list.List.pop`](Type-std-ds-list-list-472810057.md#method-method-std-ds-list-list-pop-function-pop-std-ds-list-ml-183093544) | `std/ds/list.ml:217` | 10 | 7 | 2 | 1 | 1 | 202.05 | 61.77 |
| [`std.ds.list.List.popOr`](Type-std-ds-list-list-472810057.md#method-method-std-ds-list-list-popor-function-popor-fallbackvalue-std-ds-list-ml-1510696565) | `std/ds/list.ml:230` | 7 | 4 | 2 | 1 | 1 | 114.45 | 66.88 |
| [`std.ds.list.List.push`](Type-std-ds-list-list-472810057.md#method-method-std-ds-list-list-push-function-push-value-std-ds-list-ml-1846460339) | `std/ds/list.ml:151` | 3 | 1 | 1 | 0 | 0 | 41.21 | 78.15 |
| [`std.ds.list.List.removeAt`](Type-std-ds-list-list-472810057.md#method-method-std-ds-list-list-removeat-function-removeat-index-std-ds-list-ml-140564318) | `std/ds/list.ml:274` | 24 | 17 | 6 | 6 | 2 | 770.32 | 48.87 |
| [`std.ds.list.List.reserve`](Type-std-ds-list-list-472810057.md#method-method-std-ds-list-list-reserve-function-reserve-mincap-std-ds-list-ml-1425645590) | `std/ds/list.ml:117` | 9 | 5 | 3 | 2 | 1 | 138.97 | 63.78 |
| [`std.ds.list.List.set`](Type-std-ds-list-list-472810057.md#method-method-std-ds-list-list-set-function-set-index-value-std-ds-list-ml-1817091431) | `std/ds/list.ml:189` | 10 | 6 | 4 | 3 | 1 | 218.72 | 61.26 |
| [`std.ds.list.List.toArray`](Type-std-ds-list-list-472810057.md#method-method-std-ds-list-list-toarray-function-toarray-std-ds-list-ml-679354234) | `std/ds/list.ml:300` | 8 | 5 | 2 | 1 | 1 | 182.66 | 64.19 |
| [`std.ds.list.List.withCapacity`](Type-std-ds-list-list-472810057.md#static_method-static-method-std-ds-list-list-withcapacity-static-function-withcapacity-mincap-std-ds-list-ml-1912842597) | `std/ds/list.ml:74` | 5 | 3 | 1 | 0 | 0 | 124 | 69.96 |
| [`std.ds.packed_array.Int32Array.get`](Type-std-ds-packed-array-int32array-504427002.md#method-method-std-ds-packed-array-int32array-get-inline-function-get-index-as-int-returns-int-std-ds-packed-array-ml-921663975) | `std/ds/packed_array.ml:30` | 3 | 1 | 1 | 0 | 0 | 84 | 75.98 |
| [`std.ds.packed_array.Int32Array.init`](Type-std-ds-packed-array-int32array-504427002.md#method-method-std-ds-packed-array-int32array-init-function-init-size-as-int-std-ds-packed-array-ml-1912951731) | `std/ds/packed_array.ml:13` | 7 | 4 | 3 | 2 | 1 | 208.89 | 64.92 |
| [`std.ds.packed_array.Int32Array.len`](Type-std-ds-packed-array-int32array-504427002.md#method-method-std-ds-packed-array-int32array-len-function-len-returns-int-std-ds-packed-array-ml-1594219535) | `std/ds/packed_array.ml:23` | 3 | 1 | 1 | 0 | 0 | 62.91 | 76.86 |
| [`std.ds.packed_array.Int32Array.set`](Type-std-ds-packed-array-int32array-504427002.md#method-method-std-ds-packed-array-int32array-set-inline-function-set-index-as-int-value-as-int-std-ds-packed-array-ml-1023025283) | `std/ds/packed_array.ml:37` | 3 | 1 | 1 | 0 | 0 | 100 | 75.45 |
| [`std.ds.queue.Queue.clear`](Type-std-ds-queue-queue-1012616181.md#method-method-std-ds-queue-queue-clear-function-clear-std-ds-queue-ml-519280311) | `std/ds/queue.ml:94` | 11 | 7 | 3 | 3 | 2 | 318.58 | 59.35 |
| [`std.ds.queue.Queue.dequeue`](Type-std-ds-queue-queue-1012616181.md#method-method-std-ds-queue-queue-dequeue-function-dequeue-std-ds-queue-ml-517233613) | `std/ds/queue.ml:148` | 10 | 7 | 2 | 1 | 1 | 302.61 | 60.55 |
| [`std.ds.queue.Queue.enqueue`](Type-std-ds-queue-queue-1012616181.md#method-method-std-ds-queue-queue-enqueue-function-enqueue-v-std-ds-queue-ml-1746933747) | `std/ds/queue.ml:129` | 8 | 5 | 2 | 1 | 1 | 302.61 | 62.66 |
| [`std.ds.queue.Queue.isEmpty`](Type-std-ds-queue-queue-1012616181.md#method-method-std-ds-queue-queue-isempty-function-isempty-std-ds-queue-ml-350459979) | `std/ds/queue.ml:89` | 3 | 1 | 1 | 0 | 0 | 41.51 | 78.13 |
| [`std.ds.queue.Queue.len`](Type-std-ds-queue-queue-1012616181.md#method-method-std-ds-queue-queue-len-function-len-std-ds-queue-ml-62408447) | `std/ds/queue.ml:84` | 3 | 1 | 1 | 0 | 0 | 31.7 | 78.95 |
| [`std.ds.queue.Queue.new`](Type-std-ds-queue-queue-1012616181.md#static_method-static-method-std-ds-queue-queue-new-static-function-new-std-ds-queue-ml-2141908760) | `std/ds/queue.ml:71` | 3 | 1 | 1 | 0 | 0 | 48.43 | 77.66 |
| [`std.ds.queue.Queue.peek`](Type-std-ds-queue-queue-1012616181.md#method-method-std-ds-queue-queue-peek-function-peek-std-ds-queue-ml-1238278161) | `std/ds/queue.ml:140` | 6 | 3 | 2 | 1 | 1 | 102.19 | 68.69 |
| [`std.ds.queue.Queue.toArray`](Type-std-ds-queue-queue-1012616181.md#method-method-std-ds-queue-queue-toarray-function-toarray-std-ds-queue-ml-260125405) | `std/ds/queue.ml:163` | 11 | 10 | 4 | 3 | 1 | 431.88 | 58.29 |
| [`std.ds.queue.Queue.withCapacity`](Type-std-ds-queue-queue-1012616181.md#static_method-static-method-std-ds-queue-queue-withcapacity-static-function-withcapacity-mincap-std-ds-queue-ml-438691928) | `std/ds/queue.ml:77` | 5 | 3 | 1 | 0 | 0 | 140 | 69.59 |
| [`std.ds.set.HashSet.add`](Type-std-ds-set-hashset-1613617709.md#method-method-std-ds-set-hashset-add-function-add-key-std-ds-set-ml-1838512067) | `std/ds/set.ml:50` | 3 | 1 | 1 | 0 | 0 | 66.61 | 76.69 |
| [`std.ds.set.HashSet.clear`](Type-std-ds-set-hashset-1613617709.md#method-method-std-ds-set-hashset-clear-function-clear-std-ds-set-ml-1453333662) | `std/ds/set.ml:44` | 3 | 1 | 1 | 0 | 0 | 39 | 78.32 |
| [`std.ds.set.HashSet.delete`](Type-std-ds-set-hashset-1613617709.md#method-method-std-ds-set-hashset-delete-function-delete-key-std-ds-set-ml-1333440797) | `std/ds/set.ml:68` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.ds.set.HashSet.has`](Type-std-ds-set-hashset-1613617709.md#method-method-std-ds-set-hashset-has-function-has-key-std-ds-set-ml-902445005) | `std/ds/set.ml:56` | 3 | 1 | 1 | 0 | 0 | 53.15 | 77.38 |
| [`std.ds.set.HashSet.isEmpty`](Type-std-ds-set-hashset-1613617709.md#method-method-std-ds-set-hashset-isempty-function-isempty-std-ds-set-ml-840145106) | `std/ds/set.ml:39` | 3 | 1 | 1 | 0 | 0 | 44.38 | 77.92 |
| [`std.ds.set.HashSet.keysArray`](Type-std-ds-set-hashset-1613617709.md#method-method-std-ds-set-hashset-keysarray-function-keysarray-std-ds-set-ml-1999664542) | `std/ds/set.ml:73` | 3 | 1 | 1 | 0 | 0 | 44.38 | 77.92 |
| [`std.ds.set.HashSet.len`](Type-std-ds-set-hashset-1613617709.md#method-method-std-ds-set-hashset-len-function-len-std-ds-set-ml-1244644214) | `std/ds/set.ml:34` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.ds.set.HashSet.new`](Type-std-ds-set-hashset-1613617709.md#static_method-static-method-std-ds-set-hashset-new-static-function-new-std-ds-set-ml-1006408109) | `std/ds/set.ml:29` | 3 | 1 | 1 | 0 | 0 | 62.27 | 76.89 |
| [`std.ds.set.HashSet.remove`](Type-std-ds-set-hashset-1613617709.md#method-method-std-ds-set-hashset-remove-function-remove-key-std-ds-set-ml-1015320057) | `std/ds/set.ml:62` | 3 | 1 | 1 | 0 | 0 | 53.15 | 77.38 |
| [`std.ds.stack.Stack.clear`](Type-std-ds-stack-stack-2051682853.md#method-method-std-ds-stack-stack-clear-function-clear-std-ds-stack-ml-244409422) | `std/ds/stack.ml:175` | 7 | 5 | 1 | 0 | 0 | 174.17 | 65.74 |
| [`std.ds.stack.Stack.fromArray`](Type-std-ds-stack-stack-2051682853.md#static_method-static-method-std-ds-stack-stack-fromarray-static-function-fromarray-values-std-ds-stack-ml-1532778091) | `std/ds/stack.ml:128` | 3 | 1 | 1 | 0 | 0 | 83.76 | 75.99 |
| [`std.ds.stack.Stack.isEmpty`](Type-std-ds-stack-stack-2051682853.md#method-method-std-ds-stack-stack-isempty-function-isempty-std-ds-stack-ml-879125514) | `std/ds/stack.ml:169` | 4 | 2 | 1 | 0 | 0 | 80 | 73.41 |
| [`std.ds.stack.Stack.len`](Type-std-ds-stack-stack-2051682853.md#method-method-std-ds-stack-stack-len-function-len-std-ds-stack-ml-1431646790) | `std/ds/stack.ml:163` | 4 | 2 | 1 | 0 | 0 | 68.53 | 73.88 |
| [`std.ds.stack.Stack.new`](Type-std-ds-stack-stack-2051682853.md#static_method-static-method-std-ds-stack-stack-new-static-function-new-std-ds-stack-ml-1244206485) | `std/ds/stack.ml:122` | 3 | 1 | 1 | 0 | 0 | 79.95 | 76.13 |
| [`std.ds.stack.Stack.peek`](Type-std-ds-stack-stack-2051682853.md#method-method-std-ds-stack-stack-peek-function-peek-std-ds-stack-ml-520126940) | `std/ds/stack.ml:232` | 9 | 6 | 2 | 1 | 1 | 175.69 | 63.2 |
| [`std.ds.stack.Stack.peekOr`](Type-std-ds-stack-stack-2051682853.md#method-method-std-ds-stack-stack-peekor-function-peekor-fallbackvalue-std-ds-stack-ml-938237637) | `std/ds/stack.ml:244` | 7 | 4 | 2 | 1 | 1 | 114.45 | 66.88 |
| [`std.ds.stack.Stack.pop`](Type-std-ds-stack-stack-2051682853.md#method-method-std-ds-stack-stack-pop-function-pop-std-ds-stack-ml-337641410) | `std/ds/stack.ml:253` | 15 | 12 | 2 | 1 | 1 | 316.36 | 56.57 |
| [`std.ds.stack.Stack.popOr`](Type-std-ds-stack-stack-2051682853.md#method-method-std-ds-stack-stack-popor-function-popor-fallbackvalue-std-ds-stack-ml-1004619701) | `std/ds/stack.ml:272` | 7 | 4 | 2 | 1 | 1 | 114.45 | 66.88 |
| [`std.ds.stack.Stack.push`](Type-std-ds-stack-stack-2051682853.md#method-method-std-ds-stack-stack-push-function-push-value-std-ds-stack-ml-1856663047) | `std/ds/stack.ml:185` | 14 | 11 | 2 | 1 | 1 | 366.8 | 56.77 |
| [`std.ds.stack.Stack.pushAll`](Type-std-ds-stack-stack-2051682853.md#method-method-std-ds-stack-stack-pushall-function-pushall-values-std-ds-stack-ml-2011042572) | `std/ds/stack.ml:203` | 24 | 18 | 5 | 4 | 1 | 646.24 | 49.54 |
| [`std.ds.stack.Stack.toArray`](Type-std-ds-stack-stack-2051682853.md#method-method-std-ds-stack-stack-toarray-function-toarray-std-ds-stack-ml-1503124416) | `std/ds/stack.ml:281` | 11 | 8 | 2 | 1 | 1 | 247.59 | 60.25 |
| [`std.encoding.base64.fromBase64`](File-std-encoding-base64-ml-1044483879.md#function-function-std-encoding-base64-frombase64-function-frombase64-text-std-encoding-base64-ml-1409232600) | `std/encoding/base64.ml:157` | 151 | 81 | 34 | 58 | 3 | 6106.2 | 21.39 |
| [`std.encoding.base64.toBase64`](File-std-encoding-base64-ml-1044483879.md#function-function-std-encoding-base64-tobase64-function-tobase64-b-std-encoding-base64-ml-696343249) | `std/encoding/base64.ml:105` | 41 | 34 | 6 | 7 | 2 | 1750.03 | 41.3 |
| [`std.encoding.csv.parse`](File-std-encoding-csv-ml-1998903384.md#function-function-std-encoding-csv-parse-function-parse-text-delimiter-std-encoding-csv-ml-241588026) | `std/encoding/csv.ml:23` | 53 | 52 | 24 | 52 | 5 | 2480.06 | 35.39 |
| [`std.encoding.csv.stringify`](File-std-encoding-csv-ml-1998903384.md#function-function-std-encoding-csv-stringify-function-stringify-rows-delimiter-std-encoding-csv-ml-2121909944) | `std/encoding/csv.ml:80` | 29 | 26 | 14 | 24 | 4 | 1583.05 | 43.81 |
| [`std.encoding.hex.decode`](File-std-encoding-hex-ml-900742095.md#function-function-std-encoding-hex-decode-function-decode-s-std-encoding-hex-ml-994210004) | `std/encoding/hex.ml:58` | 3 | 1 | 1 | 0 | 0 | 36 | 78.56 |
| [`std.encoding.hex.decodeOr`](File-std-encoding-hex-ml-900742095.md#function-function-std-encoding-hex-decodeor-function-decodeor-s-fallbackbytes-std-encoding-hex-ml-1574510785) | `std/encoding/hex.ml:72` | 7 | 4 | 2 | 1 | 1 | 118.54 | 66.77 |
| [`std.encoding.hex.decodeOrError`](File-std-encoding-hex-ml-900742095.md#function-function-std-encoding-hex-decodeorerror-function-decodeorerror-s-std-encoding-hex-ml-1933310858) | `std/encoding/hex.ml:83` | 10 | 6 | 3 | 2 | 1 | 194.49 | 61.76 |
| [`std.encoding.hex.encode`](File-std-encoding-hex-ml-900742095.md#function-function-std-encoding-hex-encode-function-encode-b-std-encoding-hex-ml-1999249601) | `std/encoding/hex.ml:42` | 3 | 1 | 1 | 0 | 0 | 36 | 78.56 |
| [`std.encoding.hex.encodeUpper`](File-std-encoding-hex-ml-900742095.md#function-function-std-encoding-hex-encodeupper-function-encodeupper-b-std-encoding-hex-ml-1884024969) | `std/encoding/hex.ml:48` | 7 | 4 | 2 | 1 | 1 | 129.27 | 66.51 |
| [`std.encoding.hex.isValid`](File-std-encoding-hex-ml-900742095.md#function-function-std-encoding-hex-isvalid-function-isvalid-s-std-encoding-hex-ml-1745609812) | `std/encoding/hex.ml:64` | 4 | 2 | 1 | 0 | 0 | 74.01 | 73.64 |
| [`std.encoding.toml.parse`](File-std-encoding-toml-ml-2119799594.md#function-function-std-encoding-toml-parse-function-parse-text-std-encoding-toml-ml-1316698112) | `std/encoding/toml.ml:455` | 33 | 36 | 24 | 35 | 3 | 2143.32 | 40.32 |
| [`std.encoding.toml.Table.get`](Type-std-encoding-toml-table-2051710291.md#method-method-std-encoding-toml-table-get-function-get-key-std-encoding-toml-ml-1526351185) | `std/encoding/toml.ml:26` | 5 | 4 | 2 | 1 | 1 | 141.78 | 69.42 |
| [`std.encoding.toml.Table.has`](Type-std-encoding-toml-table-2051710291.md#method-method-std-encoding-toml-table-has-function-has-key-std-encoding-toml-ml-1237105361) | `std/encoding/toml.ml:34` | 1 | 1 | 1 | 0 | 0 | 53.15 | 87.78 |
| [`std.encoding.toml.Table.keys`](Type-std-encoding-toml-table-2051710291.md#method-method-std-encoding-toml-table-keys-function-keys-std-encoding-toml-ml-159149538) | `std/encoding/toml.ml:37` | 1 | 1 | 1 | 0 | 0 | 46.51 | 88.19 |
| [`std.encoding.utf8.cursor`](File-std-encoding-utf8-ml-79988031.md#function-function-std-encoding-utf8-cursor-function-cursor-text-std-encoding-utf8-ml-2000910848) | `std/encoding/utf8.ml:100` | 4 | 3 | 2 | 1 | 1 | 144.43 | 71.48 |
| [`std.encoding.utf8.Cursor.next`](Type-std-encoding-utf8-cursor-570919870.md#method-method-std-encoding-utf8-cursor-next-function-next-std-encoding-utf8-ml-350376672) | `std/encoding/utf8.ml:89` | 7 | 7 | 3 | 2 | 1 | 300.83 | 63.81 |
| [`std.encoding.utf8.decodeBytes`](File-std-encoding-utf8-ml-79988031.md#function-function-std-encoding-utf8-decodebytes-function-decodebytes-data-std-encoding-utf8-ml-360877101) | `std/encoding/utf8.ml:58` | 10 | 9 | 4 | 4 | 2 | 340.06 | 59.92 |
| [`std.encoding.utf8.encode`](File-std-encoding-utf8-ml-79988031.md#function-function-std-encoding-utf8-encode-function-encode-value-std-encoding-utf8-ml-1069816046) | `std/encoding/utf8.ml:71` | 9 | 9 | 9 | 8 | 1 | 982.15 | 57.02 |
| [`std.encoding.utf8.isValid`](File-std-encoding-utf8-ml-79988031.md#function-function-std-encoding-utf8-isvalid-function-isvalid-value-std-encoding-utf8-ml-463815630) | `std/encoding/utf8.ml:44` | 11 | 11 | 5 | 5 | 2 | 364.35 | 58.67 |
| [`std.encoding.utf8.length`](File-std-encoding-utf8-ml-79988031.md#function-function-std-encoding-utf8-length-function-length-text-std-encoding-utf8-ml-1558054756) | `std/encoding/utf8.ml:107` | 13 | 12 | 4 | 4 | 2 | 405 | 56.91 |
| [`std.encoding.utf8.reverse`](File-std-encoding-utf8-ml-79988031.md#function-function-std-encoding-utf8-reverse-function-reverse-text-std-encoding-utf8-ml-351084032) | `std/encoding/utf8.ml:148` | 14 | 13 | 4 | 4 | 2 | 548.83 | 55.28 |
| [`std.encoding.utf8.sub`](File-std-encoding-utf8-ml-79988031.md#function-function-std-encoding-utf8-sub-function-sub-text-start-count-std-encoding-utf8-ml-185789791) | `std/encoding/utf8.ml:125` | 20 | 20 | 11 | 13 | 2 | 878.97 | 49.53 |
| [`std.fmt.center`](File-std-fmt-ml-2123112301.md#function-function-std-fmt-center-function-center-s-width-ch-std-fmt-ml-887357416) | `std/fmt.ml:66` | 12 | 8 | 6 | 5 | 1 | 465.69 | 56.97 |
| [`std.fmt.line`](File-std-fmt-ml-2123112301.md#function-function-std-fmt-line-function-line-ch-width-std-fmt-ml-1807299147) | `std/fmt.ml:197` | 12 | 7 | 5 | 4 | 1 | 256.76 | 58.91 |
| [`std.fmt.padLeft`](File-std-fmt-ml-2123112301.md#function-function-std-fmt-padleft-function-padleft-s-width-ch-std-fmt-ml-1234037328) | `std/fmt.ml:36` | 10 | 6 | 6 | 5 | 1 | 324.33 | 59.8 |
| [`std.fmt.padRight`](File-std-fmt-ml-2123112301.md#function-function-std-fmt-padright-function-padright-s-width-ch-std-fmt-ml-842685836) | `std/fmt.ml:51` | 10 | 6 | 6 | 5 | 1 | 324.33 | 59.8 |
| [`std.fmt.quote`](File-std-fmt-ml-2123112301.md#function-function-std-fmt-quote-function-quote-s-std-fmt-ml-1511859179) | `std/fmt.ml:84` | 106 | 34 | 25 | 44 | 3 | 3347.04 | 27.78 |
| [`std.fmt.repeat`](File-std-fmt-ml-2123112301.md#function-function-std-fmt-repeat-function-repeat-ch-count-std-fmt-ml-28025468) | `std/fmt.ml:28` | 3 | 1 | 1 | 0 | 0 | 53.15 | 77.38 |
| [`std.fs.appendAllBytes`](File-std-fs-ml-1285967051.md#function-function-std-fs-appendallbytes-function-appendallbytes-path-data-std-fs-ml-372563649) | `std/fs.ml:896` | 10 | 8 | 4 | 3 | 1 | 309.07 | 60.21 |
| [`std.fs.appendAllText`](File-std-fs-ml-1285967051.md#function-function-std-fs-appendalltext-function-appendalltext-path-text-std-fs-ml-1086283032) | `std/fs.ml:911` | 6 | 3 | 3 | 2 | 1 | 174.17 | 66.93 |
| [`std.fs.copyFile`](File-std-fs-ml-1285967051.md#function-function-std-fs-copyfile-function-copyfile-sourcepath-destpath-overwrite-std-fs-ml-1522240000) | `std/fs.ml:824` | 16 | 10 | 6 | 5 | 1 | 418.24 | 54.57 |
| [`std.fs.delete`](File-std-fs-ml-1285967051.md#function-function-std-fs-delete-function-delete-path-std-fs-ml-1227233521) | `std/fs.ml:502` | 21 | 14 | 6 | 7 | 2 | 426.06 | 51.94 |
| [`std.fs.exists`](File-std-fs-ml-1285967051.md#function-function-std-fs-exists-function-exists-path-std-fs-ml-72849833) | `std/fs.ml:347` | 7 | 4 | 2 | 1 | 1 | 118.94 | 66.76 |
| [`std.fs.fileSize`](File-std-fs-ml-1285967051.md#function-function-std-fs-filesize-function-filesize-path-std-fs-ml-274199189) | `std/fs.ml:873` | 16 | 11 | 4 | 3 | 1 | 620.12 | 53.64 |
| [`std.fs.isDir`](File-std-fs-ml-1285967051.md#function-function-std-fs-isdir-function-isdir-path-std-fs-ml-1982632259) | `std/fs.ml:357` | 10 | 6 | 3 | 2 | 1 | 241.48 | 61.1 |
| [`std.fs.isFile`](File-std-fs-ml-1285967051.md#function-function-std-fs-isfile-function-isfile-path-std-fs-ml-137584197) | `std/fs.ml:370` | 6 | 3 | 2 | 1 | 1 | 96.21 | 68.87 |
| [`std.fs.joinPath`](File-std-fs-ml-1285967051.md#function-function-std-fs-joinpath-function-joinpath-base-name-std-fs-ml-1871291558) | `std/fs.ml:380` | 12 | 7 | 6 | 5 | 1 | 303.08 | 58.28 |
| [`std.fs.listDir`](File-std-fs-ml-1285967051.md#function-function-std-fs-listdir-function-listdir-path-std-fs-ml-1461247751) | `std/fs.ml:455` | 39 | 27 | 12 | 18 | 4 | 1298.01 | 41.88 |
| [`std.fs.metadata`](File-std-fs-ml-1285967051.md#function-function-std-fs-metadata-function-metadata-path-std-fs-ml-1856246137) | `std/fs.ml:327` | 16 | 16 | 7 | 7 | 2 | 1188 | 51.26 |
| [`std.fs.moveFile`](File-std-fs-ml-1285967051.md#function-function-std-fs-movefile-function-movefile-sourcepath-destpath-overwrite-std-fs-ml-190963024) | `std/fs.ml:847` | 21 | 13 | 9 | 9 | 2 | 535.05 | 50.84 |
| [`std.fs.readAllBytes`](File-std-fs-ml-1285967051.md#function-function-std-fs-readallbytes-function-readallbytes-path-std-fs-ml-290559245) | `std/fs.ml:620` | 54 | 35 | 11 | 13 | 2 | 2042.42 | 37.55 |
| [`std.fs.readAllLines`](File-std-fs-ml-1285967051.md#function-function-std-fs-readalllines-function-readalllines-path-std-fs-ml-1313468293) | `std/fs.ml:921` | 19 | 13 | 6 | 6 | 2 | 587.77 | 51.91 |
| [`std.fs.readAllText`](File-std-fs-ml-1285967051.md#function-function-std-fs-readalltext-function-readalltext-path-std-fs-ml-1923171005) | `std/fs.ml:738` | 62 | 41 | 13 | 15 | 2 | 2288.45 | 35.63 |
| [`std.fs.writeAllBytes`](File-std-fs-ml-1285967051.md#function-function-std-fs-writeallbytes-function-writeallbytes-path-data-std-fs-ml-354087299) | `std/fs.ml:603` | 12 | 8 | 4 | 3 | 1 | 356.7 | 58.05 |
| [`std.fs.writeAllText`](File-std-fs-ml-1285967051.md#function-function-std-fs-writealltext-function-writealltext-path-text-std-fs-ml-856051952) | `std/fs.ml:696` | 33 | 25 | 8 | 7 | 1 | 1038.47 | 44.68 |
| [`std.io.buffered.openRead`](File-std-io-buffered-ml-1091724606.md#function-function-std-io-buffered-openread-function-openread-path-buffersize-16384-std-io-buffered-ml-902124654) | `std/io/buffered.ml:123` | 8 | 6 | 5 | 4 | 1 | 408.6 | 61.34 |
| [`std.io.buffered.Reader.close`](Type-std-io-buffered-reader-1662224642.md#method-method-std-io-buffered-reader-close-function-close-std-io-buffered-ml-645111445) | `std/io/buffered.ml:103` | 3 | 1 | 1 | 0 | 0 | 44.38 | 77.92 |
| [`std.io.buffered.Reader.readInto`](Type-std-io-buffered-reader-1662224642.md#method-method-std-io-buffered-reader-readinto-function-readinto-destination-offset-count-std-io-buffered-ml-1726943907) | `std/io/buffered.ml:26` | 17 | 19 | 7 | 9 | 2 | 781.89 | 51.96 |
| [`std.io.buffered.Reader.readLine`](Type-std-io-buffered-reader-1662224642.md#method-method-std-io-buffered-reader-readline-function-readline-maximumbytes-std-io-buffered-ml-1372635464) | `std/io/buffered.ml:47` | 5 | 4 | 2 | 1 | 1 | 159.91 | 69.05 |
| [`std.io.buffered.Reader.readLineBytes`](Type-std-io-buffered-reader-1662224642.md#method-method-std-io-buffered-reader-readlinebytes-function-readlinebytes-maximumbytes-std-io-buffered-ml-1418553178) | `std/io/buffered.ml:55` | 46 | 48 | 20 | 36 | 3 | 2240.19 | 37.58 |
| [`std.io.file.append`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-append-function-append-file-source-sourceoffset-count-std-io-file-ml-1717912519) | `std/io/file.ml:642` | 7 | 7 | 3 | 2 | 1 | 259.15 | 64.26 |
| [`std.io.file.atomicMove`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-atomicmove-function-atomicmove-source-destination-replaceexisting-std-io-file-ml-17044359) | `std/io/file.ml:892` | 9 | 12 | 10 | 9 | 1 | 660.68 | 58.09 |
| [`std.io.file.close`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-close-function-close-file-std-io-file-ml-1917059369) | `std/io/file.ml:746` | 12 | 12 | 5 | 5 | 2 | 411.2 | 57.48 |
| [`std.io.file.create`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-create-function-create-path-std-io-file-ml-118505396) | `std/io/file.ml:532` | 3 | 1 | 1 | 0 | 0 | 71.7 | 76.47 |
| [`std.io.file.createDirectories`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-createdirectories-function-createdirectories-path-std-io-file-ml-971221346) | `std/io/file.ml:784` | 24 | 23 | 15 | 20 | 4 | 1202.86 | 46.31 |
| [`std.io.file.createDirectory`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-createdirectory-function-createdirectory-path-std-io-file-ml-1346524798) | `std/io/file.ml:765` | 6 | 7 | 5 | 4 | 1 | 302.86 | 64.98 |
| [`std.io.file.createDurable`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-createdurable-function-createdurable-path-std-io-file-ml-1821741618) | `std/io/file.ml:544` | 3 | 1 | 1 | 0 | 0 | 69.19 | 76.57 |
| [`std.io.file.createNew`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-createnew-function-createnew-path-std-io-file-ml-1821480312) | `std/io/file.ml:538` | 3 | 1 | 1 | 0 | 0 | 71.7 | 76.47 |
| [`std.io.file.createNewDurable`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-createnewdurable-function-createnewdurable-path-std-io-file-ml-825041504) | `std/io/file.ml:550` | 3 | 1 | 1 | 0 | 0 | 69.19 | 76.57 |
| [`std.io.file.deletePath`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-deletepath-function-deletepath-path-std-io-file-ml-291993508) | `std/io/file.ml:843` | 6 | 7 | 5 | 4 | 1 | 326.9 | 64.75 |
| [`std.io.file.directoryExists`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-directoryexists-function-directoryexists-path-std-io-file-ml-1671780194) | `std/io/file.ml:837` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.io.file.fileExists`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-fileexists-function-fileexists-path-std-io-file-ml-1075595960) | `std/io/file.ml:831` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.io.file.FileHandle.append`](Type-std-io-file-filehandle-736043342.md#method-method-std-io-file-filehandle-append-function-append-source-sourceoffset-count-std-io-file-ml-1706463078) | `std/io/file.ml:121` | 3 | 1 | 1 | 0 | 0 | 109.39 | 75.18 |
| [`std.io.file.FileHandle.close`](Type-std-io-file-filehandle-736043342.md#method-method-std-io-file-filehandle-close-function-close-std-io-file-ml-1593295218) | `std/io/file.ml:159` | 4 | 3 | 2 | 1 | 1 | 101.58 | 72.55 |
| [`std.io.file.FileHandle.create`](Type-std-io-file-filehandle-736043342.md#static_method-static-method-std-io-file-filehandle-create-static-function-create-path-std-io-file-ml-1622967168) | `std/io/file.ml:68` | 3 | 1 | 1 | 0 | 0 | 68.11 | 76.62 |
| [`std.io.file.FileHandle.createDurable`](Type-std-io-file-filehandle-736043342.md#static_method-static-method-std-io-file-filehandle-createdurable-static-function-createdurable-path-std-io-file-ml-1941964896) | `std/io/file.ml:80` | 3 | 1 | 1 | 0 | 0 | 68.11 | 76.62 |
| [`std.io.file.FileHandle.createNew`](Type-std-io-file-filehandle-736043342.md#static_method-static-method-std-io-file-filehandle-createnew-static-function-createnew-path-std-io-file-ml-891589276) | `std/io/file.ml:74` | 3 | 1 | 1 | 0 | 0 | 68.11 | 76.62 |
| [`std.io.file.FileHandle.createNewDurable`](Type-std-io-file-filehandle-736043342.md#static_method-static-method-std-io-file-filehandle-createnewdurable-static-function-createnewdurable-path-std-io-file-ml-1936737546) | `std/io/file.ml:86` | 3 | 1 | 1 | 0 | 0 | 68.11 | 76.62 |
| [`std.io.file.FileHandle.flush`](Type-std-io-file-filehandle-736043342.md#method-method-std-io-file-filehandle-flush-function-flush-std-io-file-ml-1576395282) | `std/io/file.ml:137` | 3 | 1 | 1 | 0 | 0 | 58.81 | 77.07 |
| [`std.io.file.FileHandle.isClosed`](Type-std-io-file-filehandle-736043342.md#method-method-std-io-file-filehandle-isclosed-function-isclosed-std-io-file-ml-1324571678) | `std/io/file.ml:154` | 3 | 1 | 1 | 0 | 0 | 31.7 | 78.95 |
| [`std.io.file.FileHandle.lock`](Type-std-io-file-filehandle-736043342.md#method-method-std-io-file-filehandle-lock-function-lock-mode-wait-std-io-file-ml-1859906828) | `std/io/file.ml:144` | 3 | 1 | 1 | 0 | 0 | 91.38 | 75.73 |
| [`std.io.file.FileHandle.openRead`](Type-std-io-file-filehandle-736043342.md#static_method-static-method-std-io-file-filehandle-openread-static-function-openread-path-std-io-file-ml-1325159872) | `std/io/file.ml:48` | 3 | 1 | 1 | 0 | 0 | 68.11 | 76.62 |
| [`std.io.file.FileHandle.openReadWrite`](Type-std-io-file-filehandle-736043342.md#static_method-static-method-std-io-file-filehandle-openreadwrite-static-function-openreadwrite-path-createifmissing-std-io-file-ml-1919434595) | `std/io/file.ml:55` | 3 | 1 | 1 | 0 | 0 | 87.57 | 75.86 |
| [`std.io.file.FileHandle.openReadWriteDurable`](Type-std-io-file-filehandle-736043342.md#static_method-static-method-std-io-file-filehandle-openreadwritedurable-static-function-openreadwritedurable-path-createifmissing-std-io-file-ml-2146529015) | `std/io/file.ml:62` | 3 | 1 | 1 | 0 | 0 | 87.57 | 75.86 |
| [`std.io.file.FileHandle.readAt`](Type-std-io-file-filehandle-736043342.md#method-method-std-io-file-filehandle-readat-function-readat-fileoffset-destination-destinationoffset-count-std-io-file-ml-435346217) | `std/io/file.ml:95` | 3 | 1 | 1 | 0 | 0 | 128 | 74.7 |
| [`std.io.file.FileHandle.readExactAt`](Type-std-io-file-filehandle-736043342.md#method-method-std-io-file-filehandle-readexactat-function-readexactat-fileoffset-destination-destinationoffset-count-std-io-file-ml-549780093) | `std/io/file.ml:104` | 3 | 1 | 1 | 0 | 0 | 128 | 74.7 |
| [`std.io.file.FileHandle.size`](Type-std-io-file-filehandle-736043342.md#method-method-std-io-file-filehandle-size-function-size-std-io-file-ml-654964302) | `std/io/file.ml:126` | 3 | 1 | 1 | 0 | 0 | 58.81 | 77.07 |
| [`std.io.file.FileHandle.truncate`](Type-std-io-file-filehandle-736043342.md#method-method-std-io-file-filehandle-truncate-function-truncate-newsize-std-io-file-ml-1422349835) | `std/io/file.ml:132` | 3 | 1 | 1 | 0 | 0 | 74.01 | 76.37 |
| [`std.io.file.FileHandle.unlock`](Type-std-io-file-filehandle-736043342.md#method-method-std-io-file-filehandle-unlock-function-unlock-std-io-file-ml-1568670926) | `std/io/file.ml:149` | 3 | 1 | 1 | 0 | 0 | 58.81 | 77.07 |
| [`std.io.file.FileHandle.writeAt`](Type-std-io-file-filehandle-736043342.md#method-method-std-io-file-filehandle-writeat-function-writeat-fileoffset-source-sourceoffset-count-std-io-file-ml-2075982205) | `std/io/file.ml:113` | 3 | 1 | 1 | 0 | 0 | 128 | 74.7 |
| [`std.io.file.flush`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-flush-function-flush-file-std-io-file-ml-1772033725) | `std/io/file.ml:682` | 7 | 8 | 4 | 3 | 1 | 252.17 | 64.21 |
| [`std.io.file.joinPath`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-joinpath-function-joinpath-left-right-std-io-file-ml-648345826) | `std/io/file.ml:853` | 3 | 1 | 1 | 0 | 0 | 64.53 | 76.79 |
| [`std.io.file.lock`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-lock-function-lock-file-mode-wait-std-io-file-ml-1414253107) | `std/io/file.ml:698` | 18 | 22 | 10 | 10 | 2 | 1037.48 | 50.15 |
| [`std.io.file.movePath`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-movepath-function-movepath-source-destination-replaceexisting-std-io-file-ml-1359616939) | `std/io/file.ml:910` | 3 | 1 | 1 | 0 | 0 | 69.19 | 76.57 |
| [`std.io.file.openRead`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-openread-function-openread-path-std-io-file-ml-808384584) | `std/io/file.ml:506` | 3 | 1 | 1 | 0 | 0 | 71.7 | 76.47 |
| [`std.io.file.openReadWrite`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-openreadwrite-function-openreadwrite-path-createifmissing-std-io-file-ml-1630995317) | `std/io/file.ml:513` | 6 | 6 | 3 | 2 | 1 | 241.48 | 65.94 |
| [`std.io.file.openReadWriteDurable`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-openreadwritedurable-function-openreadwritedurable-path-createifmissing-std-io-file-ml-1261778099) | `std/io/file.ml:523` | 6 | 6 | 3 | 2 | 1 | 238.42 | 65.98 |
| [`std.io.file.pathExists`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-pathexists-function-pathexists-path-std-io-file-ml-2037795076) | `std/io/file.ml:825` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.io.file.readAllBytes`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-readallbytes-function-readallbytes-path-maximumbytes-std-io-file-ml-888056637) | `std/io/file.ml:860` | 16 | 22 | 9 | 9 | 2 | 871.16 | 51.94 |
| [`std.io.file.readAllText`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-readalltext-function-readalltext-path-maximumbytes-std-io-file-ml-2121359345) | `std/io/file.ml:880` | 7 | 7 | 3 | 2 | 1 | 260.06 | 64.25 |
| [`std.io.file.readAt`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-readat-function-readat-file-fileoffset-destination-destinationoffset-count-std-io-file-ml-1658255612) | `std/io/file.ml:560` | 14 | 19 | 9 | 8 | 1 | 993.8 | 52.8 |
| [`std.io.file.readExactAt`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-readexactat-function-readexactat-file-fileoffset-destination-destinationoffset-count-std-io-file-ml-560496664) | `std/io/file.ml:588` | 10 | 9 | 4 | 5 | 2 | 387.64 | 59.52 |
| [`std.io.file.removeDirectory`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-removedirectory-function-removedirectory-path-std-io-file-ml-253072106) | `std/io/file.ml:813` | 5 | 5 | 4 | 3 | 1 | 227.55 | 67.71 |
| [`std.io.file.size`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-size-function-size-file-std-io-file-ml-1605500929) | `std/io/file.ml:652` | 7 | 7 | 3 | 2 | 1 | 285.29 | 63.97 |
| [`std.io.file.syncDirectory`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-syncdirectory-function-syncdirectory-path-std-io-file-ml-367043320) | `std/io/file.ml:916` | 4 | 3 | 3 | 2 | 1 | 156.08 | 71.11 |
| [`std.io.file.truncate`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-truncate-function-truncate-file-newsize-std-io-file-ml-718471930) | `std/io/file.ml:668` | 7 | 8 | 7 | 6 | 1 | 456.51 | 62 |
| [`std.io.file.unlock`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-unlock-function-unlock-file-std-io-file-ml-810506305) | `std/io/file.ml:730` | 9 | 10 | 4 | 3 | 1 | 377.83 | 60.6 |
| [`std.io.file.writeAt`](File-std-io-file-ml-2074692665.md#function-function-std-io-file-writeat-function-writeat-file-fileoffset-source-sourceoffset-count-std-io-file-ml-307314880) | `std/io/file.ml:605` | 19 | 24 | 11 | 13 | 2 | 1225.79 | 49 |
| [`std.io.temp.createFile`](File-std-io-temp-ml-742334585.md#function-function-std-io-temp-createfile-function-createfile-parent-void-std-io-temp-ml-1637274940) | `std/io/temp.ml:35` | 17 | 15 | 11 | 13 | 2 | 1000.18 | 50.67 |
| [`std.io.temp.directory`](File-std-io-temp-ml-742334585.md#function-function-std-io-temp-directory-function-directory-std-io-temp-ml-539060721) | `std/io/temp.ml:18` | 8 | 8 | 4 | 3 | 1 | 346.79 | 61.98 |
| [`std.json.escape`](File-std-json-ml-1048898616.md#function-function-std-json-escape-function-escape-text-std-json-ml-800878101) | `std/json.ml:1266` | 65 | 42 | 19 | 45 | 4 | 1967.92 | 34.83 |
| [`std.json.get`](File-std-json-ml-1048898616.md#function-function-std-json-get-function-get-value-path-std-json-ml-381339258) | `std/json.ml:1154` | 104 | 73 | 32 | 81 | 5 | 2531.39 | 27.87 |
| [`std.json.parse`](File-std-json-ml-1048898616.md#function-function-std-json-parse-function-parse-text-std-json-ml-932169975) | `std/json.ml:1087` | 12 | 8 | 3 | 2 | 1 | 370 | 58.07 |
| [`std.json.stringify`](File-std-json-ml-1048898616.md#function-function-std-json-stringify-function-stringify-value-std-json-ml-1933583421) | `std/json.ml:1120` | 5 | 3 | 1 | 0 | 0 | 141.78 | 69.55 |
| [`std.json.stringifyPretty`](File-std-json-ml-1048898616.md#function-function-std-json-stringifypretty-function-stringifypretty-value-indent-as-int-void-std-json-ml-174975030) | `std/json.ml:1133` | 12 | 8 | 3 | 3 | 2 | 322.02 | 58.5 |
| [`std.json.tryParse`](File-std-json-ml-1048898616.md#function-function-std-json-tryparse-function-tryparse-text-std-json-ml-1655809381) | `std/json.ml:1102` | 10 | 6 | 3 | 2 | 1 | 166.8 | 62.22 |
| [`std.json.typeName`](File-std-json-ml-1048898616.md#function-function-std-json-typename-function-typename-value-std-json-ml-1873812483) | `std/json.ml:1338` | 21 | 11 | 9 | 9 | 2 | 393.5 | 51.78 |
| [`std.log.create`](File-std-log-ml-975626106.md#function-function-std-log-create-function-create-minimumlevel-level-info-sink-void-std-log-ml-679204505) | `std/log.ml:83` | 6 | 7 | 4 | 3 | 1 | 330.34 | 64.85 |
| [`std.log.format`](File-std-log-ml-975626106.md#function-function-std-log-format-function-format-entry-std-log-ml-2138629098) | `std/log.ml:67` | 6 | 5 | 3 | 2 | 1 | 374.44 | 64.6 |
| [`std.log.Logger.debug`](Type-std-log-logger-1400996812.md#method-method-std-log-logger-debug-function-debug-message-std-log-ml-2014835808) | `std/log.ml:47` | 1 | 1 | 1 | 0 | 0 | 66.61 | 87.1 |
| [`std.log.Logger.info`](Type-std-log-logger-1400996812.md#method-method-std-log-logger-info-function-info-message-std-log-ml-1999309242) | `std/log.ml:50` | 1 | 1 | 1 | 0 | 0 | 66.61 | 87.1 |
| [`std.log.Logger.logError`](Type-std-log-logger-1400996812.md#method-method-std-log-logger-logerror-function-logerror-message-std-log-ml-1876749838) | `std/log.ml:56` | 1 | 1 | 1 | 0 | 0 | 66.61 | 87.1 |
| [`std.log.Logger.warning`](Type-std-log-logger-1400996812.md#method-method-std-log-logger-warning-function-warning-message-std-log-ml-1192221418) | `std/log.ml:53` | 1 | 1 | 1 | 0 | 0 | 66.61 | 87.1 |
| [`std.log.Logger.write`](Type-std-log-logger-1400996812.md#method-method-std-log-logger-write-function-write-level-message-std-log-ml-278695352) | `std/log.ml:36` | 8 | 9 | 5 | 4 | 1 | 437.59 | 61.13 |
| [`std.math._linear._absFloat`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-absfloat-function-absfloat-value-std-math-linear-ml-1140946506) | `std/math/_linear.ml:104` | 4 | 3 | 2 | 1 | 1 | 85.11 | 73.08 |
| [`std.math._linear._addFloat`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-addfloat-function-addfloat-left-right-std-math-linear-ml-1331141440) | `std/math/_linear.ml:46` | 8 | 3 | 1 | 0 | 0 | 209.59 | 63.91 |
| [`std.math._linear._addInt`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-addint-function-addint-left-right-std-math-linear-ml-1153787270) | `std/math/_linear.ml:160` | 4 | 3 | 2 | 1 | 1 | 126.71 | 71.87 |
| [`std.math._linear._asFloat`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-asfloat-function-asfloat-value-std-math-linear-ml-881218904) | `std/math/_linear.ml:36` | 4 | 3 | 2 | 1 | 1 | 88.81 | 72.95 |
| [`std.math._linear._combine`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-combine-function-combine-left-right-floating-operation-std-math-linear-ml-1803521935) | `std/math/_linear.ml:275` | 20 | 19 | 7 | 17 | 4 | 802.93 | 50.34 |
| [`std.math._linear._copy`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-copy-function-copy-values-floating-std-math-linear-ml-927378067) | `std/math/_linear.ml:112` | 14 | 10 | 4 | 5 | 2 | 355.74 | 56.6 |
| [`std.math._linear._differenceOfProducts`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-differenceofproducts-function-differenceofproducts-a-b-c-d-floating-std-math-linear-ml-240450979) | `std/math/_linear.ml:206` | 11 | 8 | 5 | 5 | 2 | 510.32 | 57.65 |
| [`std.math._linear._divideFloat`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-dividefloat-function-dividefloat-a-b-std-math-linear-ml-1737032422) | `std/math/_linear.ml:82` | 6 | 1 | 1 | 0 | 0 | 145.95 | 67.74 |
| [`std.math._linear._dot`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-dot-function-dot-left-leftstart-right-rightstart-count-floating-rightstride-1-std-math-linear-ml-531494979) | `std/math/_linear.ml:226` | 41 | 35 | 10 | 16 | 3 | 1600.08 | 41.04 |
| [`std.math._linear._hasFloat`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-hasfloat-function-hasfloat-values-std-math-linear-ml-1116369139) | `std/math/_linear.ml:23` | 10 | 9 | 4 | 4 | 2 | 294.41 | 60.36 |
| [`std.math._linear._isFloat`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-isfloat-function-isfloat-value-std-math-linear-ml-1878993096) | `std/math/_linear.ml:15` | 5 | 4 | 3 | 2 | 1 | 153.73 | 69.04 |
| [`std.math._linear._multiplyFloat`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-multiplyfloat-function-multiplyfloat-left-right-std-math-linear-ml-274385372) | `std/math/_linear.ml:70` | 8 | 3 | 1 | 0 | 0 | 209.59 | 63.91 |
| [`std.math._linear._multiplyInt`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-multiplyint-function-multiplyint-left-right-std-math-linear-ml-659189872) | `std/math/_linear.ml:195` | 4 | 3 | 2 | 1 | 1 | 128.93 | 71.82 |
| [`std.math._linear._narrow`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-narrow-function-narrow-value-std-math-linear-ml-1928549564) | `std/math/_linear.ml:129` | 18 | 16 | 11 | 12 | 2 | 640.64 | 51.49 |
| [`std.math._linear._scale`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-scale-function-scale-values-factor-floating-std-math-linear-ml-13405414) | `std/math/_linear.ml:300` | 18 | 12 | 4 | 5 | 2 | 441.62 | 53.56 |
| [`std.math._linear._smallProduct`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-smallproduct-function-smallproduct-left-right-std-math-linear-ml-801952118) | `std/math/_linear.ml:181` | 3 | 1 | 1 | 0 | 0 | 151.24 | 74.2 |
| [`std.math._linear._subtractFloat`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-subtractfloat-function-subtractfloat-left-right-std-math-linear-ml-964336972) | `std/math/_linear.ml:58` | 8 | 3 | 1 | 0 | 0 | 209.59 | 63.91 |
| [`std.math._linear._subtractInt`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-subtractint-function-subtractint-left-right-std-math-linear-ml-438866632) | `std/math/_linear.ml:168` | 9 | 7 | 5 | 6 | 2 | 259.15 | 61.61 |
| [`std.math._linear._subtractProductFloat`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-subtractproductfloat-function-subtractproductfloat-value-factor-coefficient-std-math-linear-ml-613338294) | `std/math/_linear.ml:93` | 8 | 1 | 1 | 0 | 0 | 245.27 | 63.43 |
| [`std.math._linear._sumFits`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-sumfits-function-sumfits-left-right-std-math-linear-ml-246940708) | `std/math/_linear.ml:151` | 5 | 5 | 3 | 2 | 1 | 159.91 | 68.92 |
| [`std.math._linear._wideProduct`](File-std-math-linear-ml-2042170813.md#function-function-std-math-linear-wideproduct-function-wideproduct-left-right-std-math-linear-ml-2119013500) | `std/math/_linear.ml:188` | 3 | 1 | 1 | 0 | 0 | 103.61 | 75.35 |
| [`std.math.abs`](File-std-math-ml-790065500.md#function-function-std-math-abs-function-abs-x-std-math-ml-573377840) | `std/math.ml:64` | 9 | 5 | 3 | 2 | 1 | 134.89 | 63.87 |
| [`std.math.acos`](File-std-math-ml-790065500.md#function-function-std-math-acos-function-acos-x-std-math-ml-1386598144) | `std/math.ml:626` | 4 | 2 | 1 | 0 | 0 | 195.4 | 70.69 |
| [`std.math.asin`](File-std-math-ml-790065500.md#function-function-std-math-asin-function-asin-x-std-math-ml-224541764) | `std/math.ml:619` | 4 | 2 | 1 | 0 | 0 | 195.4 | 70.69 |
| [`std.math.atan`](File-std-math-ml-790065500.md#function-function-std-math-atan-function-atan-x-std-math-ml-2132826072) | `std/math.ml:439` | 17 | 13 | 3 | 2 | 1 | 555 | 53.54 |
| [`std.math.atan2`](File-std-math-ml-790065500.md#function-function-std-math-atan2-function-atan2-y-x-std-math-ml-1842524175) | `std/math.ml:464` | 19 | 12 | 6 | 6 | 2 | 499.96 | 52.4 |
| [`std.math.bigint.add`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-add-function-add-left-as-bigint-right-as-bigint-std-math-bigint-ml-1323246010) | `std/math/bigint.ml:376` | 6 | 6 | 3 | 2 | 1 | 450.45 | 64.04 |
| [`std.math.bigint.bitLength`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-bitlength-function-bitlength-value-as-bigint-std-math-bigint-ml-1658759427) | `std/math/bigint.ml:356` | 3 | 1 | 1 | 0 | 0 | 57.36 | 77.14 |
| [`std.math.bigint.compare`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-compare-function-compare-left-as-bigint-right-as-bigint-std-math-bigint-ml-1429861098) | `std/math/bigint.ml:363` | 9 | 8 | 4 | 4 | 2 | 267.57 | 61.65 |
| [`std.math.bigint.divRem`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-divrem-function-divrem-left-as-bigint-right-as-bigint-std-math-bigint-ml-1996949676) | `std/math/bigint.ml:400` | 4 | 2 | 1 | 0 | 0 | 248.8 | 69.96 |
| [`std.math.bigint.fromDecimal`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-fromdecimal-function-fromdecimal-text-as-string-std-math-bigint-ml-565970637) | `std/math/bigint.ml:222` | 25 | 22 | 10 | 11 | 2 | 1071.12 | 46.95 |
| [`std.math.bigint.fromInt`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-fromint-function-fromint-value-as-int-std-math-bigint-ml-937367161) | `std/math/bigint.ml:210` | 8 | 8 | 3 | 2 | 1 | 323.85 | 62.32 |
| [`std.math.bigint.fromSignedBytesLE`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-fromsignedbytesle-function-fromsignedbytesle-input-as-bytes-std-math-bigint-ml-849010690) | `std/math/bigint.ml:302` | 3 | 1 | 1 | 0 | 0 | 144.95 | 74.32 |
| [`std.math.bigint.fromUnsignedBytesLE`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-fromunsignedbytesle-function-fromunsignedbytesle-input-as-bytes-std-math-bigint-ml-200422588) | `std/math/bigint.ml:296` | 3 | 1 | 1 | 0 | 0 | 57.36 | 77.14 |
| [`std.math.bigint.gcd`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-gcd-function-gcd-left-as-bigint-right-as-bigint-std-math-bigint-ml-283413028) | `std/math/bigint.ml:424` | 10 | 7 | 2 | 1 | 1 | 266.27 | 60.93 |
| [`std.math.bigint.mod`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-mod-function-mod-value-as-bigint-modulus-as-bigint-std-math-bigint-ml-1493699165) | `std/math/bigint.ml:416` | 4 | 3 | 3 | 2 | 1 | 235.02 | 69.86 |
| [`std.math.bigint.modInverse`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-modinverse-function-modinverse-value-as-bigint-modulus-as-bigint-std-math-bigint-ml-140003125) | `std/math/bigint.ml:438` | 16 | 14 | 3 | 2 | 1 | 608.76 | 53.83 |
| [`std.math.bigint.modPow`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-modpow-function-modpow-value-as-bigint-exponent-as-bigint-modulus-as-bigint-cancelled-void-state-void-std-math-bigint-ml-1451034859) | `std/math/bigint.ml:657` | 3 | 1 | 1 | 0 | 0 | 170.97 | 73.82 |
| [`std.math.bigint.modPowWithContext`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-modpowwithcontext-function-modpowwithcontext-value-as-bigint-exponent-as-bigint-context-as-modulus-cancelled-void-state-void-std-math-bigint-ml-813750041) | `std/math/bigint.ml:637` | 13 | 18 | 8 | 7 | 1 | 1201.07 | 53.06 |
| [`std.math.bigint.multiply`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-multiply-function-multiply-left-as-bigint-right-as-bigint-std-math-bigint-ml-1603270864) | `std/math/bigint.ml:393` | 3 | 1 | 1 | 0 | 0 | 143.06 | 74.36 |
| [`std.math.bigint.multiplyMod`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-multiplymod-function-multiplymod-left-as-bigint-right-as-bigint-context-as-modulus-std-math-bigint-ml-1864476244) | `std/math/bigint.ml:501` | 13 | 14 | 5 | 4 | 1 | 1212.78 | 53.44 |
| [`std.math.bigint.prepareModulus`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-preparemodulus-function-preparemodulus-modulus-as-bigint-std-math-bigint-ml-1694341737) | `std/math/bigint.ml:479` | 15 | 14 | 6 | 5 | 1 | 911.65 | 52.81 |
| [`std.math.bigint.subtract`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-subtract-function-subtract-left-as-bigint-right-as-bigint-std-math-bigint-ml-575780432) | `std/math/bigint.ml:386` | 3 | 1 | 1 | 0 | 0 | 122.62 | 74.83 |
| [`std.math.bigint.toDecimal`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-todecimal-function-todecimal-value-as-bigint-std-math-bigint-ml-786286137) | `std/math/bigint.ml:250` | 14 | 14 | 5 | 5 | 2 | 570.82 | 55.02 |
| [`std.math.bigint.toSignedBytesLE`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-tosignedbytesle-function-tosignedbytesle-value-as-bigint-std-math-bigint-ml-2116606199) | `std/math/bigint.ml:337` | 16 | 13 | 7 | 9 | 2 | 693.35 | 52.9 |
| [`std.math.bigint.toUnsignedBytesLE`](File-std-math-bigint-ml-521902704.md#function-function-std-math-bigint-tounsignedbytesle-function-tounsignedbytesle-value-as-bigint-std-math-bigint-ml-1791671573) | `std/math/bigint.ml:330` | 4 | 3 | 2 | 1 | 1 | 138.3 | 71.61 |
| [`std.math.ceil`](File-std-math-ml-790065500.md#function-function-std-math-ceil-function-ceil-x-std-math-ml-1435593484) | `std/math.ml:145` | 10 | 6 | 3 | 2 | 1 | 181.52 | 61.97 |
| [`std.math.ceilInt`](File-std-math-ml-790065500.md#function-function-std-math-ceilint-function-ceilint-x-std-math-ml-2126782320) | `std/math.ml:213` | 7 | 4 | 2 | 1 | 1 | 160.54 | 65.85 |
| [`std.math.clamp`](File-std-math-ml-790065500.md#function-function-std-math-clamp-function-clamp-x-lo-hi-std-math-ml-473254544) | `std/math.ml:93` | 9 | 5 | 3 | 2 | 1 | 118.03 | 64.27 |
| [`std.math.cos`](File-std-math-ml-790065500.md#function-function-std-math-cos-function-cos-x-std-math-ml-638965610) | `std/math.ml:397` | 19 | 15 | 3 | 2 | 1 | 593.88 | 52.28 |
| [`std.math.cosh`](File-std-math-ml-790065500.md#function-function-std-math-cosh-function-cosh-x-std-math-ml-981216312) | `std/math.ml:641` | 5 | 3 | 1 | 0 | 0 | 127.44 | 69.88 |
| [`std.math.degToRad`](File-std-math-ml-790065500.md#function-function-std-math-degtorad-function-degtorad-deg-std-math-ml-600428704) | `std/math.ml:253` | 3 | 1 | 1 | 0 | 0 | 79.95 | 76.13 |
| [`std.math.e`](File-std-math-ml-790065500.md#function-function-std-math-e-function-e-std-math-ml-1291905090) | `std/math.ml:496` | 3 | 1 | 1 | 0 | 0 | 22.46 | 80 |
| [`std.math.ec._parameters.rows`](File-std-math-ec-parameters-ml-524344567.md#function-function-std-math-ec-parameters-rows-function-rows-std-math-ec-parameters-ml-759554266) | `std/math/ec/_parameters.ml:11` | 85 | 1 | 1 | 0 | 0 | 14679.36 | 28.6 |
| [`std.math.ec.add`](File-std-math-ec-ml-1208508325.md#function-function-std-math-ec-add-function-add-left-right-std-math-ec-ml-710431092) | `std/math/ec.ml:409` | 4 | 3 | 2 | 1 | 1 | 161.42 | 71.14 |
| [`std.math.ec.coordinates`](File-std-math-ec-ml-1208508325.md#function-function-std-math-ec-coordinates-function-coordinates-point-std-math-ec-ml-2076175955) | `std/math/ec.ml:241` | 19 | 21 | 9 | 9 | 2 | 1734.4 | 48.21 |
| [`std.math.ec.curves.fromHexInteger`](File-std-math-ec-curves-ml-349752178.md#function-function-std-math-ec-curves-fromhexinteger-function-fromhexinteger-text-std-math-ec-curves-ml-2003376515) | `std/math/ec/curves.ml:24` | 11 | 11 | 5 | 4 | 1 | 701 | 56.68 |
| [`std.math.ec.curves.get`](File-std-math-ec-curves-ml-349752178.md#function-function-std-math-ec-curves-get-function-get-name-std-math-ec-curves-ml-661135615) | `std/math/ec/curves.ml:91` | 8 | 6 | 3 | 3 | 2 | 343.02 | 62.14 |
| [`std.math.ec.curves.names`](File-std-math-ec-curves-ml-349752178.md#function-function-std-math-ec-curves-names-function-names-std-math-ec-curves-ml-1366436434) | `std/math/ec/curves.ml:37` | 8 | 5 | 2 | 1 | 1 | 230.7 | 63.48 |
| [`std.math.ec.double`](File-std-math-ec-ml-1208508325.md#function-function-std-math-ec-double-function-double-point-std-math-ec-ml-1124006369) | `std/math/ec.ml:322` | 25 | 29 | 9 | 8 | 1 | 2707.88 | 44.26 |
| [`std.math.ec.equal`](File-std-math-ec-ml-1208508325.md#function-function-std-math-ec-equal-function-equal-left-right-std-math-ec-ml-443181674) | `std/math/ec.ml:424` | 6 | 6 | 4 | 3 | 1 | 374.06 | 64.47 |
| [`std.math.ec.field.add`](File-std-math-ec-field-ml-268487580.md#function-function-std-math-ec-field-add-function-add-field-left-right-std-math-ec-field-ml-605945403) | `std/math/ec/field.ml:168` | 10 | 10 | 5 | 5 | 2 | 471.22 | 58.8 |
| [`std.math.ec.field.binaryField`](File-std-math-ec-field-ml-268487580.md#function-function-std-math-ec-field-binaryfield-function-binaryfield-polynomial-std-math-ec-field-ml-372942944) | `std/math/ec/field.ml:72` | 10 | 9 | 2 | 1 | 1 | 731.56 | 57.86 |
| [`std.math.ec.field.constant`](File-std-math-ec-field-ml-268487580.md#function-function-std-math-ec-field-constant-function-constant-field-value-std-math-ec-field-ml-1926870997) | `std/math/ec/field.ml:86` | 12 | 9 | 4 | 4 | 2 | 412.93 | 57.6 |
| [`std.math.ec.field.coordinates`](File-std-math-ec-field-ml-268487580.md#function-function-std-math-ec-field-coordinates-function-coordinates-field-value-std-math-ec-field-ml-1689547775) | `std/math/ec/field.ml:127` | 10 | 10 | 5 | 4 | 1 | 526.15 | 58.46 |
| [`std.math.ec.field.element`](File-std-math-ec-field-ml-268487580.md#function-function-std-math-ec-field-element-function-element-field-value-std-math-ec-field-ml-1318767401) | `std/math/ec/field.ml:103` | 20 | 22 | 9 | 11 | 2 | 1117.48 | 49.07 |
| [`std.math.ec.field.extension`](File-std-math-ec-field-ml-268487580.md#function-function-std-math-ec-field-extension-function-extension-base-coefficients-std-math-ec-field-ml-1285436505) | `std/math/ec/field.ml:323` | 31 | 26 | 10 | 10 | 2 | 1629.49 | 43.63 |
| [`std.math.ec.field.inverse`](File-std-math-ec-field-ml-268487580.md#function-function-std-math-ec-field-inverse-function-inverse-field-value-std-math-ec-field-ml-1562045525) | `std/math/ec/field.ml:273` | 7 | 9 | 5 | 4 | 1 | 559.93 | 61.65 |
| [`std.math.ec.field.multiply`](File-std-math-ec-field-ml-268487580.md#function-function-std-math-ec-field-multiply-function-multiply-field-left-right-std-math-ec-field-ml-163117381) | `std/math/ec/field.ml:224` | 11 | 10 | 4 | 3 | 1 | 559.62 | 57.5 |
| [`std.math.ec.field.power`](File-std-math-ec-field-ml-268487580.md#function-function-std-math-ec-field-power-function-power-field-value-exponent-std-math-ec-field-ml-2060784488) | `std/math/ec/field.ml:255` | 14 | 15 | 6 | 6 | 2 | 618.39 | 54.65 |
| [`std.math.ec.field.prime`](File-std-math-ec-field-ml-268487580.md#function-function-std-math-ec-field-prime-function-prime-modulus-std-math-ec-field-ml-1763739543) | `std/math/ec/field.ml:51` | 18 | 19 | 9 | 12 | 3 | 1231.29 | 49.77 |
| [`std.math.ec.field.square`](File-std-math-ec-field-ml-268487580.md#function-function-std-math-ec-field-square-function-square-field-value-std-math-ec-field-ml-1591803841) | `std/math/ec/field.ml:239` | 11 | 10 | 4 | 3 | 1 | 520 | 57.73 |
| [`std.math.ec.field.subtract`](File-std-math-ec-field-ml-268487580.md#function-function-std-math-ec-field-subtract-function-subtract-field-left-right-std-math-ec-field-ml-776054637) | `std/math/ec/field.ml:183` | 10 | 10 | 5 | 5 | 2 | 470.65 | 58.8 |
| [`std.math.ec.identity`](File-std-math-ec-ml-1208508325.md#function-function-std-math-ec-identity-function-identity-curve-std-math-ec-ml-855323152) | `std/math/ec.ml:143` | 3 | 1 | 1 | 0 | 0 | 111.01 | 75.14 |
| [`std.math.ec.isIdentity`](File-std-math-ec-ml-1208508325.md#function-function-std-math-ec-isidentity-function-isidentity-point-std-math-ec-ml-1666891525) | `std/math/ec.ml:149` | 3 | 1 | 1 | 0 | 0 | 70.31 | 76.52 |
| [`std.math.ec.montgomery`](File-std-math-ec-ml-1208508325.md#function-function-std-math-ec-montgomery-function-montgomery-field-a-b-1-std-math-ec-ml-1618330912) | `std/math/ec.ml:119` | 3 | 1 | 1 | 0 | 0 | 191.82 | 73.47 |
| [`std.math.ec.multiply`](File-std-math-ec-ml-1208508325.md#function-function-std-math-ec-multiply-function-multiply-point-scalar-cancelled-void-state-void-std-math-ec-ml-960659043) | `std/math/ec.ml:463` | 47 | 42 | 16 | 28 | 3 | 2034 | 38.21 |
| [`std.math.ec.negate`](File-std-math-ec-ml-1208508325.md#function-function-std-math-ec-negate-function-negate-point-std-math-ec-ml-1132469637) | `std/math/ec.ml:272` | 6 | 5 | 2 | 1 | 1 | 316.65 | 65.25 |
| [`std.math.ec.point`](File-std-math-ec-ml-1208508325.md#function-function-std-math-ec-point-function-point-curve-x-y-std-math-ec-ml-2102141063) | `std/math/ec.ml:189` | 18 | 20 | 8 | 9 | 2 | 1242.95 | 49.87 |
| [`std.math.ec.shortWeierstrass`](File-std-math-ec-ml-1208508325.md#function-function-std-math-ec-shortweierstrass-function-shortweierstrass-field-a-b-std-math-ec-ml-1290551956) | `std/math/ec.ml:89` | 4 | 1 | 1 | 0 | 0 | 256 | 69.87 |
| [`std.math.ec.subtract`](File-std-math-ec-ml-1208508325.md#function-function-std-math-ec-subtract-function-subtract-left-right-std-math-ec-ml-540949022) | `std/math/ec.ml:417` | 3 | 1 | 1 | 0 | 0 | 65.73 | 76.73 |
| [`std.math.ec.twistedEdwards`](File-std-math-ec-ml-1208508325.md#function-function-std-math-ec-twistededwards-function-twistededwards-field-a-d-std-math-ec-ml-696179278) | `std/math/ec.ml:127` | 13 | 10 | 5 | 4 | 1 | 838.72 | 54.56 |
| [`std.math.ec.weierstrass`](File-std-math-ec-ml-1208508325.md#function-function-std-math-ec-weierstrass-function-weierstrass-field-a1-a2-a3-a4-a6-std-math-ec-ml-2135211108) | `std/math/ec.ml:80` | 4 | 1 | 1 | 0 | 0 | 361.07 | 68.82 |
| [`std.math.ec.weierstrassCoordinates`](File-std-math-ec-ml-1208508325.md#function-function-std-math-ec-weierstrasscoordinates-function-weierstrasscoordinates-point-std-math-ec-ml-682759893) | `std/math/ec.ml:231` | 6 | 5 | 2 | 1 | 1 | 250.77 | 65.96 |
| [`std.math.ec.weierstrassPoint`](File-std-math-ec-ml-1208508325.md#function-function-std-math-ec-weierstrasspoint-function-weierstrasspoint-curve-x-y-std-math-ec-ml-944011047) | `std/math/ec.ml:172` | 3 | 1 | 1 | 0 | 0 | 148.46 | 74.25 |
| [`std.math.exp`](File-std-math-ml-790065500.md#function-function-std-math-exp-function-exp-x-std-math-ml-847392178) | `std/math.ml:524` | 3 | 1 | 1 | 0 | 0 | 36 | 78.56 |
| [`std.math.expm1`](File-std-math-ml-790065500.md#function-function-std-math-expm1-function-expm1-x-std-math-ml-671119542) | `std/math.ml:530` | 9 | 6 | 2 | 1 | 1 | 280.54 | 61.77 |
| [`std.math.floor`](File-std-math-ml-790065500.md#function-function-std-math-floor-function-floor-x-std-math-ml-1858376096) | `std/math.ml:125` | 13 | 8 | 4 | 3 | 1 | 220.89 | 58.75 |
| [`std.math.floorInt`](File-std-math-ml-790065500.md#function-function-std-math-floorint-function-floorint-x-std-math-ml-1801367900) | `std/math.ml:203` | 7 | 4 | 2 | 1 | 1 | 160.54 | 65.85 |
| [`std.math.fract`](File-std-math-ml-790065500.md#function-function-std-math-fract-function-fract-x-std-math-ml-123616796) | `std/math.ml:657` | 3 | 1 | 1 | 0 | 0 | 64.53 | 76.79 |
| [`std.math.gcd`](File-std-math-ml-790065500.md#function-function-std-math-gcd-function-gcd-a-b-std-math-ml-520129697) | `std/math.ml:315` | 13 | 9 | 4 | 3 | 1 | 302.61 | 57.79 |
| [`std.math.hypot`](File-std-math-ml-790065500.md#function-function-std-math-hypot-function-hypot-x-y-std-math-ml-336937453) | `std/math.ml:491` | 3 | 1 | 1 | 0 | 0 | 109.39 | 75.18 |
| [`std.math.invSqrt`](File-std-math-ml-790065500.md#function-function-std-math-invsqrt-function-invsqrt-x-std-math-ml-1022224274) | `std/math.ml:609` | 7 | 4 | 2 | 1 | 1 | 127.44 | 66.55 |
| [`std.math.isIntValue`](File-std-math-ml-790065500.md#function-function-std-math-isintvalue-function-isintvalue-x-std-math-ml-23293032) | `std/math.ml:512` | 9 | 5 | 3 | 2 | 1 | 181.52 | 62.96 |
| [`std.math.isNumber`](File-std-math-ml-790065500.md#function-function-std-math-isnumber-function-isnumber-x-std-math-ml-2115637864) | `std/math.ml:57` | 4 | 2 | 1 | 0 | 0 | 79.95 | 73.41 |
| [`std.math.lcm`](File-std-math-ml-790065500.md#function-function-std-math-lcm-function-lcm-a-b-std-math-ml-2106405213) | `std/math.ml:334` | 14 | 9 | 6 | 5 | 1 | 361.37 | 56.28 |
| [`std.math.lerp`](File-std-math-ml-790065500.md#function-function-std-math-lerp-function-lerp-a-b-t-std-math-ml-1477438275) | `std/math.ml:665` | 3 | 1 | 1 | 0 | 0 | 85.11 | 75.94 |
| [`std.math.ln`](File-std-math-ml-790065500.md#function-function-std-math-ln-function-ln-x-std-math-ml-120611688) | `std/math.ml:543` | 6 | 3 | 2 | 1 | 1 | 71.7 | 69.76 |
| [`std.math.ln10`](File-std-math-ml-790065500.md#function-function-std-math-ln10-function-ln10-std-math-ml-177958864) | `std/math.ml:506` | 3 | 1 | 1 | 0 | 0 | 22.46 | 80 |
| [`std.math.ln1p`](File-std-math-ml-790065500.md#function-function-std-math-ln1p-function-ln1p-x-std-math-ml-858417300) | `std/math.ml:553` | 9 | 6 | 2 | 1 | 1 | 280.54 | 61.77 |
| [`std.math.ln2`](File-std-math-ml-790065500.md#function-function-std-math-ln2-function-ln2-std-math-ml-236134708) | `std/math.ml:501` | 3 | 1 | 1 | 0 | 0 | 22.46 | 80 |
| [`std.math.log10`](File-std-math-ml-790065500.md#function-function-std-math-log10-function-log10-x-std-math-ml-1652022478) | `std/math.ml:566` | 3 | 1 | 1 | 0 | 0 | 88.81 | 75.81 |
| [`std.math.log2`](File-std-math-ml-790065500.md#function-function-std-math-log2-function-log2-x-std-math-ml-559981656) | `std/math.ml:572` | 3 | 1 | 1 | 0 | 0 | 88.81 | 75.81 |
| [`std.math.matrix.add`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-add-function-add-left-as-matrix-right-as-matrix-std-math-matrix-ml-1594413410) | `std/math/matrix.ml:201` | 3 | 1 | 1 | 0 | 0 | 81.41 | 76.08 |
| [`std.math.matrix.at`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-at-function-at-m-as-matrix-r-c-std-math-matrix-ml-323777822) | `std/math/matrix.ml:126` | 5 | 3 | 1 | 0 | 0 | 184.48 | 68.75 |
| [`std.math.matrix.column`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-column-function-column-m-as-matrix-c-std-math-matrix-ml-1450263806) | `std/math/matrix.ml:145` | 10 | 7 | 2 | 1 | 1 | 298.06 | 60.59 |
| [`std.math.matrix.determinant`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-determinant-function-determinant-m-as-matrix-std-math-matrix-ml-2052398659) | `std/math/matrix.ml:466` | 13 | 12 | 4 | 3 | 1 | 493.31 | 56.31 |
| [`std.math.matrix.diagonal`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-diagonal-function-diagonal-values-std-math-matrix-ml-1209006203) | `std/math/matrix.ml:100` | 13 | 11 | 3 | 3 | 2 | 382.74 | 57.21 |
| [`std.math.matrix.fromFlat`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-fromflat-function-fromflat-rows-columns-values-std-math-matrix-ml-1955638721) | `std/math/matrix.ml:40` | 6 | 5 | 2 | 1 | 1 | 300.83 | 65.4 |
| [`std.math.matrix.fromRows`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-fromrows-function-fromrows-rows-std-math-matrix-ml-697717700) | `std/math/matrix.ml:49` | 25 | 26 | 10 | 13 | 2 | 1204.14 | 46.59 |
| [`std.math.matrix.hadamard`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-hadamard-function-hadamard-left-as-matrix-right-as-matrix-std-math-matrix-ml-1858343500) | `std/math/matrix.ml:215` | 3 | 1 | 1 | 0 | 0 | 81.41 | 76.08 |
| [`std.math.matrix.identity`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-identity-function-identity-dimension-floating-false-std-math-matrix-ml-482019241) | `std/math/matrix.ml:86` | 11 | 9 | 3 | 2 | 1 | 288.44 | 59.65 |
| [`std.math.matrix.inverse`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-inverse-function-inverse-m-as-matrix-std-math-matrix-ml-611327505) | `std/math/matrix.ml:535` | 24 | 21 | 6 | 9 | 3 | 835.64 | 48.63 |
| [`std.math.matrix.multiply`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-multiply-function-multiply-left-as-matrix-right-as-matrix-std-math-matrix-ml-480567736) | `std/math/matrix.ml:230` | 22 | 20 | 6 | 6 | 2 | 955.39 | 49.04 |
| [`std.math.matrix.multiplyVector`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-multiplyvector-function-multiplyvector-m-as-matrix-v-std-math-matrix-ml-1199916017) | `std/math/matrix.ml:257` | 11 | 9 | 3 | 2 | 1 | 523.25 | 57.84 |
| [`std.math.matrix.outer`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-outer-function-outer-left-right-std-math-matrix-ml-1265379216) | `std/math/matrix.ml:287` | 24 | 18 | 5 | 7 | 3 | 797.66 | 48.9 |
| [`std.math.matrix.row`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-row-function-row-m-as-matrix-r-std-math-matrix-ml-1813821245) | `std/math/matrix.ml:135` | 6 | 5 | 2 | 1 | 1 | 269.34 | 65.74 |
| [`std.math.matrix.scale`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-scale-function-scale-m-as-matrix-factor-std-math-matrix-ml-447375442) | `std/math/matrix.ml:222` | 4 | 2 | 1 | 0 | 0 | 215.22 | 70.4 |
| [`std.math.matrix.solve`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-solve-function-solve-m-as-matrix-v-std-math-matrix-ml-1486155155) | `std/math/matrix.ml:516` | 16 | 16 | 5 | 5 | 2 | 763.37 | 52.88 |
| [`std.math.matrix.subtract`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-subtract-function-subtract-left-as-matrix-right-as-matrix-std-math-matrix-ml-1744918504) | `std/math/matrix.ml:208` | 3 | 1 | 1 | 0 | 0 | 81.41 | 76.08 |
| [`std.math.matrix.toRows`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-torows-function-torows-m-as-matrix-std-math-matrix-ml-1881016129) | `std/math/matrix.ml:158` | 9 | 6 | 2 | 1 | 1 | 210.91 | 62.64 |
| [`std.math.matrix.trace`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-trace-function-trace-m-as-matrix-std-math-matrix-ml-631732999) | `std/math/matrix.ml:321` | 10 | 7 | 2 | 1 | 1 | 355.74 | 60.05 |
| [`std.math.matrix.transpose`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-transpose-function-transpose-m-as-matrix-std-math-matrix-ml-1335748479) | `std/math/matrix.ml:170` | 17 | 14 | 4 | 4 | 2 | 579.97 | 53.27 |
| [`std.math.matrix.vectorMultiply`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-vectormultiply-function-vectormultiply-v-m-as-matrix-std-math-matrix-ml-1337235569) | `std/math/matrix.ml:272` | 11 | 9 | 3 | 2 | 1 | 519.54 | 57.86 |
| [`std.math.matrix.zeros`](File-std-math-matrix-ml-1070069554.md#function-function-std-math-matrix-zeros-function-zeros-rows-columns-floating-false-std-math-matrix-ml-1921429619) | `std/math/matrix.ml:79` | 3 | 1 | 1 | 0 | 0 | 148 | 74.26 |
| [`std.math.max`](File-std-math-ml-790065500.md#function-function-std-math-max-function-max-a-b-std-math-ml-1771960409) | `std/math.ml:116` | 6 | 3 | 2 | 1 | 1 | 71.7 | 69.76 |
| [`std.math.min`](File-std-math-ml-790065500.md#function-function-std-math-min-function-min-a-b-std-math-ml-1964626413) | `std/math.ml:106` | 6 | 3 | 2 | 1 | 1 | 71.7 | 69.76 |
| [`std.math.pi`](File-std-math-ml-790065500.md#function-function-std-math-pi-function-pi-std-math-ml-108227704) | `std/math.ml:242` | 3 | 1 | 1 | 0 | 0 | 22.46 | 80 |
| [`std.math.pow`](File-std-math-ml-790065500.md#function-function-std-math-pow-function-pow-base-exponent-std-math-ml-903671006) | `std/math.ml:579` | 21 | 13 | 7 | 9 | 2 | 493.55 | 51.36 |
| [`std.math.powi`](File-std-math-ml-790065500.md#function-function-std-math-powi-function-powi-base-exp-std-math-ml-456187076) | `std/math.ml:275` | 31 | 21 | 9 | 10 | 2 | 687.6 | 46.39 |
| [`std.math.radToDeg`](File-std-math-ml-790065500.md#function-function-std-math-radtodeg-function-radtodeg-rad-std-math-ml-511407857) | `std/math.ml:259` | 3 | 1 | 1 | 0 | 0 | 79.95 | 76.13 |
| [`std.math.round`](File-std-math-ml-790065500.md#function-function-std-math-round-function-round-x-std-math-ml-891501820) | `std/math.ml:171` | 9 | 5 | 3 | 2 | 1 | 214.05 | 62.46 |
| [`std.math.roundInt`](File-std-math-ml-790065500.md#function-function-std-math-roundint-function-roundint-x-std-math-ml-1459182596) | `std/math.ml:233` | 7 | 4 | 2 | 1 | 1 | 160.54 | 65.85 |
| [`std.math.sign`](File-std-math-ml-790065500.md#function-function-std-math-sign-function-sign-x-std-math-ml-1470077816) | `std/math.ml:76` | 12 | 7 | 4 | 3 | 1 | 178.41 | 60.16 |
| [`std.math.sin`](File-std-math-ml-790065500.md#function-function-std-math-sin-function-sin-x-std-math-ml-77784832) | `std/math.ml:368` | 20 | 16 | 3 | 2 | 1 | 624.5 | 51.64 |
| [`std.math.sinh`](File-std-math-ml-790065500.md#function-function-std-math-sinh-function-sinh-x-std-math-ml-1215837824) | `std/math.ml:633` | 5 | 3 | 1 | 0 | 0 | 127.44 | 69.88 |
| [`std.math.smoothstep`](File-std-math-ml-790065500.md#function-function-std-math-smoothstep-function-smoothstep-edge0-edge1-x-std-math-ml-541762641) | `std/math.ml:673` | 8 | 5 | 2 | 1 | 1 | 277.33 | 62.93 |
| [`std.math.sqrt`](File-std-math-ml-790065500.md#function-function-std-math-sqrt-function-sqrt-x-std-math-ml-760602576) | `std/math.ml:265` | 6 | 3 | 2 | 1 | 1 | 77.71 | 69.52 |
| [`std.math.tan`](File-std-math-ml-790065500.md#function-function-std-math-tan-function-tan-x-std-math-ml-1295707230) | `std/math.ml:425` | 10 | 6 | 3 | 3 | 2 | 255.41 | 60.93 |
| [`std.math.tanh`](File-std-math-ml-790065500.md#function-function-std-math-tanh-function-tanh-x-std-math-ml-933610836) | `std/math.ml:649` | 5 | 3 | 1 | 0 | 0 | 141.78 | 69.55 |
| [`std.math.tau`](File-std-math-ml-790065500.md#function-function-std-math-tau-function-tau-std-math-ml-722341156) | `std/math.ml:247` | 3 | 1 | 1 | 0 | 0 | 57.36 | 77.14 |
| [`std.math.toIntExact`](File-std-math-ml-790065500.md#function-function-std-math-tointexact-function-tointexact-x-std-math-ml-2107190060) | `std/math.ml:184` | 16 | 10 | 5 | 4 | 1 | 399.41 | 54.85 |
| [`std.math.trunc`](File-std-math-ml-790065500.md#function-function-std-math-trunc-function-trunc-x-std-math-ml-1042085096) | `std/math.ml:158` | 9 | 5 | 3 | 2 | 1 | 212.55 | 62.48 |
| [`std.math.truncInt`](File-std-math-ml-790065500.md#function-function-std-math-truncint-function-truncint-x-std-math-ml-53018684) | `std/math.ml:223` | 7 | 4 | 2 | 1 | 1 | 160.54 | 65.85 |
| [`std.math.vector._matching`](File-std-math-vector-ml-860049452.md#function-function-std-math-vector-matching-function-matching-left-right-std-math-vector-ml-724734186) | `std/math/vector.ml:12` | 6 | 5 | 2 | 1 | 1 | 230.7 | 66.21 |
| [`std.math.vector.add`](File-std-math-vector-ml-860049452.md#function-function-std-math-vector-add-function-add-left-right-std-math-vector-ml-1310297884) | `std/math/vector.ml:52` | 3 | 1 | 1 | 0 | 0 | 102.8 | 75.37 |
| [`std.math.vector.angle`](File-std-math-vector-ml-860049452.md#function-function-std-math-vector-angle-function-angle-left-right-std-math-vector-ml-36128624) | `std/math/vector.ml:203` | 7 | 7 | 3 | 2 | 1 | 355.74 | 63.3 |
| [`std.math.vector.cross`](File-std-math-vector-ml-860049452.md#function-function-std-math-vector-cross-function-cross-left-right-std-math-vector-ml-106958330) | `std/math/vector.ml:99` | 9 | 4 | 2 | 1 | 1 | 572.08 | 59.61 |
| [`std.math.vector.cross2`](File-std-math-vector-ml-860049452.md#function-function-std-math-vector-cross2-function-cross2-left-right-std-math-vector-ml-1216494770) | `std/math/vector.ml:90` | 5 | 4 | 2 | 1 | 1 | 299.56 | 67.14 |
| [`std.math.vector.distance`](File-std-math-vector-ml-860049452.md#function-function-std-math-vector-distance-function-distance-left-right-std-math-vector-ml-2071081910) | `std/math/vector.ml:170` | 18 | 13 | 5 | 5 | 2 | 653.62 | 52.23 |
| [`std.math.vector.dot`](File-std-math-vector-ml-860049452.md#function-function-std-math-vector-dot-function-dot-left-right-std-math-vector-ml-990364624) | `std/math/vector.ml:82` | 4 | 2 | 1 | 0 | 0 | 151.24 | 71.47 |
| [`std.math.vector.fromArray`](File-std-math-vector-ml-860049452.md#function-function-std-math-vector-fromarray-function-fromarray-values-std-math-vector-ml-1282483537) | `std/math/vector.ml:21` | 3 | 1 | 1 | 0 | 0 | 75.28 | 76.32 |
| [`std.math.vector.hadamard`](File-std-math-vector-ml-860049452.md#function-function-std-math-vector-hadamard-function-hadamard-left-right-std-math-vector-ml-1456800202) | `std/math/vector.ml:66` | 3 | 1 | 1 | 0 | 0 | 102.8 | 75.37 |
| [`std.math.vector.norm`](File-std-math-vector-ml-860049452.md#function-function-std-math-vector-norm-function-norm-values-std-math-vector-ml-41565151) | `std/math/vector.ml:142` | 5 | 3 | 1 | 0 | 0 | 144.43 | 69.5 |
| [`std.math.vector.normalize`](File-std-math-vector-ml-860049452.md#function-function-std-math-vector-normalize-function-normalize-values-std-math-vector-ml-699196393) | `std/math/vector.ml:151` | 15 | 11 | 4 | 3 | 1 | 503.8 | 54.89 |
| [`std.math.vector.normSquared`](File-std-math-vector-ml-860049452.md#function-function-std-math-vector-normsquared-function-normsquared-values-std-math-vector-ml-699651589) | `std/math/vector.ml:111` | 4 | 2 | 1 | 0 | 0 | 140 | 71.7 |
| [`std.math.vector.project`](File-std-math-vector-ml-860049452.md#function-function-std-math-vector-project-function-project-values-axis-std-math-vector-ml-1386194720) | `std/math/vector.ml:214` | 6 | 4 | 1 | 0 | 0 | 232.79 | 66.32 |
| [`std.math.vector.scale`](File-std-math-vector-ml-860049452.md#function-function-std-math-vector-scale-function-scale-values-factor-std-math-vector-ml-169840504) | `std/math/vector.ml:73` | 5 | 3 | 1 | 0 | 0 | 158.46 | 69.21 |
| [`std.math.vector.subtract`](File-std-math-vector-ml-860049452.md#function-function-std-math-vector-subtract-function-subtract-left-right-std-math-vector-ml-2039680190) | `std/math/vector.ml:59` | 3 | 1 | 1 | 0 | 0 | 102.8 | 75.37 |
| [`std.math.vector.vec2`](File-std-math-vector-ml-860049452.md#function-function-std-math-vector-vec2-function-vec2-x-y-std-math-vector-ml-1669034842) | `std/math/vector.ml:28` | 3 | 1 | 1 | 0 | 0 | 64.53 | 76.79 |
| [`std.math.vector.vec3`](File-std-math-vector-ml-860049452.md#function-function-std-math-vector-vec3-function-vec3-x-y-z-std-math-vector-ml-849823140) | `std/math/vector.ml:36` | 3 | 1 | 1 | 0 | 0 | 81.41 | 76.08 |
| [`std.math.vector.zeros`](File-std-math-vector-ml-860049452.md#function-function-std-math-vector-zeros-function-zeros-dimension-floating-false-std-math-vector-ml-189282119) | `std/math/vector.ml:43` | 5 | 5 | 4 | 3 | 1 | 249.12 | 67.43 |
| [`std.memory.add`](File-std-memory-ml-1319876651.md#function-function-std-memory-add-synchronized-function-add-space-name-value-std-memory-ml-748761042) | `std/memory.ml:681` | 20 | 21 | 9 | 8 | 1 | 1122.2 | 49.05 |
| [`std.memory.addBlob`](File-std-memory-ml-1319876651.md#function-function-std-memory-addblob-synchronized-function-addblob-space-name-data-std-memory-ml-493251025) | `std/memory.ml:729` | 10 | 13 | 7 | 6 | 1 | 586.68 | 57.86 |
| [`std.memory.addBytes`](File-std-memory-ml-1319876651.md#function-function-std-memory-addbytes-function-addbytes-space-name-data-std-memory-ml-720785901) | `std/memory.ml:719` | 4 | 3 | 2 | 1 | 1 | 157.17 | 71.22 |
| [`std.memory.asset`](File-std-memory-ml-1319876651.md#function-function-std-memory-asset-synchronized-function-asset-space-name-std-memory-ml-1156157725) | `std/memory.ml:353` | 4 | 3 | 3 | 2 | 1 | 146.95 | 71.29 |
| [`std.memory.Blob.len`](Type-std-memory-blob-1179798916.md#method-method-std-memory-blob-len-function-len-std-memory-ml-1703873344) | `std/memory.ml:165` | 3 | 1 | 1 | 0 | 0 | 31.7 | 78.95 |
| [`std.memory.Blob.nativePtr`](Type-std-memory-blob-1179798916.md#method-method-std-memory-blob-nativeptr-function-nativeptr-std-memory-ml-1807817136) | `std/memory.ml:185` | 4 | 3 | 2 | 1 | 1 | 79.95 | 73.27 |
| [`std.memory.Blob.read`](Type-std-memory-blob-1179798916.md#method-method-std-memory-blob-read-function-read-offset-count-std-memory-ml-220286094) | `std/memory.ml:173` | 3 | 1 | 1 | 0 | 0 | 83.76 | 75.99 |
| [`std.memory.Blob.toBytes`](Type-std-memory-blob-1179798916.md#method-method-std-memory-blob-tobytes-function-tobytes-std-memory-ml-1633885254) | `std/memory.ml:179` | 3 | 1 | 1 | 0 | 0 | 60.94 | 76.96 |
| [`std.memory.close`](File-std-memory-ml-1319876651.md#function-function-std-memory-close-synchronized-function-close-space-std-memory-ml-229977188) | `std/memory.ml:869` | 20 | 20 | 7 | 9 | 3 | 818.29 | 50.28 |
| [`std.memory.create`](File-std-memory-ml-1319876651.md#function-function-std-memory-create-synchronized-function-create-name-std-memory-ml-2029822673) | `std/memory.ml:321` | 3 | 1 | 1 | 0 | 0 | 51.89 | 77.45 |
| [`std.memory.createWithCapacity`](File-std-memory-ml-1319876651.md#function-function-std-memory-createwithcapacity-synchronized-function-createwithcapacity-name-minimumbytes-std-memory-ml-763986568) | `std/memory.ml:329` | 11 | 13 | 8 | 7 | 1 | 926.43 | 55.43 |
| [`std.memory.fromFile`](File-std-memory-ml-1319876651.md#function-function-std-memory-fromfile-function-fromfile-path-std-memory-ml-591469877) | `std/memory.ml:958` | 64 | 100 | 31 | 53 | 4 | 5037.78 | 30.51 |
| [`std.memory.fromGraphFile`](File-std-memory-ml-1319876651.md#function-function-std-memory-fromgraphfile-function-fromgraphfile-path-std-memory-ml-309384309) | `std/memory.ml:1229` | 205 | 287 | 113 | 277 | 7 | 18153.34 | 4.55 |
| [`std.memory.get`](File-std-memory-ml-1319876651.md#function-function-std-memory-get-synchronized-function-get-name-std-memory-ml-1303123301) | `std/memory.ml:344` | 4 | 3 | 2 | 1 | 1 | 87.57 | 73 |
| [`std.memory.has`](File-std-memory-ml-1319876651.md#function-function-std-memory-has-synchronized-function-has-space-name-std-memory-ml-575930893) | `std/memory.ml:362` | 4 | 3 | 3 | 2 | 1 | 151.27 | 71.2 |
| [`std.memory.load`](File-std-memory-ml-1319876651.md#function-function-std-memory-load-function-load-space-name-loader-std-memory-ml-1152452952) | `std/memory.ml:707` | 6 | 6 | 3 | 2 | 1 | 261.34 | 65.7 |
| [`std.memory.loadBlob`](File-std-memory-ml-1319876651.md#function-function-std-memory-loadblob-synchronized-function-loadblob-space-name-path-std-memory-ml-1949882434) | `std/memory.ml:770` | 33 | 40 | 16 | 15 | 1 | 2100.17 | 41.46 |
| [`std.memory.loadBytes`](File-std-memory-ml-1319876651.md#function-function-std-memory-loadbytes-synchronized-function-loadbytes-space-name-path-std-memory-ml-1862634004) | `std/memory.ml:809` | 40 | 47 | 15 | 14 | 1 | 2724.74 | 38.98 |
| [`std.memory.readBlob`](File-std-memory-ml-1319876651.md#function-function-std-memory-readblob-synchronized-function-readblob-blob-offset-count-std-memory-ml-270380377) | `std/memory.ml:387` | 9 | 8 | 9 | 8 | 1 | 548.01 | 58.8 |
| [`std.memory.readNative`](File-std-memory-ml-1319876651.md#function-function-std-memory-readnative-function-readnative-address-count-std-memory-ml-96207989) | `std/memory.ml:1440` | 16 | 10 | 8 | 7 | 1 | 475.97 | 53.91 |
| [`std.memory.remove`](File-std-memory-ml-1319876651.md#function-function-std-memory-remove-synchronized-function-remove-space-name-std-memory-ml-1263367389) | `std/memory.ml:371` | 10 | 10 | 8 | 10 | 3 | 522.16 | 58.08 |
| [`std.memory.save`](File-std-memory-ml-1319876651.md#function-function-std-memory-save-synchronized-function-save-space-path-std-memory-ml-1774864087) | `std/memory.ml:894` | 60 | 74 | 25 | 45 | 4 | 4215.63 | 32.47 |
| [`std.memory.saveGraph`](File-std-memory-ml-1319876651.md#function-function-std-memory-savegraph-synchronized-function-savegraph-space-path-std-memory-ml-154317825) | `std/memory.ml:1049` | 176 | 178 | 65 | 185 | 6 | 10919.44 | 14 |
| [`std.memory.seal`](File-std-memory-ml-1319876651.md#function-function-std-memory-seal-synchronized-function-seal-space-std-memory-ml-1690103094) | `std/memory.ml:853` | 12 | 11 | 7 | 9 | 3 | 552.2 | 56.32 |
| [`std.memory.Space.add`](Type-std-memory-space-607530231.md#method-method-std-memory-space-add-function-add-name-value-std-memory-ml-1996728331) | `std/memory.ml:246` | 3 | 1 | 1 | 0 | 0 | 81.41 | 76.08 |
| [`std.memory.Space.addBlob`](Type-std-memory-space-607530231.md#method-method-std-memory-space-addblob-function-addblob-name-data-std-memory-ml-201204944) | `std/memory.ml:238` | 3 | 1 | 1 | 0 | 0 | 81.41 | 76.08 |
| [`std.memory.Space.addBytes`](Type-std-memory-space-607530231.md#method-method-std-memory-space-addbytes-function-addbytes-name-data-std-memory-ml-1560390420) | `std/memory.ml:230` | 3 | 1 | 1 | 0 | 0 | 81.41 | 76.08 |
| [`std.memory.Space.close`](Type-std-memory-space-607530231.md#method-method-std-memory-space-close-function-close-std-memory-ml-1100048585) | `std/memory.ml:310` | 3 | 1 | 1 | 0 | 0 | 49.83 | 77.57 |
| [`std.memory.Space.fromFile`](Type-std-memory-space-607530231.md#static_method-static-method-std-memory-space-fromfile-static-function-fromfile-path-std-memory-ml-1981776637) | `std/memory.ml:222` | 3 | 1 | 1 | 0 | 0 | 58.81 | 77.07 |
| [`std.memory.Space.get`](Type-std-memory-space-607530231.md#method-method-std-memory-space-get-function-get-name-std-memory-ml-91154356) | `std/memory.ml:277` | 3 | 1 | 1 | 0 | 0 | 66.61 | 76.69 |
| [`std.memory.Space.has`](Type-std-memory-space-607530231.md#method-method-std-memory-space-has-function-has-name-std-memory-ml-1657117820) | `std/memory.ml:284` | 3 | 1 | 1 | 0 | 0 | 64.53 | 76.79 |
| [`std.memory.Space.load`](Type-std-memory-space-607530231.md#method-method-std-memory-space-load-function-load-name-loader-std-memory-ml-363442121) | `std/memory.ml:254` | 3 | 1 | 1 | 0 | 0 | 81.41 | 76.08 |
| [`std.memory.Space.loadBlob`](Type-std-memory-space-607530231.md#method-method-std-memory-space-loadblob-function-loadblob-name-path-std-memory-ml-157352441) | `std/memory.ml:270` | 3 | 1 | 1 | 0 | 0 | 81.41 | 76.08 |
| [`std.memory.Space.loadBytes`](Type-std-memory-space-607530231.md#method-method-std-memory-space-loadbytes-function-loadbytes-name-path-std-memory-ml-583536599) | `std/memory.ml:262` | 3 | 1 | 1 | 0 | 0 | 81.41 | 76.08 |
| [`std.memory.Space.new`](Type-std-memory-space-607530231.md#static_method-static-method-std-memory-space-new-static-function-new-name-std-memory-ml-1369826829) | `std/memory.ml:207` | 3 | 1 | 1 | 0 | 0 | 60.94 | 76.96 |
| [`std.memory.Space.remove`](Type-std-memory-space-607530231.md#method-method-std-memory-space-remove-function-remove-name-std-memory-ml-76889912) | `std/memory.ml:291` | 3 | 1 | 1 | 0 | 0 | 64.53 | 76.79 |
| [`std.memory.Space.save`](Type-std-memory-space-607530231.md#method-method-std-memory-space-save-function-save-path-std-memory-ml-1818119336) | `std/memory.ml:304` | 3 | 1 | 1 | 0 | 0 | 64.53 | 76.79 |
| [`std.memory.Space.seal`](Type-std-memory-space-607530231.md#method-method-std-memory-space-seal-function-seal-std-memory-ml-932699377) | `std/memory.ml:297` | 3 | 1 | 1 | 0 | 0 | 49.83 | 77.57 |
| [`std.memory.Space.withCapacity`](Type-std-memory-space-607530231.md#static_method-static-method-std-memory-space-withcapacity-static-function-withcapacity-name-minimumbytes-std-memory-ml-215438552) | `std/memory.ml:215` | 3 | 1 | 1 | 0 | 0 | 79.95 | 76.13 |
| [`std.memory.writeNative`](File-std-memory-ml-1319876651.md#function-function-std-memory-writenative-function-writenative-address-value-std-memory-ml-1379750175) | `std/memory.ml:1462` | 13 | 8 | 6 | 5 | 1 | 383.78 | 56.8 |
| [`std.net.cleanup`](File-std-net-ml-1989130045.md#function-function-std-net-cleanup-synchronized-function-cleanup-std-net-ml-1900488416) | `std/net.ml:401` | 11 | 7 | 3 | 2 | 1 | 145.95 | 61.73 |
| [`std.net.close`](File-std-net-ml-1989130045.md#function-function-std-net-close-function-close-sock-std-net-ml-2027943708) | `std/net.ml:1173` | 7 | 4 | 2 | 1 | 1 | 114.45 | 66.88 |
| [`std.net.formatIPv4`](File-std-net-ml-1989130045.md#function-function-std-net-formatipv4-function-formatipv4-address-std-net-ml-446846538) | `std/net.ml:470` | 4 | 3 | 3 | 2 | 1 | 255.41 | 69.61 |
| [`std.net.formatIPv6`](File-std-net-ml-1989130045.md#function-function-std-net-formatipv6-function-formatipv6-address-std-net-ml-1287711430) | `std/net.ml:541` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.net.http.open`](File-std-net-http-ml-1983328690.md#function-function-std-net-http-open-function-open-method-address-headers-body-void-timeoutmilliseconds-10000-std-net-http-ml-1761961387) | `std/net/http.ml:340` | 16 | 18 | 8 | 7 | 1 | 1111.71 | 51.33 |
| [`std.net.http.Response.close`](Type-std-net-http-response-1840113620.md#method-method-std-net-http-response-close-function-close-std-net-http-ml-169587015) | `std/net/http.ml:106` | 5 | 4 | 2 | 1 | 1 | 105.49 | 70.32 |
| [`std.net.http.Response.header`](Type-std-net-http-response-1840113620.md#method-method-std-net-http-response-header-function-header-name-std-net-http-ml-1412517862) | `std/net/http.ml:57` | 7 | 6 | 4 | 4 | 2 | 237.74 | 64.39 |
| [`std.net.http.Response.read`](Type-std-net-http-response-1840113620.md#method-method-std-net-http-response-read-function-read-maximumbytes-std-net-http-ml-5520268) | `std/net/http.ml:67` | 10 | 10 | 6 | 5 | 1 | 405 | 59.12 |
| [`std.net.http.Response.readAll`](Type-std-net-http-response-1840113620.md#method-method-std-net-http-response-readall-function-readall-maximumbytes-std-net-http-ml-1825707974) | `std/net/http.ml:80` | 24 | 23 | 10 | 12 | 2 | 1088.3 | 47.28 |
| [`std.net.init`](File-std-net-ml-1989130045.md#function-function-std-net-init-synchronized-function-init-std-net-ml-1993957128) | `std/net.ml:376` | 13 | 9 | 3 | 2 | 1 | 221.65 | 58.87 |
| [`std.net.ipv4Interfaces`](File-std-net-ml-1989130045.md#function-function-std-net-ipv4interfaces-function-ipv4interfaces-std-net-ml-1838917448) | `std/net.ml:501` | 11 | 9 | 3 | 2 | 1 | 396.34 | 58.69 |
| [`std.net.lastError`](File-std-net-ml-1989130045.md#function-function-std-net-lasterror-function-lasterror-std-net-ml-1066354328) | `std/net.ml:421` | 3 | 1 | 1 | 0 | 0 | 28.07 | 79.32 |
| [`std.net.localPort`](File-std-net-ml-1989130045.md#function-function-std-net-localport-function-localport-sock-std-net-ml-1022846884) | `std/net.ml:1239` | 9 | 10 | 5 | 4 | 1 | 496.31 | 59.64 |
| [`std.net.parseIPv4`](File-std-net-ml-1989130045.md#function-function-std-net-parseipv4-function-parseipv4-address-std-net-ml-615371526) | `std/net.ml:447` | 20 | 21 | 9 | 14 | 3 | 832.26 | 49.96 |
| [`std.net.parseIPv6`](File-std-net-ml-1989130045.md#function-function-std-net-parseipv6-function-parseipv6-text-std-net-ml-2035798719) | `std/net.ml:528` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.net.poll`](File-std-net-ml-1989130045.md#function-function-std-net-poll-function-poll-sockets-timeoutmilliseconds-std-net-ml-845829975) | `std/net.ml:587` | 10 | 10 | 7 | 7 | 2 | 390 | 59.1 |
| [`std.net.resolve`](File-std-net-ml-1989130045.md#function-function-std-net-resolve-function-resolve-host-std-net-ml-578928346) | `std/net.ml:551` | 6 | 6 | 4 | 3 | 1 | 180.09 | 66.69 |
| [`std.net.resolveIPv4`](File-std-net-ml-1989130045.md#function-function-std-net-resolveipv4-function-resolveipv4-host-std-net-ml-1410196832) | `std/net.ml:478` | 11 | 11 | 7 | 6 | 1 | 560.25 | 57.1 |
| [`std.net.resolveIPv6`](File-std-net-ml-1989130045.md#function-function-std-net-resolveipv6-function-resolveipv6-host-std-net-ml-811762508) | `std/net.ml:566` | 6 | 6 | 4 | 3 | 1 | 182.84 | 66.65 |
| [`std.net.setBroadcast`](File-std-net-ml-1989130045.md#function-function-std-net-setbroadcast-function-setbroadcast-sock-enabled-std-net-ml-1376110331) | `std/net.ml:1252` | 3 | 1 | 1 | 0 | 0 | 81.41 | 76.08 |
| [`std.net.setDontRoute`](File-std-net-ml-1989130045.md#function-function-std-net-setdontroute-function-setdontroute-sock-enabled-std-net-ml-510431887) | `std/net.ml:1263` | 3 | 1 | 1 | 0 | 0 | 81.41 | 76.08 |
| [`std.net.setIPv4Ttl`](File-std-net-ml-1989130045.md#function-function-std-net-setipv4ttl-function-setipv4ttl-sock-ttl-std-net-ml-270113182) | `std/net.ml:1278` | 10 | 8 | 6 | 5 | 1 | 463.64 | 58.71 |
| [`std.net.setKeepAlive`](File-std-net-ml-1989130045.md#function-function-std-net-setkeepalive-function-setkeepalive-sock-enabled-std-net-ml-1531381615) | `std/net.ml:778` | 3 | 1 | 1 | 0 | 0 | 81.41 | 76.08 |
| [`std.net.setNoDelay`](File-std-net-ml-1989130045.md#function-function-std-net-setnodelay-function-setnodelay-sock-enabled-std-net-ml-976341439) | `std/net.ml:785` | 3 | 1 | 1 | 0 | 0 | 81.41 | 76.08 |
| [`std.net.setNonBlocking`](File-std-net-ml-1989130045.md#function-function-std-net-setnonblocking-function-setnonblocking-sock-enabled-std-net-ml-1970473387) | `std/net.ml:1300` | 7 | 8 | 5 | 4 | 1 | 376.47 | 62.86 |
| [`std.net.setReceiveTimeout`](File-std-net-ml-1989130045.md#function-function-std-net-setreceivetimeout-function-setreceivetimeout-sock-milliseconds-std-net-ml-2114040622) | `std/net.ml:812` | 3 | 1 | 1 | 0 | 0 | 71.7 | 76.47 |
| [`std.net.setReuseAddress`](File-std-net-ml-1989130045.md#function-function-std-net-setreuseaddress-function-setreuseaddress-sock-enabled-std-net-ml-620588191) | `std/net.ml:727` | 7 | 5 | 3 | 3 | 2 | 248.8 | 64.39 |
| [`std.net.setSendTimeout`](File-std-net-ml-1989130045.md#function-function-std-net-setsendtimeout-function-setsendtimeout-sock-milliseconds-std-net-ml-739144534) | `std/net.ml:819` | 3 | 1 | 1 | 0 | 0 | 71.7 | 76.47 |
| [`std.net.setUdpPortUnreachableReporting`](File-std-net-ml-1989130045.md#function-function-std-net-setudpportunreachablereporting-function-setudpportunreachablereporting-sock-enabled-std-net-ml-401942995) | `std/net.ml:1324` | 10 | 9 | 5 | 4 | 1 | 491.14 | 58.67 |
| [`std.net.tcpAccept`](File-std-net-ml-1989130045.md#function-function-std-net-tcpaccept-function-tcpaccept-serversocket-std-net-ml-1658993728) | `std/net.ml:1022` | 10 | 6 | 3 | 2 | 1 | 233.83 | 61.2 |
| [`std.net.tcpAcceptPeer`](File-std-net-ml-1989130045.md#function-function-std-net-tcpacceptpeer-function-tcpacceptpeer-serversocket-std-net-ml-324030640) | `std/net.ml:1038` | 18 | 14 | 3 | 2 | 1 | 572.02 | 52.91 |
| [`std.net.tcpConnect`](File-std-net-ml-1989130045.md#function-function-std-net-tcpconnect-function-tcpconnect-host-port-std-net-ml-1793379633) | `std/net.ml:830` | 24 | 17 | 6 | 5 | 1 | 735.91 | 49.01 |
| [`std.net.tcpConnectHost`](File-std-net-ml-1989130045.md#function-function-std-net-tcpconnecthost-function-tcpconnecthost-host-port-milliseconds-std-net-ml-876734407) | `std/net.ml:927` | 20 | 22 | 17 | 18 | 2 | 1381.85 | 47.34 |
| [`std.net.TcpConnection.close`](Type-std-net-tcpconnection-1977985074.md#method-method-std-net-tcpconnection-close-function-close-std-net-ml-687259312) | `std/net.ml:1529` | 7 | 7 | 3 | 2 | 1 | 203.13 | 65 |
| [`std.net.TcpConnection.connect`](Type-std-net-tcpconnection-1977985074.md#static_method-static-method-std-net-tcpconnection-connect-static-function-connect-host-port-std-net-ml-1609802726) | `std/net.ml:1457` | 5 | 4 | 2 | 1 | 1 | 201.74 | 68.35 |
| [`std.net.TcpConnection.isClosed`](Type-std-net-tcpconnection-1977985074.md#method-method-std-net-tcpconnection-isclosed-function-isclosed-std-net-ml-76686828) | `std/net.ml:1538` | 3 | 1 | 1 | 0 | 0 | 31.7 | 78.95 |
| [`std.net.TcpConnection.rawHandle`](Type-std-net-tcpconnection-1977985074.md#method-method-std-net-tcpconnection-rawhandle-function-rawhandle-std-net-ml-728838824) | `std/net.ml:1465` | 4 | 3 | 2 | 1 | 1 | 83.76 | 73.13 |
| [`std.net.TcpConnection.receive`](Type-std-net-tcpconnection-1977985074.md#method-method-std-net-tcpconnection-receive-function-receive-maxbytes-std-net-ml-379140399) | `std/net.ml:1479` | 4 | 3 | 2 | 1 | 1 | 135.93 | 71.66 |
| [`std.net.TcpConnection.receiveInto`](Type-std-net-tcpconnection-1977985074.md#method-method-std-net-tcpconnection-receiveinto-function-receiveinto-destination-destinationoffset-count-std-net-ml-1783320186) | `std/net.ml:1488` | 4 | 3 | 2 | 1 | 1 | 175.69 | 70.88 |
| [`std.net.TcpConnection.sendAll`](Type-std-net-tcpconnection-1977985074.md#method-method-std-net-tcpconnection-sendall-function-sendall-data-std-net-ml-640793894) | `std/net.ml:1472` | 4 | 3 | 2 | 1 | 1 | 135.93 | 71.66 |
| [`std.net.TcpConnection.setKeepAlive`](Type-std-net-tcpconnection-1977985074.md#method-method-std-net-tcpconnection-setkeepalive-function-setkeepalive-enabled-std-net-ml-376425303) | `std/net.ml:1516` | 4 | 3 | 2 | 1 | 1 | 133.44 | 71.72 |
| [`std.net.TcpConnection.setNoDelay`](Type-std-net-tcpconnection-1977985074.md#method-method-std-net-tcpconnection-setnodelay-function-setnodelay-enabled-std-net-ml-962907511) | `std/net.ml:1509` | 4 | 3 | 2 | 1 | 1 | 133.44 | 71.72 |
| [`std.net.TcpConnection.setReceiveTimeout`](Type-std-net-tcpconnection-1977985074.md#method-method-std-net-tcpconnection-setreceivetimeout-function-setreceivetimeout-milliseconds-std-net-ml-141272550) | `std/net.ml:1495` | 4 | 3 | 2 | 1 | 1 | 133.44 | 71.72 |
| [`std.net.TcpConnection.setSendTimeout`](Type-std-net-tcpconnection-1977985074.md#method-method-std-net-tcpconnection-setsendtimeout-function-setsendtimeout-milliseconds-std-net-ml-978638174) | `std/net.ml:1502` | 4 | 3 | 2 | 1 | 1 | 133.44 | 71.72 |
| [`std.net.TcpConnection.shutdown`](Type-std-net-tcpconnection-1977985074.md#method-method-std-net-tcpconnection-shutdown-function-shutdown-how-std-net-ml-120922612) | `std/net.ml:1523` | 4 | 3 | 2 | 1 | 1 | 135.93 | 71.66 |
| [`std.net.tcpListen`](File-std-net-ml-1989130045.md#function-function-std-net-tcplisten-function-tcplisten-port-backlog-std-net-ml-2129811236) | `std/net.ml:955` | 31 | 25 | 8 | 7 | 1 | 1038.47 | 45.27 |
| [`std.net.tcpListenAddress`](File-std-net-ml-1989130045.md#function-function-std-net-tcplistenaddress-function-tcplistenaddress-host-port-backlog-std-net-ml-1591213138) | `std/net.ml:996` | 23 | 26 | 9 | 8 | 1 | 1156.73 | 47.64 |
| [`std.net.TcpListener.accept`](Type-std-net-tcplistener-75137386.md#method-method-std-net-tcplistener-accept-function-accept-std-net-ml-1420514100) | `std/net.ml:1576` | 6 | 6 | 3 | 2 | 1 | 244.42 | 65.9 |
| [`std.net.TcpListener.acceptPeer`](Type-std-net-tcplistener-75137386.md#method-method-std-net-tcplistener-acceptpeer-function-acceptpeer-std-net-ml-1895220488) | `std/net.ml:1584` | 6 | 6 | 3 | 2 | 1 | 331.93 | 64.97 |
| [`std.net.TcpListener.close`](Type-std-net-tcplistener-75137386.md#method-method-std-net-tcplistener-close-function-close-std-net-ml-111048440) | `std/net.ml:1592` | 7 | 7 | 3 | 2 | 1 | 203.13 | 65 |
| [`std.net.TcpListener.isClosed`](Type-std-net-tcplistener-75137386.md#method-method-std-net-tcplistener-isclosed-function-isclosed-std-net-ml-1652573844) | `std/net.ml:1601` | 3 | 1 | 1 | 0 | 0 | 31.7 | 78.95 |
| [`std.net.TcpListener.listen`](Type-std-net-tcplistener-75137386.md#static_method-static-method-std-net-tcplistener-listen-static-function-listen-port-backlog-std-net-ml-307585415) | `std/net.ml:1553` | 5 | 4 | 2 | 1 | 1 | 201.74 | 68.35 |
| [`std.net.TcpListener.listenAddress`](Type-std-net-tcplistener-75137386.md#static_method-static-method-std-net-tcplistener-listenaddress-static-function-listenaddress-host-port-backlog-std-net-ml-383965123) | `std/net.ml:1563` | 5 | 4 | 2 | 1 | 1 | 222.91 | 68.04 |
| [`std.net.TcpListener.rawHandle`](Type-std-net-tcplistener-75137386.md#method-method-std-net-tcplistener-rawhandle-function-rawhandle-std-net-ml-1151365744) | `std/net.ml:1570` | 4 | 3 | 2 | 1 | 1 | 83.76 | 73.13 |
| [`std.net.tcpRecv`](File-std-net-ml-1989130045.md#function-function-std-net-tcprecv-function-tcprecv-sock-maxbytes-std-net-ml-76662791) | `std/net.ml:1128` | 22 | 17 | 8 | 7 | 1 | 661.75 | 49.89 |
| [`std.net.tcpRecvInto`](File-std-net-ml-1989130045.md#function-function-std-net-tcprecvinto-function-tcprecvinto-sock-destination-destinationoffset-count-std-net-ml-1543896470) | `std/net.ml:1105` | 9 | 11 | 5 | 4 | 1 | 489.31 | 59.68 |
| [`std.net.tcpSendAll`](File-std-net-ml-1989130045.md#function-function-std-net-tcpsendall-function-tcpsendall-sock-data-std-net-ml-931993120) | `std/net.ml:1065` | 27 | 21 | 10 | 12 | 2 | 824.37 | 47.01 |
| [`std.net.tcpShutdown`](File-std-net-ml-1989130045.md#function-function-std-net-tcpshutdown-function-tcpshutdown-sock-how-std-net-ml-386614342) | `std/net.ml:1159` | 10 | 6 | 3 | 2 | 1 | 203.56 | 61.62 |
| [`std.net.udpBind`](File-std-net-ml-1989130045.md#function-function-std-net-udpbind-function-udpbind-sock-port-std-net-ml-259267451) | `std/net.ml:1202` | 3 | 1 | 1 | 0 | 0 | 62.27 | 76.89 |
| [`std.net.udpBindAddress`](File-std-net-ml-1989130045.md#function-function-std-net-udpbindaddress-function-udpbindaddress-sock-host-port-std-net-ml-1255165373) | `std/net.ml:1210` | 5 | 4 | 2 | 1 | 1 | 220.08 | 68.08 |
| [`std.net.udpOpen`](File-std-net-ml-1989130045.md#function-function-std-net-udpopen-function-udpopen-std-net-ml-167881978) | `std/net.ml:1186` | 10 | 6 | 3 | 2 | 1 | 232.19 | 61.22 |
| [`std.net.udpRecvFrom`](File-std-net-ml-1989130045.md#function-function-std-net-udprecvfrom-function-udprecvfrom-sock-maxbytes-std-net-ml-226021939) | `std/net.ml:1420` | 21 | 19 | 8 | 7 | 1 | 927.96 | 49.3 |
| [`std.net.udpRecvFromInto`](File-std-net-ml-1989130045.md#function-function-std-net-udprecvfrominto-function-udprecvfrominto-sock-destination-destinationoffset-count-std-net-ml-2017068466) | `std/net.ml:1381` | 3 | 1 | 1 | 0 | 0 | 96.21 | 75.57 |
| [`std.net.udpSendTo`](File-std-net-ml-1989130045.md#function-function-std-net-udpsendto-function-udpsendto-sock-host-port-data-std-net-ml-2003989505) | `std/net.ml:1345` | 24 | 16 | 7 | 6 | 1 | 771.1 | 48.74 |
| [`std.net.UdpSocket.bind`](Type-std-net-udpsocket-848686759.md#method-method-std-net-udpsocket-bind-function-bind-port-std-net-ml-16149974) | `std/net.ml:1622` | 4 | 3 | 2 | 1 | 1 | 135.93 | 71.66 |
| [`std.net.UdpSocket.bindAddress`](Type-std-net-udpsocket-848686759.md#method-method-std-net-udpsocket-bindaddress-function-bindaddress-host-port-std-net-ml-843368174) | `std/net.ml:1669` | 4 | 3 | 2 | 1 | 1 | 133.44 | 71.72 |
| [`std.net.UdpSocket.close`](Type-std-net-udpsocket-848686759.md#method-method-std-net-udpsocket-close-function-close-std-net-ml-573356093) | `std/net.ml:1738` | 7 | 7 | 3 | 2 | 1 | 203.13 | 65 |
| [`std.net.UdpSocket.isClosed`](Type-std-net-udpsocket-848686759.md#method-method-std-net-udpsocket-isclosed-function-isclosed-std-net-ml-913489813) | `std/net.ml:1747` | 3 | 1 | 1 | 0 | 0 | 31.7 | 78.95 |
| [`std.net.UdpSocket.localPort`](Type-std-net-udpsocket-848686759.md#method-method-std-net-udpsocket-localport-function-localport-std-net-ml-1876683785) | `std/net.ml:1675` | 4 | 3 | 2 | 1 | 1 | 116 | 72.14 |
| [`std.net.UdpSocket.open`](Type-std-net-udpsocket-848686759.md#static_method-static-method-std-net-udpsocket-open-static-function-open-std-net-ml-1892000052) | `std/net.ml:1614` | 5 | 4 | 2 | 1 | 1 | 169.46 | 68.88 |
| [`std.net.UdpSocket.rawHandle`](Type-std-net-udpsocket-848686759.md#method-method-std-net-udpsocket-rawhandle-function-rawhandle-std-net-ml-786980077) | `std/net.ml:1732` | 4 | 3 | 2 | 1 | 1 | 83.76 | 73.13 |
| [`std.net.UdpSocket.receiveFrom`](Type-std-net-udpsocket-848686759.md#method-method-std-net-udpsocket-receivefrom-function-receivefrom-maxbytes-std-net-ml-1219401990) | `std/net.ml:1652` | 4 | 3 | 2 | 1 | 1 | 135.93 | 71.66 |
| [`std.net.UdpSocket.receiveFromInto`](Type-std-net-udpsocket-848686759.md#method-method-std-net-udpsocket-receivefrominto-function-receivefrominto-destination-destinationoffset-count-std-net-ml-1258266449) | `std/net.ml:1661` | 4 | 3 | 2 | 1 | 1 | 175.69 | 70.88 |
| [`std.net.UdpSocket.sendTo`](Type-std-net-udpsocket-848686759.md#method-method-std-net-udpsocket-sendto-function-sendto-host-port-data-std-net-ml-1361609212) | `std/net.ml:1645` | 4 | 3 | 2 | 1 | 1 | 175.69 | 70.88 |
| [`std.net.UdpSocket.setBroadcast`](Type-std-net-udpsocket-848686759.md#method-method-std-net-udpsocket-setbroadcast-function-setbroadcast-enabled-std-net-ml-428787652) | `std/net.ml:1689` | 4 | 3 | 2 | 1 | 1 | 133.44 | 71.72 |
| [`std.net.UdpSocket.setDontRoute`](Type-std-net-udpsocket-848686759.md#method-method-std-net-udpsocket-setdontroute-function-setdontroute-enabled-std-net-ml-1771616640) | `std/net.ml:1696` | 4 | 3 | 2 | 1 | 1 | 133.44 | 71.72 |
| [`std.net.UdpSocket.setIPv4Ttl`](Type-std-net-udpsocket-848686759.md#method-method-std-net-udpsocket-setipv4ttl-function-setipv4ttl-ttl-std-net-ml-1222588969) | `std/net.ml:1703` | 4 | 3 | 2 | 1 | 1 | 133.44 | 71.72 |
| [`std.net.UdpSocket.setNonBlocking`](Type-std-net-udpsocket-848686759.md#method-method-std-net-udpsocket-setnonblocking-function-setnonblocking-enabled-std-net-ml-2016524636) | `std/net.ml:1710` | 4 | 3 | 2 | 1 | 1 | 133.44 | 71.72 |
| [`std.net.UdpSocket.setPortUnreachableReporting`](Type-std-net-udpsocket-848686759.md#method-method-std-net-udpsocket-setportunreachablereporting-function-setportunreachablereporting-enabled-std-net-ml-440796190) | `std/net.ml:1717` | 4 | 3 | 2 | 1 | 1 | 114.45 | 72.18 |
| [`std.net.UdpSocket.setReceiveTimeout`](Type-std-net-udpsocket-848686759.md#method-method-std-net-udpsocket-setreceivetimeout-function-setreceivetimeout-milliseconds-std-net-ml-1810795555) | `std/net.ml:1629` | 4 | 3 | 2 | 1 | 1 | 133.44 | 71.72 |
| [`std.net.UdpSocket.setReuseAddress`](Type-std-net-udpsocket-848686759.md#method-method-std-net-udpsocket-setreuseaddress-function-setreuseaddress-enabled-std-net-ml-2144050096) | `std/net.ml:1682` | 4 | 3 | 2 | 1 | 1 | 133.44 | 71.72 |
| [`std.net.UdpSocket.setSendTimeout`](Type-std-net-udpsocket-848686759.md#method-method-std-net-udpsocket-setsendtimeout-function-setsendtimeout-milliseconds-std-net-ml-708661663) | `std/net.ml:1636` | 4 | 3 | 2 | 1 | 1 | 133.44 | 71.72 |
| [`std.net.UdpSocket.tryReceiveFromInto`](Type-std-net-udpsocket-848686759.md#method-method-std-net-udpsocket-tryreceivefrominto-function-tryreceivefrominto-destination-destinationoffset-count-std-net-ml-1408492423) | `std/net.ml:1726` | 4 | 3 | 2 | 1 | 1 | 152.93 | 71.3 |
| [`std.net.udpTryRecvFromInto`](File-std-net-ml-1989130045.md#function-function-std-net-udptryrecvfrominto-function-udptryrecvfrominto-sock-destination-destinationoffset-count-std-net-ml-784304660) | `std/net.ml:1391` | 3 | 1 | 1 | 0 | 0 | 96.21 | 75.57 |
| [`std.net.url.parse`](File-std-net-url-ml-640964499.md#function-function-std-net-url-parse-function-parse-text-std-net-url-ml-1843437912) | `std/net/url.ml:120` | 54 | 58 | 29 | 40 | 3 | 3586.48 | 33.42 |
| [`std.net.url.percentDecode`](File-std-net-url-ml-640964499.md#function-function-std-net-url-percentdecode-function-percentdecode-text-std-net-url-ml-971662596) | `std/net/url.ml:76` | 23 | 23 | 8 | 12 | 3 | 972.06 | 48.3 |
| [`std.net.url.percentEncode`](File-std-net-url-ml-640964499.md#function-function-std-net-url-percentencode-function-percentencode-value-std-net-url-ml-1598480638) | `std/net/url.ml:59` | 14 | 11 | 9 | 9 | 2 | 696.22 | 53.88 |
| [`std.path.changeExtension`](File-std-path-ml-701536411.md#function-function-std-path-changeextension-function-changeextension-path-newextension-std-path-ml-379942222) | `std/path.ml:171` | 9 | 11 | 6 | 5 | 1 | 480.56 | 59.6 |
| [`std.path.directoryName`](File-std-path-ml-701536411.md#function-function-std-path-directoryname-function-directoryname-path-std-path-ml-1704846025) | `std/path.ml:149` | 8 | 10 | 5 | 4 | 1 | 320.43 | 62.08 |
| [`std.path.extension`](File-std-path-ml-701536411.md#function-function-std-path-extension-function-extension-path-std-path-ml-598017679) | `std/path.ml:160` | 7 | 7 | 4 | 3 | 1 | 296.13 | 63.72 |
| [`std.path.fileName`](File-std-path-ml-701536411.md#function-function-std-path-filename-function-filename-path-std-path-ml-8033517) | `std/path.ml:138` | 8 | 10 | 5 | 4 | 1 | 385.15 | 61.52 |
| [`std.path.isAbsolute`](File-std-path-ml-701536411.md#function-function-std-path-isabsolute-function-isabsolute-path-std-path-ml-2109808033) | `std/path.ml:108` | 8 | 10 | 14 | 13 | 1 | 759.68 | 58.25 |
| [`std.path.join`](File-std-path-ml-701536411.md#function-function-std-path-join-function-join-left-right-std-path-ml-2015239089) | `std/path.ml:124` | 11 | 15 | 10 | 9 | 1 | 565 | 56.67 |
| [`std.path.separator`](File-std-path-ml-701536411.md#function-function-std-path-separator-function-separator-std-path-ml-1502985602) | `std/path.ml:25` | 3 | 1 | 1 | 0 | 0 | 38.04 | 78.39 |
| [`std.platform.architecture`](File-std-platform-ml-201801091.md#function-function-std-platform-architecture-function-architecture-std-platform-ml-585994492) | `std/platform.ml:28` | 3 | 1 | 1 | 0 | 0 | 22.46 | 80 |
| [`std.platform.dynamicLibraryExtension`](File-std-platform-ml-201801091.md#function-function-std-platform-dynamiclibraryextension-function-dynamiclibraryextension-std-platform-ml-724141498) | `std/platform.ml:78` | 3 | 1 | 1 | 0 | 0 | 22.46 | 80 |
| [`std.platform.executableExtension`](File-std-platform-ml-201801091.md#function-function-std-platform-executableextension-function-executableextension-std-platform-ml-304518794) | `std/platform.ml:69` | 3 | 1 | 1 | 0 | 0 | 22.46 | 80 |
| [`std.platform.isLinux`](File-std-platform-ml-201801091.md#function-function-std-platform-islinux-function-islinux-std-platform-ml-689142728) | `std/platform.ml:42` | 3 | 1 | 1 | 0 | 0 | 22.46 | 80 |
| [`std.platform.isMinux`](File-std-platform-ml-201801091.md#function-function-std-platform-isminux-function-isminux-std-platform-ml-2063338622) | `std/platform.ml:87` | 3 | 1 | 1 | 0 | 0 | 22.46 | 80 |
| [`std.platform.isWindows`](File-std-platform-ml-201801091.md#function-function-std-platform-iswindows-function-iswindows-std-platform-ml-1628994826) | `std/platform.ml:33` | 3 | 1 | 1 | 0 | 0 | 22.46 | 80 |
| [`std.platform.lineEnding`](File-std-platform-ml-201801091.md#function-function-std-platform-lineending-function-lineending-std-platform-ml-807574324) | `std/platform.ml:60` | 3 | 1 | 1 | 0 | 0 | 22.46 | 80 |
| [`std.platform.operatingSystem`](File-std-platform-ml-201801091.md#function-function-std-platform-operatingsystem-function-operatingsystem-std-platform-ml-1171546320) | `std/platform.ml:15` | 3 | 1 | 1 | 0 | 0 | 22.46 | 80 |
| [`std.platform.pathSeparator`](File-std-platform-ml-201801091.md#function-function-std-platform-pathseparator-function-pathseparator-std-platform-ml-2119383760) | `std/platform.ml:51` | 3 | 1 | 1 | 0 | 0 | 22.46 | 80 |
| [`std.process._child.ChildProcess.close`](Type-std-process-child-childprocess-158227929.md#method-method-std-process-child-childprocess-close-function-close-std-process-child-ml-1777373769) | `std/process/_child.ml:84` | 10 | 10 | 3 | 2 | 1 | 284.27 | 60.6 |
| [`std.process._child.ChildProcess.readStderr`](Type-std-process-child-childprocess-158227929.md#method-method-std-process-child-childprocess-readstderr-function-readstderr-maximumbytes-std-process-child-ml-980933778) | `std/process/_child.ml:61` | 4 | 3 | 2 | 1 | 1 | 125.1 | 71.91 |
| [`std.process._child.ChildProcess.readStdout`](Type-std-process-child-childprocess-158227929.md#method-method-std-process-child-childprocess-readstdout-function-readstdout-maximumbytes-std-process-child-ml-2141808338) | `std/process/_child.ml:54` | 4 | 3 | 2 | 1 | 1 | 125.1 | 71.91 |
| [`std.process._child.ChildProcess.status`](Type-std-process-child-childprocess-158227929.md#method-method-std-process-child-childprocess-status-function-status-std-process-child-ml-1180374005) | `std/process/_child.ml:26` | 6 | 6 | 3 | 2 | 1 | 219.62 | 66.23 |
| [`std.process._child.ChildProcess.terminate`](Type-std-process-child-childprocess-158227929.md#method-method-std-process-child-childprocess-terminate-function-terminate-std-process-child-ml-1900694511) | `std/process/_child.ml:67` | 14 | 15 | 6 | 6 | 2 | 534.85 | 55.09 |
| [`std.process._child.ChildProcess.wait`](Type-std-process-child-childprocess-158227929.md#method-method-std-process-child-childprocess-wait-function-wait-milliseconds-std-process-child-ml-2093988043) | `std/process/_child.ml:36` | 15 | 15 | 8 | 13 | 3 | 596.06 | 53.84 |
| [`std.process.capture`](File-std-process-ml-507069519.md#function-function-std-process-capture-function-capture-command-std-process-ml-214803535) | `std/process.ml:326` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.process.captureOut`](File-std-process-ml-507069519.md#function-function-std-process-captureout-function-captureout-command-std-process-ml-1860266727) | `std/process.ml:334` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.process.currentDirectory`](File-std-process-ml-507069519.md#function-function-std-process-currentdirectory-function-currentdirectory-std-process-ml-1016102948) | `std/process.ml:174` | 6 | 5 | 3 | 2 | 1 | 206.32 | 66.42 |
| [`std.process.environment`](File-std-process-ml-507069519.md#function-function-std-process-environment-function-environment-name-std-process-ml-1459757785) | `std/process.ml:152` | 10 | 12 | 7 | 6 | 1 | 523.19 | 58.21 |
| [`std.process.exec`](File-std-process-ml-507069519.md#function-function-std-process-exec-function-exec-command-std-process-ml-1396450935) | `std/process.ml:315` | 6 | 6 | 4 | 3 | 1 | 238.42 | 65.84 |
| [`std.process.executablePath`](File-std-process-ml-507069519.md#function-function-std-process-executablepath-function-executablepath-std-process-ml-649110652) | `std/process.ml:131` | 6 | 5 | 3 | 2 | 1 | 215.49 | 66.28 |
| [`std.process.id`](File-std-process-ml-507069519.md#function-function-std-process-id-function-id-std-process-ml-156871044) | `std/process.ml:119` | 3 | 1 | 1 | 0 | 0 | 28.07 | 79.32 |
| [`std.process.setCurrentDirectory`](File-std-process-ml-507069519.md#function-function-std-process-setcurrentdirectory-function-setcurrentdirectory-path-std-process-ml-2023618091) | `std/process.ml:190` | 5 | 5 | 4 | 3 | 1 | 200.67 | 68.09 |
| [`std.process.spawn`](File-std-process-ml-507069519.md#function-function-std-process-spawn-function-spawn-executable-args-workingdirectory-void-std-process-ml-427673514) | `std/process.ml:20` | 16 | 12 | 12 | 13 | 2 | 917.04 | 51.38 |
| [`std.process.where`](File-std-process-ml-507069519.md#function-function-std-process-where-function-where-executable-std-process-ml-2018803326) | `std/process.ml:341` | 17 | 19 | 9 | 9 | 2 | 649.28 | 52.26 |
| [`std.random.autoSeeded`](File-std-random-ml-66683891.md#function-function-std-random-autoseeded-function-autoseeded-std-random-ml-320500032) | `std/random.ml:135` | 3 | 1 | 1 | 0 | 0 | 60.94 | 76.96 |
| [`std.random.choice`](File-std-random-ml-66683891.md#function-function-std-random-choice-function-choice-rng-xs-std-random-ml-362850290) | `std/random.ml:161` | 10 | 6 | 3 | 2 | 1 | 199.04 | 61.69 |
| [`std.random.RNG.nextBool`](Type-std-random-rng-1201142756.md#method-method-std-random-rng-nextbool-function-nextbool-std-random-ml-792594308) | `std/random.ml:84` | 3 | 1 | 1 | 0 | 0 | 64.53 | 76.79 |
| [`std.random.RNG.nextFloat`](Type-std-random-rng-1201142756.md#method-method-std-random-rng-nextfloat-function-nextfloat-std-random-ml-266740162) | `std/random.ml:78` | 3 | 1 | 1 | 0 | 0 | 66.61 | 76.69 |
| [`std.random.RNG.nextInt`](Type-std-random-rng-1201142756.md#method-method-std-random-rng-nextint-function-nextint-maxexclusive-std-random-ml-549682610) | `std/random.ml:67` | 9 | 5 | 3 | 2 | 1 | 145.95 | 63.63 |
| [`std.random.RNG.nextU32`](Type-std-random-rng-1201142756.md#method-method-std-random-rng-nextu32-function-nextu32-std-random-ml-1111191742) | `std/random.ml:56` | 8 | 6 | 1 | 0 | 0 | 303.07 | 62.79 |
| [`std.random.RNG.rangeFloat`](Type-std-random-rng-1201142756.md#method-method-std-random-rng-rangefloat-function-rangefloat-mininclusive-maxexclusive-std-random-ml-375016824) | `std/random.ml:104` | 3 | 1 | 1 | 0 | 0 | 97.67 | 75.53 |
| [`std.random.RNG.rangeInt`](Type-std-random-rng-1201142756.md#method-method-std-random-rng-rangeint-function-rangeint-mininclusive-maxexclusive-std-random-ml-1648743864) | `std/random.ml:91` | 9 | 5 | 4 | 3 | 1 | 206.44 | 62.44 |
| [`std.random.RNG.Seed`](Type-std-random-rng-1201142756.md#static_method-static-method-std-random-rng-seed-static-function-seed-seed-std-random-ml-1525826490) | `std/random.ml:36` | 15 | 9 | 4 | 4 | 2 | 354.63 | 55.95 |
| [`std.random.seeded`](File-std-random-ml-66683891.md#function-function-std-random-seeded-function-seeded-seed-std-random-ml-2021080487) | `std/random.ml:111` | 3 | 1 | 1 | 0 | 0 | 64.53 | 76.79 |
| [`std.random.shuffleInPlace`](File-std-random-ml-66683891.md#function-function-std-random-shuffleinplace-function-shuffleinplace-rng-xs-std-random-ml-2030459042) | `std/random.ml:142` | 14 | 10 | 3 | 2 | 1 | 354.63 | 56.74 |
| [`std.reflect._module_image.decode_data`](File-std-reflect-module-image-ml-1666129083.md#function-function-std-reflect-module-image-decode-data-function-decode-data-raw-std-reflect-module-image-ml-425788493) | `std/reflect/_module_image.ml:134` | 7 | 7 | 5 | 4 | 1 | 365 | 62.95 |
| [`std.reflect._module_image.image_target`](File-std-reflect-module-image-ml-1666129083.md#function-function-std-reflect-module-image-image-target-function-image-target-image-std-reflect-module-image-ml-1369719544) | `std/reflect/_module_image.ml:162` | 21 | 18 | 24 | 28 | 2 | 1602 | 45.49 |
| [`std.reflect._module_image.read_header`](File-std-reflect-module-image-ml-1666129083.md#function-function-std-reflect-module-image-read-header-function-read-header-file-image-size-std-reflect-module-image-ml-843705216) | `std/reflect/_module_image.ml:187` | 17 | 17 | 9 | 12 | 3 | 814.25 | 51.57 |
| [`std.reflect._module_image.read_module`](File-std-reflect-module-image-ml-1666129083.md#function-function-std-reflect-module-image-read-module-function-read-module-path-target-std-reflect-module-image-ml-2036128172) | `std/reflect/_module_image.ml:243` | 9 | 10 | 4 | 3 | 1 | 380.8 | 60.58 |
| [`std.reflect._module_image.valid_utf8`](File-std-reflect-module-image-ml-1666129083.md#function-function-std-reflect-module-image-valid-utf8-function-valid-utf8-raw-start-count-std-reflect-module-image-ml-1137360840) | `std/reflect/_module_image.ml:52` | 38 | 36 | 19 | 35 | 3 | 1219.54 | 41.37 |
| [`std.reflect._native_image.NativeImage.close`](Type-std-reflect-native-image-nativeimage-1513539205.md#method-method-std-reflect-native-image-nativeimage-close-function-close-std-reflect-native-image-ml-761863988) | `std/reflect/_native_image.ml:149` | 3 | 1 | 1 | 0 | 0 | 43.19 | 78.01 |
| [`std.reflect._native_image.NativeImage.closeModule`](Type-std-reflect-native-image-nativeimage-1513539205.md#method-method-std-reflect-native-image-nativeimage-closemodule-function-closemodule-std-reflect-native-image-ml-936432856) | `std/reflect/_native_image.ml:154` | 3 | 1 | 1 | 0 | 0 | 43.19 | 78.01 |
| [`std.reflect._native_image.NativeImage.init`](Type-std-reflect-native-image-nativeimage-1513539205.md#method-method-std-reflect-native-image-nativeimage-init-function-init-path-as-string-std-reflect-native-image-ml-214118374) | `std/reflect/_native_image.ml:73` | 8 | 6 | 4 | 3 | 1 | 302.21 | 62.39 |
| [`std.reflect._native_image.NativeImage.retain`](Type-std-reflect-native-image-nativeimage-1513539205.md#method-method-std-reflect-native-image-nativeimage-retain-function-retain-std-reflect-native-image-ml-1351296568) | `std/reflect/_native_image.ml:107` | 6 | 4 | 1 | 0 | 0 | 122.62 | 68.27 |
| [`std.reflect._native_image.NativeImage.withSymbol`](Type-std-reflect-native-image-nativeimage-1513539205.md#method-method-std-reflect-native-image-nativeimage-withsymbol-function-withsymbol-name-as-string-handler-std-reflect-native-image-ml-133118138) | `std/reflect/_native_image.ml:118` | 10 | 8 | 5 | 4 | 1 | 432.38 | 59.06 |
| [`std.reflect.deployment.planLibrary`](File-std-reflect-deployment-ml-1341101037.md#function-function-std-reflect-deployment-planlibrary-function-planlibrary-path-as-string-searchdirectories-as-array-std-reflect-deployment-ml-619565012) | `std/reflect/deployment.ml:96` | 8 | 5 | 1 | 0 | 0 | 488.4 | 61.34 |
| [`std.reflect.discovery.inspectLibrary`](File-std-reflect-discovery-ml-1404010636.md#function-function-std-reflect-discovery-inspectlibrary-function-inspectlibrary-path-as-string-target-as-string-std-reflect-discovery-ml-857275334) | `std/reflect/discovery.ml:322` | 58 | 49 | 41 | 51 | 3 | 4605.97 | 30.37 |
| [`std.reflect.discovery.scan`](File-std-reflect-discovery-ml-1404010636.md#function-function-std-reflect-discovery-scan-function-scan-directory-as-string-std-reflect-discovery-ml-460752279) | `std/reflect/discovery.ml:391` | 19 | 16 | 5 | 7 | 2 | 855.07 | 50.9 |
| [`std.reflect.resources.list`](File-std-reflect-resources-ml-1952886713.md#function-function-std-reflect-resources-list-function-list-path-std-reflect-resources-ml-579513961) | `std/reflect/resources.ml:129` | 4 | 3 | 2 | 1 | 1 | 125.1 | 71.91 |
| [`std.reflect.resources.readBytes`](File-std-reflect-resources-ml-1952886713.md#function-function-std-reflect-resources-readbytes-function-readbytes-path-name-std-reflect-resources-ml-2028945583) | `std/reflect/resources.ml:150` | 4 | 3 | 2 | 1 | 1 | 175.69 | 70.88 |
| [`std.reflect.resources.readText`](File-std-reflect-resources-ml-1952886713.md#function-function-std-reflect-resources-readtext-function-readtext-path-name-std-reflect-resources-ml-2019242277) | `std/reflect/resources.ml:158` | 5 | 4 | 2 | 1 | 1 | 227.55 | 67.98 |
| [`std.reflect.resources.validName`](File-std-reflect-resources-ml-1952886713.md#function-function-std-reflect-resources-validname-function-validname-name-std-reflect-resources-ml-754251268) | `std/reflect/resources.ml:34` | 10 | 11 | 15 | 16 | 2 | 578.62 | 56.83 |
| [`std.reflect.runtime.loadLibrary`](File-std-reflect-runtime-ml-2059947850.md#function-function-std-reflect-runtime-loadlibrary-function-loadlibrary-path-as-string-std-reflect-runtime-ml-2144618967) | `std/reflect/runtime.ml:135` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.reflect.runtime.RuntimeLibrary.callInt0`](Type-std-reflect-runtime-runtimelibrary-1716772556.md#method-method-std-reflect-runtime-runtimelibrary-callint0-function-callint0-name-as-string-std-reflect-runtime-ml-265925113) | `std/reflect/runtime.ml:112` | 8 | 4 | 3 | 3 | 2 | 280 | 62.76 |
| [`std.reflect.runtime.RuntimeLibrary.close`](Type-std-reflect-runtime-runtimelibrary-1716772556.md#method-method-std-reflect-runtime-runtimelibrary-close-function-close-std-reflect-runtime-ml-821799227) | `std/reflect/runtime.ml:126` | 5 | 4 | 2 | 1 | 1 | 122.62 | 69.86 |
| [`std.reflect.runtime.RuntimeLibrary.init`](Type-std-reflect-runtime-runtimelibrary-1716772556.md#method-method-std-reflect-runtime-runtimelibrary-init-function-init-path-as-string-std-reflect-runtime-ml-1453545773) | `std/reflect/runtime.ml:73` | 23 | 19 | 5 | 5 | 2 | 860.08 | 49.08 |
| [`std.reflect.runtime.RuntimeLibrary.types`](Type-std-reflect-runtime-runtimelibrary-1716772556.md#method-method-std-reflect-runtime-runtimelibrary-types-function-types-std-reflect-runtime-ml-889196137) | `std/reflect/runtime.ml:106` | 3 | 1 | 1 | 0 | 0 | 38.04 | 78.39 |
| [`std.reflect.shared.loadLibrary`](File-std-reflect-shared-ml-169824507.md#function-function-std-reflect-shared-loadlibrary-function-loadlibrary-path-as-string-deferred-as-bool-false-std-reflect-shared-ml-846111696) | `std/reflect/shared.ml:309` | 3 | 1 | 1 | 0 | 0 | 85.95 | 75.91 |
| [`std.reflect.shared.SharedLibrary.close`](Type-std-reflect-shared-sharedlibrary-850340838.md#method-method-std-reflect-shared-sharedlibrary-close-function-close-std-reflect-shared-ml-246433070) | `std/reflect/shared.ml:272` | 4 | 3 | 2 | 1 | 1 | 136 | 71.66 |
| [`std.reflect.shared.SharedLibrary.create`](Type-std-reflect-shared-sharedlibrary-850340838.md#method-method-std-reflect-shared-sharedlibrary-create-function-create-std-reflect-shared-ml-1719313642) | `std/reflect/shared.ml:293` | 6 | 5 | 2 | 1 | 1 | 254.79 | 65.91 |
| [`std.reflect.shared.SharedLibrary.findType`](Type-std-reflect-shared-sharedlibrary-850340838.md#method-method-std-reflect-shared-sharedlibrary-findtype-synchronized-function-findtype-qualifiedname-as-string-std-reflect-shared-ml-1243237034) | `std/reflect/shared.ml:279` | 12 | 7 | 5 | 5 | 2 | 401.13 | 57.56 |
| [`std.reflect.shared.SharedLibrary.init`](Type-std-reflect-shared-sharedlibrary-850340838.md#method-method-std-reflect-shared-sharedlibrary-init-function-init-path-as-string-deferred-as-bool-false-std-reflect-shared-ml-2076927645) | `std/reflect/shared.ml:139` | 51 | 41 | 16 | 25 | 4 | 2237.31 | 37.14 |
| [`std.reflect.shared.TypeInfo.create`](Type-std-reflect-shared-typeinfo-1521722302.md#method-method-std-reflect-shared-typeinfo-create-function-create-std-reflect-shared-ml-1238149148) | `std/reflect/shared.ml:113` | 7 | 4 | 2 | 1 | 1 | 285.29 | 64.1 |
| [`std.reflect.shared.TypeInfo.init`](Type-std-reflect-shared-typeinfo-1521722302.md#method-method-std-reflect-shared-typeinfo-init-function-init-attach-typedeclaration-std-reflect-shared-ml-531403283) | `std/reflect/shared.ml:61` | 4 | 2 | 1 | 0 | 0 | 68.11 | 73.9 |
| [`std.reflect.shared.TypeInfo.invoke0`](Type-std-reflect-shared-typeinfo-1521722302.md#method-method-std-reflect-shared-typeinfo-invoke0-function-invoke0-receiver-methodname-as-string-std-reflect-shared-ml-1454632182) | `std/reflect/shared.ml:97` | 10 | 6 | 6 | 5 | 1 | 517.97 | 58.37 |
| [`std.reflect.shared.TypeInfo.isInstance`](Type-std-reflect-shared-typeinfo-1521722302.md#method-method-std-reflect-shared-typeinfo-isinstance-function-isinstance-value-std-reflect-shared-ml-1094585345) | `std/reflect/shared.ml:80` | 9 | 8 | 3 | 2 | 1 | 659.03 | 59.04 |
| [`std.reflect.shared.TypeInfo.name`](Type-std-reflect-shared-typeinfo-1521722302.md#method-method-std-reflect-shared-typeinfo-name-function-name-std-reflect-shared-ml-430776424) | `std/reflect/shared.ml:74` | 3 | 1 | 1 | 0 | 0 | 38.04 | 78.39 |
| [`std.result.Option.andThen`](Type-std-result-option-1652402760.md#method-method-std-result-option-andthen-function-andthen-f-std-result-ml-1549329048) | `std/result.ml:86` | 6 | 3 | 2 | 1 | 1 | 126.71 | 68.03 |
| [`std.result.Option.isNone`](Type-std-result-option-1652402760.md#method-method-std-result-option-isnone-function-isnone-std-result-ml-2144417308) | `std/result.ml:45` | 3 | 1 | 1 | 0 | 0 | 36.54 | 78.52 |
| [`std.result.Option.isSome`](Type-std-result-option-1652402760.md#method-method-std-result-option-issome-function-issome-std-result-ml-965212188) | `std/result.ml:40` | 3 | 1 | 1 | 0 | 0 | 31.7 | 78.95 |
| [`std.result.Option.map`](Type-std-result-option-1652402760.md#method-method-std-result-option-map-function-map-f-std-result-ml-1644523560) | `std/result.ml:77` | 6 | 3 | 2 | 1 | 1 | 166.8 | 67.2 |
| [`std.result.Option.None`](Type-std-result-option-1652402760.md#static_method-static-method-std-result-option-none-static-function-none-std-result-ml-1586653) | `std/result.ml:35` | 3 | 1 | 1 | 0 | 0 | 68.53 | 76.6 |
| [`std.result.Option.Some`](Type-std-result-option-1652402760.md#static_method-static-method-std-result-option-some-static-function-some-v-std-result-ml-1822127959) | `std/result.ml:30` | 3 | 1 | 1 | 0 | 0 | 72.34 | 76.44 |
| [`std.result.Option.unwrap`](Type-std-result-option-1652402760.md#method-method-std-result-option-unwrap-function-unwrap-std-result-ml-660767988) | `std/result.ml:59` | 6 | 3 | 2 | 1 | 1 | 64.53 | 70.08 |
| [`std.result.Option.unwrapOr`](Type-std-result-option-1652402760.md#method-method-std-result-option-unwrapor-function-unwrapor-fallback-std-result-ml-1110684614) | `std/result.ml:51` | 6 | 3 | 2 | 1 | 1 | 74.01 | 69.67 |
| [`std.result.Option.unwrapOrElse`](Type-std-result-option-1652402760.md#method-method-std-result-option-unwraporelse-function-unwraporelse-thunk-std-result-ml-183966738) | `std/result.ml:68` | 6 | 3 | 2 | 1 | 1 | 81.41 | 69.38 |
| [`std.result.Result.andThen`](Type-std-result-result-654473432.md#method-method-std-result-result-andthen-function-andthen-f-std-result-ml-3241512) | `std/result.ml:153` | 6 | 3 | 2 | 1 | 1 | 85.11 | 69.24 |
| [`std.result.Result.Err`](Type-std-result-result-654473432.md#static_method-static-method-std-result-result-err-static-function-err-msg-std-result-ml-1963913706) | `std/result.ml:111` | 3 | 1 | 1 | 0 | 0 | 82.04 | 76.06 |
| [`std.result.Result.isErr`](Type-std-result-result-654473432.md#method-method-std-result-result-iserr-function-iserr-std-result-ml-195507302) | `std/result.ml:121` | 3 | 1 | 1 | 0 | 0 | 36.54 | 78.52 |
| [`std.result.Result.isOk`](Type-std-result-result-654473432.md#method-method-std-result-result-isok-function-isok-std-result-ml-1733939076) | `std/result.ml:116` | 3 | 1 | 1 | 0 | 0 | 31.7 | 78.95 |
| [`std.result.Result.map`](Type-std-result-result-654473432.md#method-method-std-result-result-map-function-map-f-std-result-ml-1978001208) | `std/result.ml:144` | 6 | 3 | 2 | 1 | 1 | 130.8 | 67.94 |
| [`std.result.Result.Ok`](Type-std-result-result-654473432.md#static_method-static-method-std-result-result-ok-static-function-ok-v-std-result-ml-455002863) | `std/result.ml:105` | 3 | 1 | 1 | 0 | 0 | 82.04 | 76.06 |
| [`std.result.Result.unwrap`](Type-std-result-result-654473432.md#method-method-std-result-result-unwrap-function-unwrap-std-result-ml-271790180) | `std/result.ml:135` | 6 | 3 | 2 | 1 | 1 | 64.53 | 70.08 |
| [`std.result.Result.unwrapOr`](Type-std-result-result-654473432.md#method-method-std-result-result-unwrapor-function-unwrapor-fallback-std-result-ml-1349488118) | `std/result.ml:127` | 6 | 3 | 2 | 1 | 1 | 74.01 | 69.67 |
| [`std.sort.isSorted`](File-std-sort-ml-1000391650.md#function-function-std-sort-issorted-function-issorted-arr-lessfn-std-sort-ml-1072433950) | `std/sort.ml:217` | 6 | 3 | 2 | 1 | 1 | 166.8 | 67.2 |
| [`std.sort.sort`](File-std-sort-ml-1000391650.md#function-function-std-sort-sort-function-sort-arr-std-sort-ml-333187585) | `std/sort.ml:39` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.sort.sortBy`](File-std-sort-ml-1000391650.md#function-function-std-sort-sortby-function-sortby-arr-lessfn-std-sort-ml-529537194) | `std/sort.ml:46` | 77 | 70 | 22 | 47 | 4 | 2604.94 | 31.97 |
| [`std.sort.sortFast`](File-std-sort-ml-1000391650.md#function-function-std-sort-sortfast-function-sortfast-arr-std-sort-ml-1925522137) | `std/sort.ml:134` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.sort.sortFastBy`](File-std-sort-ml-1000391650.md#function-function-std-sort-sortfastby-function-sortfastby-arr-lessfn-std-sort-ml-1761662250) | `std/sort.ml:141` | 61 | 55 | 16 | 26 | 3 | 2038.38 | 35.73 |
| [`std.string.contains`](File-std-string-ml-1276545685.md#function-function-std-string-contains-function-contains-s-needle-std-string-ml-890712776) | `std/string.ml:109` | 7 | 4 | 2 | 1 | 1 | 151.27 | 66.03 |
| [`std.string.countOf`](File-std-string-ml-1276545685.md#function-function-std-string-countof-function-countof-s-needle-std-string-ml-1466834176) | `std/string.ml:284` | 24 | 17 | 6 | 6 | 2 | 490.47 | 50.25 |
| [`std.string.endsWith`](File-std-string-ml-1276545685.md#function-function-std-string-endswith-function-endswith-s-suffix-std-string-ml-1833247770) | `std/string.ml:72` | 3 | 1 | 1 | 0 | 0 | 53.15 | 77.38 |
| [`std.string.equalsIgnoreCaseAscii`](File-std-string-ml-1276545685.md#function-function-std-string-equalsignorecaseascii-function-equalsignorecaseascii-a-b-std-string-ml-2118708601) | `std/string.ml:374` | 3 | 1 | 1 | 0 | 0 | 53.15 | 77.38 |
| [`std.string.indexOf`](File-std-string-ml-1276545685.md#function-function-std-string-indexof-function-indexof-s-needle-start-std-string-ml-1830793656) | `std/string.ml:80` | 12 | 7 | 4 | 3 | 1 | 216.64 | 59.57 |
| [`std.string.isAlnumAscii`](File-std-string-ml-1276545685.md#function-function-std-string-isalnumascii-function-isalnumascii-ch-std-string-ml-991856061) | `std/string.ml:355` | 3 | 1 | 1 | 0 | 0 | 92.51 | 75.69 |
| [`std.string.isAlphaAscii`](File-std-string-ml-1276545685.md#function-function-std-string-isalphaascii-function-isalphaascii-ch-std-string-ml-69464141) | `std/string.ml:343` | 9 | 5 | 3 | 2 | 1 | 181.52 | 62.96 |
| [`std.string.isBlank`](File-std-string-ml-1276545685.md#function-function-std-string-isblank-function-isblank-s-std-string-ml-1002423985) | `std/string.ml:137` | 3 | 1 | 1 | 0 | 0 | 36 | 78.56 |
| [`std.string.isDigitAscii`](File-std-string-ml-1276545685.md#function-function-std-string-isdigitascii-function-isdigitascii-ch-std-string-ml-1642095953) | `std/string.ml:331` | 9 | 5 | 3 | 2 | 1 | 181.52 | 62.96 |
| [`std.string.isEmpty`](File-std-string-ml-1276545685.md#function-function-std-string-isempty-function-isempty-s-std-string-ml-464897055) | `std/string.ml:40` | 6 | 3 | 2 | 1 | 1 | 104 | 68.63 |
| [`std.string.join`](File-std-string-ml-1276545685.md#function-function-std-string-join-function-join-parts-sep-std-string-ml-1383969706) | `std/string.ml:183` | 3 | 1 | 1 | 0 | 0 | 53.15 | 77.38 |
| [`std.string.lastIndexOf`](File-std-string-ml-1276545685.md#function-function-std-string-lastindexof-function-lastindexof-s-needle-std-string-ml-183528886) | `std/string.ml:96` | 9 | 5 | 3 | 2 | 1 | 148.46 | 63.58 |
| [`std.string.ltrim`](File-std-string-ml-1276545685.md#function-function-std-string-ltrim-function-ltrim-s-std-string-ml-1358329729) | `std/string.ml:119` | 3 | 1 | 1 | 0 | 0 | 36 | 78.56 |
| [`std.string.removeAll`](File-std-string-ml-1276545685.md#function-function-std-string-removeall-function-removeall-s-needle-std-string-ml-1652900222) | `std/string.ml:315` | 3 | 1 | 1 | 0 | 0 | 83.76 | 75.99 |
| [`std.string.repeat`](File-std-string-ml-1276545685.md#function-function-std-string-repeat-function-repeat-s-count-std-string-ml-194349680) | `std/string.ml:50` | 3 | 1 | 1 | 0 | 0 | 53.15 | 77.38 |
| [`std.string.replaceAll`](File-std-string-ml-1276545685.md#function-function-std-string-replaceall-function-replaceall-s-needle-repl-std-string-ml-840926615) | `std/string.ml:191` | 41 | 29 | 11 | 15 | 3 | 1040.72 | 42.21 |
| [`std.string.replaceFirst`](File-std-string-ml-1276545685.md#function-function-std-string-replacefirst-function-replacefirst-s-needle-repl-std-string-ml-1457517015) | `std/string.ml:241` | 36 | 25 | 10 | 9 | 1 | 913.14 | 43.98 |
| [`std.string.reverse`](File-std-string-ml-1276545685.md#function-function-std-string-reverse-function-reverse-s-std-string-ml-478686905) | `std/string.ml:321` | 3 | 1 | 1 | 0 | 0 | 36 | 78.56 |
| [`std.string.rtrim`](File-std-string-ml-1276545685.md#function-function-std-string-rtrim-function-rtrim-s-std-string-ml-2074447113) | `std/string.ml:125` | 3 | 1 | 1 | 0 | 0 | 36 | 78.56 |
| [`std.string.split`](File-std-string-ml-1276545685.md#function-function-std-string-split-function-split-s-sep-std-string-ml-439300297) | `std/string.ml:144` | 30 | 22 | 7 | 8 | 2 | 889.89 | 46.19 |
| [`std.string.startsWith`](File-std-string-ml-1276545685.md#function-function-std-string-startswith-function-startswith-s-prefix-std-string-ml-864273261) | `std/string.ml:65` | 3 | 1 | 1 | 0 | 0 | 53.15 | 77.38 |
| [`std.string.substr`](File-std-string-ml-1276545685.md#function-function-std-string-substr-function-substr-s-start-length-std-string-ml-1364948665) | `std/string.ml:58` | 3 | 1 | 1 | 0 | 0 | 69.19 | 76.57 |
| [`std.string.toLowerAscii`](File-std-string-ml-1276545685.md#function-function-std-string-tolowerascii-function-tolowerascii-s-std-string-ml-2007062345) | `std/string.ml:361` | 3 | 1 | 1 | 0 | 0 | 36 | 78.56 |
| [`std.string.toUpperAscii`](File-std-string-ml-1276545685.md#function-function-std-string-toupperascii-function-toupperascii-s-std-string-ml-994049617) | `std/string.ml:367` | 3 | 1 | 1 | 0 | 0 | 36 | 78.56 |
| [`std.string.trim`](File-std-string-ml-1276545685.md#function-function-std-string-trim-function-trim-s-std-string-ml-2004823441) | `std/string.ml:131` | 3 | 1 | 1 | 0 | 0 | 36 | 78.56 |
| [`std.string_builder.StringBuilder.append`](Type-std-string-builder-stringbuilder-567404247.md#method-method-std-string-builder-stringbuilder-append-function-append-value-std-string-builder-ml-1611521868) | `std/string_builder.ml:161` | 7 | 4 | 2 | 1 | 1 | 125.1 | 66.61 |
| [`std.string_builder.StringBuilder.appendLine`](Type-std-string-builder-stringbuilder-567404247.md#method-method-std-string-builder-stringbuilder-appendline-function-appendline-value-std-string-builder-ml-1228486276) | `std/string_builder.ml:171` | 4 | 2 | 1 | 0 | 0 | 65.73 | 74 |
| [`std.string_builder.StringBuilder.appendSlice`](Type-std-string-builder-stringbuilder-567404247.md#method-method-std-string-builder-stringbuilder-appendslice-function-appendslice-s-offset-length-std-string-builder-ml-924904113) | `std/string_builder.ml:119` | 36 | 25 | 10 | 9 | 1 | 763.12 | 44.52 |
| [`std.string_builder.StringBuilder.appendString`](Type-std-string-builder-stringbuilder-567404247.md#method-method-std-string-builder-stringbuilder-appendstring-function-appendstring-s-std-string-builder-ml-1654662588) | `std/string_builder.ml:102` | 12 | 8 | 3 | 2 | 1 | 292.56 | 58.79 |
| [`std.string_builder.StringBuilder.clear`](Type-std-string-builder-stringbuilder-567404247.md#method-method-std-string-builder-stringbuilder-clear-function-clear-std-string-builder-ml-1859141821) | `std/string_builder.ml:73` | 3 | 1 | 1 | 0 | 0 | 36.54 | 78.52 |
| [`std.string_builder.StringBuilder.len`](Type-std-string-builder-stringbuilder-567404247.md#method-method-std-string-builder-stringbuilder-len-function-len-std-string-builder-ml-444722389) | `std/string_builder.ml:68` | 3 | 1 | 1 | 0 | 0 | 31.7 | 78.95 |
| [`std.string_builder.StringBuilder.new`](Type-std-string-builder-stringbuilder-567404247.md#static_method-static-method-std-string-builder-stringbuilder-new-static-function-new-std-string-builder-ml-1046518366) | `std/string_builder.ml:50` | 3 | 1 | 1 | 0 | 0 | 66.61 | 76.69 |
| [`std.string_builder.StringBuilder.reserve`](Type-std-string-builder-stringbuilder-567404247.md#method-method-std-string-builder-stringbuilder-reserve-function-reserve-extra-std-string-builder-ml-1183173349) | `std/string_builder.ml:79` | 19 | 13 | 5 | 4 | 1 | 446.93 | 52.88 |
| [`std.string_builder.StringBuilder.toString`](Type-std-string-builder-stringbuilder-567404247.md#method-method-std-string-builder-stringbuilder-tostring-function-tostring-std-string-builder-ml-1779129711) | `std/string_builder.ml:177` | 9 | 5 | 3 | 2 | 1 | 233.38 | 62.2 |
| [`std.string_builder.StringBuilder.withCapacity`](Type-std-string-builder-stringbuilder-567404247.md#static_method-static-method-std-string-builder-stringbuilder-withcapacity-static-function-withcapacity-cap-std-string-builder-ml-306477140) | `std/string_builder.ml:56` | 10 | 6 | 3 | 2 | 1 | 255.41 | 60.93 |
| [`std.test.assertApproxEqual`](File-std-test-ml-828131286.md#function-function-std-test-assertapproxequal-function-assertapproxequal-actual-expected-epsilon-message-std-test-ml-1132070524) | `std/test.ml:168` | 12 | 13 | 7 | 6 | 1 | 599.71 | 56.07 |
| [`std.test.assertContains`](File-std-test-ml-828131286.md#function-function-std-test-assertcontains-function-assertcontains-container-expected-message-std-test-ml-825710629) | `std/test.ml:144` | 18 | 15 | 9 | 14 | 4 | 708.45 | 51.45 |
| [`std.test.assertEqual`](File-std-test-ml-828131286.md#function-function-std-test-assertequal-function-assertequal-actual-expected-message-std-test-ml-356634818) | `std/test.ml:80` | 6 | 6 | 3 | 2 | 1 | 256.76 | 65.75 |
| [`std.test.assertError`](File-std-test-ml-828131286.md#function-function-std-test-asserterror-function-asserterror-callback-message-std-test-ml-550210097) | `std/test.ml:184` | 8 | 9 | 4 | 3 | 1 | 350.94 | 61.94 |
| [`std.test.assertErrorCode`](File-std-test-ml-828131286.md#function-function-std-test-asserterrorcode-function-asserterrorcode-callback-expected-code-message-std-test-ml-1026261057) | `std/test.ml:197` | 13 | 14 | 6 | 6 | 2 | 595.24 | 55.47 |
| [`std.test.assertFalse`](File-std-test-ml-828131286.md#function-function-std-test-assertfalse-function-assertfalse-condition-message-std-test-ml-88733509) | `std/test.ml:70` | 5 | 5 | 3 | 2 | 1 | 141.78 | 69.28 |
| [`std.test.assertNotEqual`](File-std-test-ml-828131286.md#function-function-std-test-assertnotequal-function-assertnotequal-actual-unexpected-message-std-test-ml-1259841807) | `std/test.ml:91` | 6 | 6 | 3 | 2 | 1 | 218.51 | 66.24 |
| [`std.test.assertNotNull`](File-std-test-ml-828131286.md#function-function-std-test-assertnotnull-function-assertnotnull-value-message-std-test-ml-1381145391) | `std/test.ml:122` | 5 | 5 | 3 | 2 | 1 | 155.59 | 69 |
| [`std.test.assertNull`](File-std-test-ml-828131286.md#function-function-std-test-assertnull-function-assertnull-value-message-std-test-ml-1376579519) | `std/test.ml:112` | 6 | 6 | 3 | 2 | 1 | 212.61 | 66.32 |
| [`std.test.assertSame`](File-std-test-ml-828131286.md#function-function-std-test-assertsame-function-assertsame-actual-expected-message-std-test-ml-1020169278) | `std/test.ml:102` | 6 | 6 | 3 | 2 | 1 | 226.18 | 66.14 |
| [`std.test.assertTrue`](File-std-test-ml-828131286.md#function-function-std-test-asserttrue-function-asserttrue-condition-message-std-test-ml-139217435) | `std/test.ml:61` | 5 | 5 | 3 | 2 | 1 | 134.89 | 69.44 |
| [`std.test.assertType`](File-std-test-ml-828131286.md#function-function-std-test-asserttype-function-asserttype-value-expected-type-message-std-test-ml-1636061718) | `std/test.ml:132` | 7 | 7 | 3 | 2 | 1 | 260.06 | 64.25 |
| [`std.test.execute`](File-std-test-ml-828131286.md#function-function-std-test-execute-function-execute-suites-options-std-test-ml-1764874293) | `std/test.ml:513` | 74 | 73 | 32 | 116 | 7 | 5255.28 | 28.87 |
| [`std.test.fail`](File-std-test-ml-828131286.md#function-function-std-test-fail-function-fail-message-test-failed-std-test-ml-285971369) | `std/test.ml:213` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.test.parseOptions`](File-std-test-ml-828131286.md#function-function-std-test-parseoptions-function-parseoptions-args-std-test-ml-1147878359) | `std/test.ml:733` | 32 | 33 | 26 | 47 | 4 | 1893.64 | 40.72 |
| [`std.test.printConsole`](File-std-test-ml-828131286.md#function-function-std-test-printconsole-function-printconsole-summary-std-test-ml-1165059960) | `std/test.ml:700` | 16 | 14 | 7 | 15 | 3 | 1005.93 | 51.77 |
| [`std.test.run`](File-std-test-ml-828131286.md#function-function-std-test-run-function-run-suites-args-std-test-ml-695526029) | `std/test.ml:769` | 17 | 17 | 7 | 8 | 2 | 797.66 | 51.9 |
| [`std.test.RunOptions.defaults`](Type-std-test-runoptions-1972408287.md#static_method-static-method-std-test-runoptions-defaults-static-function-defaults-std-test-ml-1314628537) | `std/test.ml:340` | 3 | 1 | 1 | 0 | 0 | 114.22 | 75.05 |
| [`std.test.RunSummary.exitCode`](Type-std-test-runsummary-1084060661.md#method-method-std-test-runsummary-exitcode-function-exitcode-std-test-ml-1038758472) | `std/test.ml:386` | 4 | 3 | 2 | 1 | 1 | 72.34 | 73.58 |
| [`std.test.RunSummary.total`](Type-std-test-runsummary-1084060661.md#method-method-std-test-runsummary-total-function-total-std-test-ml-305676144) | `std/test.ml:381` | 3 | 1 | 1 | 0 | 0 | 64.53 | 76.79 |
| [`std.test.Suite.add`](Type-std-test-suite-2053891654.md#method-method-std-test-suite-add-function-add-name-callback-std-test-ml-1211349449) | `std/test.ml:281` | 5 | 3 | 1 | 0 | 0 | 135.93 | 69.68 |
| [`std.test.Suite.addCase`](Type-std-test-suite-2053891654.md#method-method-std-test-suite-addcase-function-addcase-test-case-std-test-ml-1923928176) | `std/test.ml:272` | 5 | 4 | 2 | 1 | 1 | 167.37 | 68.91 |
| [`std.test.Suite.new`](Type-std-test-suite-2053891654.md#static_method-static-method-std-test-suite-new-static-function-new-name-std-test-ml-1686384689) | `std/test.ml:265` | 4 | 3 | 3 | 2 | 1 | 206.32 | 70.26 |
| [`std.test.Suite.setAfterAll`](Type-std-test-suite-2053891654.md#method-method-std-test-suite-setafterall-function-setafterall-callback-std-test-ml-1919038420) | `std/test.ml:296` | 4 | 2 | 1 | 0 | 0 | 48.43 | 74.93 |
| [`std.test.Suite.setAfterEach`](Type-std-test-suite-2053891654.md#method-method-std-test-suite-setaftereach-function-setaftereach-callback-std-test-ml-1141614794) | `std/test.ml:310` | 4 | 2 | 1 | 0 | 0 | 48.43 | 74.93 |
| [`std.test.Suite.setBeforeAll`](Type-std-test-suite-2053891654.md#method-method-std-test-suite-setbeforeall-function-setbeforeall-callback-std-test-ml-161451938) | `std/test.ml:289` | 4 | 2 | 1 | 0 | 0 | 48.43 | 74.93 |
| [`std.test.Suite.setBeforeEach`](Type-std-test-suite-2053891654.md#method-method-std-test-suite-setbeforeeach-function-setbeforeeach-callback-std-test-ml-923959146) | `std/test.ml:303` | 4 | 2 | 1 | 0 | 0 | 48.43 | 74.93 |
| [`std.test.TestCase.new`](Type-std-test-testcase-658817446.md#static_method-static-method-std-test-testcase-new-static-function-new-name-callback-std-test-ml-1889384904) | `std/test.ml:241` | 5 | 5 | 4 | 3 | 1 | 341.32 | 66.48 |
| [`std.test.toJson`](File-std-test-ml-828131286.md#function-function-std-test-tojson-function-tojson-summary-std-test-ml-1607339476) | `std/test.ml:650` | 13 | 10 | 4 | 6 | 3 | 1220.97 | 53.55 |
| [`std.test.toJUnit`](File-std-test-ml-828131286.md#function-function-std-test-tojunit-function-tojunit-summary-std-test-ml-760967806) | `std/test.ml:666` | 31 | 22 | 11 | 31 | 5 | 1998.67 | 42.88 |
| [`std.threading.Event.close`](Type-std-threading-event-883500562.md#method-method-std-threading-event-close-function-close-std-threading-ml-458936001) | `std/threading.ml:293` | 9 | 7 | 3 | 2 | 1 | 166.8 | 63.22 |
| [`std.threading.Event.isClosed`](Type-std-threading-event-883500562.md#method-method-std-threading-event-isclosed-function-isclosed-std-threading-ml-424965693) | `std/threading.ml:288` | 3 | 1 | 1 | 0 | 0 | 31.7 | 78.95 |
| [`std.threading.Event.IsClosed`](Type-std-threading-event-883500562.md#method-method-std-threading-event-isclosed-function-isclosed-std-threading-ml-2083169725) | `std/threading.ml:315` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.threading.Event.new`](Type-std-threading-event-883500562.md#static_method-static-method-std-threading-event-new-static-function-new-manualreset-initialstate-std-threading-ml-955984394) | `std/threading.ml:244` | 10 | 6 | 4 | 3 | 1 | 331.71 | 60 |
| [`std.threading.Event.reset`](Type-std-threading-event-883500562.md#method-method-std-threading-event-reset-function-reset-std-threading-ml-899439323) | `std/threading.ml:282` | 4 | 3 | 2 | 1 | 1 | 83.76 | 73.13 |
| [`std.threading.Event.Reset`](Type-std-threading-event-883500562.md#method-method-std-threading-event-reset-function-reset-std-threading-ml-851676123) | `std/threading.ml:313` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.threading.Event.set`](Type-std-threading-event-883500562.md#method-method-std-threading-event-set-function-set-std-threading-ml-175502265) | `std/threading.ml:276` | 4 | 3 | 2 | 1 | 1 | 83.76 | 73.13 |
| [`std.threading.Event.Set`](Type-std-threading-event-883500562.md#method-method-std-threading-event-set-function-set-std-threading-ml-1006217145) | `std/threading.ml:311` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.threading.Event.tryWait`](Type-std-threading-event-883500562.md#method-method-std-threading-event-trywait-function-trywait-std-threading-ml-1669113241) | `std/threading.ml:271` | 3 | 1 | 1 | 0 | 0 | 43.19 | 78.01 |
| [`std.threading.Event.TryWait`](Type-std-threading-event-883500562.md#method-method-std-threading-event-trywait-function-trywait-std-threading-ml-1736278617) | `std/threading.ml:309` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.threading.Event.wait`](Type-std-threading-event-883500562.md#method-method-std-threading-event-wait-function-wait-std-threading-ml-2104680781) | `std/threading.ml:256` | 4 | 3 | 2 | 1 | 1 | 110.36 | 72.29 |
| [`std.threading.Event.Wait`](Type-std-threading-event-883500562.md#method-method-std-threading-event-wait-function-wait-std-threading-ml-2053849165) | `std/threading.ml:304` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.threading.Event.waitFor`](Type-std-threading-event-883500562.md#method-method-std-threading-event-waitfor-function-waitfor-milliseconds-std-threading-ml-1897816367) | `std/threading.ml:263` | 6 | 3 | 5 | 4 | 1 | 199.69 | 66.25 |
| [`std.threading.Event.WaitFor`](Type-std-threading-event-883500562.md#method-method-std-threading-event-waitfor-function-waitfor-milliseconds-std-threading-ml-1651884527) | `std/threading.ml:307` | 1 | 1 | 1 | 0 | 0 | 46.51 | 88.19 |
| [`std.threading.Lock.Acquire`](Type-std-threading-lock-164120817.md#method-method-std-threading-lock-acquire-function-acquire-std-threading-ml-730248196) | `std/threading.ml:128` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.threading.Lock.acquire`](Type-std-threading-lock-164120817.md#method-method-std-threading-lock-acquire-function-acquire-std-threading-ml-1409763972) | `std/threading.ml:86` | 4 | 3 | 2 | 1 | 1 | 110.36 | 72.29 |
| [`std.threading.Lock.AcquireFor`](Type-std-threading-lock-164120817.md#method-method-std-threading-lock-acquirefor-function-acquirefor-milliseconds-std-threading-ml-706820674) | `std/threading.ml:131` | 1 | 1 | 1 | 0 | 0 | 46.51 | 88.19 |
| [`std.threading.Lock.acquireFor`](Type-std-threading-lock-164120817.md#method-method-std-threading-lock-acquirefor-function-acquirefor-milliseconds-std-threading-ml-1593851138) | `std/threading.ml:93` | 6 | 3 | 5 | 4 | 1 | 199.69 | 66.25 |
| [`std.threading.Lock.close`](Type-std-threading-lock-164120817.md#method-method-std-threading-lock-close-function-close-std-threading-ml-259621520) | `std/threading.ml:117` | 9 | 7 | 3 | 2 | 1 | 166.8 | 63.22 |
| [`std.threading.Lock.isClosed`](Type-std-threading-lock-164120817.md#method-method-std-threading-lock-isclosed-function-isclosed-std-threading-ml-1648794824) | `std/threading.ml:112` | 3 | 1 | 1 | 0 | 0 | 31.7 | 78.95 |
| [`std.threading.Lock.IsClosed`](Type-std-threading-lock-164120817.md#method-method-std-threading-lock-isclosed-function-isclosed-std-threading-ml-758314184) | `std/threading.ml:137` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.threading.Lock.new`](Type-std-threading-lock-164120817.md#static_method-static-method-std-threading-lock-new-static-function-new-std-threading-ml-2018063371) | `std/threading.ml:77` | 7 | 4 | 2 | 1 | 1 | 166.91 | 65.73 |
| [`std.threading.Lock.release`](Type-std-threading-lock-164120817.md#method-method-std-threading-lock-release-function-release-std-threading-ml-1801433858) | `std/threading.ml:106` | 4 | 3 | 2 | 1 | 1 | 83.76 | 73.13 |
| [`std.threading.Lock.Release`](Type-std-threading-lock-164120817.md#method-method-std-threading-lock-release-function-release-std-threading-ml-521757954) | `std/threading.ml:135` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.threading.Lock.tryAcquire`](Type-std-threading-lock-164120817.md#method-method-std-threading-lock-tryacquire-function-tryacquire-std-threading-ml-1996881112) | `std/threading.ml:101` | 3 | 1 | 1 | 0 | 0 | 43.19 | 78.01 |
| [`std.threading.Lock.TryAcquire`](Type-std-threading-lock-164120817.md#method-method-std-threading-lock-tryacquire-function-tryacquire-std-threading-ml-103662424) | `std/threading.ml:133` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.threading.Semaphore.acquire`](Type-std-threading-semaphore-750847000.md#method-method-std-threading-semaphore-acquire-function-acquire-std-threading-ml-1510023359) | `std/threading.ml:167` | 4 | 3 | 2 | 1 | 1 | 110.36 | 72.29 |
| [`std.threading.Semaphore.Acquire`](Type-std-threading-semaphore-750847000.md#method-method-std-threading-semaphore-acquire-function-acquire-std-threading-ml-704951551) | `std/threading.ml:217` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.threading.Semaphore.acquireFor`](Type-std-threading-semaphore-750847000.md#method-method-std-threading-semaphore-acquirefor-function-acquirefor-milliseconds-std-threading-ml-1568461297) | `std/threading.ml:174` | 6 | 3 | 5 | 4 | 1 | 199.69 | 66.25 |
| [`std.threading.Semaphore.AcquireFor`](Type-std-threading-semaphore-750847000.md#method-method-std-threading-semaphore-acquirefor-function-acquirefor-milliseconds-std-threading-ml-92650353) | `std/threading.ml:220` | 1 | 1 | 1 | 0 | 0 | 46.51 | 88.19 |
| [`std.threading.Semaphore.close`](Type-std-threading-semaphore-750847000.md#method-method-std-threading-semaphore-close-function-close-std-threading-ml-2091815591) | `std/threading.ml:206` | 9 | 7 | 3 | 2 | 1 | 166.8 | 63.22 |
| [`std.threading.Semaphore.isClosed`](Type-std-threading-semaphore-750847000.md#method-method-std-threading-semaphore-isclosed-function-isclosed-std-threading-ml-331623347) | `std/threading.ml:201` | 3 | 1 | 1 | 0 | 0 | 31.7 | 78.95 |
| [`std.threading.Semaphore.IsClosed`](Type-std-threading-semaphore-750847000.md#method-method-std-threading-semaphore-isclosed-function-isclosed-std-threading-ml-1130993587) | `std/threading.ml:229` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.threading.Semaphore.new`](Type-std-threading-semaphore-750847000.md#static_method-static-method-std-threading-semaphore-new-static-function-new-initialcount-maximumcount-std-threading-ml-1769797430) | `std/threading.ml:152` | 13 | 8 | 8 | 7 | 1 | 479.22 | 55.86 |
| [`std.threading.Semaphore.release`](Type-std-threading-semaphore-750847000.md#method-method-std-threading-semaphore-release-function-release-std-threading-ml-302421665) | `std/threading.ml:187` | 3 | 1 | 1 | 0 | 0 | 43.19 | 78.01 |
| [`std.threading.Semaphore.Release`](Type-std-threading-semaphore-750847000.md#method-method-std-threading-semaphore-release-function-release-std-threading-ml-291476961) | `std/threading.ml:224` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.threading.Semaphore.releaseMany`](Type-std-threading-semaphore-750847000.md#method-method-std-threading-semaphore-releasemany-function-releasemany-count-std-threading-ml-1703356314) | `std/threading.ml:193` | 6 | 3 | 5 | 4 | 1 | 204.33 | 66.18 |
| [`std.threading.Semaphore.ReleaseMany`](Type-std-threading-semaphore-750847000.md#method-method-std-threading-semaphore-releasemany-function-releasemany-count-std-threading-ml-1835952538) | `std/threading.ml:227` | 1 | 1 | 1 | 0 | 0 | 46.51 | 88.19 |
| [`std.threading.Semaphore.tryAcquire`](Type-std-threading-semaphore-750847000.md#method-method-std-threading-semaphore-tryacquire-function-tryacquire-std-threading-ml-2104513587) | `std/threading.ml:182` | 3 | 1 | 1 | 0 | 0 | 43.19 | 78.01 |
| [`std.threading.Semaphore.TryAcquire`](Type-std-threading-semaphore-750847000.md#method-method-std-threading-semaphore-tryacquire-function-tryacquire-std-threading-ml-599040883) | `std/threading.ml:222` | 1 | 1 | 1 | 0 | 0 | 38.04 | 88.8 |
| [`std.time.clock.addMillis`](File-std-time-ml-975894601.md#function-function-std-time-clock-addmillis-function-addmillis-t-delta-std-time-ml-1733200724) | `std/time.ml:755` | 15 | 10 | 4 | 3 | 1 | 372.92 | 55.8 |
| [`std.time.clock.compare`](File-std-time-ml-975894601.md#function-function-std-time-clock-compare-function-compare-a-b-std-time-ml-1662221955) | `std/time.ml:711` | 11 | 17 | 9 | 8 | 1 | 522.69 | 57.04 |
| [`std.time.clock.fromMillis`](File-std-time-ml-975894601.md#function-function-std-time-clock-frommillis-function-frommillis-ms-std-time-ml-576832168) | `std/time.ml:734` | 15 | 11 | 4 | 3 | 1 | 488.4 | 54.98 |
| [`std.time.clock.isValid`](File-std-time-ml-975894601.md#function-function-std-time-clock-isvalid-function-isvalid-t-std-time-ml-358966926) | `std/time.ml:704` | 3 | 1 | 1 | 0 | 0 | 130.8 | 74.64 |
| [`std.time.clock.isValidHMSM`](File-std-time-ml-975894601.md#function-function-std-time-clock-isvalidhmsm-function-isvalidhmsm-h-m-s0-ms-std-time-ml-348818806) | `std/time.ml:691` | 10 | 11 | 13 | 12 | 1 | 464.39 | 57.76 |
| [`std.time.clock.parse`](File-std-time-ml-975894601.md#function-function-std-time-clock-parse-function-parse-text-std-time-ml-549001107) | `std/time.ml:784` | 42 | 30 | 14 | 19 | 3 | 1884.3 | 39.77 |
| [`std.time.clock.toMillis`](File-std-time-ml-975894601.md#function-function-std-time-clock-tomillis-function-tomillis-t-std-time-ml-2034526210) | `std/time.ml:725` | 6 | 3 | 2 | 1 | 1 | 230.7 | 66.21 |
| [`std.time.clock.toString`](File-std-time-ml-975894601.md#function-function-std-time-clock-tostring-function-tostring-t-std-time-ml-68025454) | `std/time.ml:775` | 6 | 3 | 2 | 1 | 1 | 334.7 | 65.08 |
| [`std.time.clockToString`](File-std-time-ml-975894601.md#function-function-std-time-clocktostring-function-clocktostring-t-std-time-ml-904167438) | `std/time.ml:1103` | 3 | 1 | 1 | 0 | 0 | 64.53 | 76.79 |
| [`std.time.date.addDays`](File-std-time-ml-975894601.md#function-function-std-time-date-adddays-function-adddays-d-delta-std-time-ml-164994134) | `std/time.ml:610` | 10 | 6 | 3 | 2 | 1 | 260.06 | 60.87 |
| [`std.time.date.compare`](File-std-time-ml-975894601.md#function-function-std-time-date-compare-function-compare-a-b-std-time-ml-265951007) | `std/time.ml:597` | 9 | 13 | 7 | 6 | 1 | 397.62 | 60.04 |
| [`std.time.date.dayOfWeek`](File-std-time-ml-975894601.md#function-function-std-time-date-dayofweek-function-dayofweek-d-std-time-ml-1357661304) | `std/time.ml:635` | 7 | 4 | 2 | 1 | 1 | 180.94 | 65.49 |
| [`std.time.date.daysInMonth`](File-std-time-ml-975894601.md#function-function-std-time-date-daysinmonth-function-daysinmonth-year-month-std-time-ml-483008705) | `std/time.ml:462` | 23 | 29 | 17 | 17 | 2 | 824.52 | 47.59 |
| [`std.time.date.diffDays`](File-std-time-ml-975894601.md#function-function-std-time-date-diffdays-function-diffdays-a-b-std-time-ml-1684126225) | `std/time.ml:624` | 8 | 5 | 3 | 2 | 1 | 252.17 | 63.08 |
| [`std.time.date.fromOrdinal`](File-std-time-ml-975894601.md#function-function-std-time-date-fromordinal-function-fromordinal-days-std-time-ml-1450309647) | `std/time.ml:542` | 38 | 33 | 9 | 9 | 2 | 1362.41 | 42.38 |
| [`std.time.date.isLeapYear`](File-std-time-ml-975894601.md#function-function-std-time-date-isleapyear-function-isleapyear-year-std-time-ml-576789919) | `std/time.ml:446` | 12 | 7 | 4 | 3 | 1 | 229.06 | 59.4 |
| [`std.time.date.isValid`](File-std-time-ml-975894601.md#function-function-std-time-date-isvalid-function-isvalid-d-std-time-ml-398313186) | `std/time.ml:509` | 3 | 1 | 1 | 0 | 0 | 112 | 75.11 |
| [`std.time.date.isValidYMD`](File-std-time-ml-975894601.md#function-function-std-time-date-isvalidymd-function-isvalidymd-year-month-day-std-time-ml-1097498691) | `std/time.ml:491` | 13 | 8 | 7 | 6 | 1 | 423.73 | 56.36 |
| [`std.time.date.parse`](File-std-time-ml-975894601.md#function-function-std-time-date-parse-function-parse-text-std-time-ml-1488842447) | `std/time.ml:656` | 20 | 14 | 8 | 7 | 1 | 922.43 | 49.78 |
| [`std.time.date.toOrdinal`](File-std-time-ml-975894601.md#function-function-std-time-date-toordinal-function-toordinal-d-std-time-ml-2117441882) | `std/time.ml:515` | 17 | 13 | 4 | 3 | 1 | 874.74 | 52.02 |
| [`std.time.date.toString`](File-std-time-ml-975894601.md#function-function-std-time-date-tostring-function-tostring-d-std-time-ml-1073583202) | `std/time.ml:647` | 6 | 3 | 2 | 1 | 1 | 267.57 | 65.76 |
| [`std.time.datetime.addDays`](File-std-time-ml-975894601.md#function-function-std-time-datetime-adddays-function-adddays-dt-deltadays-std-time-ml-203304236) | `std/time.ml:910` | 13 | 8 | 4 | 3 | 1 | 357.23 | 57.29 |
| [`std.time.datetime.addMillis`](File-std-time-ml-975894601.md#function-function-std-time-datetime-addmillis-function-addmillis-dt-delta-std-time-ml-1561373415) | `std/time.ml:876` | 26 | 19 | 6 | 5 | 1 | 835.29 | 47.87 |
| [`std.time.datetime.compare`](File-std-time-ml-975894601.md#function-function-std-time-datetime-compare-function-compare-a-b-std-time-ml-1157888456) | `std/time.ml:847` | 7 | 4 | 2 | 1 | 1 | 229.06 | 64.77 |
| [`std.time.datetime.fromSystemTime`](File-std-time-ml-975894601.md#function-function-std-time-datetime-fromsystemtime-function-fromsystemtime-st-std-time-ml-1983396154) | `std/time.ml:969` | 25 | 19 | 10 | 9 | 1 | 922.47 | 47.4 |
| [`std.time.datetime.fromUnixMillis`](File-std-time-ml-975894601.md#function-function-std-time-datetime-fromunixmillis-function-fromunixmillis-unixms-std-time-ml-399158673) | `std/time.ml:1024` | 22 | 16 | 6 | 5 | 1 | 707.2 | 49.96 |
| [`std.time.datetime.isValid`](File-std-time-ml-975894601.md#function-function-std-time-datetime-isvalid-function-isvalid-dt-std-time-ml-101864515) | `std/time.ml:840` | 3 | 1 | 1 | 0 | 0 | 122.11 | 74.85 |
| [`std.time.datetime.nowLocal`](File-std-time-ml-975894601.md#function-function-std-time-datetime-nowlocal-function-nowlocal-std-time-ml-1503210091) | `std/time.ml:1001` | 4 | 2 | 1 | 0 | 0 | 98.99 | 72.76 |
| [`std.time.datetime.nowUnixMillisUtc`](File-std-time-ml-975894601.md#function-function-std-time-datetime-nowunixmillisutc-function-nowunixmillisutc-std-time-ml-1128288483) | `std/time.ml:1051` | 7 | 4 | 2 | 1 | 1 | 165.67 | 65.76 |
| [`std.time.datetime.nowUtc`](File-std-time-ml-975894601.md#function-function-std-time-datetime-nowutc-function-nowutc-std-time-ml-120915363) | `std/time.ml:1007` | 4 | 2 | 1 | 0 | 0 | 98.99 | 72.76 |
| [`std.time.datetime.parse`](File-std-time-ml-975894601.md#function-function-std-time-datetime-parse-function-parse-text-std-time-ml-1598500980) | `std/time.ml:935` | 23 | 16 | 7 | 6 | 1 | 883.18 | 48.73 |
| [`std.time.datetime.toMillis`](File-std-time-ml-975894601.md#function-function-std-time-datetime-tomillis-function-tomillis-dt-std-time-ml-874033111) | `std/time.ml:857` | 12 | 8 | 4 | 3 | 1 | 388.64 | 57.79 |
| [`std.time.datetime.toString`](File-std-time-ml-975894601.md#function-function-std-time-datetime-tostring-function-tostring-dt-std-time-ml-1324149955) | `std/time.ml:926` | 6 | 3 | 2 | 1 | 1 | 216.64 | 66.4 |
| [`std.time.datetime.toUnixMillis`](File-std-time-ml-975894601.md#function-function-std-time-datetime-tounixmillis-function-tounixmillis-dt-std-time-ml-894528563) | `std/time.ml:1014` | 7 | 4 | 2 | 1 | 1 | 189.99 | 65.34 |
| [`std.time.datetimeToString`](File-std-time-ml-975894601.md#function-function-std-time-datetimetostring-function-datetimetostring-dt-std-time-ml-1282710884) | `std/time.ml:1109` | 3 | 1 | 1 | 0 | 0 | 64.53 | 76.79 |
| [`std.time.dateToString`](File-std-time-ml-975894601.md#function-function-std-time-datetostring-function-datetostring-d-std-time-ml-1682286890) | `std/time.ml:1097` | 3 | 1 | 1 | 0 | 0 | 64.53 | 76.79 |
| [`std.time.elapsed`](File-std-time-ml-975894601.md#function-function-std-time-elapsed-function-elapsed-start-time-end-time-std-time-ml-1524773121) | `std/time.ml:340` | 9 | 5 | 4 | 3 | 1 | 159.41 | 63.22 |
| [`std.time.formatDuration`](File-std-time-ml-975894601.md#function-function-std-time-formatduration-function-formatduration-ms-std-time-ml-951102696) | `std/time.ml:1062` | 27 | 20 | 6 | 5 | 1 | 1023.29 | 46.89 |
| [`std.time.rfc3339.format`](File-std-time-rfc3339-ml-63079257.md#function-function-std-time-rfc3339-format-function-format-value-std-time-rfc3339-ml-1701997356) | `std/time/rfc3339.ml:107` | 17 | 20 | 12 | 12 | 2 | 1324.92 | 49.68 |
| [`std.time.rfc3339.fromUnixMillis`](File-std-time-rfc3339-ml-63079257.md#function-function-std-time-rfc3339-fromunixmillis-function-fromunixmillis-milliseconds-std-time-rfc3339-ml-1092904985) | `std/time/rfc3339.ml:96` | 8 | 6 | 5 | 4 | 1 | 345 | 61.86 |
| [`std.time.rfc3339.parse`](File-std-time-rfc3339-ml-63079257.md#function-function-std-time-rfc3339-parse-function-parse-text-std-time-rfc3339-ml-858218684) | `std/time/rfc3339.ml:48` | 45 | 46 | 30 | 38 | 3 | 3318.82 | 35.25 |
| [`std.time.rfc3339.Timestamp.toString`](Type-std-time-rfc3339-timestamp-2130022602.md#method-method-std-time-rfc3339-timestamp-tostring-function-tostring-std-time-rfc3339-ml-860352000) | `std/time/rfc3339.ml:28` | 3 | 1 | 1 | 0 | 0 | 33 | 78.82 |
| [`std.time.rfc3339.Timestamp.unixMillis`](Type-std-time-rfc3339-timestamp-2130022602.md#method-method-std-time-rfc3339-timestamp-unixmillis-function-unixmillis-std-time-rfc3339-ml-1102000820) | `std/time/rfc3339.ml:21` | 5 | 4 | 2 | 1 | 1 | 204.46 | 68.3 |
| [`std.time.sleep`](File-std-time-ml-975894601.md#function-function-std-time-sleep-function-sleep-ms-std-time-ml-2137114338) | `std/time.ml:312` | 9 | 5 | 4 | 3 | 1 | 178.38 | 62.88 |
| [`std.time.ticks`](File-std-time-ml-975894601.md#function-function-std-time-ticks-function-ticks-std-time-ml-23716212) | `std/time.ml:305` | 3 | 1 | 1 | 0 | 0 | 46.51 | 77.78 |
| [`std.time.win32.GetLocalTime`](File-std-time-ml-975894601.md#function-function-std-time-win32-getlocaltime-function-getlocaltime-std-time-ml-2017549839) | `std/time.ml:145` | 5 | 3 | 1 | 0 | 0 | 113.3 | 70.23 |
| [`std.time.win32.GetSystemTime`](File-std-time-ml-975894601.md#function-function-std-time-win32-getsystemtime-function-getsystemtime-std-time-ml-1514521483) | `std/time.ml:152` | 5 | 3 | 1 | 0 | 0 | 113.3 | 70.23 |
| [`std.tls.accept`](File-std-tls-ml-2076630303.md#function-function-std-tls-accept-function-accept-socket-options-std-tls-ml-800200611) | `std/tls.ml:242` | 3 | 1 | 1 | 0 | 0 | 69.19 | 76.57 |
| [`std.tls.acceptServer`](File-std-tls-ml-2076630303.md#function-function-std-tls-acceptserver-function-acceptserver-activeprovider-socket-options-std-tls-ml-616544682) | `std/tls.ml:223` | 8 | 9 | 4 | 3 | 1 | 364.35 | 61.83 |
| [`std.tls.clientOptions`](File-std-tls-ml-2076630303.md#function-function-std-tls-clientoptions-function-clientoptions-servername-std-tls-ml-739294414) | `std/tls.ml:120` | 3 | 1 | 1 | 0 | 0 | 71.7 | 76.47 |
| [`std.tls.close`](File-std-tls-ml-2076630303.md#function-function-std-tls-close-function-close-stream-std-tls-ml-845826000) | `std/tls.ml:302` | 8 | 9 | 4 | 3 | 1 | 278.63 | 62.64 |
| [`std.tls.connect`](File-std-tls-ml-2076630303.md#function-function-std-tls-connect-function-connect-socket-options-std-tls-ml-1752825555) | `std/tls.ml:235` | 3 | 1 | 1 | 0 | 0 | 69.19 | 76.57 |
| [`std.tls.connectClient`](File-std-tls-ml-2076630303.md#function-function-std-tls-connectclient-function-connectclient-activeprovider-socket-options-std-tls-ml-1045079724) | `std/tls.ml:210` | 8 | 9 | 4 | 3 | 1 | 360.55 | 61.86 |
| [`std.tls.isStream`](File-std-tls-ml-2076630303.md#function-function-std-tls-isstream-function-isstream-value-std-tls-ml-1952310795) | `std/tls.ml:248` | 3 | 1 | 1 | 0 | 0 | 34.87 | 78.66 |
| [`std.tls.nativeProvider`](File-std-tls-ml-2076630303.md#function-function-std-tls-nativeprovider-function-nativeprovider-std-tls-ml-1730938456) | `std/tls.ml:197` | 3 | 1 | 1 | 0 | 0 | 179.31 | 73.68 |
| [`std.tls.nativeProviderName`](File-std-tls-ml-2076630303.md#function-function-std-tls-nativeprovidername-function-nativeprovidername-std-tls-ml-1534691896) | `std/tls.ml:202` | 3 | 1 | 1 | 0 | 0 | 38.04 | 78.39 |
| [`std.tls.pinnedClientOptions`](File-std-tls-ml-2076630303.md#function-function-std-tls-pinnedclientoptions-function-pinnedclientoptions-servername-sha256pin-std-tls-ml-1120473458) | `std/tls.ml:127` | 3 | 1 | 1 | 0 | 0 | 81.41 | 76.08 |
| [`std.tls.provider`](File-std-tls-ml-2076630303.md#function-function-std-tls-provider-function-provider-name-openclient-openserver-sendbytes-receivebytes-shutdownstream-closestream-std-tls-ml-1543267410) | `std/tls.ml:170` | 8 | 7 | 5 | 5 | 2 | 505.32 | 60.7 |
| [`std.tls.providerWithRange`](File-std-tls-ml-2076630303.md#function-function-std-tls-providerwithrange-function-providerwithrange-name-openclient-openserver-sendbytes-receivebytes-shutdownstream-closestream-sendrange-std-tls-ml-1151490383) | `std/tls.ml:188` | 7 | 7 | 3 | 2 | 1 | 350.94 | 63.34 |
| [`std.tls.receive`](File-std-tls-ml-2076630303.md#function-function-std-tls-receive-function-receive-stream-maximumbytes-std-tls-ml-1474410327) | `std/tls.ml:284` | 8 | 10 | 8 | 7 | 1 | 510.53 | 60.26 |
| [`std.tls.sendAll`](File-std-tls-ml-2076630303.md#function-function-std-tls-sendall-function-sendall-stream-data-std-tls-ml-334269506) | `std/tls.ml:257` | 22 | 20 | 11 | 15 | 3 | 1005.03 | 48.22 |
| [`std.tls.serverOptions`](File-std-tls-ml-2076630303.md#function-function-std-tls-serveroptions-function-serveroptions-certificatereference-privatekeyreference-std-tls-ml-1841010559) | `std/tls.ml:134` | 3 | 1 | 1 | 0 | 0 | 71.7 | 76.47 |
| [`std.tls.shutdown`](File-std-tls-ml-2076630303.md#function-function-std-tls-shutdown-function-shutdown-stream-std-tls-ml-1878438672) | `std/tls.ml:295` | 4 | 3 | 3 | 2 | 1 | 135.93 | 71.53 |
| [`std.tls.Stream.close`](Type-std-tls-stream-775546137.md#method-method-std-tls-stream-close-function-close-std-tls-ml-1823044671) | `std/tls.ml:102` | 3 | 1 | 1 | 0 | 0 | 49.83 | 77.57 |
| [`std.tls.Stream.isClosed`](Type-std-tls-stream-775546137.md#method-method-std-tls-stream-isclosed-function-isclosed-std-tls-ml-1435791159) | `std/tls.ml:107` | 3 | 1 | 1 | 0 | 0 | 31.7 | 78.95 |
| [`std.tls.Stream.receive`](Type-std-tls-stream-775546137.md#method-method-std-tls-stream-receive-function-receive-maximumbytes-std-tls-ml-1572700364) | `std/tls.ml:92` | 3 | 1 | 1 | 0 | 0 | 64.53 | 76.79 |
| [`std.tls.Stream.sendAll`](Type-std-tls-stream-775546137.md#method-method-std-tls-stream-sendall-function-sendall-data-std-tls-ml-310327501) | `std/tls.ml:86` | 3 | 1 | 1 | 0 | 0 | 64.53 | 76.79 |
| [`std.tls.Stream.shutdown`](Type-std-tls-stream-775546137.md#method-method-std-tls-stream-shutdown-function-shutdown-std-tls-ml-1156232355) | `std/tls.ml:97` | 3 | 1 | 1 | 0 | 0 | 49.83 | 77.57 |
| [`std.tls.validateClientOptions`](File-std-tls-ml-2076630303.md#function-function-std-tls-validateclientoptions-function-validateclientoptions-options-std-tls-ml-702450042) | `std/tls.ml:140` | 10 | 15 | 14 | 13 | 1 | 910.78 | 55.58 |
| [`std.tls.validateServerOptions`](File-std-tls-ml-2076630303.md#function-function-std-tls-validateserveroptions-function-validateserveroptions-options-std-tls-ml-787870250) | `std/tls.ml:153` | 8 | 11 | 9 | 8 | 1 | 573.86 | 59.77 |
| [`std.uuid.format`](File-std-uuid-ml-1903850359.md#function-function-std-uuid-format-function-format-raw-std-uuid-ml-2051708080) | `std/uuid.ml:27` | 5 | 4 | 3 | 2 | 1 | 500 | 65.45 |
| [`std.uuid.isValid`](File-std-uuid-ml-1903850359.md#function-function-std-uuid-isvalid-function-isvalid-text-std-uuid-ml-2002706769) | `std/uuid.ml:64` | 3 | 1 | 1 | 0 | 0 | 58.81 | 77.07 |
| [`std.uuid.parse`](File-std-uuid-ml-1903850359.md#function-function-std-uuid-parse-function-parse-text-std-uuid-ml-99981495) | `std/uuid.ml:53` | 8 | 9 | 9 | 8 | 1 | 966.32 | 58.19 |
| [`std.uuid.v4`](File-std-uuid-ml-1903850359.md#function-function-std-uuid-v4-function-v4-std-uuid-ml-1680180020) | `std/uuid.ml:43` | 7 | 6 | 2 | 1 | 1 | 157.17 | 65.92 |
| [`std.uuid.v4Bytes`](File-std-uuid-ml-1903850359.md#function-function-std-uuid-v4bytes-function-v4bytes-std-uuid-ml-166922686) | `std/uuid.ml:34` | 7 | 6 | 2 | 1 | 1 | 275.78 | 64.21 |
| [`std.video.backend`](File-std-video-ml-900169693.md#function-function-std-video-backend-function-backend-std-video-ml-1365649424) | `std/video.ml:581` | 7 | 6 | 2 | 1 | 1 | 175.69 | 65.58 |
| [`std.video.isAvailable`](File-std-video-ml-900169693.md#function-function-std-video-isavailable-function-isavailable-std-video-ml-1080881046) | `std/video.ml:590` | 3 | 1 | 1 | 0 | 0 | 38.04 | 78.39 |
| [`std.video.Player.attach`](Type-std-video-player-1368988610.md#method-method-std-video-player-attach-function-attach-windowhandle-std-video-ml-1608197656) | `std/video.ml:418` | 6 | 7 | 5 | 4 | 1 | 290.05 | 65.11 |
| [`std.video.Player.backend`](Type-std-video-player-1368988610.md#method-method-std-video-player-backend-function-backend-std-video-ml-1693740782) | `std/video.ml:411` | 4 | 3 | 2 | 1 | 1 | 87.57 | 73 |
| [`std.video.Player.close`](Type-std-video-player-1368988610.md#method-method-std-video-player-close-function-close-std-video-ml-1703187686) | `std/video.ml:560` | 8 | 7 | 2 | 1 | 1 | 144 | 64.92 |
| [`std.video.Player.duration`](Type-std-video-player-1368988610.md#method-method-std-video-player-duration-function-duration-std-video-ml-2040872134) | `std/video.ml:464` | 4 | 3 | 2 | 1 | 1 | 89.86 | 72.92 |
| [`std.video.Player.hasAudio`](Type-std-video-player-1368988610.md#method-method-std-video-player-hasaudio-function-hasaudio-std-video-ml-1292757598) | `std/video.ml:524` | 4 | 3 | 2 | 1 | 1 | 96 | 72.72 |
| [`std.video.Player.hasVideo`](Type-std-video-player-1368988610.md#method-method-std-video-player-hasvideo-function-hasvideo-std-video-ml-583470366) | `std/video.ml:530` | 4 | 3 | 2 | 1 | 1 | 96 | 72.72 |
| [`std.video.Player.open`](Type-std-video-player-1368988610.md#static_method-static-method-std-video-player-open-static-function-open-source-options-void-std-video-ml-1315792215) | `std/video.ml:378` | 29 | 40 | 14 | 14 | 2 | 1968 | 43.15 |
| [`std.video.Player.pause`](Type-std-video-player-1368988610.md#method-method-std-video-player-pause-function-pause-std-video-ml-893559170) | `std/video.ml:433` | 5 | 5 | 3 | 2 | 1 | 168.56 | 68.76 |
| [`std.video.Player.play`](Type-std-video-player-1368988610.md#method-method-std-video-player-play-function-play-std-video-ml-899937614) | `std/video.ml:426` | 5 | 5 | 3 | 2 | 1 | 168.56 | 68.76 |
| [`std.video.Player.pollEvent`](Type-std-video-player-1368988610.md#method-method-std-video-player-pollevent-function-pollevent-std-video-ml-100661544) | `std/video.ml:548` | 9 | 10 | 4 | 3 | 1 | 515 | 59.66 |
| [`std.video.Player.position`](Type-std-video-player-1368988610.md#method-method-std-video-player-position-function-position-std-video-ml-1200193178) | `std/video.ml:458` | 4 | 3 | 2 | 1 | 1 | 83.76 | 73.13 |
| [`std.video.Player.seek`](Type-std-video-player-1368988610.md#method-method-std-video-player-seek-function-seek-milliseconds-std-video-ml-2146787904) | `std/video.ml:448` | 8 | 7 | 6 | 5 | 1 | 318.95 | 61.96 |
| [`std.video.Player.setLoop`](Type-std-video-player-1368988610.md#method-method-std-video-player-setloop-function-setloop-enabled-std-video-ml-184318821) | `std/video.ml:513` | 9 | 11 | 5 | 4 | 1 | 371.56 | 60.52 |
| [`std.video.Player.setMuted`](Type-std-video-player-1368988610.md#method-method-std-video-player-setmuted-function-setmuted-muted-std-video-ml-588095491) | `std/video.ml:489` | 9 | 11 | 5 | 4 | 1 | 368.02 | 60.55 |
| [`std.video.Player.setPlaybackRate`](Type-std-video-player-1368988610.md#method-method-std-video-player-setplaybackrate-function-setplaybackrate-rate-std-video-ml-2075537326) | `std/video.ml:501` | 9 | 8 | 8 | 7 | 1 | 439.44 | 59.6 |
| [`std.video.Player.setVolume`](Type-std-video-player-1368988610.md#method-method-std-video-player-setvolume-function-setvolume-volume-std-video-ml-531169772) | `std/video.ml:477` | 9 | 8 | 8 | 7 | 1 | 432.43 | 59.65 |
| [`std.video.Player.state`](Type-std-video-player-1368988610.md#method-method-std-video-player-state-function-state-std-video-ml-1095459556) | `std/video.ml:470` | 4 | 3 | 2 | 1 | 1 | 108 | 72.36 |
| [`std.video.Player.stop`](Type-std-video-player-1368988610.md#method-method-std-video-player-stop-function-stop-std-video-ml-2144431098) | `std/video.ml:440` | 5 | 5 | 3 | 2 | 1 | 168.56 | 68.76 |
| [`std.video.Player.videoHeight`](Type-std-video-player-1368988610.md#method-method-std-video-player-videoheight-function-videoheight-std-video-ml-1033994046) | `std/video.ml:542` | 4 | 3 | 2 | 1 | 1 | 83.76 | 73.13 |
| [`std.video.Player.videoWidth`](Type-std-video-player-1368988610.md#method-method-std-video-player-videowidth-function-videowidth-std-video-ml-2002722782) | `std/video.ml:536` | 4 | 3 | 2 | 1 | 1 | 83.76 | 73.13 |
| [`std.video.PlayerOptions.defaults`](Type-std-video-playeroptions-261096172.md#static_method-static-method-std-video-playeroptions-defaults-static-function-defaults-std-video-ml-1265987065) | `std/video.ml:61` | 3 | 1 | 1 | 0 | 0 | 91.38 | 75.73 |

## Code duplication

A clone group is an exact sequence of 6 normalized, contiguous code lines found more than once. Comments and formatting whitespace are ignored. Duplicated-line totals count overlapping windows only once.

Found 246 clone group(s). At most 200 groups are shown.

<details>
<summary>Clone 1 — 3 occurrences</summary>

    value = buffer [ offset + 7 ]
    if value >= 128 then value = value - 256 end if
    i = 6
    while i >= 0
    value = ( value << 8 ) | buffer [ offset + i ]
    i = i - 1

- [`std/_linux_fs.ml:247`](File-std-linux-fs-ml-2121665983.md)
- [`std/concurrent/shared_value.ml:119`](File-std-concurrent-shared-value-ml-2112657235.md)
- [`std/io/file.ml:180`](File-std-io-file-ml-2074692665.md)

</details>

<details>
<summary>Clone 2 — 3 occurrences</summary>

    if value >= 128 then value = value - 256 end if
    i = 6
    while i >= 0
    value = ( value << 8 ) | buffer [ offset + i ]
    i = i - 1
    end while

- [`std/_linux_fs.ml:248`](File-std-linux-fs-ml-2121665983.md)
- [`std/concurrent/shared_value.ml:120`](File-std-concurrent-shared-value-ml-2112657235.md)
- [`std/io/file.ml:181`](File-std-io-file-ml-2074692665.md)

</details>

<details>
<summary>Clone 3 — 3 occurrences</summary>

    i = 6
    while i >= 0
    value = ( value << 8 ) | buffer [ offset + i ]
    i = i - 1
    end while
    return value

- [`std/_linux_fs.ml:249`](File-std-linux-fs-ml-2121665983.md)
- [`std/concurrent/shared_value.ml:121`](File-std-concurrent-shared-value-ml-2112657235.md)
- [`std/io/file.ml:182`](File-std-io-file-ml-2074692665.md)

</details>

<details>
<summary>Clone 4 — 3 occurrences</summary>

    while i >= 0
    value = ( value << 8 ) | buffer [ offset + i ]
    i = i - 1
    end while
    return value
    end function

- [`std/_linux_fs.ml:250`](File-std-linux-fs-ml-2121665983.md)
- [`std/concurrent/shared_value.ml:122`](File-std-concurrent-shared-value-ml-2112657235.md)
- [`std/io/file.ml:183`](File-std-io-file-ml-2074692665.md)

</details>

<details>
<summary>Clone 5 — 3 occurrences</summary>

    return
    end if
    if typeof ( offset ) != "int" then
    return
    end if
    if typeof ( length ) != "int" then

- [`std/array.ml:133`](File-std-array-ml-1258125823.md)
- [`std/bytes.ml:80`](File-std-bytes-ml-1351945333.md)
- [`std/string_builder.ml:121`](File-std-string-builder-ml-412876577.md)

</details>

<details>
<summary>Clone 6 — 3 occurrences</summary>

    end if
    if typeof ( offset ) != "int" then
    return
    end if
    if typeof ( length ) != "int" then
    return

- [`std/array.ml:134`](File-std-array-ml-1258125823.md)
- [`std/bytes.ml:81`](File-std-bytes-ml-1351945333.md)
- [`std/string_builder.ml:122`](File-std-string-builder-ml-412876577.md)

</details>

<details>
<summary>Clone 7 — 3 occurrences</summary>

    if typeof ( offset ) != "int" then
    return
    end if
    if typeof ( length ) != "int" then
    return
    end if

- [`std/array.ml:135`](File-std-array-ml-1258125823.md)
- [`std/bytes.ml:82`](File-std-bytes-ml-1351945333.md)
- [`std/string_builder.ml:123`](File-std-string-builder-ml-412876577.md)

</details>

<details>
<summary>Clone 8 — 2 occurrences</summary>

    i0 = start
    if i0 < 0 then
    i0 = 0
    end if
    if i0 > n then
    i0 = n

- [`std/array.ml:184`](File-std-array-ml-1258125823.md)
- [`std/bytes.ml:271`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 9 — 2 occurrences</summary>

    if i0 < 0 then
    i0 = 0
    end if
    if i0 > n then
    i0 = n
    end if

- [`std/array.ml:185`](File-std-array-ml-1258125823.md)
- [`std/bytes.ml:272`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 10 — 2 occurrences</summary>

    if typeof ( a ) != "array" then
    return false
    end if
    if typeof ( pred ) != "function" then
    return false
    end if

- [`std/array.ml:316`](File-std-array-ml-1258125823.md)
- [`std/array.ml:336`](File-std-array-ml-1258125823.md)

</details>

<details>
<summary>Clone 11 — 9 occurrences</summary>

    if not _bytes_ok ( b ) then
    return
    end if
    if not _int_ok ( off ) then
    return
    end if

- [`std/bytes.ml:1009`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:473`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:542`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:561`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:636`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:657`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:953`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:971`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:991`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 12 — 2 occurrences</summary>

    return
    end if
    if not _int_ok ( off ) then
    return
    end if
    if not _check_range ( off , 8 , len ( b ) ) then

- [`std/bytes.ml:1010`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:992`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 13 — 2 occurrences</summary>

    end if
    if not _int_ok ( off ) then
    return
    end if
    if not _check_range ( off , 8 , len ( b ) ) then
    return

- [`std/bytes.ml:1011`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:993`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 14 — 2 occurrences</summary>

    if not _int_ok ( off ) then
    return
    end if
    if not _check_range ( off , 8 , len ( b ) ) then
    return
    end if

- [`std/bytes.ml:1012`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:994`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 15 — 9 occurrences</summary>

    if not _bytes_ok ( b ) then
    return false
    end if
    if not _int_ok ( off ) then
    return false
    end if

- [`std/bytes.ml:1030`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1053`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1078`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1101`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:449`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:491`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:517`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:581`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:609`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 16 — 4 occurrences</summary>

    return false
    end if
    if not _int_ok ( off ) then
    return false
    end if
    if not _numeric_ok ( value ) then

- [`std/bytes.ml:1031`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1054`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1079`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1102`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 17 — 4 occurrences</summary>

    end if
    if not _int_ok ( off ) then
    return false
    end if
    if not _numeric_ok ( value ) then
    return false

- [`std/bytes.ml:1032`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1055`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1080`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1103`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 18 — 4 occurrences</summary>

    if not _int_ok ( off ) then
    return false
    end if
    if not _numeric_ok ( value ) then
    return false
    end if

- [`std/bytes.ml:1033`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1056`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1081`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1104`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 19 — 2 occurrences</summary>

    return false
    end if
    if not _numeric_ok ( value ) then
    return false
    end if
    if not _check_range ( off , 4 , len ( b ) ) then

- [`std/bytes.ml:1034`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1057`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 20 — 2 occurrences</summary>

    end if
    if not _numeric_ok ( value ) then
    return false
    end if
    if not _check_range ( off , 4 , len ( b ) ) then
    return false

- [`std/bytes.ml:1035`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1058`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 21 — 2 occurrences</summary>

    if not _numeric_ok ( value ) then
    return false
    end if
    if not _check_range ( off , 4 , len ( b ) ) then
    return false
    end if

- [`std/bytes.ml:1036`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1059`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 22 — 2 occurrences</summary>

    return false
    end if
    if not _check_range ( off , 4 , len ( b ) ) then
    return false
    end if
    holder = _CarrierF32 ( 0.0 )

- [`std/bytes.ml:1037`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1060`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 23 — 2 occurrences</summary>

    end if
    if not _check_range ( off , 4 , len ( b ) ) then
    return false
    end if
    holder = _CarrierF32 ( 0.0 )
    holder . value = value

- [`std/bytes.ml:1038`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1061`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 24 — 2 occurrences</summary>

    return false
    end if
    if not _numeric_ok ( value ) then
    return false
    end if
    if not _check_range ( off , 8 , len ( b ) ) then

- [`std/bytes.ml:1082`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1105`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 25 — 2 occurrences</summary>

    end if
    if not _numeric_ok ( value ) then
    return false
    end if
    if not _check_range ( off , 8 , len ( b ) ) then
    return false

- [`std/bytes.ml:1083`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1106`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 26 — 2 occurrences</summary>

    if not _numeric_ok ( value ) then
    return false
    end if
    if not _check_range ( off , 8 , len ( b ) ) then
    return false
    end if

- [`std/bytes.ml:1084`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1107`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 27 — 2 occurrences</summary>

    return false
    end if
    if not _check_range ( off , 8 , len ( b ) ) then
    return false
    end if
    holder = _CarrierF64 ( 0.0 )

- [`std/bytes.ml:1085`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1108`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 28 — 2 occurrences</summary>

    end if
    if not _check_range ( off , 8 , len ( b ) ) then
    return false
    end if
    holder = _CarrierF64 ( 0.0 )
    holder . value = value

- [`std/bytes.ml:1086`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1109`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 29 — 4 occurrences</summary>

    if typeof ( a ) != "bytes" then
    return
    end if
    if typeof ( b ) != "bytes" then
    return
    end if

- [`std/bytes.ml:1124`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1163`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:134`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:341`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 30 — 2 occurrences</summary>

    return
    end if
    if typeof ( b ) != "bytes" then
    return
    end if
    if len ( a ) != len ( b ) then

- [`std/bytes.ml:1125`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1164`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 31 — 2 occurrences</summary>

    end if
    if typeof ( b ) != "bytes" then
    return
    end if
    if len ( a ) != len ( b ) then
    return

- [`std/bytes.ml:1126`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1165`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 32 — 2 occurrences</summary>

    if typeof ( b ) != "bytes" then
    return
    end if
    if len ( a ) != len ( b ) then
    return
    end if

- [`std/bytes.ml:1127`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1166`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 33 — 2 occurrences</summary>

    label words
    cmp i , wordLimit
    jge done
    mov left , dword [ a . data + i ]
    mov right , dword [ b . data + i ]
    xor left , right

- [`std/bytes.ml:1140`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:1178`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 34 — 2 occurrences</summary>

    if typeof ( a ) != "bytes" then
    return false
    end if
    if typeof ( b ) != "bytes" then
    return false
    end if

- [`std/bytes.ml:147`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:167`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 35 — 3 occurrences</summary>

    if typeof ( hay ) != "bytes" then
    return
    end if
    if typeof ( needle ) != "bytes" then
    return
    end if

- [`std/bytes.ml:258`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:312`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:328`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 36 — 2 occurrences</summary>

    return
    end if
    if typeof ( needle ) != "bytes" then
    return
    end if
    if typeof ( start ) != "int" then

- [`std/bytes.ml:259`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:313`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 37 — 2 occurrences</summary>

    end if
    if typeof ( needle ) != "bytes" then
    return
    end if
    if typeof ( start ) != "int" then
    return

- [`std/bytes.ml:260`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:314`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 38 — 2 occurrences</summary>

    if typeof ( needle ) != "bytes" then
    return
    end if
    if typeof ( start ) != "int" then
    return
    end if

- [`std/bytes.ml:261`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:315`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 39 — 5 occurrences</summary>

    return false
    end if
    if not _int_ok ( off ) then
    return false
    end if
    if not _int_ok ( value ) then

- [`std/bytes.ml:450`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:492`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:518`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:582`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:610`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 40 — 5 occurrences</summary>

    end if
    if not _int_ok ( off ) then
    return false
    end if
    if not _int_ok ( value ) then
    return false

- [`std/bytes.ml:451`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:493`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:519`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:583`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:611`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 41 — 5 occurrences</summary>

    if not _int_ok ( off ) then
    return false
    end if
    if not _int_ok ( value ) then
    return false
    end if

- [`std/bytes.ml:452`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:494`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:520`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:584`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:612`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 42 — 5 occurrences</summary>

    return
    end if
    if not _int_ok ( off ) then
    return
    end if
    n = len ( b )

- [`std/bytes.ml:474`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:543`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:562`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:637`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:658`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 43 — 2 occurrences</summary>

    return false
    end if
    if not _int_ok ( value ) then
    return false
    end if
    if value < 0 or value > 0xFFFF then

- [`std/bytes.ml:495`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:521`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 44 — 2 occurrences</summary>

    end if
    if not _int_ok ( value ) then
    return false
    end if
    if value < 0 or value > 0xFFFF then
    return false

- [`std/bytes.ml:496`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:522`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 45 — 2 occurrences</summary>

    if not _int_ok ( value ) then
    return false
    end if
    if value < 0 or value > 0xFFFF then
    return false
    end if

- [`std/bytes.ml:497`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:523`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 46 — 2 occurrences</summary>

    return false
    end if
    if value < 0 or value > 0xFFFF then
    return false
    end if
    n = len ( b )

- [`std/bytes.ml:498`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:524`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 47 — 2 occurrences</summary>

    end if
    if value < 0 or value > 0xFFFF then
    return false
    end if
    n = len ( b )
    if not _check_range ( off , 2 , n ) then

- [`std/bytes.ml:499`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:525`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 48 — 2 occurrences</summary>

    if value < 0 or value > 0xFFFF then
    return false
    end if
    n = len ( b )
    if not _check_range ( off , 2 , n ) then
    return false

- [`std/bytes.ml:500`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:526`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 49 — 2 occurrences</summary>

    return false
    end if
    n = len ( b )
    if not _check_range ( off , 2 , n ) then
    return false
    end if

- [`std/bytes.ml:501`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:527`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 50 — 2 occurrences</summary>

    end if
    if not _int_ok ( off ) then
    return
    end if
    n = len ( b )
    if not _check_range ( off , 2 , n ) then

- [`std/bytes.ml:544`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:563`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 51 — 2 occurrences</summary>

    if not _int_ok ( off ) then
    return
    end if
    n = len ( b )
    if not _check_range ( off , 2 , n ) then
    return

- [`std/bytes.ml:545`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:564`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 52 — 2 occurrences</summary>

    return
    end if
    n = len ( b )
    if not _check_range ( off , 2 , n ) then
    return
    end if

- [`std/bytes.ml:546`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:565`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 53 — 2 occurrences</summary>

    return false
    end if
    if not _int_ok ( value ) then
    return false
    end if
    if value < 0 or value > 0xFFFFFFFF then

- [`std/bytes.ml:585`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:613`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 54 — 2 occurrences</summary>

    end if
    if not _int_ok ( value ) then
    return false
    end if
    if value < 0 or value > 0xFFFFFFFF then
    return false

- [`std/bytes.ml:586`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:614`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 55 — 2 occurrences</summary>

    if not _int_ok ( value ) then
    return false
    end if
    if value < 0 or value > 0xFFFFFFFF then
    return false
    end if

- [`std/bytes.ml:587`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:615`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 56 — 2 occurrences</summary>

    return false
    end if
    if value < 0 or value > 0xFFFFFFFF then
    return false
    end if
    n = len ( b )

- [`std/bytes.ml:588`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:616`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 57 — 2 occurrences</summary>

    end if
    if value < 0 or value > 0xFFFFFFFF then
    return false
    end if
    n = len ( b )
    if not _check_range ( off , 4 , n ) then

- [`std/bytes.ml:589`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:617`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 58 — 2 occurrences</summary>

    if value < 0 or value > 0xFFFFFFFF then
    return false
    end if
    n = len ( b )
    if not _check_range ( off , 4 , n ) then
    return false

- [`std/bytes.ml:590`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:618`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 59 — 2 occurrences</summary>

    return false
    end if
    n = len ( b )
    if not _check_range ( off , 4 , n ) then
    return false
    end if

- [`std/bytes.ml:591`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:619`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 60 — 2 occurrences</summary>

    end if
    if not _int_ok ( off ) then
    return
    end if
    n = len ( b )
    if not _check_range ( off , 4 , n ) then

- [`std/bytes.ml:638`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:659`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 61 — 2 occurrences</summary>

    if not _int_ok ( off ) then
    return
    end if
    n = len ( b )
    if not _check_range ( off , 4 , n ) then
    return

- [`std/bytes.ml:639`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:660`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 62 — 2 occurrences</summary>

    return
    end if
    n = len ( b )
    if not _check_range ( off , 4 , n ) then
    return
    end if

- [`std/bytes.ml:640`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:661`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 63 — 2 occurrences</summary>

    end if
    n = len ( b )
    if not _check_range ( off , 4 , n ) then
    return
    end if
    b0 = b [ off ] & 0xFF

- [`std/bytes.ml:641`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:662`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 64 — 2 occurrences</summary>

    n = len ( b )
    if not _check_range ( off , 4 , n ) then
    return
    end if
    b0 = b [ off ] & 0xFF
    b1 = b [ off + 1 ] & 0xFF

- [`std/bytes.ml:642`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:663`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 65 — 2 occurrences</summary>

    if not _check_range ( off , 4 , n ) then
    return
    end if
    b0 = b [ off ] & 0xFF
    b1 = b [ off + 1 ] & 0xFF
    b2 = b [ off + 2 ] & 0xFF

- [`std/bytes.ml:643`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:664`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 66 — 2 occurrences</summary>

    return
    end if
    b0 = b [ off ] & 0xFF
    b1 = b [ off + 1 ] & 0xFF
    b2 = b [ off + 2 ] & 0xFF
    b3 = b [ off + 3 ] & 0xFF

- [`std/bytes.ml:644`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:665`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 67 — 2 occurrences</summary>

    return
    end if
    if not _int_ok ( off ) then
    return
    end if
    if not _check_range ( off , 4 , len ( b ) ) then

- [`std/bytes.ml:954`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:972`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 68 — 2 occurrences</summary>

    end if
    if not _int_ok ( off ) then
    return
    end if
    if not _check_range ( off , 4 , len ( b ) ) then
    return

- [`std/bytes.ml:955`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:973`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 69 — 2 occurrences</summary>

    if not _int_ok ( off ) then
    return
    end if
    if not _check_range ( off , 4 , len ( b ) ) then
    return
    end if

- [`std/bytes.ml:956`](File-std-bytes-ml-1351945333.md)
- [`std/bytes.ml:974`](File-std-bytes-ml-1351945333.md)

</details>

<details>
<summary>Clone 70 — 2 occurrences</summary>

    written = written + 1
    if literalLength >= 15 then written = _writeLength ( output , written , literalLength - 15 ) end if
    if literalLength > 0 then
    copyBytes ( output , written , input , anchor , literalLength )
    written = written + literalLength
    end if

- [`std/compress/lz4.ml:127`](File-std-compress-lz4-ml-637795625.md)
- [`std/compress/lz4.ml:152`](File-std-compress-lz4-ml-637795625.md)

</details>

<details>
<summary>Clone 71 — 2 occurrences</summary>

    i = 0
    while i < 8
    buffer [ offset + i ] = ( value >> ( i * 8 ) ) & 0xFF
    i = i + 1
    end while
    end function

- [`std/concurrent/shared_value.ml:107`](File-std-concurrent-shared-value-ml-2112657235.md)
- [`std/net.ml:694`](File-std-net-ml-1989130045.md)

</details>

<details>
<summary>Clone 72 — 2 occurrences</summary>

    this . callback = void
    this . data = void
    this . _signalCompletionLocked ( )
    this . guard . release ( )
    return true
    end function

- [`std/concurrent/thread_pool.ml:218`](File-std-concurrent-thread-pool-ml-72857761.md)
- [`std/concurrent/thread_pool.ml:233`](File-std-concurrent-thread-pool-ml-72857761.md)

</details>

<details>
<summary>Clone 73 — 2 occurrences</summary>

    if not this . guard . acquire ( ) then return false end if
    if this . closed or this . stopping then
    this . guard . release ( )
    return false
    end if
    this . accepting = false

- [`std/concurrent/thread_pool.ml:528`](File-std-concurrent-thread-pool-ml-72857761.md)
- [`std/concurrent/thread_pool.ml:542`](File-std-concurrent-thread-pool-ml-72857761.md)

</details>

<details>
<summary>Clone 74 — 2 occurrences</summary>

    if this . closed or this . stopping then
    this . guard . release ( )
    return false
    end if
    this . accepting = false
    this . stopping = true

- [`std/concurrent/thread_pool.ml:529`](File-std-concurrent-thread-pool-ml-72857761.md)
- [`std/concurrent/thread_pool.ml:543`](File-std-concurrent-thread-pool-ml-72857761.md)

</details>

<details>
<summary>Clone 75 — 2 occurrences</summary>

    i = i + 1
    end while
    if not this . guard . acquire ( ) then return false end if
    this . stopped = true
    this . guard . release ( )
    return true

- [`std/concurrent/thread_pool.ml:572`](File-std-concurrent-thread-pool-ml-72857761.md)
- [`std/concurrent/thread_pool.ml:588`](File-std-concurrent-thread-pool-ml-72857761.md)

</details>

<details>
<summary>Clone 76 — 2 occurrences</summary>

    end while
    if not this . guard . acquire ( ) then return false end if
    this . stopped = true
    this . guard . release ( )
    return true
    end function

- [`std/concurrent/thread_pool.ml:573`](File-std-concurrent-thread-pool-ml-72857761.md)
- [`std/concurrent/thread_pool.ml:589`](File-std-concurrent-thread-pool-ml-72857761.md)

</details>

<details>
<summary>Clone 77 — 2 occurrences</summary>

    function max ( a , b )
    if a > b then
    return a
    end if
    return b
    end function

- [`std/core.ml:102`](File-std-core-ml-750389783.md)
- [`std/math.ml:116`](File-std-math-ml-790065500.md)

</details>

<details>
<summary>Clone 78 — 2 occurrences</summary>

    function clamp ( x , lo , hi )
    if x < lo then
    return lo
    end if
    if x > hi then
    return hi

- [`std/core.ml:113`](File-std-core-ml-750389783.md)
- [`std/math.ml:93`](File-std-math-ml-790065500.md)

</details>

<details>
<summary>Clone 79 — 2 occurrences</summary>

    if x < lo then
    return lo
    end if
    if x > hi then
    return hi
    end if

- [`std/core.ml:114`](File-std-core-ml-750389783.md)
- [`std/math.ml:94`](File-std-math-ml-790065500.md)

</details>

<details>
<summary>Clone 80 — 2 occurrences</summary>

    return lo
    end if
    if x > hi then
    return hi
    end if
    return x

- [`std/core.ml:115`](File-std-core-ml-750389783.md)
- [`std/math.ml:95`](File-std-math-ml-790065500.md)

</details>

<details>
<summary>Clone 81 — 2 occurrences</summary>

    end if
    if x > hi then
    return hi
    end if
    return x
    end function

- [`std/core.ml:116`](File-std-core-ml-750389783.md)
- [`std/math.ml:96`](File-std-math-ml-790065500.md)

</details>

<details>
<summary>Clone 82 — 2 occurrences</summary>

    if x < 0 then
    return - 1
    end if
    if x > 0 then
    return 1
    end if

- [`std/core.ml:135`](File-std-core-ml-750389783.md)
- [`std/math.ml:80`](File-std-math-ml-790065500.md)

</details>

<details>
<summary>Clone 83 — 2 occurrences</summary>

    return - 1
    end if
    if x > 0 then
    return 1
    end if
    return 0

- [`std/core.ml:136`](File-std-core-ml-750389783.md)
- [`std/math.ml:81`](File-std-math-ml-790065500.md)

</details>

<details>
<summary>Clone 84 — 2 occurrences</summary>

    end if
    if x > 0 then
    return 1
    end if
    return 0
    end function

- [`std/core.ml:137`](File-std-core-ml-750389783.md)
- [`std/math.ml:82`](File-std-math-ml-790065500.md)

</details>

<details>
<summary>Clone 85 — 2 occurrences</summary>

    function min ( a , b )
    if a < b then
    return a
    end if
    return b
    end function

- [`std/core.ml:92`](File-std-core-ml-750389783.md)
- [`std/math.ml:106`](File-std-math-ml-790065500.md)

</details>

<details>
<summary>Clone 86 — 2 occurrences</summary>

    function _putU32 ( buffer , offset , value )
    buffer [ offset ] = value & 0xFF
    buffer [ offset + 1 ] = ( value >> 8 ) & 0xFF
    buffer [ offset + 2 ] = ( value >> 16 ) & 0xFF
    buffer [ offset + 3 ] = ( value >> 24 ) & 0xFF
    end function

- [`std/crypto/_cng.ml:129`](File-std-crypto-cng-ml-1099901917.md)
- [`std/net.ml:684`](File-std-net-ml-1989130045.md)

</details>

<details>
<summary>Clone 87 — 2 occurrences</summary>

    ok = provider != 0
    if ok then
    status = BCryptImportKeyPair ( provider , 0 , "ECCPRIVATEBLOB" , privateHandleBytes , nativeBytesPtr ( privateBlob ) , len ( privateBlob ) , 0 )
    privateHandle = _getPtr ( privateHandleBytes )
    ok = status == 0 and privateHandle != 0
    end if

- [`std/crypto/_cng.ml:377`](File-std-crypto-cng-ml-1099901917.md)
- [`std/crypto/_cng.ml:413`](File-std-crypto-cng-ml-1099901917.md)

</details>

<details>
<summary>Clone 88 — 2 occurrences</summary>

    if ok then
    status = BCryptImportKeyPair ( provider , 0 , "ECCPRIVATEBLOB" , privateHandleBytes , nativeBytesPtr ( privateBlob ) , len ( privateBlob ) , 0 )
    privateHandle = _getPtr ( privateHandleBytes )
    ok = status == 0 and privateHandle != 0
    end if
    if ok then

- [`std/crypto/_cng.ml:378`](File-std-crypto-cng-ml-1099901917.md)
- [`std/crypto/_cng.ml:414`](File-std-crypto-cng-ml-1099901917.md)

</details>

<details>
<summary>Clone 89 — 2 occurrences</summary>

    _zero ( resultLength )
    _zero ( privateBlob )
    _zero ( publicBlob )
    if not ok then _zero ( output ) end if
    return ok
    end function

- [`std/crypto/_cng.ml:392`](File-std-crypto-cng-ml-1099901917.md)
- [`std/crypto/_cng.ml:453`](File-std-crypto-cng-ml-1099901917.md)

</details>

<details>
<summary>Clone 90 — 2 occurrences</summary>

    if keyHandle != 0 then BCryptDestroyKey ( keyHandle ) end if
    if provider != 0 then BCryptCloseAlgorithmProvider ( provider , 0 ) end if
    _zero ( providerBytes )
    _zero ( keyBytes )
    _zero ( resultLength )
    _zero ( privateBlob )

- [`std/crypto/_cng.ml:534`](File-std-crypto-cng-ml-1099901917.md)
- [`std/crypto/_cng.ml:569`](File-std-crypto-cng-ml-1099901917.md)

</details>

<details>
<summary>Clone 91 — 2 occurrences</summary>

    if not ok then
    _zero ( privateKey )
    _zero ( publicKey )
    end if
    return ok
    end function

- [`std/crypto/_cng.ml:540`](File-std-crypto-cng-ml-1099901917.md)
- [`std/crypto/_openssl.ml:471`](File-std-crypto-openssl-ml-882852629.md)

</details>

<details>
<summary>Clone 92 — 2 occurrences</summary>

    function _putU64 ( buffer , value )
    i = 0
    while i < 8
    buffer [ i ] = ( value >> ( i * 8 ) ) & 0xFF
    i = i + 1
    end while

- [`std/crypto/_openssl.ml:212`](File-std-crypto-openssl-ml-882852629.md)
- [`std/crypto/ed25519.ml:93`](File-std-crypto-ed25519-ml-2142286831.md)

</details>

<details>
<summary>Clone 93 — 2 occurrences</summary>

    i = 0
    while i < 8
    buffer [ i ] = ( value >> ( i * 8 ) ) & 0xFF
    i = i + 1
    end while
    end function

- [`std/crypto/_openssl.ml:213`](File-std-crypto-openssl-ml-882852629.md)
- [`std/crypto/ed25519.ml:94`](File-std-crypto-ed25519-ml-2142286831.md)

</details>

<details>
<summary>Clone 94 — 2 occurrences</summary>

    function _getPtr ( buffer )
    value = 0
    i = 7
    while i >= 0
    value = ( value << 8 ) | buffer [ i ]
    i = i - 1

- [`std/crypto/_openssl.ml:228`](File-std-crypto-openssl-ml-882852629.md)
- [`std/crypto/aes_ctr.ml:99`](File-std-crypto-aes-ctr-ml-141421861.md)

</details>

<details>
<summary>Clone 95 — 3 occurrences</summary>

    value = 0
    i = 7
    while i >= 0
    value = ( value << 8 ) | buffer [ i ]
    i = i - 1
    end while

- [`std/crypto/_openssl.ml:229`](File-std-crypto-openssl-ml-882852629.md)
- [`std/crypto/aes_ctr.ml:100`](File-std-crypto-aes-ctr-ml-141421861.md)
- [`std/crypto/ed25519.ml:104`](File-std-crypto-ed25519-ml-2142286831.md)

</details>

<details>
<summary>Clone 96 — 3 occurrences</summary>

    i = 7
    while i >= 0
    value = ( value << 8 ) | buffer [ i ]
    i = i - 1
    end while
    return value

- [`std/crypto/_openssl.ml:230`](File-std-crypto-openssl-ml-882852629.md)
- [`std/crypto/aes_ctr.ml:101`](File-std-crypto-aes-ctr-ml-141421861.md)
- [`std/crypto/ed25519.ml:105`](File-std-crypto-ed25519-ml-2142286831.md)

</details>

<details>
<summary>Clone 97 — 3 occurrences</summary>

    while i >= 0
    value = ( value << 8 ) | buffer [ i ]
    i = i - 1
    end while
    return value
    end function

- [`std/crypto/_openssl.ml:231`](File-std-crypto-openssl-ml-882852629.md)
- [`std/crypto/aes_ctr.ml:102`](File-std-crypto-aes-ctr-ml-141421861.md)
- [`std/crypto/ed25519.ml:106`](File-std-crypto-ed25519-ml-2142286831.md)

</details>

<details>
<summary>Clone 98 — 2 occurrences</summary>

    group = _ecKeyGetGroup ( key )
    point = _ecPointNew ( group )
    ok = group != 0 and point != 0
    end if
    if ok then ok = _ecPointOct2Point ( group , point , nativeBytesPtr ( encodedPoint ) , len ( encodedPoint ) , 0 ) == 1 end if
    if ok then ok = _ecKeySetPublicKey ( key , point ) == 1 end if

- [`std/crypto/_openssl.ml:420`](File-std-crypto-openssl-ml-882852629.md)
- [`std/crypto/_openssl.ml:497`](File-std-crypto-openssl-ml-882852629.md)

</details>

<details>
<summary>Clone 99 — 2 occurrences</summary>

    point = _ecPointNew ( group )
    ok = group != 0 and point != 0
    end if
    if ok then ok = _ecPointOct2Point ( group , point , nativeBytesPtr ( encodedPoint ) , len ( encodedPoint ) , 0 ) == 1 end if
    if ok then ok = _ecKeySetPublicKey ( key , point ) == 1 end if
    if ok then

- [`std/crypto/_openssl.ml:421`](File-std-crypto-openssl-ml-882852629.md)
- [`std/crypto/_openssl.ml:498`](File-std-crypto-openssl-ml-882852629.md)

</details>

<details>
<summary>Clone 100 — 2 occurrences</summary>

    c = h0 >> 26
    h0 = h0 & M26
    h1 = h1 + c
    c = h1 >> 26
    h1 = h1 & M26
    h2 = h2 + c

- [`std/crypto/chacha20poly1305.ml:130`](File-std-crypto-chacha20poly1305-ml-677389779.md)
- [`std/crypto/chacha20poly1305.ml:145`](File-std-crypto-chacha20poly1305-ml-677389779.md)

</details>

<details>
<summary>Clone 101 — 2 occurrences</summary>

    h0 = h0 & M26
    h1 = h1 + c
    c = h1 >> 26
    h1 = h1 & M26
    h2 = h2 + c
    c = h2 >> 26

- [`std/crypto/chacha20poly1305.ml:131`](File-std-crypto-chacha20poly1305-ml-677389779.md)
- [`std/crypto/chacha20poly1305.ml:146`](File-std-crypto-chacha20poly1305-ml-677389779.md)

</details>

<details>
<summary>Clone 102 — 2 occurrences</summary>

    h1 = h1 + c
    c = h1 >> 26
    h1 = h1 & M26
    h2 = h2 + c
    c = h2 >> 26
    h2 = h2 & M26

- [`std/crypto/chacha20poly1305.ml:132`](File-std-crypto-chacha20poly1305-ml-677389779.md)
- [`std/crypto/chacha20poly1305.ml:147`](File-std-crypto-chacha20poly1305-ml-677389779.md)

</details>

<details>
<summary>Clone 103 — 2 occurrences</summary>

    c = h1 >> 26
    h1 = h1 & M26
    h2 = h2 + c
    c = h2 >> 26
    h2 = h2 & M26
    h3 = h3 + c

- [`std/crypto/chacha20poly1305.ml:133`](File-std-crypto-chacha20poly1305-ml-677389779.md)
- [`std/crypto/chacha20poly1305.ml:148`](File-std-crypto-chacha20poly1305-ml-677389779.md)

</details>

<details>
<summary>Clone 104 — 2 occurrences</summary>

    h1 = h1 & M26
    h2 = h2 + c
    c = h2 >> 26
    h2 = h2 & M26
    h3 = h3 + c
    c = h3 >> 26

- [`std/crypto/chacha20poly1305.ml:134`](File-std-crypto-chacha20poly1305-ml-677389779.md)
- [`std/crypto/chacha20poly1305.ml:149`](File-std-crypto-chacha20poly1305-ml-677389779.md)

</details>

<details>
<summary>Clone 105 — 2 occurrences</summary>

    h2 = h2 + c
    c = h2 >> 26
    h2 = h2 & M26
    h3 = h3 + c
    c = h3 >> 26
    h3 = h3 & M26

- [`std/crypto/chacha20poly1305.ml:135`](File-std-crypto-chacha20poly1305-ml-677389779.md)
- [`std/crypto/chacha20poly1305.ml:150`](File-std-crypto-chacha20poly1305-ml-677389779.md)

</details>

<details>
<summary>Clone 106 — 2 occurrences</summary>

    c = h2 >> 26
    h2 = h2 & M26
    h3 = h3 + c
    c = h3 >> 26
    h3 = h3 & M26
    h4 = h4 + c

- [`std/crypto/chacha20poly1305.ml:136`](File-std-crypto-chacha20poly1305-ml-677389779.md)
- [`std/crypto/chacha20poly1305.ml:151`](File-std-crypto-chacha20poly1305-ml-677389779.md)

</details>

<details>
<summary>Clone 107 — 2 occurrences</summary>

    if not this . guard . acquire ( ) then return 0 end if
    result = 0
    if not this . closed then result = this . size end if
    this . guard . release ( )
    return result
    end function

- [`std/ds/concurrent_hashmap.ml:166`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/concurrent_list.ml:88`](File-std-ds-concurrent-list-ml-291130726.md)

</details>

<details>
<summary>Clone 108 — 2 occurrences</summary>

    function clear ( )
    if not this . guard . acquire ( ) then return false end if
    if this . closed then
    this . guard . release ( )
    return false
    end if

- [`std/ds/concurrent_hashmap.ml:337`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/concurrent_list.ml:272`](File-std-ds-concurrent-list-ml-291130726.md)

</details>

<details>
<summary>Clone 109 — 4 occurrences</summary>

    if not this . guard . acquire ( ) then return [ ] end if
    if this . closed then
    this . guard . release ( )
    return [ ]
    end if
    output = array ( this . size )

- [`std/ds/concurrent_hashmap.ml:354`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/concurrent_hashmap.ml:375`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/concurrent_hashmap.ml:396`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/concurrent_list.ml:290`](File-std-ds-concurrent-list-ml-291130726.md)

</details>

<details>
<summary>Clone 110 — 3 occurrences</summary>

    if this . closed then
    this . guard . release ( )
    return [ ]
    end if
    output = array ( this . size )
    outputIndex = 0

- [`std/ds/concurrent_hashmap.ml:355`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/concurrent_hashmap.ml:376`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/concurrent_hashmap.ml:397`](File-std-ds-concurrent-hashmap-ml-1798836270.md)

</details>

<details>
<summary>Clone 111 — 3 occurrences</summary>

    this . guard . release ( )
    return [ ]
    end if
    output = array ( this . size )
    outputIndex = 0
    i = 0

- [`std/ds/concurrent_hashmap.ml:356`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/concurrent_hashmap.ml:377`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/concurrent_hashmap.ml:398`](File-std-ds-concurrent-hashmap-ml-1798836270.md)

</details>

<details>
<summary>Clone 112 — 3 occurrences</summary>

    return [ ]
    end if
    output = array ( this . size )
    outputIndex = 0
    i = 0
    while i < this . bucketCount

- [`std/ds/concurrent_hashmap.ml:357`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/concurrent_hashmap.ml:378`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/concurrent_hashmap.ml:399`](File-std-ds-concurrent-hashmap-ml-1798836270.md)

</details>

<details>
<summary>Clone 113 — 3 occurrences</summary>

    end if
    output = array ( this . size )
    outputIndex = 0
    i = 0
    while i < this . bucketCount
    if this . states [ i ] == 1 then

- [`std/ds/concurrent_hashmap.ml:358`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/concurrent_hashmap.ml:379`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/concurrent_hashmap.ml:400`](File-std-ds-concurrent-hashmap-ml-1798836270.md)

</details>

<details>
<summary>Clone 114 — 2 occurrences</summary>

    h = h ^ ( h >> 16 )
    h = ( h * 0x7feb352d ) & 0xFFFFFFFF
    h = h ^ ( h >> 15 )
    h = ( h * 0x846ca68b ) & 0xFFFFFFFF
    h = h ^ ( h >> 16 )
    return h & 0xFFFFFFFF

- [`std/ds/concurrent_hashmap.ml:36`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/hashmap.ml:70`](File-std-ds-hashmap-ml-1269372918.md)

</details>

<details>
<summary>Clone 115 — 3 occurrences</summary>

    outputIndex = outputIndex + 1
    end if
    i = i + 1
    end while
    this . guard . release ( )
    return output

- [`std/ds/concurrent_hashmap.ml:365`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/concurrent_hashmap.ml:386`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/concurrent_hashmap.ml:407`](File-std-ds-concurrent-hashmap-ml-1798836270.md)

</details>

<details>
<summary>Clone 116 — 3 occurrences</summary>

    end if
    i = i + 1
    end while
    this . guard . release ( )
    return output
    end function

- [`std/ds/concurrent_hashmap.ml:366`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/concurrent_hashmap.ml:387`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/concurrent_hashmap.ml:408`](File-std-ds-concurrent-hashmap-ml-1798836270.md)

</details>

<details>
<summary>Clone 117 — 2 occurrences</summary>

    h = ( h * 0x7feb352d ) & 0xFFFFFFFF
    h = h ^ ( h >> 15 )
    h = ( h * 0x846ca68b ) & 0xFFFFFFFF
    h = h ^ ( h >> 16 )
    return h & 0xFFFFFFFF
    end function

- [`std/ds/concurrent_hashmap.ml:37`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/hashmap.ml:71`](File-std-ds-hashmap-ml-1269372918.md)

</details>

<details>
<summary>Clone 118 — 2 occurrences</summary>

    this . closed = true
    this . guard . release ( )
    this . guard . close ( )
    return true
    end function
    end struct

- [`std/ds/concurrent_hashmap.ml:424`](File-std-ds-concurrent-hashmap-ml-1798836270.md)
- [`std/ds/concurrent_list.ml:307`](File-std-ds-concurrent-list-ml-291130726.md)

</details>

<details>
<summary>Clone 119 — 2 occurrences</summary>

    if typeof ( index ) != "int" then return end if
    if not this . guard . acquire ( ) then return end if
    if this . closed or index < 0 or index >= this . size then
    this . guard . release ( )
    return
    end if

- [`std/ds/concurrent_list.ml:162`](File-std-ds-concurrent-list-ml-291130726.md)
- [`std/ds/concurrent_list.ml:230`](File-std-ds-concurrent-list-ml-291130726.md)

</details>

<details>
<summary>Clone 120 — 2 occurrences</summary>

    if not this . guard . acquire ( ) then return end if
    if this . closed or index < 0 or index >= this . size then
    this . guard . release ( )
    return
    end if
    result = this . buf [ index ]

- [`std/ds/concurrent_list.ml:163`](File-std-ds-concurrent-list-ml-291130726.md)
- [`std/ds/concurrent_list.ml:231`](File-std-ds-concurrent-list-ml-291130726.md)

</details>

<details>
<summary>Clone 121 — 3 occurrences</summary>

    function _allocArray ( n , fill )
    if typeof ( n ) != "int" then
    return
    end if
    if n <= 0 then
    return [ ]

- [`std/ds/hashmap.ml:37`](File-std-ds-hashmap-ml-1269372918.md)
- [`std/ds/list.ml:32`](File-std-ds-list-ml-2070188142.md)
- [`std/ds/queue.ml:31`](File-std-ds-queue-ml-1555253413.md)

</details>

<details>
<summary>Clone 122 — 3 occurrences</summary>

    if typeof ( n ) != "int" then
    return
    end if
    if n <= 0 then
    return [ ]
    end if

- [`std/ds/hashmap.ml:38`](File-std-ds-hashmap-ml-1269372918.md)
- [`std/ds/list.ml:33`](File-std-ds-list-ml-2070188142.md)
- [`std/ds/queue.ml:32`](File-std-ds-queue-ml-1555253413.md)

</details>

<details>
<summary>Clone 123 — 3 occurrences</summary>

    return
    end if
    if n <= 0 then
    return [ ]
    end if
    return array ( n , fill )

- [`std/ds/hashmap.ml:39`](File-std-ds-hashmap-ml-1269372918.md)
- [`std/ds/list.ml:34`](File-std-ds-list-ml-2070188142.md)
- [`std/ds/queue.ml:33`](File-std-ds-queue-ml-1555253413.md)

</details>

<details>
<summary>Clone 124 — 3 occurrences</summary>

    end if
    if n <= 0 then
    return [ ]
    end if
    return array ( n , fill )
    end function

- [`std/ds/hashmap.ml:40`](File-std-ds-hashmap-ml-1269372918.md)
- [`std/ds/list.ml:35`](File-std-ds-list-ml-2070188142.md)
- [`std/ds/queue.ml:34`](File-std-ds-queue-ml-1555253413.md)

</details>

<details>
<summary>Clone 125 — 2 occurrences</summary>

    if typeof ( index ) != "int" then
    return
    end if
    if index < 0 or index >= this . size then
    return
    end if

- [`std/ds/list.ml:177`](File-std-ds-list-ml-2070188142.md)
- [`std/ds/list.ml:275`](File-std-ds-list-ml-2070188142.md)

</details>

<details>
<summary>Clone 126 — 2 occurrences</summary>

    function popOr ( fallbackValue )
    v = this . pop ( )
    if typeof ( v ) == "void" then
    return fallbackValue
    end if
    return v

- [`std/ds/list.ml:230`](File-std-ds-list-ml-2070188142.md)
- [`std/ds/stack.ml:272`](File-std-ds-stack-ml-117945432.md)

</details>

<details>
<summary>Clone 127 — 2 occurrences</summary>

    v = this . pop ( )
    if typeof ( v ) == "void" then
    return fallbackValue
    end if
    return v
    end function

- [`std/ds/list.ml:231`](File-std-ds-list-ml-2070188142.md)
- [`std/ds/stack.ml:273`](File-std-ds-stack-ml-117945432.md)

</details>

<details>
<summary>Clone 128 — 3 occurrences</summary>

    function _nextPow2 ( n )
    if typeof ( n ) != "int" then
    return 8
    end if
    if n <= 8 then
    return 8

- [`std/ds/list.ml:44`](File-std-ds-list-ml-2070188142.md)
- [`std/ds/queue.ml:43`](File-std-ds-queue-ml-1555253413.md)
- [`std/ds/stack.ml:39`](File-std-ds-stack-ml-117945432.md)

</details>

<details>
<summary>Clone 129 — 3 occurrences</summary>

    if typeof ( n ) != "int" then
    return 8
    end if
    if n <= 8 then
    return 8
    end if

- [`std/ds/list.ml:45`](File-std-ds-list-ml-2070188142.md)
- [`std/ds/queue.ml:44`](File-std-ds-queue-ml-1555253413.md)
- [`std/ds/stack.ml:40`](File-std-ds-stack-ml-117945432.md)

</details>

<details>
<summary>Clone 130 — 3 occurrences</summary>

    return 8
    end if
    if n <= 8 then
    return 8
    end if
    c = 8

- [`std/ds/list.ml:46`](File-std-ds-list-ml-2070188142.md)
- [`std/ds/queue.ml:45`](File-std-ds-queue-ml-1555253413.md)
- [`std/ds/stack.ml:41`](File-std-ds-stack-ml-117945432.md)

</details>

<details>
<summary>Clone 131 — 3 occurrences</summary>

    end if
    if n <= 8 then
    return 8
    end if
    c = 8
    while c < n

- [`std/ds/list.ml:47`](File-std-ds-list-ml-2070188142.md)
- [`std/ds/queue.ml:46`](File-std-ds-queue-ml-1555253413.md)
- [`std/ds/stack.ml:42`](File-std-ds-stack-ml-117945432.md)

</details>

<details>
<summary>Clone 132 — 3 occurrences</summary>

    if n <= 8 then
    return 8
    end if
    c = 8
    while c < n
    c = c << 1

- [`std/ds/list.ml:48`](File-std-ds-list-ml-2070188142.md)
- [`std/ds/queue.ml:47`](File-std-ds-queue-ml-1555253413.md)
- [`std/ds/stack.ml:43`](File-std-ds-stack-ml-117945432.md)

</details>

<details>
<summary>Clone 133 — 3 occurrences</summary>

    return 8
    end if
    c = 8
    while c < n
    c = c << 1
    end while

- [`std/ds/list.ml:49`](File-std-ds-list-ml-2070188142.md)
- [`std/ds/queue.ml:48`](File-std-ds-queue-ml-1555253413.md)
- [`std/ds/stack.ml:44`](File-std-ds-stack-ml-117945432.md)

</details>

<details>
<summary>Clone 134 — 3 occurrences</summary>

    end if
    c = 8
    while c < n
    c = c << 1
    end while
    return c

- [`std/ds/list.ml:50`](File-std-ds-list-ml-2070188142.md)
- [`std/ds/queue.ml:49`](File-std-ds-queue-ml-1555253413.md)
- [`std/ds/stack.ml:45`](File-std-ds-stack-ml-117945432.md)

</details>

<details>
<summary>Clone 135 — 3 occurrences</summary>

    c = 8
    while c < n
    c = c << 1
    end while
    return c
    end function

- [`std/ds/list.ml:51`](File-std-ds-list-ml-2070188142.md)
- [`std/ds/queue.ml:50`](File-std-ds-queue-ml-1555253413.md)
- [`std/ds/stack.ml:46`](File-std-ds-stack-ml-117945432.md)

</details>

<details>
<summary>Clone 136 — 2 occurrences</summary>

    if typeof ( n ) != "int" then
    return
    end if
    if n < 0 then
    return
    end if

- [`std/ds/stack.ml:28`](File-std-ds-stack-ml-117945432.md)
- [`std/sort.ml:262`](File-std-sort-ml-1000391650.md)

</details>

<details>
<summary>Clone 137 — 2 occurrences</summary>

    return
    end if
    if n < 0 then
    return
    end if
    return array ( n , fill )

- [`std/ds/stack.ml:29`](File-std-ds-stack-ml-117945432.md)
- [`std/sort.ml:263`](File-std-sort-ml-1000391650.md)

</details>

<details>
<summary>Clone 138 — 2 occurrences</summary>

    or packed , value
    add inputAt , 1
    movzx ch , byte [ t . data + inputAt ]
    movzx value , byte [ lookup . data + ch ]
    cmp value , 255
    je invalid

- [`std/encoding/base64.ml:221`](File-std-encoding-base64-ml-1044483879.md)
- [`std/encoding/base64.ml:228`](File-std-encoding-base64-ml-1044483879.md)

</details>

<details>
<summary>Clone 139 — 2 occurrences</summary>

    label next
    cmp i , n
    jge done
    movzx ch , byte [ src . data + i ]
    cmp ch , 92
    je escaped

- [`std/fmt.ml:123`](File-std-fmt-ml-2123112301.md)
- [`std/fmt.ml:96`](File-std-fmt-ml-2123112301.md)

</details>

<details>
<summary>Clone 140 — 2 occurrences</summary>

    cmp i , n
    jge done
    movzx ch , byte [ src . data + i ]
    cmp ch , 92
    je escaped
    cmp ch , 34

- [`std/fmt.ml:124`](File-std-fmt-ml-2123112301.md)
- [`std/fmt.ml:97`](File-std-fmt-ml-2123112301.md)

</details>

<details>
<summary>Clone 141 — 2 occurrences</summary>

    jge done
    movzx ch , byte [ src . data + i ]
    cmp ch , 92
    je escaped
    cmp ch , 34
    je escaped

- [`std/fmt.ml:125`](File-std-fmt-ml-2123112301.md)
- [`std/fmt.ml:98`](File-std-fmt-ml-2123112301.md)

</details>

<details>
<summary>Clone 142 — 2 occurrences</summary>

    movzx ch , byte [ src . data + i ]
    cmp ch , 92
    je escaped
    cmp ch , 34
    je escaped
    cmp ch , 10

- [`std/fmt.ml:126`](File-std-fmt-ml-2123112301.md)
- [`std/fmt.ml:99`](File-std-fmt-ml-2123112301.md)

</details>

<details>
<summary>Clone 143 — 3 occurrences</summary>

    if typeof ( s ) != "string" or typeof ( width ) != "int" or typeof ( ch ) != "string" then
    return
    end if
    n = width - len ( s )
    if n <= 0 or len ( ch ) == 0 then
    return s

- [`std/fmt.ml:37`](File-std-fmt-ml-2123112301.md)
- [`std/fmt.ml:52`](File-std-fmt-ml-2123112301.md)
- [`std/fmt.ml:67`](File-std-fmt-ml-2123112301.md)

</details>

<details>
<summary>Clone 144 — 3 occurrences</summary>

    return
    end if
    n = width - len ( s )
    if n <= 0 or len ( ch ) == 0 then
    return s
    end if

- [`std/fmt.ml:38`](File-std-fmt-ml-2123112301.md)
- [`std/fmt.ml:53`](File-std-fmt-ml-2123112301.md)
- [`std/fmt.ml:68`](File-std-fmt-ml-2123112301.md)

</details>

<details>
<summary>Clone 145 — 2 occurrences</summary>

    h = CreateFileW (
    path ,
    std . fs . Access . GENERIC_READ ,
    std . fs . Share . FILE_SHARE_READ ,
    0 ,
    std . fs . Creation . OPEN_EXISTING ,

- [`std/fs.ml:625`](File-std-fs-ml-1285967051.md)
- [`std/fs.ml:743`](File-std-fs-ml-1285967051.md)

</details>

<details>
<summary>Clone 146 — 2 occurrences</summary>

    path ,
    std . fs . Access . GENERIC_READ ,
    std . fs . Share . FILE_SHARE_READ ,
    0 ,
    std . fs . Creation . OPEN_EXISTING ,
    std . fs . FileAttr . FILE_ATTRIBUTE_NORMAL ,

- [`std/fs.ml:626`](File-std-fs-ml-1285967051.md)
- [`std/fs.ml:744`](File-std-fs-ml-1285967051.md)

</details>

<details>
<summary>Clone 147 — 2 occurrences</summary>

    std . fs . Access . GENERIC_READ ,
    std . fs . Share . FILE_SHARE_READ ,
    0 ,
    std . fs . Creation . OPEN_EXISTING ,
    std . fs . FileAttr . FILE_ATTRIBUTE_NORMAL ,
    0

- [`std/fs.ml:627`](File-std-fs-ml-1285967051.md)
- [`std/fs.ml:745`](File-std-fs-ml-1285967051.md)

</details>

<details>
<summary>Clone 148 — 2 occurrences</summary>

    std . fs . Share . FILE_SHARE_READ ,
    0 ,
    std . fs . Creation . OPEN_EXISTING ,
    std . fs . FileAttr . FILE_ATTRIBUTE_NORMAL ,
    0
    )

- [`std/fs.ml:628`](File-std-fs-ml-1285967051.md)
- [`std/fs.ml:746`](File-std-fs-ml-1285967051.md)

</details>

<details>
<summary>Clone 149 — 2 occurrences</summary>

    0 ,
    std . fs . Creation . OPEN_EXISTING ,
    std . fs . FileAttr . FILE_ATTRIBUTE_NORMAL ,
    0
    )
    if h == std . fs . INVALID_HANDLE_VALUE then

- [`std/fs.ml:629`](File-std-fs-ml-1285967051.md)
- [`std/fs.ml:747`](File-std-fs-ml-1285967051.md)

</details>

<details>
<summary>Clone 150 — 2 occurrences</summary>

    pos = 0
    while pos < size
    toRead = size - pos
    if toRead > std . fs . READ_CHUNK_SIZE then
    toRead = std . fs . READ_CHUNK_SIZE
    end if

- [`std/fs.ml:663`](File-std-fs-ml-1285967051.md)
- [`std/fs.ml:786`](File-std-fs-ml-1285967051.md)

</details>

<details>
<summary>Clone 151 — 2 occurrences</summary>

    i = 0
    while i < n
    if i > 0 then
    ob . appendString ( "," )
    end if
    if pretty then

- [`std/json.ml:1013`](File-std-json-ml-1048898616.md)
- [`std/json.ml:1039`](File-std-json-ml-1048898616.md)

</details>

<details>
<summary>Clone 152 — 2 occurrences</summary>

    while i < n
    if i > 0 then
    ob . appendString ( "," )
    end if
    if pretty then
    ob . appendString ( "\n" )

- [`std/json.ml:1014`](File-std-json-ml-1048898616.md)
- [`std/json.ml:1040`](File-std-json-ml-1048898616.md)

</details>

<details>
<summary>Clone 153 — 2 occurrences</summary>

    if i > 0 then
    ob . appendString ( "," )
    end if
    if pretty then
    ob . appendString ( "\n" )
    _appendIndent ( ob , w , level + 1 )

- [`std/json.ml:1015`](File-std-json-ml-1048898616.md)
- [`std/json.ml:1041`](File-std-json-ml-1048898616.md)

</details>

<details>
<summary>Clone 154 — 2 occurrences</summary>

    ob . appendString ( "," )
    end if
    if pretty then
    ob . appendString ( "\n" )
    _appendIndent ( ob , w , level + 1 )
    end if

- [`std/json.ml:1016`](File-std-json-ml-1048898616.md)
- [`std/json.ml:1042`](File-std-json-ml-1048898616.md)

</details>

<details>
<summary>Clone 155 — 2 occurrences</summary>

    i = i + 1
    end while
    if pretty then
    ob . appendString ( "\n" )
    _appendIndent ( ob , w , level )
    end if

- [`std/json.ml:1023`](File-std-json-ml-1048898616.md)
- [`std/json.ml:1055`](File-std-json-ml-1048898616.md)

</details>

<details>
<summary>Clone 156 — 2 occurrences</summary>

    imul word , digit
    mov cell , dword [ modulus . data + at ]
    imul cell , factor
    add word , cell
    mov cell , dword [ output . data + at ]
    add word , cell

- [`std/math/_bigint_montgomery.ml:106`](File-std-math-bigint-montgomery-ml-641303389.md)
- [`std/math/_bigint_montgomery.ml:85`](File-std-math-bigint-montgomery-ml-641303389.md)

</details>

<details>
<summary>Clone 157 — 2 occurrences</summary>

    mov cell , dword [ modulus . data + at ]
    imul cell , factor
    add word , cell
    mov cell , dword [ output . data + at ]
    add word , cell
    add word , carry

- [`std/math/_bigint_montgomery.ml:107`](File-std-math-bigint-montgomery-ml-641303389.md)
- [`std/math/_bigint_montgomery.ml:86`](File-std-math-bigint-montgomery-ml-641303389.md)

</details>

<details>
<summary>Clone 158 — 2 occurrences</summary>

    imul cell , factor
    add word , cell
    mov cell , dword [ output . data + at ]
    add word , cell
    add word , carry
    mov carry , word

- [`std/math/_bigint_montgomery.ml:108`](File-std-math-bigint-montgomery-ml-641303389.md)
- [`std/math/_bigint_montgomery.ml:87`](File-std-math-bigint-montgomery-ml-641303389.md)

</details>

<details>
<summary>Clone 159 — 2 occurrences</summary>

    add word , cell
    mov cell , dword [ output . data + at ]
    add word , cell
    add word , carry
    mov carry , word
    shr carry , 30

- [`std/math/_bigint_montgomery.ml:109`](File-std-math-bigint-montgomery-ml-641303389.md)
- [`std/math/_bigint_montgomery.ml:88`](File-std-math-bigint-montgomery-ml-641303389.md)

</details>

<details>
<summary>Clone 160 — 3 occurrences</summary>

    mov cell , dword [ output . data + at ]
    add word , cell
    add word , carry
    mov carry , word
    shr carry , 30
    and word , 0x3fffffff

- [`std/math/_bigint_montgomery.ml:110`](File-std-math-bigint-montgomery-ml-641303389.md)
- [`std/math/_bigint_montgomery.ml:70`](File-std-math-bigint-montgomery-ml-641303389.md)
- [`std/math/_bigint_montgomery.ml:89`](File-std-math-bigint-montgomery-ml-641303389.md)

</details>

<details>
<summary>Clone 161 — 3 occurrences</summary>

    add word , cell
    add word , carry
    mov carry , word
    shr carry , 30
    and word , 0x3fffffff
    mov dword [ output . data + previous ] , word

- [`std/math/_bigint_montgomery.ml:111`](File-std-math-bigint-montgomery-ml-641303389.md)
- [`std/math/_bigint_montgomery.ml:71`](File-std-math-bigint-montgomery-ml-641303389.md)
- [`std/math/_bigint_montgomery.ml:90`](File-std-math-bigint-montgomery-ml-641303389.md)

</details>

<details>
<summary>Clone 162 — 3 occurrences</summary>

    add word , carry
    mov carry , word
    shr carry , 30
    and word , 0x3fffffff
    mov dword [ output . data + previous ] , word
    mov previous , at

- [`std/math/_bigint_montgomery.ml:112`](File-std-math-bigint-montgomery-ml-641303389.md)
- [`std/math/_bigint_montgomery.ml:72`](File-std-math-bigint-montgomery-ml-641303389.md)
- [`std/math/_bigint_montgomery.ml:91`](File-std-math-bigint-montgomery-ml-641303389.md)

</details>

<details>
<summary>Clone 163 — 3 occurrences</summary>

    mov carry , word
    shr carry , 30
    and word , 0x3fffffff
    mov dword [ output . data + previous ] , word
    mov previous , at
    add at , 4

- [`std/math/_bigint_montgomery.ml:113`](File-std-math-bigint-montgomery-ml-641303389.md)
- [`std/math/_bigint_montgomery.ml:73`](File-std-math-bigint-montgomery-ml-641303389.md)
- [`std/math/_bigint_montgomery.ml:92`](File-std-math-bigint-montgomery-ml-641303389.md)

</details>

<details>
<summary>Clone 164 — 2 occurrences</summary>

    jl done
    cmp at , 0
    jg compare
    label subtract
    mov at , 0
    mov carry , 0

- [`std/math/_bigint_montgomery.ml:144`](File-std-math-bigint-montgomery-ml-641303389.md)
- [`std/math/ec/_prime.ml:38`](File-std-math-ec-prime-ml-405918986.md)

</details>

<details>
<summary>Clone 165 — 2 occurrences</summary>

    cmp at , 0
    jg compare
    label subtract
    mov at , 0
    mov carry , 0
    label subtract_limb

- [`std/math/_bigint_montgomery.ml:145`](File-std-math-bigint-montgomery-ml-641303389.md)
- [`std/math/ec/_prime.ml:39`](File-std-math-ec-prime-ml-405918986.md)

</details>

<details>
<summary>Clone 166 — 2 occurrences</summary>

    jg compare
    label subtract
    mov at , 0
    mov carry , 0
    label subtract_limb
    mov word , dword [ output . data + at ]

- [`std/math/_bigint_montgomery.ml:146`](File-std-math-bigint-montgomery-ml-641303389.md)
- [`std/math/ec/_prime.ml:40`](File-std-math-ec-prime-ml-405918986.md)

</details>

<details>
<summary>Clone 167 — 3 occurrences</summary>

    sub word , carry
    mov carry , word
    shr carry , 63
    and word , 0x3fffffff
    mov dword [ output . data + at ] , word
    add at , 4

- [`std/math/_bigint_montgomery.ml:154`](File-std-math-bigint-montgomery-ml-641303389.md)
- [`std/math/ec/_prime.ml:48`](File-std-math-ec-prime-ml-405918986.md)
- [`std/math/ec/_prime.ml:76`](File-std-math-ec-prime-ml-405918986.md)

</details>

<details>
<summary>Clone 168 — 3 occurrences</summary>

    mov carry , word
    shr carry , 63
    and word , 0x3fffffff
    mov dword [ output . data + at ] , word
    add at , 4
    cmp at , width

- [`std/math/_bigint_montgomery.ml:155`](File-std-math-bigint-montgomery-ml-641303389.md)
- [`std/math/ec/_prime.ml:49`](File-std-math-ec-prime-ml-405918986.md)
- [`std/math/ec/_prime.ml:77`](File-std-math-ec-prime-ml-405918986.md)

</details>

<details>
<summary>Clone 169 — 3 occurrences</summary>

    shr carry , 63
    and word , 0x3fffffff
    mov dword [ output . data + at ] , word
    add at , 4
    cmp at , width
    jl subtract_limb

- [`std/math/_bigint_montgomery.ml:156`](File-std-math-bigint-montgomery-ml-641303389.md)
- [`std/math/ec/_prime.ml:50`](File-std-math-ec-prime-ml-405918986.md)
- [`std/math/ec/_prime.ml:78`](File-std-math-ec-prime-ml-405918986.md)

</details>

<details>
<summary>Clone 170 — 2 occurrences</summary>

    if width < 4 or ( width & 3 ) != 0 or len ( left ) < width or len ( right ) < width then
    return error ( 1752 , "Invalid packed prime-field value" )
    end if
    output = bytes ( width + 4 , 0 )
    asm unsafe x64 ( inout output as bytes , in left as bytes , in right as bytes , in modulus as bytes , in width as int , scratch at as int , scratch word as int , scratch other as int , scratch carry as int )
    mov at , 0

- [`std/math/ec/_prime.ml:10`](File-std-math-ec-prime-ml-405918986.md)
- [`std/math/ec/_prime.ml:65`](File-std-math-ec-prime-ml-405918986.md)

</details>

<details>
<summary>Clone 171 — 2 occurrences</summary>

    return error ( 1752 , "Invalid packed prime-field value" )
    end if
    output = bytes ( width + 4 , 0 )
    asm unsafe x64 ( inout output as bytes , in left as bytes , in right as bytes , in modulus as bytes , in width as int , scratch at as int , scratch word as int , scratch other as int , scratch carry as int )
    mov at , 0
    mov carry , 0

- [`std/math/ec/_prime.ml:11`](File-std-math-ec-prime-ml-405918986.md)
- [`std/math/ec/_prime.ml:66`](File-std-math-ec-prime-ml-405918986.md)

</details>

<details>
<summary>Clone 172 — 2 occurrences</summary>

    add word , other
    add word , carry
    mov carry , word
    shr carry , 30
    and word , 0x3fffffff
    mov dword [ output . data + at ] , word

- [`std/math/ec/_prime.ml:20`](File-std-math-ec-prime-ml-405918986.md)
- [`std/math/ec/_prime.ml:91`](File-std-math-ec-prime-ml-405918986.md)

</details>

<details>
<summary>Clone 173 — 2 occurrences</summary>

    add word , carry
    mov carry , word
    shr carry , 30
    and word , 0x3fffffff
    mov dword [ output . data + at ] , word
    add at , 4

- [`std/math/ec/_prime.ml:21`](File-std-math-ec-prime-ml-405918986.md)
- [`std/math/ec/_prime.ml:92`](File-std-math-ec-prime-ml-405918986.md)

</details>

<details>
<summary>Clone 174 — 2 occurrences</summary>

    mov carry , word
    shr carry , 30
    and word , 0x3fffffff
    mov dword [ output . data + at ] , word
    add at , 4
    cmp at , width

- [`std/math/ec/_prime.ml:22`](File-std-math-ec-prime-ml-405918986.md)
- [`std/math/ec/_prime.ml:93`](File-std-math-ec-prime-ml-405918986.md)

</details>

<details>
<summary>Clone 175 — 2 occurrences</summary>

    shr carry , 30
    and word , 0x3fffffff
    mov dword [ output . data + at ] , word
    add at , 4
    cmp at , width
    jl add_limb

- [`std/math/ec/_prime.ml:23`](File-std-math-ec-prime-ml-405918986.md)
- [`std/math/ec/_prime.ml:94`](File-std-math-ec-prime-ml-405918986.md)

</details>

<details>
<summary>Clone 176 — 2 occurrences</summary>

    sub word , other
    sub word , carry
    mov carry , word
    shr carry , 63
    and word , 0x3fffffff
    mov dword [ output . data + at ] , word

- [`std/math/ec/_prime.ml:47`](File-std-math-ec-prime-ml-405918986.md)
- [`std/math/ec/_prime.ml:75`](File-std-math-ec-prime-ml-405918986.md)

</details>

<details>
<summary>Clone 177 — 2 occurrences</summary>

    width = len ( modulus )
    if width < 4 or ( width & 3 ) != 0 or len ( left ) < width or len ( right ) < width then
    return error ( 1752 , "Invalid packed prime-field value" )
    end if
    output = bytes ( width + 4 , 0 )
    asm unsafe x64 ( inout output as bytes , in left as bytes , in right as bytes , in modulus as bytes , in width as int , scratch at as int , scratch word as int , scratch other as int , scratch carry as int )

- [`std/math/ec/_prime.ml:64`](File-std-math-ec-prime-ml-405918986.md)
- [`std/math/ec/_prime.ml:9`](File-std-math-ec-prime-ml-405918986.md)

</details>

<details>
<summary>Clone 178 — 2 occurrences</summary>

    c = c + 1
    end while
    r = r + 1
    end while
    return Matrix ( height , width , values , floating )
    end function

- [`std/math/matrix.ml:247`](File-std-math-matrix-ml-1070069554.md)
- [`std/math/matrix.ml:305`](File-std-math-matrix-ml-1070069554.md)

</details>

<details>
<summary>Clone 179 — 3 occurrences</summary>

    if kind == 2 or kind == 5 or kind == 14 then
    fieldCount = ( payload - 8 ) div 8
    if kind == 2 then fieldCount = _readU32At ( raw + 4 , scratch ) end if
    if kind == 14 then
    fieldCount = 0
    while nativeBinaryRefOffset ( nativeValueFromRaw ( raw ) , fieldCount ) >= 0

- [`std/memory.ml:1078`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:1165`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:1356`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 180 — 3 occurrences</summary>

    fieldCount = ( payload - 8 ) div 8
    if kind == 2 then fieldCount = _readU32At ( raw + 4 , scratch ) end if
    if kind == 14 then
    fieldCount = 0
    while nativeBinaryRefOffset ( nativeValueFromRaw ( raw ) , fieldCount ) >= 0
    fieldCount = fieldCount + 1

- [`std/memory.ml:1079`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:1166`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:1357`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 181 — 3 occurrences</summary>

    if kind == 2 then fieldCount = _readU32At ( raw + 4 , scratch ) end if
    if kind == 14 then
    fieldCount = 0
    while nativeBinaryRefOffset ( nativeValueFromRaw ( raw ) , fieldCount ) >= 0
    fieldCount = fieldCount + 1
    end while

- [`std/memory.ml:1080`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:1167`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:1358`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 182 — 3 occurrences</summary>

    if kind == 14 then
    fieldCount = 0
    while nativeBinaryRefOffset ( nativeValueFromRaw ( raw ) , fieldCount ) >= 0
    fieldCount = fieldCount + 1
    end while
    end if

- [`std/memory.ml:1081`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:1168`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:1359`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 183 — 3 occurrences</summary>

    fieldCount = 0
    while nativeBinaryRefOffset ( nativeValueFromRaw ( raw ) , fieldCount ) >= 0
    fieldCount = fieldCount + 1
    end while
    end if
    if fieldCount > 0 then

- [`std/memory.ml:1082`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:1169`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:1360`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 184 — 2 occurrences</summary>

    fieldCount = fieldCount + 1
    end while
    end if
    if fieldCount > 0 then
    for i = 0 to fieldCount - 1
    fieldOffset = 8 + i * 8

- [`std/memory.ml:1084`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:654`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 185 — 2 occurrences</summary>

    result = try ( file . writeAt ( position , nameBytes , 0 , len ( nameBytes ) ) )
    if typeof ( result ) == "error" then file . close ( ) ; return result end if
    position = position + len ( nameBytes )
    if count > 0 then
    for i = 0 to count - 1
    name = space . names . get ( i )

- [`std/memory.ml:1112`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:919`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 186 — 2 occurrences</summary>

    if typeof ( chunk ) == "error" then file . close ( ) ; return chunk end if
    result = try ( file . writeAt ( position , chunk , 0 , chunkSize ) )
    if typeof ( result ) == "error" then file . close ( ) ; return result end if
    position = position + chunkSize
    offset = offset + chunkSize
    end while

- [`std/memory.ml:1149`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:942`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 187 — 2 occurrences</summary>

    while nativeBinaryRefOffset ( nativeValueFromRaw ( raw ) , fieldCount ) >= 0
    fieldCount = fieldCount + 1
    end while
    end if
    if fieldCount > 0 then
    for j = 0 to fieldCount - 1

- [`std/memory.ml:1170`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:1361`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 188 — 2 occurrences</summary>

    fieldCount = fieldCount + 1
    end while
    end if
    if fieldCount > 0 then
    for j = 0 to fieldCount - 1
    fieldOffset = 8 + j * 8

- [`std/memory.ml:1171`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:1362`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 189 — 2 occurrences</summary>

    end while
    end if
    if fieldCount > 0 then
    for j = 0 to fieldCount - 1
    fieldOffset = 8 + j * 8
    if kind == 14 then fieldOffset = 8 + nativeBinaryRefOffset ( nativeValueFromRaw ( raw ) , j ) end if

- [`std/memory.ml:1172`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:1363`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 190 — 2 occurrences</summary>

    end for
    end if
    closed = try ( file . close ( ) )
    if typeof ( closed ) == "error" then return closed end if
    return position
    end function

- [`std/memory.ml:1219`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:948`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 191 — 2 occurrences</summary>

    end if
    assetNameData = bytes ( assetNameLength , 0 )
    result = try ( file . readExactAt ( position , assetNameData , 0 , assetNameLength ) )
    if typeof ( result ) == "error" then file . close ( ) ; space . close ( ) ; return result end if
    position = position + assetNameLength
    assetName = try ( by . decodeUtf8OrError ( assetNameData ) )

- [`std/memory.ml:1268`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:995`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 192 — 2 occurrences</summary>

    assetNameData = bytes ( assetNameLength , 0 )
    result = try ( file . readExactAt ( position , assetNameData , 0 , assetNameLength ) )
    if typeof ( result ) == "error" then file . close ( ) ; space . close ( ) ; return result end if
    position = position + assetNameLength
    assetName = try ( by . decodeUtf8OrError ( assetNameData ) )
    if typeof ( assetName ) == "error" then file . close ( ) ; space . close ( ) ; return assetName end if

- [`std/memory.ml:1269`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:996`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 193 — 3 occurrences</summary>

    blockCount = space . blocks . len ( )
    lastUsed = 0
    if blockCount > 0 then lastUsed = space . blocks . last ( ) . used end if
    bytesUsed = space . bytesUsed
    bytesReserved = space . bytesReserved
    nextBlockBytes = space . nextBlockBytes

- [`std/memory.ml:685`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:779`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:819`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 194 — 2 occurrences</summary>

    if not ( space is Space ) or space . closed then return error ( 1 , "std.memory: space is closed" ) end if
    if space . sealed then return error ( 1 , "std.memory: space is sealed" ) end if
    if typeof ( name ) != "string" or len ( name ) == 0 or space . index . has ( name ) then return error ( 1 , "std.memory: invalid or duplicate asset name" ) end if
    file = fileio . FileHandle . openRead ( path )
    if typeof ( file ) == "error" then return file end if
    size = try ( file . size ( ) )

- [`std/memory.ml:771`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:810`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 195 — 2 occurrences</summary>

    if space . sealed then return error ( 1 , "std.memory: space is sealed" ) end if
    if typeof ( name ) != "string" or len ( name ) == 0 or space . index . has ( name ) then return error ( 1 , "std.memory: invalid or duplicate asset name" ) end if
    file = fileio . FileHandle . openRead ( path )
    if typeof ( file ) == "error" then return file end if
    size = try ( file . size ( ) )
    if typeof ( size ) == "error" then file . close ( ) ; return size end if

- [`std/memory.ml:772`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:811`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 196 — 2 occurrences</summary>

    if typeof ( result ) == "error" then
    file . close ( )
    _rollback ( space , blockCount , lastUsed , bytesUsed , bytesReserved , nextBlockBytes , void )
    return result
    end if
    closed = try ( file . close ( ) )

- [`std/memory.ml:788`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:833`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 197 — 2 occurrences</summary>

    file . close ( )
    _rollback ( space , blockCount , lastUsed , bytesUsed , bytesReserved , nextBlockBytes , void )
    return result
    end if
    closed = try ( file . close ( ) )
    if typeof ( closed ) == "error" then

- [`std/memory.ml:789`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:834`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 198 — 2 occurrences</summary>

    _rollback ( space , blockCount , lastUsed , bytesUsed , bytesReserved , nextBlockBytes , void )
    return result
    end if
    closed = try ( file . close ( ) )
    if typeof ( closed ) == "error" then
    _rollback ( space , blockCount , lastUsed , bytesUsed , bytesReserved , nextBlockBytes , void )

- [`std/memory.ml:790`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:835`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 199 — 2 occurrences</summary>

    return result
    end if
    closed = try ( file . close ( ) )
    if typeof ( closed ) == "error" then
    _rollback ( space , blockCount , lastUsed , bytesUsed , bytesReserved , nextBlockBytes , void )
    return closed

- [`std/memory.ml:791`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:836`](File-std-memory-ml-1319876651.md)

</details>

<details>
<summary>Clone 200 — 2 occurrences</summary>

    end if
    closed = try ( file . close ( ) )
    if typeof ( closed ) == "error" then
    _rollback ( space , blockCount , lastUsed , bytesUsed , bytesReserved , nextBlockBytes , void )
    return closed
    end if

- [`std/memory.ml:792`](File-std-memory-ml-1319876651.md)
- [`std/memory.ml:837`](File-std-memory-ml-1319876651.md)

</details>


## Definitions

- **Cognitive complexity:** decision complexity weighted by nesting; logical `and`/`or` operators add one.
- **Cyclomatic complexity:** one plus decisions from conditions, loops, switch cases, and logical `and`/`or` operators.
- **Documentation coverage:** percentage of documented API summaries, parameter contracts, fields, constants, globals, and enum variants. Empty categories report 100% and do not affect the overall ratio.
- **Halstead metrics:** operators and operands are counted from MiniLang lexical tokens. Estimated defects are volume divided by 3,000.
- **Maintainability index:** normalized 0–100 index based on Halstead volume, cyclomatic complexity, and source lines. Project MI is source-line weighted across files.
- **SLOC:** non-empty lines containing MiniLang tokens after conditional preprocessing; comment-only lines are excluded.
