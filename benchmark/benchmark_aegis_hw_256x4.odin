#+build amd64
package benchmark_aegis

import "base:runtime"
import "core:crypto"
import "core:testing"
import "core:text/table"
import "core:time"
import aegis ".."

@(private = "file")
ITERS :: 10000
@(private = "file")
SIZES := []int{64, 1024, 65536}

@(test, enable_target_feature=aegis.TARGET_FEATURES_256X4)
benchmark_aegis_hw_256x4 :: proc(t: ^testing.T) {
	if !aegis.is_hardware_accelerated_256x4() {
		return
	}

	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()

	tbl: table.Table
	table.init(&tbl)
	defer table.destroy(&tbl)

	table.caption(&tbl, "AEAD HARDWARE")
	table.aligned_header_of_values(&tbl, .Right, "Algorithm", "Size", "Time", "Throughput")

	{
		key := make([]byte, aegis.KEY_SIZE_256, context.temp_allocator)
		crypto.rand_bytes(key)

		ctx: aegis.Context
		aegis.init(&ctx, key)

		for sz, _ in SIZES {
			options := &time.Benchmark_Options{
				rounds = ITERS,
				bytes = aegis.IV_SIZE_256 + sz,
				setup = setup_sized_buf,
				bench = do_bench_aegis_hw_256x4_1,
				teardown = teardown_sized_buf,
			}
			context.user_ptr = &ctx

			err := time.benchmark(options, context.allocator)
			testing.expect(t, err == nil)

			time_per_iter := options.duration / ITERS
			table.aligned_row_of_values(
				&tbl,
				.Right,
				"AEGIS-256X4",
				table.format(&tbl, "%d", sz),
				table.format(&tbl, "%8M", time_per_iter),
				table.format(&tbl, "%5.3f MiB/s", options.megabytes_per_second),
			)
		}
	}

	table.row(&tbl)

	{
		key := make([]byte, aegis.KEY_SIZE_256, context.temp_allocator)
		crypto.rand_bytes(key)

		ctx: aegis.Context
		aegis.init(&ctx, key)

		for sz, _ in SIZES {
			options := &time.Benchmark_Options{
				rounds = ITERS,
				bytes = aegis.IV_SIZE_256 + sz,
				setup = setup_sized_buf,
				bench = do_bench_aegis_hw_256x4_2,
				teardown = teardown_sized_buf,
			}
			context.user_ptr = &ctx

			err := time.benchmark(options, context.allocator)
			testing.expect(t, err == nil)

			time_per_iter := options.duration / ITERS
			table.aligned_row_of_values(
				&tbl,
				.Right,
				"AEGIS-256X4-256",
				table.format(&tbl, "%d", sz),
				table.format(&tbl, "%8M", time_per_iter),
				table.format(&tbl, "%5.3f MiB/s", options.megabytes_per_second),
			)
		}
	}

	log_table(&tbl)
}

@(private = "file", enable_target_feature=aegis.TARGET_FEATURES_256X4)
do_bench_aegis_hw_256x4_1 :: proc(
	options: ^time.Benchmark_Options,
	allocator := context.allocator,
) -> (
	err: time.Benchmark_Error,
) {
	tag: [aegis.TAG_SIZE_128]byte
	ctx := (^aegis.Context)(context.user_ptr)
	iv_sz := aegis.IV_SIZE_256

	iv := options.input[:iv_sz]
	buf := options.input[iv_sz:]

	for _ in 0 ..= options.rounds {
		aegis.seal_hw_256x4(ctx, buf, tag[:], iv, nil, buf)
	}
	options.count = options.rounds
	options.processed = options.rounds * (options.bytes - iv_sz)

	return
}

@(private = "file", enable_target_feature=aegis.TARGET_FEATURES_256X4)
do_bench_aegis_hw_256x4_2 :: proc(
	options: ^time.Benchmark_Options,
	allocator := context.allocator,
) -> (
	err: time.Benchmark_Error,
) {
	tag: [aegis.TAG_SIZE_256]byte
	ctx := (^aegis.Context)(context.user_ptr)
	iv_sz := aegis.IV_SIZE_256

	iv := options.input[:iv_sz]
	buf := options.input[iv_sz:]

	for _ in 0 ..= options.rounds {
		aegis.seal_hw_256x4(ctx, buf, tag[:], iv, nil, buf)
	}
	options.count = options.rounds
	options.processed = options.rounds * (options.bytes - iv_sz)

	return
}
